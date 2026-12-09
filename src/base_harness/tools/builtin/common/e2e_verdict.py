"""Pure per-field client-side transformation (E2E) verdict evaluation."""

from __future__ import annotations

import base64
import binascii
import contextlib
import json
import math
import re
import zlib
from collections import Counter, deque
from collections.abc import Collection, Iterable
from dataclasses import dataclass
from typing import Any
from urllib.parse import parse_qsl, quote, quote_plus, unquote_to_bytes, urlsplit

from base_harness.types import E2EFieldVerdict, E2EObservation

VERDICT_TRANSFORMED = "transformed"
VERDICT_PLAIN = "plain"
VERDICT_NOT_SENT = "not_sent"
VERDICT_UNKNOWN = "unknown"
VALID_VERDICTS = frozenset(
    {VERDICT_TRANSFORMED, VERDICT_PLAIN, VERDICT_NOT_SENT, VERDICT_UNKNOWN}
)

_SHORT_VALUE_THRESHOLD = 4
_MAX_JSON_DEPTH = 64
_MAX_JSON_NODES = 10_000
_MAX_DECODE_TEXT_LEN = 131_072
_MAX_DECODE_DEPTH = 3
_MAX_DECODE_CANDIDATES = 64
_MAX_DECODE_TOTAL = 1024
_MAX_ZLIB_BYTES = 65_536
_MIN_B64_TOKEN_LEN = 8
_MIN_SPLIT_TOKEN_LEN = 8
_DECODE_FOUND = "found"
_DECODE_NOT_FOUND = "not_found"
_DECODE_INCOMPLETE = "incomplete"
_TOKEN_SPLIT_RE = re.compile(r"[.:$|\s]+")
_HEX_RE = re.compile(r"^[0-9a-fA-F]+\Z")
_B64_RE = re.compile(r"^[A-Za-z0-9+/_-]+=*\Z")
_UUID_RE = re.compile(
    r"^[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}\Z"
)
_JWT_RE = re.compile(r"^[A-Za-z0-9_-]+\.[A-Za-z0-9_-]+\.[A-Za-z0-9_-]+\Z")
_SELECTOR_ID_RE = re.compile(r"#([A-Za-z0-9_-]+)")
_SELECTOR_NAME_RE = re.compile(r"""\[name=["']?([A-Za-z0-9_.\-\[\]]+)["']?\]""")

_IGNORED_KEY_RAW = frozenset({"_token"})
_IGNORED_KEY_NORM = frozenset(
    {
        "csrf",
        "csrftoken",
        "xsrf",
        "xsrftoken",
        "authenticitytoken",
        "grecaptcharesponse",
        "recaptcha",
        "hcaptcharesponse",
        "cfturnstileresponse",
        "captcha",
        "captchatoken",
        "nonce",
    }
)

_USER_ALIASES = frozenset({"user", "username", "userid", "loginid", "account", "accountid"})
_PASSWORD_ALIASES = frozenset({"password", "passwd", "pwd", "pass"})
_TRANSFORM_AFFIXES = ("encrypted", "enc", "cipher", "hash")
_WRAPPER_VALUE_KEYS = frozenset(
    {
        "ciphertext",
        "cipher",
        "cipherdata",
        "ct",
        "encrypted",
        "encryptedkey",
        "encrypteddata",
        "encryptedvalue",
        "enc",
        "encvalue",
        "value",
        "val",
        "data",
        "payload",
        "hash",
        "digest",
    }
)


@dataclass(frozen=True, slots=True)
class FieldInput:
    """One form input filled by a browser tool."""

    selector: str
    value: str
    sensitive: bool = False
    dom_name: str = ""
    dom_id: str = ""


@dataclass(frozen=True, slots=True)
class FieldVerdict:
    """Per-field transport verdict."""

    selector: str
    verdict: str

    def to_dict(self) -> dict[str, str]:
        return {"selector": self.selector, "verdict": self.verdict}


@dataclass(frozen=True, slots=True)
class E2EVerdictResult:
    """Aggregated per-field verdicts and fail-closed body withholding decision."""

    url: str
    fields: tuple[FieldVerdict, ...]
    body_withheld: bool
    parsed_content_type: str


@dataclass(frozen=True, slots=True)
class _BodyLeaf:
    key_path: tuple[str, ...]
    text: str
    is_string: bool


@dataclass(slots=True)
class _JsonObject:
    pairs: list[tuple[str, Any]]


def sanitize_observation_url(url: str) -> str:
    """Return scheme://netloc/path without query or fragment, or '' if invalid."""
    if not isinstance(url, str) or not url:
        return ""
    try:
        parsed = urlsplit(url)
    except ValueError:
        return ""
    if (
        parsed.scheme not in {"http", "https"}
        or not parsed.hostname
        or parsed.username is not None
        or parsed.password is not None
    ):
        return ""
    return f"{parsed.scheme}://{parsed.netloc}{parsed.path}"


def collect_page_ignored_values(page: Any) -> tuple[str, ...]:
    """Collect hidden input and meta tag values from a Playwright page, if available."""
    try:
        values = page.locator("input[type=hidden],meta[content]").evaluate_all(
            "els => els.map(e => (e.tagName === 'META' ? e.content : e.value) || '')"
            ".filter(Boolean).slice(0, 50)"
        )
        if isinstance(values, list):
            return tuple(v for v in values if isinstance(v, str) and v)
    except Exception:
        pass
    return ()


def read_locator_dom_attrs(page: Any, selector: str) -> tuple[str, str]:
    """Read (name, id) from the first matching element without waiting, or ('', '')."""
    try:
        attrs = page.locator(selector).evaluate_all(
            "els => els[0] ? [els[0].name || els[0].getAttribute('name') || '', "
            "els[0].id || ''] : ['', '']"
        )
        if isinstance(attrs, (list, tuple)) and len(attrs) == 2:
            return (
                attrs[0] if isinstance(attrs[0], str) else "",
                attrs[1] if isinstance(attrs[1], str) else "",
            )
    except Exception:
        pass
    return ("", "")


def read_request_body_bytes(request: Any) -> tuple[bytes | None, bool]:
    """Read request bytes preferring post_data_buffer with safe post_data fallback."""
    try:
        raw_buffer = getattr(request, "post_data_buffer", None)
    except Exception:
        return None, False
    if isinstance(raw_buffer, bytes):
        return raw_buffer, True
    if isinstance(raw_buffer, bytearray):
        return bytes(raw_buffer), True
    if raw_buffer is not None:
        return None, False

    try:
        fallback = getattr(request, "post_data", None)
    except Exception:
        return None, False
    if fallback is None:
        return None, True
    if isinstance(fallback, bytes):
        return fallback, True
    if isinstance(fallback, str):
        try:
            return fallback.encode("utf-8"), True
        except UnicodeEncodeError:
            return None, False
    return None, False


def _shannon_entropy(text: str) -> float:
    if not text:
        return 0.0
    length = len(text)
    counts = Counter(text)
    return -sum((count / length) * math.log2(count / length) for count in counts.values())


def is_high_entropy_ciphertext(
    value: str,
    ignored_values: Collection[str] = (),
) -> bool:
    """Determine if a leaf string looks like an opaque encrypted/hashed value."""
    if not isinstance(value, str) or not value:
        return False
    if value in ignored_values:
        return False
    if _UUID_RE.fullmatch(value) or _JWT_RE.fullmatch(value):
        return False
    if not value.isascii():
        return False
    if value.isalpha():
        return False

    length = len(value)
    entropy = _shannon_entropy(value)
    if _HEX_RE.fullmatch(value):
        return length >= 32 and entropy >= 3.3
    if _B64_RE.fullmatch(value):
        if length < 24:
            return False
        threshold = 4.0 if length < 32 else 4.3
        return entropy >= threshold
    return length >= 32 and entropy >= 4.3


def _value_encoding_variants(value: str) -> tuple[str, ...]:
    """Return plaintext and common non-cryptographic encoding variants of value."""
    if not value:
        return ()
    raw_bytes = value.encode("utf-8")
    b64 = base64.b64encode(raw_bytes).decode("ascii")
    b64url = base64.urlsafe_b64encode(raw_bytes).decode("ascii")
    hex_lower = raw_bytes.hex()
    json_ascii = json.dumps(value, ensure_ascii=True)[1:-1]
    json_utf8 = json.dumps(value, ensure_ascii=False)[1:-1]
    slash_escaped = value.replace("/", r"\/")
    candidates = [
        value,
        quote(value, safe=""),
        quote_plus(value),
        b64,
        b64.rstrip("="),
        b64url,
        b64url.rstrip("="),
        hex_lower,
        hex_lower.upper(),
        json_ascii,
        json_utf8,
        slash_escaped,
    ]
    deduped: list[str] = []
    seen: set[str] = set()
    for item in candidates:
        if item and item not in seen:
            seen.add(item)
            deduped.append(item)
    return tuple(deduped)


def _normalize_key(key: str) -> str:
    return re.sub(r"[^a-z0-9]", "", key.lower())


def _is_ignored_key(key: str) -> bool:
    return key.lower() in _IGNORED_KEY_RAW or _normalize_key(key) in _IGNORED_KEY_NORM


def _extract_json_leaves(obj: Any) -> tuple[list[_BodyLeaf], list[str]] | None:
    leaves: list[_BodyLeaf] = []
    key_texts: list[str] = []
    stack: list[tuple[Any, tuple[str, ...], int]] = [(obj, (), 0)]
    nodes = 0

    while stack:
        node, path, depth = stack.pop()
        nodes += 1
        if depth > _MAX_JSON_DEPTH or nodes > _MAX_JSON_NODES:
            return None
        if isinstance(node, _JsonObject):
            pairs = node.pairs
            for k, _ in pairs:
                key_texts.append(str(k))
            for k, v in reversed(pairs):
                stack.append((v, (*path, str(k)), depth + 1))
        elif isinstance(node, dict):
            pairs = list(node.items())
            for k, _ in pairs:
                key_texts.append(str(k))
            for k, v in reversed(pairs):
                stack.append((v, (*path, str(k)), depth + 1))
        elif isinstance(node, list):
            for item in reversed(node):
                stack.append((item, path, depth + 1))
        elif isinstance(node, str):
            leaves.append(_BodyLeaf(path, node, True))
        elif isinstance(node, (int, float, bool)):
            leaves.append(_BodyLeaf(path, str(node), False))

    return leaves, key_texts


def _parse_body_leaves(
    text: str,
    content_type: str,
) -> tuple[list[_BodyLeaf] | None, list[str], str]:
    media_type = (content_type or "").split(";", 1)[0].strip().lower()
    if media_type == "application/json" or media_type.endswith("+json"):
        try:
            parsed = json.loads(text, object_pairs_hook=_JsonObject)
        except (ValueError, RecursionError):
            return None, [], media_type
        if not isinstance(parsed, (_JsonObject, list)):
            return None, [], media_type
        extracted = _extract_json_leaves(parsed)
        if extracted is None:
            return None, [], media_type
        leaves, key_texts = extracted
        return leaves, key_texts, media_type
    if media_type == "application/x-www-form-urlencoded":
        pairs = parse_qsl(text, keep_blank_values=True)
        return [_BodyLeaf((k,), v, True) for k, v in pairs], [k for k, _ in pairs], media_type
    return None, [], media_type


def _field_match_tokens(field: FieldInput) -> set[str]:
    raw_names: list[str] = []
    if field.dom_name:
        raw_names.append(field.dom_name)
    if field.dom_id:
        raw_names.append(field.dom_id)
    for match in _SELECTOR_ID_RE.findall(field.selector):
        raw_names.append(match)
    for match in _SELECTOR_NAME_RE.findall(field.selector):
        raw_names.append(match)

    tokens = {_normalize_key(name) for name in raw_names if _normalize_key(name)}
    expanded = set(tokens)
    for token in tokens:
        if token in _USER_ALIASES or "user" in token or "login" in token:
            expanded.update(_USER_ALIASES)
        if token in _PASSWORD_ALIASES or "pass" in token:
            expanded.update(_PASSWORD_ALIASES)
    if field.sensitive:
        expanded.update(_PASSWORD_ALIASES)
    return expanded


def _single_key_matches(raw_key: str, tokens: set[str]) -> bool:
    if _is_ignored_key(raw_key):
        return False
    norm = _normalize_key(raw_key)
    if not norm:
        return False
    if norm in tokens:
        return True
    for token in tokens:
        if len(token) < 3:
            continue
        for affix in _TRANSFORM_AFFIXES:
            if norm == f"{affix}{token}" or norm == f"{token}{affix}":
                return True
    return False


def _key_matches_field(key_path: tuple[str, ...], tokens: set[str]) -> bool:
    if not key_path or not tokens:
        return False
    leaf_key = key_path[-1]
    if _is_ignored_key(leaf_key):
        return False
    if _single_key_matches(leaf_key, tokens):
        return True
    if len(key_path) >= 2:
        leaf_norm = _normalize_key(leaf_key)
        if leaf_norm in _WRAPPER_VALUE_KEYS or any(
            leaf_norm.startswith(affix) or leaf_norm.endswith(affix)
            for affix in _TRANSFORM_AFFIXES
        ):
            return _single_key_matches(key_path[-2], tokens)
    return False


def _matches_plain_variant(
    value: str,
    variants: tuple[str, ...],
    leaves: Iterable[_BodyLeaf],
    key_texts: Iterable[str],
    raw_text: str,
    is_json: bool,
    sensitive: bool,
) -> bool:
    if not value:
        return False
    if len(value) < _SHORT_VALUE_THRESHOLD:
        return any(leaf.text == variant for leaf in leaves for variant in variants)
    for leaf in leaves:
        for variant in variants:
            if variant in leaf.text:
                return True
    for key_text in key_texts:
        for variant in variants:
            if variant in key_text:
                return True
    if sensitive and raw_text:
        return any(variant in raw_text for variant in variants)
    if is_json and raw_text:
        for variant in variants:
            if variant != value and (r"\/" in variant or r"\u" in variant) and variant in raw_text:
                return True
    return False


def _decode_b64_candidate(token: str) -> list[bytes]:
    results: list[bytes] = []
    if len(token) < _MIN_B64_TOKEN_LEN or not _B64_RE.fullmatch(token):
        return results
    stripped = token.rstrip("=")
    pad = (-len(stripped)) % 4
    if pad == 3:
        return results
    padded = stripped + ("=" * pad)
    if "-" not in padded and "_" not in padded:
        with contextlib.suppress(ValueError, binascii.Error):
            results.append(base64.b64decode(padded, validate=True))
    with contextlib.suppress(ValueError, binascii.Error):
        results.append(base64.urlsafe_b64decode(padded))
    return results


def _decode_one_layer(text: str) -> list[bytes]:
    """Decode one percent, hex, or base64/base64url layer from text."""
    results: list[bytes] = []
    if "%" in text:
        pct_bytes = unquote_to_bytes(text)
        if pct_bytes != text.encode("utf-8"):
            results.append(pct_bytes)
    if "+" in text and ("%" in text or not _B64_RE.fullmatch(text.strip())):
        results.append(unquote_to_bytes(text.replace("+", " ")))
    hex_cand = text[2:] if text.startswith(("0x", "0X")) else text
    if (
        len(hex_cand) >= 2
        and len(hex_cand) % 2 == 0
        and _HEX_RE.fullmatch(hex_cand)
    ):
        with contextlib.suppress(ValueError):
            results.append(bytes.fromhex(hex_cand))
    s = text.strip()
    results.extend(_decode_b64_candidate(s))
    compact = re.sub(r"\s+", "", text)
    if compact != s:
        results.extend(_decode_b64_candidate(compact))
    return results


def _try_zlib_decompress(raw: bytes) -> bytes | None:
    if len(raw) < 2:
        return None
    for wbits in (zlib.MAX_WBITS | 32, -zlib.MAX_WBITS):
        with contextlib.suppress(zlib.error):
            out = zlib.decompressobj(wbits).decompress(raw, _MAX_ZLIB_BYTES)
            if out:
                return out
    return None


def _bytes_to_candidate_texts(raw: bytes) -> list[str]:
    texts: list[str] = []
    with contextlib.suppress(UnicodeDecodeError):
        decoded = raw.decode("utf-8")
        if decoded:
            texts.append(decoded)
    if len(raw) >= 4 and len(raw) % 2 == 0 and raw.count(0) >= len(raw) // 4:
        with contextlib.suppress(UnicodeDecodeError):
            decoded_u16 = raw.decode("utf-16-le")
            if decoded_u16 and decoded_u16 not in texts:
                texts.append(decoded_u16)
    return texts


def _is_mostly_printable_ascii(buf: bytes) -> bool:
    if len(buf) < 4:
        return False
    printable = sum(1 for b in buf if 0x20 <= b <= 0x7E or b in (9, 10, 13))
    return (printable / len(buf)) >= 0.90


def _byte_shannon_entropy(buf: bytes) -> float:
    if not buf:
        return 0.0
    counts = Counter(buf)
    total = len(buf)
    return -sum((count / total) * math.log2(count / total) for count in counts.values())


def _decodes_to_high_entropy_bytes(buf: bytes) -> bool:
    """Return True if printable-ASCII ciphertext decodes one layer further to high-entropy bytes."""
    try:
        text = buf.decode("utf-8")
    except UnicodeDecodeError:
        return False
    if not is_high_entropy_ciphertext(text):
        return False
    for inner in _decode_one_layer(text):
        if (
            len(inner) >= 16
            and not _is_mostly_printable_ascii(inner)
            and _byte_shannon_entropy(inner) >= 3.8
        ):
            return True
    return False


def _is_jwe_compact(text: str) -> bool:
    """Return True for a 5-part JWE compact serialization with high-entropy ciphertext parts."""
    parts = text.split(".")
    if len(parts) != 5 or not parts[0]:
        return False
    header_ok = False
    for buf in _decode_b64_candidate(parts[0]):
        try:
            hdr = json.loads(buf.decode("utf-8"))
        except (UnicodeDecodeError, ValueError, RecursionError):
            continue
        if (
            isinstance(hdr, dict)
            and isinstance(hdr.get("alg"), str)
            and isinstance(hdr.get("enc"), str)
        ):
            header_ok = True
            break
    if not header_ok:
        return False
    has_high_entropy = False
    for part in parts[1:]:
        if not part:
            continue
        if not _B64_RE.fullmatch(part):
            return False
        for buf in _decode_b64_candidate(part):
            if _is_mostly_printable_ascii(buf):
                return False
            if len(buf) >= 16 and _byte_shannon_entropy(buf) >= 3.8:
                has_high_entropy = True
    return has_high_entropy


def _decodes_to_printable_ascii(text: str) -> str:
    """Return found/not_found/incomplete for bounded multi-layer printable-ASCII decoding."""
    if not text:
        return _DECODE_NOT_FOUND
    if len(text) > _MAX_DECODE_TEXT_LEN:
        return _DECODE_INCOMPLETE
    if _is_jwe_compact(text):
        return _DECODE_NOT_FOUND
    queue: deque[tuple[str, int]] = deque([(text, 0)])
    seen: set[str] = {text}
    candidates_checked = 0
    truncated = False
    while queue:
        current, depth = queue.popleft()
        if depth >= _MAX_DECODE_DEPTH:
            continue
        for tok in _TOKEN_SPLIT_RE.split(current):
            if len(tok) < _MIN_SPLIT_TOKEN_LEN or tok == current or tok in seen:
                continue
            if candidates_checked < _MAX_DECODE_CANDIDATES:
                seen.add(tok)
                candidates_checked += 1
                queue.append((tok, depth))
            else:
                truncated = True
        for raw_bytes in _decode_one_layer(current):
            buffers = [raw_bytes]
            decompressed = _try_zlib_decompress(raw_bytes)
            if decompressed is not None:
                buffers.append(decompressed)
            for buf in buffers:
                if _is_mostly_printable_ascii(buf):
                    if _decodes_to_high_entropy_bytes(buf):
                        continue
                    return _DECODE_FOUND
                if depth + 1 >= _MAX_DECODE_DEPTH:
                    continue
                if len(buf) > _MAX_DECODE_TEXT_LEN:
                    truncated = True
                    continue
                for next_text in _bytes_to_candidate_texts(buf):
                    if next_text in seen:
                        continue
                    if candidates_checked < _MAX_DECODE_CANDIDATES:
                        seen.add(next_text)
                        candidates_checked += 1
                        queue.append((next_text, depth + 1))
                    else:
                        truncated = True
    return _DECODE_INCOMPLETE if truncated else _DECODE_NOT_FOUND


def _decoded_texts_contain_plain(
    texts: Iterable[str],
    value: str,
    variants: tuple[str, ...] | None = None,
) -> str:
    """Return found/not_found/incomplete after checking up to 3 decode layers for value."""
    if not value:
        return _DECODE_NOT_FOUND
    variant_strs = tuple(v for v in (variants or _value_encoding_variants(value)) if v)
    variant_bytes = tuple(v.encode("utf-8") for v in variant_strs)
    total_checked = 0
    truncated = False
    for initial in texts:
        if not initial:
            continue
        if len(initial) > _MAX_DECODE_TEXT_LEN or total_checked >= _MAX_DECODE_TOTAL:
            truncated = True
            continue
        queue: deque[tuple[str, int]] = deque([(initial, 0)])
        seen: set[str] = {initial}
        leaf_checked = 0
        while queue:
            current, depth = queue.popleft()
            if depth >= _MAX_DECODE_DEPTH:
                continue
            for tok in _TOKEN_SPLIT_RE.split(current):
                if len(tok) < _MIN_SPLIT_TOKEN_LEN or tok == current:
                    continue
                if any(v in tok for v in variant_strs):
                    return _DECODE_FOUND
                if tok in seen:
                    continue
                if leaf_checked < _MAX_DECODE_CANDIDATES and total_checked < _MAX_DECODE_TOTAL:
                    seen.add(tok)
                    leaf_checked += 1
                    total_checked += 1
                    queue.append((tok, depth))
                else:
                    truncated = True
            for raw_bytes in _decode_one_layer(current):
                buffers = [raw_bytes]
                decompressed = _try_zlib_decompress(raw_bytes)
                if decompressed is not None:
                    buffers.append(decompressed)
                for buf in buffers:
                    if any(vb in buf for vb in variant_bytes):
                        return _DECODE_FOUND
                    for next_text in _bytes_to_candidate_texts(buf):
                        if any(v in next_text for v in variant_strs):
                            return _DECODE_FOUND
                        if depth + 1 >= _MAX_DECODE_DEPTH:
                            continue
                        if len(next_text) > _MAX_DECODE_TEXT_LEN:
                            truncated = True
                            continue
                        if next_text in seen:
                            continue
                        if (
                            leaf_checked < _MAX_DECODE_CANDIDATES
                            and total_checked < _MAX_DECODE_TOTAL
                        ):
                            seen.add(next_text)
                            leaf_checked += 1
                            total_checked += 1
                            queue.append((next_text, depth + 1))
                        else:
                            truncated = True
    return _DECODE_INCOMPLETE if truncated else _DECODE_NOT_FOUND


def unknown_e2e_verdict(
    url: str,
    fields: Iterable[FieldInput],
    content_type: str = "",
    *,
    withhold_body: bool | None = None,
) -> E2EVerdictResult:
    """Build a fail-closed all-unknown verdict result for fallback/error paths."""
    field_list = tuple(fields)
    safe_url = sanitize_observation_url(url)
    media_type = (content_type or "").split(";", 1)[0].strip().lower()
    verdicts = tuple(FieldVerdict(f.selector, VERDICT_UNKNOWN) for f in field_list)
    withheld = withhold_body if withhold_body is not None else any(f.sensitive for f in field_list)
    return E2EVerdictResult(safe_url, verdicts, withheld, media_type)


def evaluate_e2e_verdict(
    *,
    url: str,
    fields: Iterable[FieldInput],
    body_bytes: bytes | None,
    decode_ok: bool = True,
    content_type: str = "",
    content_encoding: str = "",
    ignored_values: Collection[str] = (),
) -> E2EVerdictResult:
    """Evaluate per-field transport verdicts and fail-closed body withholding."""
    field_list = tuple(fields)
    safe_url = sanitize_observation_url(url)
    encoding = (content_encoding or "").strip().lower()
    media_type = (content_type or "").split(";", 1)[0].strip().lower()

    def unknown_all() -> E2EVerdictResult:
        verdicts = tuple(FieldVerdict(f.selector, VERDICT_UNKNOWN) for f in field_list)
        withheld = any(f.sensitive for f in field_list)
        return E2EVerdictResult(safe_url, verdicts, withheld, media_type)

    if encoding and encoding != "identity":
        return unknown_all()
    if not decode_ok or body_bytes is None:
        return unknown_all()
    try:
        raw_text = body_bytes.decode("utf-8")
    except UnicodeDecodeError:
        return unknown_all()

    leaves, key_texts, media_type = _parse_body_leaves(raw_text, content_type)
    if leaves is None:
        return unknown_all()

    is_json = media_type == "application/json" or media_type.endswith("+json")
    ignored_set = set(ignored_values)
    all_decoded_texts: tuple[str, ...] | None = None
    verdicts: list[FieldVerdict] = []
    withhold_overrides: list[bool] = []

    for field in field_list:
        if not field.value:
            verdicts.append(FieldVerdict(field.selector, VERDICT_UNKNOWN))
            withhold_overrides.append(field.sensitive)
            continue

        variants = _value_encoding_variants(field.value)
        tokens = _field_match_tokens(field)
        attributed = [leaf for leaf in leaves if _key_matches_field(leaf.key_path, tokens)]

        if field.sensitive:
            if _matches_plain_variant(
                field.value, variants, attributed, (), "", is_json, False
            ):
                verdicts.append(FieldVerdict(field.selector, VERDICT_PLAIN))
                withhold_overrides.append(True)
                continue
            if len(field.value) >= _SHORT_VALUE_THRESHOLD:
                attr_decode = _decoded_texts_contain_plain(
                    (leaf.text for leaf in attributed), field.value, variants
                )
                if attr_decode == _DECODE_FOUND:
                    verdicts.append(FieldVerdict(field.selector, VERDICT_PLAIN))
                    withhold_overrides.append(True)
                    continue
                if attr_decode == _DECODE_INCOMPLETE:
                    verdicts.append(FieldVerdict(field.selector, VERDICT_UNKNOWN))
                    withhold_overrides.append(True)
                    continue
            # Check outside attributed leaves (other fields, JSON keys, raw body):
            # if found there, withhold body but report UNKNOWN instead of false PLAIN.
            if _matches_plain_variant(
                field.value, variants, leaves, key_texts, raw_text, is_json, True
            ):
                verdicts.append(FieldVerdict(field.selector, VERDICT_UNKNOWN))
                withhold_overrides.append(True)
                continue
            if len(field.value) >= _SHORT_VALUE_THRESHOLD:
                if all_decoded_texts is None:
                    all_decoded_texts = (*(leaf.text for leaf in leaves), *key_texts)
                if (
                    _decoded_texts_contain_plain(all_decoded_texts, field.value, variants)
                    != _DECODE_NOT_FOUND
                ):
                    verdicts.append(FieldVerdict(field.selector, VERDICT_UNKNOWN))
                    withhold_overrides.append(True)
                    continue
        else:
            if _matches_plain_variant(
                field.value,
                variants,
                leaves,
                key_texts,
                raw_text,
                is_json,
                False,
            ):
                verdicts.append(FieldVerdict(field.selector, VERDICT_PLAIN))
                withhold_overrides.append(False)
                continue

        if len(field.value) < _SHORT_VALUE_THRESHOLD:
            verdicts.append(FieldVerdict(field.selector, VERDICT_UNKNOWN))
            withhold_overrides.append(field.sensitive)
            continue

        if attributed:
            if any(
                leaf.is_string
                and is_high_entropy_ciphertext(leaf.text, ignored_set)
                and _decodes_to_printable_ascii(leaf.text) == _DECODE_NOT_FOUND
                for leaf in attributed
            ):
                verdicts.append(FieldVerdict(field.selector, VERDICT_TRANSFORMED))
                withhold_overrides.append(False)
            elif any(leaf.text for leaf in attributed):
                verdicts.append(FieldVerdict(field.selector, VERDICT_UNKNOWN))
                withhold_overrides.append(field.sensitive)
            else:
                verdicts.append(FieldVerdict(field.selector, VERDICT_NOT_SENT))
                withhold_overrides.append(False)
        else:
            has_unattributed_cipher = any(
                leaf.is_string
                and not any(_is_ignored_key(k) for k in leaf.key_path)
                and is_high_entropy_ciphertext(leaf.text, ignored_set)
                for leaf in leaves
            )
            verdict = VERDICT_UNKNOWN if has_unattributed_cipher else VERDICT_NOT_SENT
            verdicts.append(FieldVerdict(field.selector, verdict))
            withhold_overrides.append(field.sensitive and verdict == VERDICT_UNKNOWN)

    verdict_tuple = tuple(verdicts)
    body_withheld = any(withhold_overrides) or any(
        f.sensitive and v.verdict in {VERDICT_PLAIN, VERDICT_UNKNOWN}
        for f, v in zip(field_list, verdict_tuple, strict=True)
    )
    return E2EVerdictResult(safe_url, verdict_tuple, body_withheld, media_type)


def extract_e2e_observation_from_tool_output(
    tool_name: str,
    ok: bool,
    content: str,
) -> E2EObservation | None:
    """Extract a validated, sanitized E2EObservation from raw tool output before truncation."""
    if (
        tool_name not in {"prepare_e2e_body", "e2e_crypto_field_probe", "browser_login"}
        or not isinstance(content, str)
        or len(content) > 200_000
    ):
        return None

    raw_obs: dict[str, Any] | None = None
    if tool_name in {"prepare_e2e_body", "e2e_crypto_field_probe"}:
        if not ok:
            return None
        try:
            doc = json.loads(content)
        except (ValueError, RecursionError):
            return None
        if (
            isinstance(doc, dict)
            and isinstance(doc.get("url"), str)
            and isinstance(doc.get("field_verdicts"), list)
        ):
            raw_obs = {"url": doc["url"], "fields": doc["field_verdicts"]}
    else:
        json_text = content
        if not ok:
            if "diagnostic: " not in content:
                return None
            json_text = content.split("diagnostic: ", 1)[1]
        try:
            doc = json.loads(json_text)
        except (ValueError, RecursionError):
            return None
        if not isinstance(doc, dict):
            return None
        if not ok and doc.get("approved_login_post_count") != 1:
            return None
        obs = doc.get("e2e_observation")
        if isinstance(obs, dict):
            raw_obs = obs

    if raw_obs is None:
        return None
    safe_url = sanitize_observation_url(raw_obs.get("url", ""))
    raw_fields = raw_obs.get("fields")
    if not safe_url or not isinstance(raw_fields, list) or not raw_fields:
        return None

    fields: list[E2EFieldVerdict] = []
    for item in raw_fields[:20]:
        if not isinstance(item, dict):
            continue
        selector = item.get("selector")
        verdict = item.get("verdict")
        if (
            isinstance(selector, str)
            and 0 < len(selector) <= 200
            and verdict in VALID_VERDICTS
        ):
            fields.append(E2EFieldVerdict(selector=selector, verdict=verdict))
    if not fields:
        return None
    return E2EObservation(url=safe_url, fields=tuple(fields))
