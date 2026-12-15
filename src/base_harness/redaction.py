"""Shared secret redaction and size bounding for HTTP transaction records."""

from __future__ import annotations

import base64
import bisect
import hashlib
import hmac
import html
import io
import itertools
import json
import re
import secrets
from collections.abc import Callable, Iterable, Iterator, Mapping, Sequence
from contextlib import suppress
from email.header import decode_header, make_header
from email.message import Message
from email.policy import default as _EMAIL_POLICY
from email.utils import collapse_rfc2231_value
from html.parser import HTMLParser
from pathlib import PureWindowsPath
from typing import Any
from urllib.parse import (
    parse_qsl,
    quote,
    quote_plus,
    unquote,
    unquote_plus,
    unquote_to_bytes,
    urlsplit,
    urlunsplit,
)

from base_harness.types import (
    AUTH_SCHEME_TOKEN_RE,
    HEADER_FOLDED_LINES,
    HEADER_LINE_START,
    HEADER_NAME_END,
    HEADER_OBS_FOLD,
    EngineRunResult,
    credential_header_line_re,
    published_token_usage,
    published_token_usage_by_round,
    to_jsonable,
)

MASK = "[masked]"
LITERAL_SECRET_MIN_LENGTH = 8
# The inside of a double-quoted JSON string: runs of ordinary characters and backslash escapes.
# Both repeats are possessive. The two alternatives cannot start on the same character, so no
# other split of the text exists to go back to and the pattern reads exactly what the plain
# `(?:[^"\\]|\\.)*` read; but `re` keeps a saved state for every repetition of a plain repeated
# group (94 MiB for a 512 KiB quoted value, 48 MiB for 512 KiB of escapes, CPython 3.12), which
# is the MemoryError under RLIMIT_AS 128 MiB that gpt-6.2-astra found in har_sanitize (Iter12
# 12A R2). A possessive repeat keeps none.
_JSON_STRING_BODY = r'(?:[^"\\]++|\\.)*+'
_KV_SECRET_RE = re.compile(
    r"(?i)(?<![A-Za-z0-9_])("
    r"(?:access_token|refresh_token|api_key|apikey|client_secret|"
    r"password|passwd|secret|session_id|sid|token)="
    r")([^&\s\"';<>]+)"
)
_JSON_PAIR_SECRET_RE = re.compile(
    r"(?i)(\"(?:authorization|proxy-authorization|cookie|set-cookie|x-api-key|"
    r"api_key|apikey|password|passwd|secret|token|access_token|refresh_token|"
    rf"client_secret|session_id|sid)\"\s*:\s*)\"({_JSON_STRING_BODY})\""
)
_PUBLIC_CONTEXT_HANDLE = re.compile(r"ctx-[1-9][0-9]{0,5}")
_CONTEXT_VALUE_RE = re.compile(
    r'(?i)(?P<key>"auth_context_id"\s*:\s*|\bauth_context_id=)'
    rf'(?:"(?P<quoted>{_JSON_STRING_BODY})"|(?P<plain>[^\s&;,<>]+))'
)
_HOST_PATH_RE = re.compile(
    r"(?<![a-zA-Z0-9_/.-])(?:/(?:Users|home|tmp|var|private|etc|opt|srv|root|mnt|Volumes|usr|workspace)/|[A-Za-z]:\\)"
    r"[^\s'\"`,;)}>\]]+"
)

DEFAULT_MAX_BODY_BYTES = 262_144

# Private to the writer process. Offline readers compare persisted references;
# they do not need the key and cannot regenerate missing legacy references.
_CONTEXT_KEY = secrets.token_bytes(32)
_CONTEXT_REF = re.compile(r"cr1-[0-9a-f]{32}")


def resolve_context_scope(run_id: str, worker_run_id: str, context_scope: str | None) -> str:
    """Choose a writer scope without normalizing any identifier used in the HMAC."""
    if not isinstance(run_id, str) or not run_id.strip():
        raise ValueError("run_id must be a nonempty string")
    if not isinstance(worker_run_id, str):
        raise ValueError("worker_run_id must be a string")
    if context_scope is None:
        return worker_run_id if worker_run_id.strip() else run_id
    if not isinstance(context_scope, str) or not context_scope.strip():
        raise ValueError("context_scope must be a nonempty string or None")
    return context_scope


def projected_arguments(arguments: dict, run_id: str) -> dict:
    projected = dict(arguments)
    projected.pop("context_ref", None)  # Ignore any caller-supplied reference.
    if "auth_context_id" in projected:
        raw = projected["auth_context_id"]
        projected["auth_context_id"] = MASK
        if (
            isinstance(run_id, str) and run_id.strip()
            and isinstance(raw, str) and raw.strip()
            and not any(marker in raw.lower() for marker in ("[masked]", "[redacted]", "[path]"))
        ):
            message = json.dumps([run_id, raw], ensure_ascii=True).encode()
            digest = hmac.digest(_CONTEXT_KEY, message, "sha256")
            projected["context_ref"] = "cr1-" + digest[:16].hex()
    return projected


def binds_recorded_context(
    request: Mapping[str, Any], auth_context_id: object, context_scope: str
) -> bool:
    """Whether `auth_context_id` is the auth context a recorded request was sent with.

    A worker's own record holds the raw id: it must be equal. A durable or reference copy
    holds the mask plus the writer's `context_ref`: the reference this process would issue
    for `auth_context_id` under the writer's `context_scope` (the capturing worker run)
    must be the recorded one. Neither form reveals the recorded id to the caller."""
    recorded = request.get("auth_context_id")
    if not isinstance(auth_context_id, str) or not auth_context_id.strip():
        return False
    if recorded in (MASK, "[redacted]"):
        ref = request.get("context_ref")
        if (
            not isinstance(ref, str) or _CONTEXT_REF.fullmatch(ref) is None
            or not isinstance(context_scope, str) or not context_scope.strip()
        ):
            return False
        issued = projected_arguments({"auth_context_id": auth_context_id}, context_scope)
        return hmac.compare_digest(str(issued.get("context_ref", "")), ref)
    return isinstance(recorded, str) and bool(recorded) and recorded == auth_context_id


def public_transaction(
    record: Mapping[str, Any], run_id: str, *, max_body_bytes: int | None = None,
    reference_copy: bool = False,
    extra_secrets: Sequence[str] = (),
) -> dict:
    """Project a raw transaction once, before either hashing or persistence."""
    safe = redact_traffic_record(
        record, max_body_bytes=max_body_bytes, extra_secrets=extra_secrets
    )
    _record_captured_body_bytes(safe)
    if isinstance(safe.get("request"), dict):
        request = safe["request"]
        # A stored citation carries the original writer's opaque reference.
        # Shape permits storage only; Reporter separately checks the original.
        if not (reference_copy and same_recorded_context(request, request)):
            safe["request"] = projected_arguments(request, "" if reference_copy else run_id)
    return safe


def _record_captured_body_bytes(record: dict) -> None:
    """Give a captured body without a byte count the size of the text it keeps.

    Some capture paths (the tool HTTP client's request body) record no ``bytes``.
    The bounded traffic writer then stores the kept text's UTF-8 length while the
    unbounded copy (a finding snapshot) had no number at all, so two honest copies
    of one capture disagreed in shape (Iter58b, run 758938ff). Filling the same
    value here, at the one projection both copies share, makes them agree. A count
    already present is the captured size and is left alone; ``mask_record`` is not
    changed, so re-projecting an archived row keeps its stored bytes."""
    for name in ("request", "response"):
        section = record.get(name)
        body = section.get("body") if isinstance(section, dict) else None
        if (
            isinstance(body, dict)
            and body.get("state") == "captured"
            and "bytes" not in body
            and isinstance(body.get("text"), str)
        ):
            body["bytes"] = len(body["text"].encode("utf-8", errors="replace"))


def public_record_digest(record: dict) -> str:
    """Hash the persisted representation, without re-projecting an issued reference."""
    return hashlib.sha256(json.dumps(record, sort_keys=True).encode("utf-8")).hexdigest()


def same_recorded_context(left: dict, right: dict) -> bool:
    if all(k not in obj for obj in (left, right) for k in ("auth_context_id", "context_ref")):
        return True
    ref = left.get("context_ref")
    return (
        left.get("auth_context_id") == right.get("auth_context_id") == MASK
        and isinstance(ref, str)
        and _CONTEXT_REF.fullmatch(ref) is not None
        and ref == right.get("context_ref")
    )

_SECRET_HEADERS = frozenset(
    {
        "authorization",
        "proxy-authorization",
        "cookie",
        "x-api-key",
        "x-auth-token",
        "x-access-token",
        "x-refresh-token",
        "x-csrf-token",
        "x-xsrf-token",
        "x-session-id",
        "x-client-secret",
    }
)
_SENSITIVE_WORDS = frozenset(
    {
        "auth",
        "authorization",
        "apikey",
        "bearer",
        "credential",
        "credentials",
        "csrf",
        "jwt",
        "passwd",
        "passphrase",
        "password",
        "secret",
        "session",
        "sessionid",
        "sid",
        "token",
        "xsrf",
    }
)
_SENSITIVE_WORD_PAIRS = frozenset(
    {
        ("access", "key"),
        ("api", "key"),
        ("auth", "key"),
        ("client", "key"),
        ("encryption", "key"),
        ("master", "key"),
        ("private", "key"),
        ("secret", "key"),
        ("signing", "key"),
    }
)
_CAMEL_RE = re.compile(r"([a-z0-9])([A-Z])")
_SPLIT_RE = re.compile(r"[^a-z0-9]+")
# Header and auth lines of raw HTTP text inside free text (Iter13 13A audit; the same three
# hazards gpt-6.2-astra found in har_sanitize in Iter12 12A). The rules for lines, folds, auth
# schemes, time and memory are written with the fragments in `base_harness.types`, which owns
# them so that `redact_event_data` and this module read a header line the same way (Iter14
# 14B). What is added here is Set-Cookie, which keeps its cookie name and attributes:
#   - inside the cookie name of a Set-Cookie pair, `_COOKIE_NAME`: the `=` may come on a
#     continuation line (`Set-Cookie: theme\r\n =value` was no pair at all and was published
#     whole, R4). Like the other folds it stops at a blank line and at an unindented line.
#
# Time. `\s*` followed by the cookie-name class, which holds the space and the tab, tried every
# split of a whitespace-only Set-Cookie value: 4.2 s on 64 KiB, four times as long per
# doubling. The name end takes no blanks after the colon, so the class reads them once.
#
# Memory. The fold repeats are possessive repeats of a group and keep no state per repetition
# (see `_JSON_STRING_BODY`).
# The name of a Set-Cookie pair, up to its `=`: text with no `=` and no `;`, on the first line
# and on any continuation line. The class holds the blanks, so the blanks after the colon and
# an indentation-only continuation line are name too; each run is possessive and ends at a
# line end, a `;` or the `=`, which the next run cannot start on.
_COOKIE_NAME = rf"[^=;\r\n]*+(?:{HEADER_OBS_FOLD}[^=;\r\n]*+)*+"
_BEARER_RE = AUTH_SCHEME_TOKEN_RE
_HEADER_LINE_RE = credential_header_line_re(
    (
        "authorization", "proxy-authorization", "cookie", "x-api-key", "x-auth-token",
        "x-access-token", "x-refresh-token", "x-csrf-token", "x-xsrf-token", "x-session-id",
    )
)
# Group 1 ends at the `=` of the cookie pair, group 2 is the cookie value, group 3 the rest of
# the line (attributes), written back as it was. A name of blanks alone is a name and no name
# at all (`Set-Cookie:=v`) is no pair, as before: the lookahead refuses the bare `:=` and
# `_COOKIE_NAME` may be empty. Continuation lines
# after the pair may continue the cookie value, so they are masked as one: group 4 is the
# line end and indentation before the first of them, kept so that the mask stays on a
# continuation line of this field (see `_mask_set_cookie`).
_SET_COOKIE_LINE_RE = re.compile(
    rf"(?i){HEADER_LINE_START}"
    rf"(set-cookie{HEADER_NAME_END}(?!=){_COOKIE_NAME}=)"
    rf"([^;\r\n]*)([^\r\n]*)(?:((?:{HEADER_OBS_FOLD})++)[^\r\n]++{HEADER_FOLDED_LINES})?+"
)
# The line ends of `str.splitlines`, which the Markdown pass has always split at.
_SPLITLINES_EOL = r"\n\r\x0b\x0c\x1c-\x1e\x85\u2028\u2029"
_LINE_RE = re.compile(rf"[^{_SPLITLINES_EOL}]*+(?:\r\n?|[{_SPLITLINES_EOL}])?+")
_INLINE_URL_RE = re.compile(r"https?://[^\s\"'<>]+", re.IGNORECASE)
_PATH_SESSION_RE = re.compile(r"(?i)(;(?:jsessionid|sid|session|token)=)([^;/?#]+)")
class _SensitiveHtmlValueCollector(HTMLParser):
    """Harvest secrets from named HTML controls without changing raw evidence."""

    def __init__(self, add_secret: Callable[[Any], None], source: str) -> None:
        super().__init__(convert_charrefs=True)
        self.add_secret = add_secret
        self.source = source
        self.line_starts = [0] + [match.end() for match in re.finditer(r"\n", source)]
        self.sensitive_spans: list[tuple[int, int]] = []

    @staticmethod
    def _attribute_values(raw_tag: str) -> Iterable[tuple[str, int, int]]:
        """Yield raw attribute value spans, respecting quoted attribute boundaries."""
        pos = 1
        while pos < len(raw_tag) and not raw_tag[pos].isspace() and raw_tag[pos] not in "/> ":
            pos += 1
        while pos < len(raw_tag):
            while pos < len(raw_tag) and raw_tag[pos].isspace():
                pos += 1
            if pos >= len(raw_tag) or raw_tag[pos] in "/>":
                return
            start = pos
            while pos < len(raw_tag) and not raw_tag[pos].isspace() and raw_tag[pos] not in "=/>" :
                pos += 1
            if start == pos:
                pos += 1
                continue
            name = raw_tag[start:pos].lower()
            while pos < len(raw_tag) and raw_tag[pos].isspace():
                pos += 1
            if pos >= len(raw_tag) or raw_tag[pos] != "=":
                continue
            pos += 1
            while pos < len(raw_tag) and raw_tag[pos].isspace():
                pos += 1
            if pos >= len(raw_tag):
                return
            quote = raw_tag[pos] if raw_tag[pos] in "\"'" else ""
            if quote:
                pos += 1
                value_start = pos
                while pos < len(raw_tag) and raw_tag[pos] != quote:
                    pos += 1
                value_end = pos
                if pos < len(raw_tag):
                    pos += 1
            else:
                value_start = pos
                while pos < len(raw_tag) and not raw_tag[pos].isspace() and raw_tag[pos] != ">":
                    pos += 1
                value_end = pos
            yield name, value_start, value_end

    def handle_starttag(self, tag: str, attrs: list[tuple[str, str | None]]) -> None:
        if tag == "input":
            name_attr, value_attr = "name", "value"
        elif tag == "meta":
            name_attr, value_attr = "name", "content"
        else:
            return
        sensitive = any(
            key in {name_attr, "property"} and is_sensitive_name(value or "")
            for key, value in attrs
        )
        if not sensitive:
            return
        for key, value in attrs:
            if key == value_attr and value:
                self.add_secret(value)
        # HTMLParser decodes entities in attributes. Record and mask the exact
        # source spelling as well, including short values that global harvesting
        # intentionally ignores to prevent collateral replacements.
        raw_tag = self.get_starttag_text() or ""
        line, column = self.getpos()
        absolute = self.line_starts[line - 1] + column
        if self.source[absolute:absolute + len(raw_tag)] != raw_tag:
            return
        for key, start, end in self._attribute_values(raw_tag):
            if key == value_attr:
                raw_value = raw_tag[start:end]
                if raw_value:
                    self.add_secret(raw_value)
                self.sensitive_spans.append((absolute + start, absolute + end))

    def masked_source(self) -> str:
        source = self.source
        for start, end in reversed(self.sensitive_spans):
            source = source[:start] + MASK + source[end:]
        return source


def _sensitive_html_values(
    text: str, add_secret: Callable[[Any], None], *, mask: bool = False,
) -> str:
    if "<" not in text or not any(tag in text.lower() for tag in ("<input", "<meta")):
        return text
    parser = _SensitiveHtmlValueCollector(add_secret, text)
    with suppress(ValueError, RecursionError):
        parser.feed(text)
        parser.close()
    return parser.masked_source() if mask else text


def is_sensitive_name(name: str) -> bool:
    """Return True if a header, query parameter, or JSON key name carries credentials."""
    lowered = name.lower()
    if lowered in _SECRET_HEADERS:
        return True
    snake = _CAMEL_RE.sub(r"\1_\2", name).lower()
    tokens = [tok for tok in _SPLIT_RE.split(snake) if tok]
    if any(tok in _SENSITIVE_WORDS for tok in tokens):
        return True
    return any(
        (tokens[i], tokens[i + 1]) in _SENSITIVE_WORD_PAIRS for i in range(len(tokens) - 1)
    )


def mask_url(url: str) -> str:
    """Redact userinfo, matrix session tokens, and sensitive query values in a URL."""
    if not isinstance(url, str) or not url:
        return url
    try:
        parts = urlsplit(url)
    except ValueError:
        return url
    netloc = parts.netloc
    if "@" in netloc:
        _, _, hostport = netloc.rpartition("@")
        netloc = f"{MASK}@{hostport}"
    path = _PATH_SESSION_RE.sub(rf"\1{MASK}", parts.path)
    query = parts.query
    if query:
        segments: list[str] = []
        changed = False
        for item in query.split("&"):
            if "=" in item:
                raw_k, _ = item.split("=", 1)
                if is_sensitive_name(unquote_plus(raw_k)):
                    segments.append(f"{raw_k}={MASK}")
                    changed = True
                    continue
            segments.append(item)
        if changed:
            query = "&".join(segments)
    return urlunsplit((parts.scheme, netloc, path, query, parts.fragment))


def mask_header_value(name: str, value: str, secrets: Sequence[str] = ()) -> str:
    """Mask one HTTP header value by header name.

    `Set-Cookie` keeps the cookie name and attributes (so flags such as `HttpOnly` stay
    inspectable) and masks only the cookie value. Other credential-bearing headers are
    masked whole. Non-sensitive headers get `mask_text` applied.
    """
    lowered = name.lower()
    if lowered == "set-cookie":
        if "=" not in value:
            return MASK
        cookie_name, _, rest = value.partition("=")
        _, separator, attributes = rest.partition(";")
        return f"{cookie_name}={MASK}{separator}{attributes}"
    if lowered in _SECRET_HEADERS or is_sensitive_name(name):
        return MASK
    return mask_text(value, secrets)


def harvest_record_secrets(
    records: Iterable[Mapping[str, Any]], *, min_length: int = 8
) -> tuple[str, ...]:
    """Collect credential values actually observed in raw HTTP transaction records.

    Values come only from structurally identified locations (credential headers, cookie
    values, sensitive query/JSON/form fields, URL userinfo); nothing is guessed from prose.
    `min_length` limits collateral masking of short ordinary words when the result is
    applied to free text with `mask_known_secrets`. Longest values are returned first.
    """
    found: dict[str, None] = {}
    for record in records:
        if not isinstance(record, Mapping):
            continue
        for secret in _harvest_secrets(record):
            if len(secret) >= min_length:
                found[secret] = None
    return tuple(sorted(found, key=len, reverse=True))


def expand_literal_secrets(
    values: Iterable[str], *, min_length: int = LITERAL_SECRET_MIN_LENGTH
) -> tuple[str, ...]:
    """Return raw, percent, HTML, base64, and JSON-escaped variants of configured secrets."""
    found: set[str] = set()
    for raw in values:
        if not isinstance(raw, str) or len(raw) < min_length or raw == MASK:
            continue
        found.add(raw)
        raw_bytes = raw.encode("utf-8")
        pct_q = quote(raw, safe="")
        pct_qp = quote_plus(raw)
        html_q = html.escape(raw, quote=True)
        b64 = base64.b64encode(raw_bytes).decode("ascii")
        b64url = base64.urlsafe_b64encode(raw_bytes).decode("ascii")
        variants = (
            pct_q,
            re.sub(r"%[0-9A-F]{2}", lambda m: m.group(0).lower(), pct_q),
            pct_q.lower(),
            pct_qp,
            re.sub(r"%[0-9A-F]{2}", lambda m: m.group(0).lower(), pct_qp),
            pct_qp.lower(),
            html_q,
            html.escape(raw, quote=False),
            html_q.replace("&#x27;", "&#39;"),
            raw.replace("'", "&#39;"),
            raw.replace("'", "&#x27;"),
            b64,
            b64.rstrip("="),
            b64url,
            b64url.rstrip("="),
            json.dumps(raw, ensure_ascii=True)[1:-1],
            json.dumps(raw, ensure_ascii=False)[1:-1],
            raw.replace("/", r"\/"),
        )
        for item in variants:
            if item and item != MASK and item != raw and len(item) >= min_length:
                found.add(item)
    return tuple(sorted(found, key=len, reverse=True))


def run_credential_pattern(
    credentials: Sequence[str], *, literals: Sequence[str] = (),
) -> re.Pattern[str] | None:
    """Match explicit literals anywhere, retaining token boundaries for other short values."""
    exact = {s for s in literals if s and s != MASK}
    values = exact | {s for s in credentials if s and s != MASK}
    if not values:
        return None
    # Consume existing markers whole, including when "masked" itself is a password.
    values.add(MASK)
    return re.compile("|".join(
        re.escape(s) if s in exact or len(s) >= LITERAL_SECRET_MIN_LENGTH
        else rf"(?<![^\W_]){re.escape(s)}(?![^\W_])"
        for s in sorted(values, key=len, reverse=True)
    ))


def mask_known_secrets(value: Any, secrets: Sequence[str]) -> Any:
    """Replace exact occurrences of known secret values inside nested str/dict/list data.

    Only literal matches of `secrets` are replaced; structure, keys and all other text are
    returned unchanged. Tuples are returned as lists, mirroring `to_jsonable`.
    """
    if not secrets:
        return value
    if isinstance(value, str):
        for secret in secrets:
            if secret and secret in value:
                value = value.replace(secret, MASK)
        return value
    if isinstance(value, Mapping):
        return {key: mask_known_secrets(item, secrets) for key, item in value.items()}
    if isinstance(value, (list, tuple)):
        return [mask_known_secrets(item, secrets) for item in value]
    return value


def _harvest_secrets(record: Mapping[str, Any]) -> list[str]:
    found: list[str] = []

    def add_secret(value: Any) -> None:
        if isinstance(value, str) and len(value) >= 4 and value != MASK:
            found.append(value)

    for section_name in ("request", "response"):
        section = record.get(section_name)
        if not isinstance(section, Mapping):
            continue
        for header in section.get("headers") or ():
            if not isinstance(header, Mapping):
                continue
            name = str(header.get("name", "")).lower()
            value = str(header.get("value", ""))
            if not value:
                continue
            if name == "cookie":
                for pair in value.split(";"):
                    _, _, cookie_val = pair.strip().partition("=")
                    add_secret(cookie_val.strip())
                add_secret(value)
            elif name == "set-cookie":
                cookie_pair = value.split(";", 1)[0]
                _, _, cookie_val = cookie_pair.partition("=")
                add_secret(cookie_val.strip())
            elif name in _SECRET_HEADERS or is_sensitive_name(name):
                if value.lower().startswith(("bearer ", "basic ")):
                    _, _, token = value.partition(" ")
                    add_secret(token.strip())
                add_secret(value)
        body = section.get("body")
        if isinstance(body, Mapping) and isinstance(body.get("text"), str):
            content_types = _header_values(section.get("headers"), "content-type")
            _collect_body_secrets(body["text"], add_secret, content_types)

    req = record.get("request")
    if isinstance(req, Mapping):
        raw_url = req.get("url")
        if isinstance(raw_url, str) and raw_url:
            with suppress(ValueError):
                parts = urlsplit(raw_url)
                add_secret(parts.password)
                add_secret(parts.username)
                for q_name, q_val in parse_qsl(parts.query, keep_blank_values=True):
                    if is_sensitive_name(q_name):
                        add_secret(q_val)
        for q_item in req.get("query") or ():
            if isinstance(q_item, Mapping) and is_sensitive_name(str(q_item.get("name", ""))):
                add_secret(str(q_item.get("value", "")))

    return sorted(dict.fromkeys(found), key=len, reverse=True)


def _collect_body_secrets(
    text: str, add_secret: Callable[[Any], None], content_types: Sequence[str] = (),
    *, _depth: int = 0,
) -> None:
    stripped = text.strip()
    if stripped.startswith(("{", "[")):
        try:
            doc = json.loads(stripped)
        except json.JSONDecodeError:
            doc = None
        if doc is not None:
            _collect_json_secrets(doc, add_secret)
            return
    if _collect_multipart_secrets(text, add_secret, content_types, _depth):
        return
    _sensitive_html_values(text, add_secret)
    if "=" in text and "\n" not in text and "<" not in text:
        for key, value in parse_qsl(text, keep_blank_values=True):
            if is_sensitive_name(key):
                add_secret(value)


def _collect_json_secrets(value: Any, add_secret: Callable[[Any], None]) -> None:
    if isinstance(value, dict):
        for key, item in value.items():
            if is_sensitive_name(str(key)) and isinstance(item, (str, int, float)):
                add_secret(str(item))
            else:
                _collect_json_secrets(item, add_secret)
    elif isinstance(value, list):
        for item in value:
            _collect_json_secrets(item, add_secret)


# multipart/form-data (Iter41 Astra 6.2 BLOCK). The strict reader in
# `tools.builtin.common.multipart_form` returns None for any form it cannot replay exactly,
# which is right for a probe write and wrong for redaction: a form it refuses (a file part, an
# LF-framed or truncated body, a second Content-Type) is still published. Redaction reads
# leniently and masks more where the form is unclear:
#   - framed: every boundary the Content-Type headers declare (quoted or not, in any case and
#     position) and every `--` line just above a part's Content-Disposition, split at CRLF or LF
#     delimiter lines. A part with no end of headers, or the last part of a body with no closing
#     delimiter, runs to the end of what is there;
#   - loose: after every Content-Disposition line at a line start, whatever the boundary, the
#     value of a sensitive field runs to the last `--` line before the next part's headers (or
#     the end of the text), so a value cut short, a smuggled part or a boundary that does not
#     match the declared one is still masked.
# A field is sensitive when any reading of any `name` parameter of its part headers is
# (`is_sensitive_name`, as for JSON keys and URL-encoded names): quoted, backslash-unescaped,
# percent-decoded, RFC 2231 (continuations `name*0`/`name*1*` reassembled in index order first)
# and RFC 2047, and the parameter text with its quotes stripped, so a name a server reads
# differently from us (or a part with two names) is masked. Continuations are reassembled
# within one unfolded header line only (a server never joins the parameters of two headers;
# a line ends at CRLF, LF or a bare CR, so a bare CR never joins two headers into one),
# read with RFC 2045/5322 comments `(...)` kept, dropped and turned into a space; and each
# header line is also read by Python's stdlib MIME parser, whose `name` is one more reading.
# Secrets are harvested from each reading's own value span before the spans are joined for
# masking.
# Every repeat that can meet a long run of text is possessive or bounded by a line end.
_MULTIPART_MAX_DEPTH = 3
_MULTIPART_MAX_BOUNDARIES = 8
_MULTIPART_MAX_PLAIN = 1024
_MULTIPART_MAX_HEADER_SPANS = 16
_DISPOSITION_LINE_RE = re.compile(r"(?im)^[ \t]*+content-disposition[ \t]*+:")
_BLANK_LINE_RE = re.compile(r"\r?\n\r?\n")
_DASH_LINE_RE = re.compile(r"(?m)^--")
_PART_HEADER_RE = re.compile(r"(?m)^([!#$%&'*+.^_`|~0-9A-Za-z-]++)[ \t]*+:[ \t]*+([^\r\n]*+)")
_PART_CONTENT_TYPE_RE = re.compile(r"(?im)^content-type[ \t]*+:[ \t]*+([^\r\n]*+)")
_NAME_PARAM_RE = re.compile(
    r'(?i)(?<![A-Za-z0-9_.-])name\*?[ \t]*+=[ \t]*+'
    r'(?:"((?:[^"\\\r\n]++|\\[^\r\n])*+)"?|([^;\r\n]*+))'
)
_LOOSE_NAME_PARAM_RE = re.compile(r"(?i)(?<![A-Za-z0-9_.-])name\*?[ \t]*+=([^;\r\n]*+)")
# RFC 2231 continuations: `name*0=...; name*1*=...`, a segment index and an optional `*` that
# marks a percent-encoded segment (the first may carry `charset'language'`).
_NAME_SECTION_RE = re.compile(
    r'(?i)(?<![A-Za-z0-9_.-])name\*([0-9]++)(\*?)[ \t]*+=[ \t]*+'
    r'(?:"((?:[^"\\\r\n]++|\\[^\r\n])*+)"?|([^;\r\n]*+))'
)
_FOLD_RE = re.compile(r"\r?\n[ \t]++")
# A header line ends at CRLF, LF or a bare CR (as the stdlib email parser reads it), so the
# segments of two headers split by a bare CR are never read as one header's.
_ANY_FOLD_RE = re.compile(r"(?:\r\n|\r|\n)[ \t]++")
_ANY_LINE_BREAK_RE = re.compile(r"\r\n|\r|\n")
_HEADER_FIELD_RE = re.compile(
    r"[ \t]*+([!#$%&'*+.^_`|~0-9A-Za-z-]++)[ \t]*+:[ \t]*+(.*+)", re.DOTALL
)
# Read whole parameters in order so a quoted filename cannot supply a field name.
_PLAIN_PARAM_RE = re.compile(
    r";[ \t]*+([!#$%&'*+.^_`|~0-9A-Za-z-]++)[ \t]*+=[ \t]*+"
    r"""(?:"((?:[^"\\]++|\\.)*+)"|([!#$%&'*+.^_`|~\w-]++))[ \t]*+"""
)
# Outside a comment: a quoted string (to its closing quote or the end), other text, or `(`.
# Inside: text, a quoted-pair, or a nested `(` / `)`. An unclosed comment runs to the end.
_OUTSIDE_COMMENT_RE = re.compile(r'"(?:[^"\\]++|\\.?)*+"?|[^"(]++|\(')
_INSIDE_COMMENT_RE = re.compile(r"[^()\\]++|\\.?|[()]", re.DOTALL)
# The stdlib parameter parser slows down quadratically with the number of segments of one
# header (1 ms at 1 KiB, 1 s at 64 KiB). Above this UTF-8 byte limit on the unfolded
# line (header name, colon and value), require one unambiguous plain name instead.
_STDLIB_MAX_HEADER_LINE = 8192
_BACKSLASH_PAIR_RE = re.compile(r"\\(.)", re.DOTALL)
_BOUNDARY_PARAM_RE = re.compile(
    r'(?i);[ \t]*+boundary[ \t]*+=[ \t]*+(?:"((?:[^"\\]++|\\.)*+)"?|([^;]*+))'
)


def _field_name_readings(raw: str) -> set[str]:
    """Every name a server could read from one `name` parameter value."""
    readings = {raw, _BACKSLASH_PAIR_RE.sub(r"\1", raw)}
    for reading in list(readings):
        readings.add(html.unescape(reading))
        readings.add(unquote(reading))
        readings.add(unquote(reading.split("'", 2)[-1]))  # RFC 2231: charset'language'value
        if "=?" in reading:
            with suppress(Exception):
                readings.add(str(make_header(decode_header(reading))))  # RFC 2047
    return readings


def _decode_sections(sections: Sequence[tuple[bool, str]]) -> str:
    """RFC 2231 reading of ordered segments; extended ones are percent-decoded bytes."""
    charset = "utf-8"
    data = bytearray()
    for position, (extended, value) in enumerate(sections):
        if not extended:
            data += value.encode("utf-8", "surrogatepass")
            continue
        if position == 0 and value.count("'") >= 2:
            charset, _language, value = value.split("'", 2)
        data += unquote_to_bytes(value)
    try:
        return bytes(data).decode(charset or "utf-8", "replace")
    except LookupError:
        return bytes(data).decode("utf-8", "replace")


def _continued_names(source: str) -> list[str]:
    """Every name the RFC 2231 continuations (`name*0`, `name*1*`, ...) of `source` can form.

    Segments are ordered by index. A repeated index is read both ways (first and last wins),
    and a gap both ends the name (RFC 2231) and does not (a lenient server), each assembly as
    the raw joined text (read further by `_field_name_readings`) and as decoded bytes."""
    sections: dict[tuple[int, str], list[tuple[bool, str]]] = {}
    for match in _NAME_SECTION_RE.finditer(source):
        digits = match[1].lstrip("0") or "0"
        value = (
            _BACKSLASH_PAIR_RE.sub(r"\1", match[3]) if match[3] is not None else match[4].strip()
        )
        sections.setdefault((len(digits), digits), []).append((bool(match[2]), value))
    if not sections:
        return []
    order = sorted(sections)
    contiguous = []
    for index, key in enumerate(order):
        if key != (len(str(index)), str(index)):
            break
        contiguous.append(key)
    names: list[str] = []
    for keys in dict.fromkeys((tuple(order), tuple(contiguous))):
        for pick in (0, -1):
            chosen = [sections[key][pick] for key in keys]
            names.append("".join(value for _extended, value in chosen))
            names.append(_decode_sections(chosen))
    return list(dict.fromkeys(names))


def _oversized_header(line: str) -> bool:
    return len(line.encode("utf-8", "surrogatepass")) > _STDLIB_MAX_HEADER_LINE


def _header_lines(headers: str) -> list[str]:
    """Unfolded lines with possible names, plus oversized lines even if the name is missing.
    Split at CRLF, LF or a bare CR so continuations never span two headers."""
    lines = _ANY_LINE_BREAK_RE.split(_ANY_FOLD_RE.sub(" ", headers))
    return [
        line for line in dict.fromkeys(lines) if "name" in line.lower() or _oversized_header(line)
    ]


def _without_comments(line: str, replacement: str) -> str:
    """`line` with each RFC 2045/5322 comment `(...)` outside a quoted string replaced."""
    out: list[str] = []
    position, depth = 0, 0
    while position < len(line):
        if depth:
            match = _INSIDE_COMMENT_RE.match(line, position)
            if match is None:  # cannot happen: every character starts an alternative
                break
            depth += {"(": 1, ")": -1}.get(match[0], 0)
            if not depth:
                out.append(replacement)
        else:
            match = _OUTSIDE_COMMENT_RE.match(line, position)
            if match is None:
                break
            if match[0] == "(":
                depth = 1
            else:
                out.append(match[0])
        position = match.end()
    if depth:
        out.append(replacement)
    return "".join(out)


def _stdlib_names(line: str) -> list[str] | None:
    """The `name` parameter Python's stdlib MIME parser reads from one unfolded header line
    (as `email.policy.default` and as the compat32 `Message.get_param`), or None when the
    line is too long to read in bounded time."""
    field = _HEADER_FIELD_RE.fullmatch(line)
    if field is None:
        return []
    if _oversized_header(line):
        return None
    header, value = field[1], field[2]
    names: list[str] = []
    kind = "content-type" if header.lower() == "content-type" else "content-disposition"
    with suppress(Exception):  # a value the parser rejects (or recurses on) gives no name
        name = _EMAIL_POLICY.header_factory(kind, value).params.get("name")
        if name is not None:
            names.append(str(name))
    with suppress(Exception):
        message = Message()
        message[header] = value
        param = message.get_param("name", header=header)
        if param is not None:
            names.append(collapse_rfc2231_value(param))
    return names


def _plain_header_name(line: str) -> str | None:
    """Return the single plain name on an oversized line, or None if ambiguous."""
    if "(" in line or ")" in line or "=?" in line:
        return None
    head, separator, _ = line.partition(";")
    if not separator or '"' in head or "=" in head:
        return None
    pos = len(head)
    name = None
    while pos < len(line):
        param = _PLAIN_PARAM_RE.match(line, pos)
        if param is None:
            return None
        key = param[1].lower()
        if key.startswith("name*"):
            return None
        if key == "name":
            if name is not None or (param[2] and "\\" in param[2]):
                return None
            name = param[2] if param[2] is not None else param[3]
        pos = param.end()
    return name or None


def _multipart_field_is_sensitive(headers: str) -> bool:
    """Whether any reading of any `name` parameter in a part's header text is sensitive."""
    raws: list[str] = []
    for source in dict.fromkeys((headers, _FOLD_RE.sub(" ", headers))):
        for match in _NAME_PARAM_RE.finditer(source):
            raws.append(match[1] if match[1] is not None else match[2].strip())
        raws.extend(
            match[1].strip(" \t\"'\\") for match in _LOOSE_NAME_PARAM_RE.finditer(source)
        )
    for line in _header_lines(headers):
        stdlib = _stdlib_names(line)
        if stdlib is None:
            name = _plain_header_name(line)
            if name is None:
                return True
            raws.append(name)
            raws.extend(_continued_names(line))
            continue
        raws.extend(stdlib)
        variants = [line]
        if "(" in line:
            variants += [_without_comments(line, ""), _without_comments(line, " ")]
        for variant in dict.fromkeys(variants):
            if variant is not line:
                for match in _NAME_PARAM_RE.finditer(variant):
                    raws.append(match[1] if match[1] is not None else match[2].strip())
            raws.extend(_continued_names(variant))  # one header's segments, never two
    return any(is_sensitive_name(name) for raw in raws for name in _field_name_readings(raw))


def _declared_boundaries(content_type: str) -> list[str]:
    if "multipart/" not in content_type.lower():
        return []
    found: list[str] = []
    for match in _BOUNDARY_PARAM_RE.finditer(content_type):
        value = _BACKSLASH_PAIR_RE.sub(r"\1", match[1]) if match[1] is not None else match[2]
        value = value.strip(" \t")
        found.append(value)
        found.append(value.split(",", 1)[0].strip(" \t"))  # a comma-joined second media type
    return found


def _sniffed_boundaries(text: str) -> list[str]:
    """The `--` line nearest above each of the first part headers, without its dashes."""
    found: list[str] = []
    for count, match in enumerate(_DISPOSITION_LINE_RE.finditer(text)):
        if count >= 8 * _MULTIPART_MAX_BOUNDARIES or len(found) >= _MULTIPART_MAX_BOUNDARIES:
            break
        lines = text[max(0, match.start() - 4096):match.start()].splitlines()
        for line in reversed(lines[-8:]):
            if line.startswith("--"):
                found.append(line[2:].rstrip(" \t"))
                break
            if not line.strip():
                break
    return found


def _trim_line_break(text: str, start: int, end: int) -> int:
    """`end` moved before the CRLF or LF that ends text[start:end]."""
    if end - 2 >= start and text.startswith("\r\n", end - 2):
        return end - 2
    if end - 1 >= start and text.startswith("\n", end - 1):
        return end - 1
    return end


# (value start, value end, sensitive, the part's Content-Type)
_Span = tuple[int, int, bool, str]


def _framed_part_spans(text: str, start: int, end: int) -> list[_Span]:
    if start >= end:
        return []
    if text.startswith("\r\n", start) or text.startswith("\n", start):
        head_end = start
        value_start = start + (2 if text.startswith("\r\n", start) else 1)
    else:
        blank = _BLANK_LINE_RE.search(text, start, end)
        if blank is None:
            # No end of headers: what is header and what is value cannot be told apart.
            sensitive = _multipart_field_is_sensitive(text[start:end])
            return [(start, end, True, "")] if sensitive else []
        head_end, value_start = blank.start(), blank.end()
    value_start = min(value_start, end)
    headers = text[start:head_end]
    spans: list[_Span] = []
    for header in _PART_HEADER_RE.finditer(text, start, head_end):
        if header[2] and is_sensitive_name(header[1]):
            if len(spans) >= _MULTIPART_MAX_HEADER_SPANS:
                spans = [(start, head_end, True, "")]  # the whole header block, in bounded memory
                break
            spans.append((header.start(2), header.end(2), True, ""))
    if _multipart_field_is_sensitive(headers):
        spans.append((value_start, end, True, ""))
    else:
        content_type = _PART_CONTENT_TYPE_RE.search(headers)
        spans.append((value_start, end, False, content_type[1].strip() if content_type else ""))
    return spans


_Pair = tuple[re.Match[str], re.Match[str] | None]


def _pairs(matches: Iterator[re.Match[str]]) -> Iterator[_Pair]:
    """Each match with the one after it (None for the last), holding two at a time."""
    current = next(matches, None)
    while current is not None:
        following = next(matches, None)
        yield current, following
        current = following


def _framed_spans(text: str, boundary: str) -> Iterator[_Span]:
    delimiter = re.compile(rf"(?m)^--{re.escape(boundary)}(--)?[ \t]*+(?:\r?\n|\Z)")
    for match, following in _pairs(delimiter.finditer(text)):
        if match[1]:
            return  # the closing delimiter; an epilogue is read by the loose pass only
        if following is not None:
            end = _trim_line_break(text, match.end(), following.start())
        else:
            end = len(text)  # no closing delimiter: the body was cut short
        yield from _framed_part_spans(text, match.end(), end)


def _loose_spans(text: str) -> Iterator[_Span]:
    for match, following in _pairs(_DISPOSITION_LINE_RE.finditer(text)):
        start = match.start()
        limit = following.start() if following is not None else len(text)
        blank = _BLANK_LINE_RE.search(text, start, limit)
        if not _multipart_field_is_sensitive(text[start:blank.start() if blank else limit]):
            continue
        if blank is not None:
            value_start = blank.end()
        else:
            line_end = text.find("\n", start, limit)
            if line_end < 0:
                continue  # a part header line and nothing after it
            value_start = line_end + 1
        end = limit
        for dash in _DASH_LINE_RE.finditer(text, value_start, limit):
            end = dash.start()
        end = _trim_line_break(text, value_start, end)
        if end > value_start:
            yield (value_start, end, True, "")


def _unmerged_spans(text: str, content_types: Sequence[str] = ()) -> Iterator[_Span]:
    """Every value span each reading (framed per boundary, then loose) finds, as found: they
    can repeat, overlap and nest, and a malformed part can give one reading a span that holds
    more than the value."""
    declared = [b for ct in content_types for b in _declared_boundaries(ct)]
    if len(text) >= 1 << 32 or (not declared and _DISPOSITION_LINE_RE.search(text) is None):
        return iter(())
    boundaries = list(dict.fromkeys(b for b in [*declared, *_sniffed_boundaries(text)] if b))
    readers = [_framed_spans(text, b) for b in boundaries[:_MULTIPART_MAX_BOUNDARIES]]
    return itertools.chain(*readers, _loose_spans(text))


def _merge_multipart_spans(spans: Iterable[_Span], *, plain: bool = True) -> list[_Span]:
    """Sort and merge form field spans into non-overlapping intervals.

    Sensitive spans are all kept. Other field values (`plain`) are kept, for masking as bodies
    of their own, up to `_MULTIPART_MAX_PLAIN`: past that the whole text is still masked as
    free text, and the memory stays bounded whatever the number of parts."""
    sensitive: list[int] = []  # start << 32 | end: one int a span, the memory a span count needs
    others: list[_Span] = []
    for span in spans:
        if span[2]:
            sensitive.append(span[0] << 32 | span[1])
        elif plain and len(others) < _MULTIPART_MAX_PLAIN:
            others.append(span)
    if not sensitive and not others:
        return []

    # Sensitive spans are joined where they meet or overlap; a field value is kept for its own
    # masking only where it overlaps no sensitive span and no value kept before it.
    sensitive.sort()
    masked: list[list[int]] = []
    for packed in sensitive:
        start, end = packed >> 32, packed & 0xFFFFFFFF
        if masked and start <= masked[-1][1]:
            masked[-1][1] = max(masked[-1][1], end)
        else:
            masked.append([start, end])
    del sensitive
    out: list[_Span] = [(start, end, True, "") for start, end in masked]
    masked_starts = [start for start, _ in masked]
    kept_end = -1
    for start, end, _sensitive, content_type in sorted(others):
        index = bisect.bisect_left(masked_starts, end)  # masked spans starting before `end`
        if start < kept_end or (index and masked[index - 1][1] > start):
            continue
        out.append((start, end, False, content_type))
        kept_end = end
    return sorted(out)


def _mask_multipart(
    text: str, content_types: Sequence[str], secrets: Sequence[str] | None, depth: int,
) -> str | None:
    """`text` with every sensitive field value masked, or None when it holds no form field.

    With `secrets` (a request or response body), every other field value is masked as a body
    of its own part Content-Type, to a bounded depth; without (free text), it is kept."""
    spans = _merge_multipart_spans(_unmerged_spans(text, content_types), plain=secrets is not None)
    if not spans:
        return None
    out = io.StringIO()
    cursor = 0
    for start, end, sensitive, content_type in spans:
        out.write(text[cursor:start])
        value = text[start:end]
        if sensitive:
            out.write(MASK)
        elif secrets is not None and depth < _MULTIPART_MAX_DEPTH:
            part_headers = [{"name": "Content-Type", "value": content_type}] if content_type else []
            out.write(_mask_body_text(value, part_headers, secrets, _depth=depth + 1))
        else:
            out.write(value)
        cursor = end
    out.write(text[cursor:])
    return out.getvalue()


def _collect_multipart_secrets(
    text: str, add_secret: Callable[[Any], None], content_types: Sequence[str], depth: int,
) -> bool:
    def collect_spans() -> Iterator[_Span]:
        # Harvest before merging so a value echoed alone still matches. The offset set
        # lives only until the merge consumes the last span.
        harvested: set[int] = set()
        for span in _unmerged_spans(text, content_types):
            start, end, sensitive, _ = span
            if sensitive:
                packed = start << 32 | end
                if packed not in harvested:
                    harvested.add(packed)
                    value = text[start:end]
                    add_secret(value)
                    add_secret(value.strip())
            yield span

    spans = _merge_multipart_spans(collect_spans())
    for start, end, sensitive, content_type in spans:
        if sensitive:
            continue  # harvested above, reading by reading
        value = text[start:end]
        if depth < _MULTIPART_MAX_DEPTH:
            _collect_body_secrets(
                value, add_secret, (content_type,) if content_type else (), _depth=depth + 1
            )
    return bool(spans)


def _header_values(headers: Any, name: str) -> list[str]:
    if not isinstance(headers, (list, tuple)):
        return []
    return [
        str(header.get("value", ""))
        for header in headers
        if isinstance(header, Mapping) and str(header.get("name", "")).lower() == name
    ]


def _mask_set_cookie(match: re.Match[str]) -> str:
    """Mask the cookie value, keep the name and attributes, mask continuation lines as one."""
    folded = f"{match[4]}{MASK}" if match[4] else ""
    return f"{match[1]}{MASK}{match[3]}{folded}"


def mask_text(text: str, secrets: Sequence[str] = ()) -> str:
    """Redact Bearer/Basic tokens, secret header lines, inline URLs, and harvested secrets."""
    if not text:
        return text
    masked = _mask_multipart(text, (), None, 0) or text
    masked = _BEARER_RE.sub(rf"\1 {MASK}", masked)
    masked = _HEADER_LINE_RE.sub(rf"\1{MASK}", masked)
    masked = _SET_COOKIE_LINE_RE.sub(_mask_set_cookie, masked)
    masked = _INLINE_URL_RE.sub(lambda match: mask_url(match.group(0)), masked)
    for secret in secrets:
        if secret:
            masked = masked.replace(secret, MASK)
    return masked


def _mask_json_value(value: Any, secrets: Sequence[str]) -> tuple[Any, bool]:
    if isinstance(value, dict):
        changed = False
        out: dict[str, Any] = {}
        for key, item in value.items():
            if is_sensitive_name(str(key)) and isinstance(item, (str, int, float, bool)):
                if item != MASK:
                    changed = True
                out[key] = MASK
            else:
                new_item, item_changed = _mask_json_value(item, secrets)
                changed = changed or item_changed
                out[key] = new_item
        return out, changed
    if isinstance(value, list):
        changed = False
        out_list: list[Any] = []
        for item in value:
            new_item, item_changed = _mask_json_value(item, secrets)
            changed = changed or item_changed
            out_list.append(new_item)
        return out_list, changed
    if isinstance(value, str):
        new_str = mask_text(value, secrets)
        return new_str, new_str != value
    return value, False


def _mask_body_text(text: str, headers: Any, secrets: Sequence[str], *, _depth: int = 0) -> str:
    if not isinstance(text, str) or not text:
        return text
    stripped = text.strip()
    if stripped.startswith(("{", "[")):
        try:
            doc = json.loads(stripped)
        except json.JSONDecodeError:
            doc = None
        if doc is not None:
            masked_doc, changed = _mask_json_value(doc, secrets)
            if changed:
                return json.dumps(masked_doc, ensure_ascii=False)
            return mask_text(text, secrets)

    content_types = _header_values(headers, "content-type")
    multipart = _mask_multipart(text, content_types, secrets, _depth)
    if multipart is not None:
        return mask_text(multipart, secrets)
    content_type = content_types[0].lower() if content_types else ""
    is_form = "application/x-www-form-urlencoded" in content_type or (
        not content_type
        and "=" in text
        and "\n" not in text
        and "<" not in text
        and " " not in text
    )
    if is_form:
        segments: list[str] = []
        changed = False
        for item in text.split("&"):
            if "=" in item:
                raw_k, _ = item.split("=", 1)
                if is_sensitive_name(unquote_plus(raw_k)):
                    segments.append(f"{raw_k}={MASK}")
                    changed = True
                    continue
            segments.append(item)
        if changed:
            text = "&".join(segments)
    text = _sensitive_html_values(text, lambda _value: None, mask=True)
    return mask_text(text, secrets)


def _bound_utf8_text(text: str, max_bytes: int) -> tuple[str, int, bool]:
    raw = text.encode("utf-8", errors="replace")
    if len(raw) <= max_bytes:
        return text, len(raw), False
    bounded = raw[:max_bytes].decode("utf-8", errors="ignore")
    return bounded, len(bounded.encode("utf-8")), True


def redact_traffic_record(
    record: Mapping[str, Any],
    *,
    max_body_bytes: int | None = DEFAULT_MAX_BODY_BYTES,
    extra_secrets: Sequence[str] = (),
) -> dict[str, Any]:
    """Return a deep-copied, secret-redacted, optionally size-bounded HTTP transaction dict."""
    if not isinstance(record, Mapping):
        raise ValueError("record must be a mapping")
    if max_body_bytes is not None and (type(max_body_bytes) is not int or max_body_bytes < 1):
        raise ValueError("max_body_bytes must be a positive integer or None")

    jsonable = to_jsonable(record)
    if not isinstance(jsonable, dict):
        raise ValueError("record must serialize to a JSON object")

    secrets = sorted(
        dict.fromkeys([*_harvest_secrets(jsonable), *(s for s in extra_secrets if s)]),
        key=len,
        reverse=True,
    )
    for section_name in ("request", "response"):
        section = jsonable.get(section_name)
        if not isinstance(section, dict):
            continue
        headers = section.get("headers")
        if isinstance(headers, list):
            for header in headers:
                if not isinstance(header, dict):
                    continue
                name = str(header.get("name", ""))
                raw_val = str(header.get("value", ""))
                header["value"] = mask_header_value(name, raw_val, secrets)
        if section_name == "request":
            if isinstance(section.get("url"), str):
                masked_url = mask_url(section["url"])
                section["url"] = mask_known_secrets(masked_url, extra_secrets)
            query = section.get("query")
            if isinstance(query, list):
                for q_item in query:
                    if isinstance(q_item, dict):
                        q_name = str(q_item.get("name", ""))
                        if is_sensitive_name(q_name):
                            q_item["value"] = MASK
                        elif isinstance(q_item.get("value"), str):
                            q_item["value"] = mask_text(q_item["value"], secrets)
        body = section.get("body")
        if isinstance(body, dict) and isinstance(body.get("text"), str):
            masked_text = _mask_body_text(body["text"], headers, secrets)
            if max_body_bytes is not None:
                bounded_text, bounded_bytes, was_truncated = _bound_utf8_text(
                    masked_text, max_body_bytes
                )
                body["text"] = bounded_text
                if "bytes" in body or body.get("state") == "captured":
                    body["bytes"] = bounded_bytes
                if was_truncated:
                    body["truncated"] = True
            else:
                body["text"] = masked_text

    execution = jsonable.get("execution")
    if isinstance(execution, dict):
        if isinstance(execution.get("error"), str):
            execution["error"] = mask_text(execution["error"], secrets)
        redirects = execution.get("redirects")
        if isinstance(redirects, list):
            execution["redirects"] = [
                mask_known_secrets(mask_url(item), extra_secrets)
                if isinstance(item, str)
                else item
                for item in redirects
            ]
    return jsonable


def mask_record(record: Mapping[str, Any]) -> dict[str, Any]:
    """TransactionStore-compatible redaction copy without body length truncation."""
    return redact_traffic_record(record, max_body_bytes=None)


def mask_transaction_record(
    record: Mapping[str, Any], *, max_body_bytes: int | None = None
) -> dict[str, Any]:
    """Alias of `redact_traffic_record` defaulting to non-truncating redaction."""
    return redact_traffic_record(record, max_body_bytes=max_body_bytes)


def _mask_context_value(match: re.Match[str]) -> str:
    quoted = match["quoted"] is not None
    value = match["quoted"] if quoted else match["plain"]
    safe = value if _PUBLIC_CONTEXT_HANDLE.fullmatch(value) else MASK
    return match["key"] + (f'"{safe}"' if quoted else safe)


def sanitize_output_text(text: str, *, redact_paths: bool = True) -> str:
    """Mask credentials everywhere and local paths in narrative output."""
    masked = mask_text(text)
    masked = _KV_SECRET_RE.sub(rf"\1{MASK}", masked)
    masked = _JSON_PAIR_SECRET_RE.sub(rf'\1"{MASK}"', masked)
    masked = _CONTEXT_VALUE_RE.sub(_mask_context_value, masked)
    return _HOST_PATH_RE.sub("[path]", masked) if redact_paths else masked


def private_metadata_is_sensitive(text: str) -> bool:
    """Reject even already-masked credentials in trusted model-facing metadata."""
    return any(pattern.search(text) for pattern in (
        _BEARER_RE, _HEADER_LINE_RE, _SET_COOKIE_LINE_RE, _KV_SECRET_RE, _JSON_PAIR_SECRET_RE,
        _PATH_SESSION_RE, _CONTEXT_VALUE_RE, _HOST_PATH_RE, _INLINE_URL_RE,
    ))


def public_log_path(path: str) -> str:
    """Keep safe relative log references in the worker report schema."""
    parsed = PureWindowsPath(path)
    if parsed.anchor or ".." in parsed.parts:
        path = parsed.name
    return sanitize_output_text(path)


def _iter_lines(text: str) -> Iterator[str]:
    """Yield what `text.splitlines(keepends=True)` holds, one line at a time.

    The list itself is an object per line: 2M of them for 4 MiB of `\n ` folds, a MemoryError
    under RLIMIT_AS 128 MiB (gpt-6.2-astra, Iter13 13A R4).
    """
    for match in _LINE_RE.finditer(text):
        if match[0]:
            yield match[0]


def sanitize_output_markdown(text: str, result: EngineRunResult) -> str:
    """Preserve independently evidenced paths in rendered HTTP evidence lines."""
    paths = set()
    for snap in result.evidence_snapshots:
        for section in ("request", "response"):
            part = snap.masked_transaction.get(section)
            if isinstance(part, Mapping):
                body = part.get("body")
                if isinstance(body, Mapping):
                    paths.update(_HOST_PATH_RE.findall(str(body.get("text", ""))))
        paths.update(_HOST_PATH_RE.findall(snap.quote))
    paths.update(v.finding.target for v in result.vulnerabilities)

    def evidence_path(match: re.Match[str]) -> str:
        return match[0] if match[0] in paths else "[path]"

    # A credential header may put its value on a continuation line (obs-fold). The header rules
    # read the name and the value together, so they run over the whole text before it is split;
    # a line on its own is a header name with no value, or an indented value with no name. The
    # per-line pass below finds these already masked and leaves them as they are.
    # The lines are read and written one at a time (`_iter_lines`; `"".join` of a generator
    # builds the list first). A line of blanks alone holds nothing to mask and is copied.
    out = io.StringIO()
    for line in _iter_lines(mask_text(text)):
        if line.isspace():
            out.write(line)
            continue
        evidence = line.lstrip().startswith(
            ("- 요청 본문:", "- 응답 본문:", "- 근거 필드 ", "- **대상:**", "- 대상:")
        )
        clean = sanitize_output_text(line, redact_paths=False)
        out.write(_HOST_PATH_RE.sub(evidence_path if evidence else "[path]", clean))
    return out.getvalue()


def sanitize_output(value: Any, *, redact_paths: bool = True) -> Any:
    """Build a public copy of a JSON-compatible report, event or HTTP record."""
    if isinstance(value, str):
        if value.lstrip().startswith(("{", "[")):
            try:
                parsed = json.loads(value)
            except ValueError:
                pass
            else:
                if isinstance(parsed, (dict, list)):
                    clean = sanitize_output(parsed, redact_paths=redact_paths)
                    if clean != parsed:
                        return json.dumps(clean, ensure_ascii=False)
        return sanitize_output_text(value, redact_paths=redact_paths)
    if isinstance(value, list):
        return [sanitize_output(item, redact_paths=redact_paths) for item in value]
    if not isinstance(value, dict):
        return value

    if isinstance(value.get("request"), dict) or isinstance(value.get("response"), dict):
        value = mask_transaction_record(value)
    rejected = value.get("accepted") is False and "quote" in value
    secret_header = is_sensitive_name(str(value.get("name", "")))
    clean = {}
    for key, item in value.items():
        if rejected and key.startswith("quote_"):
            continue
        if key in {"out_dir", "events_path", "transactions_path", "log_path"} and redact_paths:
            continue
        if rejected and key == "quote":
            clean.update(quote="", quote_omitted=True)
        elif key == "token_budget" and type(item) is int and item >= 0:
            clean[key] = item
        elif key == "token_usage" and (usage := published_token_usage(item)) is not None:
            # The published LLM token counts, and only in their exact canonical shape (known
            # roles and count names, non-negative integers): a count is not a credential. Any
            # other value under this name is masked below like every "token" key.
            clean[key] = usage
        elif (
            key == "token_usage_by_round"
            and (by_round := published_token_usage_by_round(item)) is not None
        ):
            clean[key] = by_round
        elif key == "auth_context_id":
            # Only bounded, reserved audit handles are public. A free-form name can be a credential.
            clean[key] = (
                item
                if isinstance(item, str) and _PUBLIC_CONTEXT_HANDLE.fullmatch(item)
                else MASK
            )
        elif (is_sensitive_name(key) and item is not None) or (key == "value" and secret_header):
            clean[key] = MASK
        elif key in {"json_path", "markdown_path"} and isinstance(item, str):
            clean[key] = sanitize_output_text(PureWindowsPath(item).name)
        elif key == "reports" and isinstance(item, dict):
            clean[key] = {
                k: sanitize_output_text(PureWindowsPath(v).name)
                for k, v in item.items()
                if isinstance(v, str) and v
            }
        elif key == "exports" and isinstance(item, list):
            entries = []
            for entry in item:
                if isinstance(entry, dict) and "path" in entry:
                    entry = dict(entry)
                    path = entry.pop("path")
                    if path:
                        entry["filename"] = PureWindowsPath(path).name
                entries.append(sanitize_output(entry, redact_paths=redact_paths))
            clean[key] = entries
        elif key in {"url", "target", "finding_target"} and isinstance(item, str):
            clean[key] = sanitize_output_text(mask_url(item), redact_paths=False)
        else:
            evidence = key in {"request", "response", "field"} or (
                key == "quote" and ("field" in value or "snapshot_id" in value)
            )
            clean[key] = sanitize_output(item, redact_paths=redact_paths and not evidence)
    return clean


_FENCE_OPEN = "<<<"
_FENCE_CLOSE = ">>>"
_FENCE_OPEN_SAFE = "\u2039\u2039\u2039"  # ‹‹‹
_FENCE_CLOSE_SAFE = "\u203a\u203a\u203a"  # ›››


def escape_fence_delimiters(text: str) -> str:
    """Neutralize forged fence markers inside untrusted text.

    Every ``<<<``/``>>>`` run becomes a visible ``‹‹‹``/``›››`` sequence, so the
    body can never open or close a fence. ``str.replace`` scans left to right
    without overlap, so at most two raw angle brackets survive in any run.
    """
    if not isinstance(text, str):
        raise TypeError("text must be a string")
    return text.replace(_FENCE_OPEN, _FENCE_OPEN_SAFE).replace(_FENCE_CLOSE, _FENCE_CLOSE_SAFE)


def _fence_token(value: object, name: str) -> str:
    if (
        not isinstance(value, str)
        or not value
        or any(ch.isspace() or ch in "<>" for ch in value)
    ):
        raise ValueError(f"{name} must be a nonempty token without whitespace or angle brackets")
    return value


def fence_untrusted(text: str, boundary: str, *, label: str = "UNTRUSTED_TOOL_OUTPUT") -> str:
    """Wrap untrusted text in a boundary-tagged fence that only the same token closes.

    The caller must declare the same ``boundary`` in its trusted (system) channel
    so the model can tell the real END marker from a forged one.
    """
    boundary = _fence_token(boundary, "boundary")
    label = _fence_token(label, "label")
    return (
        f"<<<{label} {boundary}>>>\n"
        f"{escape_fence_delimiters(text)}\n"
        f"<<<END_{label} {boundary}>>>"
    )


__all__ = [
    "DEFAULT_MAX_BODY_BYTES",
    "MASK",
    "escape_fence_delimiters",
    "fence_untrusted",
    "harvest_record_secrets",
    "is_sensitive_name",
    "mask_header_value",
    "mask_known_secrets",
    "mask_record",
    "mask_text",
    "mask_transaction_record",
    "mask_url",
    "redact_traffic_record",
    "sanitize_output",
    "sanitize_output_markdown",
    "sanitize_output_text",
]
