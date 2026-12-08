"""Shared secret redaction and size bounding for HTTP transaction records."""

from __future__ import annotations

import base64
import hashlib
import hmac
import html
import json
import re
import secrets
from collections.abc import Callable, Iterable, Mapping, Sequence
from contextlib import suppress
from html.parser import HTMLParser
from pathlib import PureWindowsPath
from typing import Any
from urllib.parse import parse_qsl, quote, quote_plus, unquote_plus, urlsplit, urlunsplit

from base_harness.types import EngineRunResult, to_jsonable

MASK = "[masked]"
_KV_SECRET_RE = re.compile(
    r"(?i)(?<![A-Za-z0-9_])("
    r"(?:access_token|refresh_token|api_key|apikey|client_secret|"
    r"password|passwd|secret|session_id|sid|token)="
    r")([^&\s\"';<>]+)"
)
_JSON_PAIR_SECRET_RE = re.compile(
    r"(?i)(\"(?:authorization|proxy-authorization|cookie|set-cookie|x-api-key|"
    r"api_key|apikey|password|passwd|secret|token|access_token|refresh_token|"
    r"client_secret|session_id|sid)\"\s*:\s*)\"([^\"\\]*(?:\\.[^\"\\]*)*)\""
)
_PUBLIC_CONTEXT_HANDLE = re.compile(r"ctx-[1-9][0-9]{0,5}")
_CONTEXT_VALUE_RE = re.compile(
    r'(?i)(?P<key>"auth_context_id"\s*:\s*|\bauth_context_id=)'
    r'(?:"(?P<quoted>(?:[^"\\]|\\.)*)"|(?P<plain>[^\s&;,<>]+))'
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
    if isinstance(safe.get("request"), dict):
        request = safe["request"]
        # A stored citation carries the original writer's opaque reference.
        # Shape permits storage only; Reporter separately checks the original.
        if not (reference_copy and same_recorded_context(request, request)):
            safe["request"] = projected_arguments(request, "" if reference_copy else run_id)
    return safe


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
_BEARER_RE = re.compile(r"(?i)\b(Bearer|Basic)\s+[A-Za-z0-9\-._~+/]+=*")
_HEADER_LINE_RE = re.compile(
    r"(?im)^((?:authorization|proxy-authorization|cookie|x-api-key|x-auth-token|"
    r"x-access-token|x-refresh-token|x-csrf-token|x-xsrf-token|x-session-id)\s*:\s*)(.+)$"
)
_SET_COOKIE_LINE_RE = re.compile(
    r"(?im)^(set-cookie\s*:\s*[^=;\r\n]+=)([^;\r\n]*)(.*)$"
)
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
    values: Iterable[str], *, min_length: int = 8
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
            _collect_body_secrets(body["text"], add_secret)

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


def _collect_body_secrets(text: str, add_secret: Callable[[Any], None]) -> None:
    stripped = text.strip()
    if stripped.startswith(("{", "[")):
        try:
            doc = json.loads(stripped)
        except json.JSONDecodeError:
            doc = None
        if doc is not None:
            _collect_json_secrets(doc, add_secret)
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


def mask_text(text: str, secrets: Sequence[str] = ()) -> str:
    """Redact Bearer/Basic tokens, secret header lines, inline URLs, and harvested secrets."""
    if not text:
        return text
    masked = _BEARER_RE.sub(rf"\1 {MASK}", text)
    masked = _HEADER_LINE_RE.sub(rf"\1{MASK}", masked)
    masked = _SET_COOKIE_LINE_RE.sub(rf"\1{MASK}\3", masked)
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


def _mask_body_text(text: str, headers: Any, secrets: Sequence[str]) -> str:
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

    content_type = ""
    if isinstance(headers, list):
        for header in headers:
            if (
                isinstance(header, Mapping)
                and str(header.get("name", "")).lower() == "content-type"
            ):
                content_type = str(header.get("value", "")).lower()
                break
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

    lines = []
    for line in text.splitlines(keepends=True):
        evidence = line.lstrip().startswith(
            ("- 요청 본문:", "- 응답 본문:", "- 근거 필드 ", "- **대상:**", "- 대상:")
        )
        clean = sanitize_output_text(line, redact_paths=False)
        lines.append(_HOST_PATH_RE.sub(evidence_path if evidence else "[path]", clean))
    return "".join(lines)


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
