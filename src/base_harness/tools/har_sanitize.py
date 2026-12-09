"""HAR 1.2 검증·비밀 수집·산출물 정리.

외부 도구(sqlmap)가 쓴 HAR은 형식을 믿을 수 없다. 이 모듈은 HAR 하나를 읽는 순수 함수만 갖는다.
프로세스 실행, 게이트웨이, 증명(attestation) 조립, 파일 쓰기는 호출자
(`base_harness.tools.builtin.sqli.sqlmap`)의 몫이다.

- 닫힌 HAR 1.2 필드 허용 목록(`_is_valid_har_field`, `_extra_body_members`). 증명
  (`sqlmap._attestable_entry`)과 산출물 정리(`_sanitize_har`)가 같은 목록을 읽는다.
- HAR 본문 코덱(`_b64_bytes`와 그 위의 정책 다섯 개).
- 떨어뜨린 항목의 스칼라 잎 수집기(`_dropped_leaf_secrets`). 정리 전에 읽어야 한다.
- 산출물 비밀 수집의 단일 진입점(`_artifact_secrets`): 정상 섹션의 자격 헤더·쿠키, 떨어뜨린 항목,
  형식이 깨진 섹션·항목·컨테이너, 원시 트래픽 헤더 줄. Digest 자격은 자체 문법으로 읽는다
  (`_digest_params`).
- 산출물 정리(`_sanitize_har`)와 치환(`_redact_text`, `_redact_json`, `_redact_traffic`).

경계: 이 모듈은 `base_harness.tools.builtin`을 가져오지 않는다(순환 금지, 잎 모듈). 이름은
`sqlmap.py`에서 옮겨 올 때 그대로 두었고(밑줄 접두사 포함), 모듈 밖에서 쓰는 이름은 `__all__`에
적는다. `__all__`에 없는 이름은 이 모듈 내부 구현이다. 모든 정규식은 입력 길이에 선형이고
컨테이너 순회는 반복형이다(tests/test_sqlmap_characterization.py가 고정).
"""

from __future__ import annotations

import base64
import json
import math
import re
from dataclasses import dataclass
from typing import Any
from urllib.parse import parse_qsl, unquote_plus, urlsplit

from base_harness.redaction import is_sensitive_name

__all__ = [
    "_HEADER_NAME",
    "_MASK",
    "_MIN_AUTH_CREDENTIAL",
    "_SECRET_HEADERS",
    "_SENSITIVE_NAME",
    "_artifact_secrets",
    "_b64_bytes",
    "_credential_header_name",
    "_credential_parts",
    "_dict_items",
    "_dict_section",
    "_drop_non_finite",
    "_extra_body_members",
    "_har_entry_list",
    "_is_valid_har_field",
    "_lenient_utf8_base64",
    "_redact_json",
    "_redact_text",
    "_redact_traffic",
    "_request_body_text",
    "_response_body_text",
    "_sanitize_har",
    "_sensitive_form_param",
    "_utf8_base64",
    "_whole_text",
    "_DroppedField",
    "_FIELD_LABELS",
    "_HAR_CONTENT_KEYS",
    "_HAR_POSTDATA_KEYS",
    "_HEADER_LINE",
    "_MAX_EMBEDDED_JSON_CHARS",
    "_TEXT_PAIR",
    "_dropped_field_secrets",
    "_dropped_leaf_secrets",
    "_header_line_value",
    "_malformed_section_secrets",
    "_members_field",
]


_SECRET_HEADERS = {"authorization", "proxy-authorization", "cookie", "x-api-key"}
_MASK = "[masked]"
_HEADER_NAME = re.compile(r"^[!#$%&'*+.^_`|~0-9A-Za-z-]+$")
_SENSITIVE_NAME = re.compile(r"(?:passw(?:or)?d|token|secret|api[_-]?key|session|auth)", re.I)


# ---------------------------------------------------------------------------------------------
# HAR body codec
#
# One primitive (`_b64_bytes`) and five policies on top of it. They differ on purpose:
# attestation is strict, artifact masking reads a MIME-wrapped body, and the record import
# never drops a body (an unreadable response body is recorded empty and incomplete). Pinned
# by tests/test_sqlmap_characterization.py.
#
# | Function             | Non-str       | MIME whitespace       | Non-UTF-8       | Bad base64 |
# |----------------------|---------------|-----------------------|-----------------|------------|
# | _utf8_base64         | str()-coerced | rejected              | None            | None       |
# | _lenient_utf8_base64 | None          | stripped (ASCII only) | None            | None       |
# | _request_body_text   | str()-coerced | rejected -> raw text  | U+FFFD replaced | raw text   |
# | _whole_text          | False         | rejected              | True (validity) | False      |
# | _response_body_text  | str()-coerced | stripped (ASCII only) | U+FFFD replaced | incomplete |
#
# `_mark_incomplete_bodies` reads `_b64_bytes` strictly (validity only), as `_whole_text` does.
# "Bad base64" includes bad padding and any non-ASCII character (U+00A0 too). An empty string
# is valid base64 of no bytes.
# ---------------------------------------------------------------------------------------------

# Only the ASCII whitespace a MIME line break inserts: Unicode `str.split()` would also drop
# U+00A0 and other non-ASCII spaces, which no base64 encoder writes.
_ASCII_WHITESPACE = {9: None, 10: None, 13: None, 32: None}


def _b64_bytes(text: str, *, mime_whitespace: bool) -> bytes | None:
    """The bytes a base64 text encodes, or None when it is not valid base64.

    Validating: a character outside the alphabet or bad padding is invalid. With
    `mime_whitespace`, the ASCII whitespace of MIME line breaks is removed first."""
    if mime_whitespace:
        text = text.translate(_ASCII_WHITESPACE)
    try:
        return base64.b64decode(text, validate=True)
    except ValueError:  # binascii.Error, and a str holding non-ASCII characters
        return None


def _whole_text(text: Any, encoding: Any) -> bool:
    """A HAR text field that holds its bytes losslessly.

    sqlmap base64-encodes a body that is not UTF-8 instead of decoding it lossily, so valid
    base64 is whole (its ASCII credential bytes survive the import's decode); plain text that
    already holds U+FFFD lost bytes before it was written."""
    if not isinstance(text, str):
        return False
    if encoding == "base64":
        return _b64_bytes(text, mime_whitespace=False) is not None
    return encoding in (None, "") and "\ufffd" not in text


def _utf8_base64(text: Any) -> str | None:
    """The UTF-8 text a base64 HAR field encodes, or None when it is not valid base64 of
    UTF-8 bytes. Strict: attestation and the artifact unwrap (`_unwrap_base64_body`)."""
    data = _b64_bytes(str(text), mime_whitespace=False)
    try:
        return None if data is None else data.decode("utf-8")
    except UnicodeDecodeError:
        return None


def _lenient_utf8_base64(text: object) -> str | None:
    """The UTF-8 text a base64 HAR field encodes once ASCII whitespace (MIME line breaks)
    is removed, or None when it is not a string, not valid base64, or not UTF-8 bytes.

    For masking only, and the single decoder of it: the harvest reads exactly the text this
    returns, and an entry whose request body it cannot read has its response withheld
    (`_sanitize_har`). Attestation stays strict (`_attestable_entry`), so a wrapped body
    still leaves the HAR unattested."""
    if not isinstance(text, str):
        return None
    data = _b64_bytes(text, mime_whitespace=True)
    try:
        return None if data is None else data.decode("utf-8")
    except UnicodeDecodeError:
        return None


def _request_body_text(post: Any) -> str:
    """The text of a HAR request body, a base64 body decoded as sqlmap sent it.

    The raw HAR only attests a base64 request body that decodes to UTF-8 (`_attestable_entry`),
    so the harvester reads the same form bytes whichever representation the HAR chose. Bytes
    that do not decode are replaced (an unattested HAR's sanitized import keeps a record), and
    text that is not valid base64 is returned as it is."""
    if not isinstance(post, dict):
        return ""
    text = str(post.get("text", ""))
    if post.get("encoding") != "base64":
        return text
    data = _b64_bytes(text, mime_whitespace=False)
    return text if data is None else data.decode("utf-8", errors="replace")


def _response_body_text(text: str) -> tuple[str, bool]:
    """The text of a base64 HAR response body for the record import, and whether it read.

    MIME line breaks are tolerated (as the non-validating decoder this replaced did), other
    characters outside the alphabet are not: a body that is not valid base64 is recorded
    empty and incomplete, never as bytes the decoder guessed. Bytes that are not UTF-8 are
    replaced (the record keeps the response)."""
    data = _b64_bytes(text, mime_whitespace=True)
    if data is None:
        return "", False
    return data.decode("utf-8", errors="replace"), True


def _har_entry_list(har: Any) -> list[Any]:
    log = har.get("log") if isinstance(har, dict) else None
    entries = log.get("entries") if isinstance(log, dict) else None
    return entries if isinstance(entries, list) else []


def _sensitive_form_param(param: Any) -> bool:
    if not isinstance(param, dict):
        return False
    name = str(param.get("name", ""))
    return bool(_SENSITIVE_NAME.search(name) or is_sensitive_name(name))


def _credential_header_name(name: str) -> bool:
    """A request header whose value is a credential: the fixed secret headers, any name the
    shared redaction calls sensitive, and names such as X-Auth-Token or X-Session-Id."""
    return (
        name.lower() in _SECRET_HEADERS
        or is_sensitive_name(name)
        or bool(_SENSITIVE_NAME.search(name))
    )


# A cookie value shorter than this is not scrubbed on its own: masking every occurrence of a
# short cookie value ("1", "en", "true") would corrupt unrelated artifact text.
_MIN_CREDENTIAL_PART = 8
# The scheme of an authentication credential: the text before its first space or tab. RFC 9110
# separates the two by spaces only; a tab is tolerated, as on a dropped leaf
# (`_AUTH_SCHEME_LINE`), so every reading splits a malformed header at the same place.
_AUTH_SCHEME = re.compile(r"[^ \t]*")


def _auth_scheme(value: str) -> tuple[str, str]:
    """The scheme and the credential of an Authorization-style header value
    (`Bearer <tok>` -> `("Bearer", "<tok>")`), split at the first run of spaces and tabs
    (Astra Iter11 11A P2: a Digest scheme followed by a tab was one word to a split on " "
    only, and its response was never harvested). The credential is "" when the value is one
    word."""
    text = value.strip()
    scheme = _AUTH_SCHEME.match(text).group()  # always matches: it may be empty
    return scheme, text[len(scheme):].strip()


# The credential after an Authorization scheme is a secret by construction; only a value too
# short to be told from ordinary text (under 4 characters) is left to the whole-header mask.
_MIN_AUTH_CREDENTIAL = 4


# The auth-params of a Digest credential (RFC 7616 section 3.4) whose value is a secret apart
# from the header: `response` is the password proof (replayable while its nonce lives, and
# crackable offline), `cnonce` and `opaque` are bound to the client's session. The others
# are the target's own or public (`realm`, `uri`, `nonce`, `algorithm`, `qop`, `nc`) or an
# identity (`username`): harvesting `qop=auth` would mask "auth" in every artifact.
_DIGEST_SECRET_PARAMS = frozenset({"response", "cnonce", "opaque"})
# Every auth-param name of a Digest credential: one of them marks a line as a Digest
# credential, not a sentence that starts with the word (`_line_secrets`).
_DIGEST_PARAMS = _DIGEST_SECRET_PARAMS | frozenset({
    "username", "username*", "realm", "nonce", "uri", "algorithm", "qop", "nc", "userhash",
})
# One `name=value` auth-param: a quoted value to its closing quote (to the end of the line when
# it never closes: a truncated `response="...` is still read), an unquoted one to a space, comma
# or quote. A quoted value is an RFC 7230 quoted-string: a backslash and the character after it
# are a quoted-pair, so an escaped quote never closes the value (Astra Iter11 11A P1:
# `cnonce="ab\"cdefgh"` was cut to three characters and lost, and
# `username="alice\", response=auth"` harvested "auth"). It is consumed whole, so a `response=`
# inside `uri="/x?response=..."` is never read as a parameter.
# Linear: the lookbehind starts a name only at the start of a run of name characters (as
# `_TEXT_PAIR`), no two adjacent quantifiers match the same character (in the quoted value a
# run of ordinary characters and a quoted-pair start on different characters, so each character
# is consumed one way only), nothing after the `=` can fail (no backtracking into the value),
# and a quote that never closes is scanned once (nothing after it can open another).
_DIGEST_PARAM = re.compile(
    r"(?<![A-Za-z0-9_*.\-])([A-Za-z0-9_*.\-]+)[ \t]*=[ \t]*"
    r"(?:\"([^\"\\\r\n]*(?:\\[^\r\n][^\"\\\r\n]*)*)\"?|([^\s,\"]*))"
)
# A quoted-pair of a quoted-string: the backslash is dropped, the character after it kept.
_QUOTED_PAIR = re.compile(r"\\(.)", re.S)


def _digest_params(credential: str) -> list[tuple[str, str]]:
    """The auth-params of a Digest credential (the text after the scheme), in order: each
    name lowercased, its value without the quotes.

    A quoted value holding a quoted-pair is listed twice under its name, as written (with its
    backslashes) and decoded (without them): an artifact may echo either (a log quoting the
    header, a server echoing the value it parsed), and a secret is masked in both."""
    params: list[tuple[str, str]] = []
    for match in _DIGEST_PARAM.finditer(credential):
        name, quoted = match.group(1).lower(), match.group(2)
        if quoted is None:
            params.append((name, match.group(3)))
            continue
        params.append((name, quoted))
        if "\\" in quoted:
            params.append((name, _QUOTED_PAIR.sub(r"\1", quoted)))
    return params



def _digest_secrets(params: list[tuple[str, str]]) -> list[str]:
    """The secret values (`_DIGEST_SECRET_PARAMS`) among the auth-params of a Digest
    credential, at least _MIN_AUTH_CREDENTIAL characters each."""
    return [
        value
        for name, value in params
        if name in _DIGEST_SECRET_PARAMS and len(value) >= _MIN_AUTH_CREDENTIAL
    ]


def _credential_parts(name: str, value: str) -> list[str]:
    """A secret header value, plus the parts that can appear without it in an artifact: the
    credential after an auth scheme (`Bearer <tok>` -> `<tok>`, at least
    _MIN_AUTH_CREDENTIAL characters), the secret auth-params of a Digest credential
    (`_digest_secrets`: its `response`, `cnonce` and `opaque`) and each cookie value
    (`a=x; b=y` -> `x`, `y`, at least _MIN_CREDENTIAL_PART characters)."""
    if not value:
        return []
    lowered = name.lower()
    parts: list[str] = []
    if lowered in {"authorization", "proxy-authorization"}:
        scheme, credential = _auth_scheme(value)
        if len(credential) >= _MIN_AUTH_CREDENTIAL:
            parts.append(credential)
        if scheme.lower() == "digest":
            parts.extend(_digest_secrets(_digest_params(credential)))
    elif lowered == "cookie":
        for pair in value.split(";"):
            _, separator, cookie = pair.strip().partition("=")
            cookie = cookie.strip().strip('"')
            if separator and len(cookie) >= _MIN_CREDENTIAL_PART:
                parts.append(cookie)
    return [value, *parts]


# A bearer credential anywhere in the text of a malformed HAR section, not only on a header
# line (a request list item "token: Bearer <tok>", a raw response quoting one).
_BEARER_TEXT = re.compile(r"(?i)\bbearer\s+([A-Za-z0-9\-._~+/]+=*)")


def _malformed_section(section: Any) -> bool:
    """A HAR request or response that is present but not an object (a list, a string, a
    number). Null is absent, not malformed: it carries nothing."""
    return section is not None and not isinstance(section, dict)


# Bounds on JSON serialized into a string leaf of a malformed HAR section (a `postData.text`
# or a bare JSON string): the longest string decoded, and how many decodes may nest (JSON in a
# string in JSON). The walk is iterative and `json.loads` raising RecursionError on a deeply
# nested document is caught, so a hostile section cannot exhaust the stack.
_MAX_EMBEDDED_JSON_CHARS = 1 << 20
_MAX_EMBEDDED_JSON_DECODES = 4
# A "Name: Value" header line in the text of a malformed section (RFC 9110 token names). The
# value is captured to the end of its line and stripped in Python (`_header_line_value`): a lazy
# value before a trailing `[ \t\r]*$` retried that run at every character of a whitespace run
# inside the line (quadratic: 5.9 s on a 64 KB run, four times as long per doubling, Mythos
# 5.2 R5). No two quantifiers here can match the same character, so a match is linear.
_HEADER_LINE = re.compile(r"(?m)^([!#$%&'*+.^_`|~0-9A-Za-z-]+)[ \t]*:(.*)$")


def _header_line_value(match: re.Match[str]) -> str:
    """The value of a `_HEADER_LINE` match, as the lazy pattern read it: the spaces and tabs
    before it and the spaces, tabs and CR after it removed."""
    return match.group(2).lstrip(" \t").rstrip(" \t\r")


def _embedded_json(text: str) -> Any:
    """The object or array a string leaf serializes, or None: only a bounded string that
    starts with `{` or `[` is decoded, and a decode error is not a harvest error."""
    stripped = text.strip()
    if not stripped.startswith(("{", "[")) or len(stripped) > _MAX_EMBEDDED_JSON_CHARS:
        return None
    try:
        parsed = json.loads(stripped)
    except (ValueError, RecursionError):
        return None
    return parsed if isinstance(parsed, (dict, list)) else None


def _header_text_secrets(text: str) -> list[str]:
    """Credential header and Set-Cookie values on the header lines of raw HTTP text."""
    found: list[str] = []
    for match in re.finditer(
        r"(?im)^(authorization|proxy-authorization|cookie|x-api-key)\s*:\s*(.+)$",
        text,
    ):
        found.extend(_credential_parts(match.group(1), match.group(2).strip()))
    for match in re.finditer(r"(?im)^set-cookie\s*:\s*[^=;\r\n]+=([^;\r\n]*)", text):
        if match.group(1):
            found.append(match.group(1))
    return found


# The members a HAR 1.2 header, cookie and form parameter object may hold, by list field
# (`_is_valid_har_field`). `sameSite` is not in HAR 1.2 itself; browsers write it.
_HAR_FIELD_MEMBERS = {
    "headers": frozenset({"name", "value", "comment"}),
    "cookies": frozenset({
        "name", "value", "path", "domain", "expires", "httpOnly", "secure", "sameSite", "comment",
    }),
    "params": frozenset({"name", "value", "fileName", "contentType", "comment"}),
}
# The optional HAR members of a field object: attributes of the field, never its credential.
# A dropped item's values under these keys are not harvested, so a cookie's domain
# ("127.0.0.1") or path ("/account") never masks the target URL (Mythos 5.2 R3-3).
_HAR_METADATA_KEYS = frozenset({
    "domain", "path", "expires", "httpOnly", "secure", "sameSite", "fileName", "contentType",
    "comment",
})
_METADATA_KEYS_LOWER = frozenset(key.lower() for key in _HAR_METADATA_KEYS)


def _is_valid_har_field(item: object, kind: str) -> bool:
    """A HAR 1.2 header, cookie or form parameter object (`kind` "headers", "cookies" or
    "params"): a string `name` and a string `value`, no member outside the HAR 1.2 members
    of its kind, and every other member a scalar (a string, a boolean or null).

    The one shape the artifact sanitizer keeps and reads as a field, and the one shape the
    attestation accepts (`_attestable_entry`): anything else would be read as its Python repr
    (Mythos 5.2 F1) or carry a credential in a member the sanitizer never masks, such as
    `{"name": "pref", "value": "x", "sid": ...}` (Mythos 5.2 R3-1). It is dropped from the
    artifact, harvested leaf by leaf (`_dropped_leaf_secrets`), and withholds its entry's
    response (`_sanitize_har`). sqlmap writes `{"name", "value"}` string pairs only."""
    if not isinstance(item, dict):
        return False
    if not (isinstance(item.get("name"), str) and isinstance(item.get("value"), str)):
        return False
    allowed = _HAR_FIELD_MEMBERS[kind]
    return all(
        key in allowed
        and (key in ("name", "value") or member is None or isinstance(member, (str, bool)))
        for key, member in item.items()
    )


def _field_items(value: Any, kind: str) -> list[dict[str, Any]]:
    """The valid HAR fields (`_is_valid_har_field`) of a HAR list field; nothing when the
    field is not a list."""
    if not isinstance(value, list):
        return []
    return [item for item in value if _is_valid_har_field(item, kind)]


def _dropped_items(value: Any, kind: str) -> list[Any]:
    """What `_keep_field_items` drops from a HAR list field: the whole field when it is present
    but not a list, else its items that are not valid HAR fields (`_is_valid_har_field`).
    Null carries nothing (as `_malformed_section`)."""
    if value is None:
        return []
    if not isinstance(value, list):
        return [value]
    return [item for item in value if not _is_valid_har_field(item, kind)]


def _malformed_post_text(post: Any) -> bool:
    """A request `postData.text` that is present but neither a string nor null: never read
    as a body (`_request_body_text` would read its repr), so it is harvested as text and
    replaced (`_sanitize_har`)."""
    text = post.get("text") if isinstance(post, dict) else None
    return text is not None and not isinstance(text, str)


# The members of a HAR 1.2 request `postData` and response `content` object (Mythos 5.2 R5).
_HAR_POSTDATA_KEYS = frozenset({"mimeType", "params", "text", "comment"})
_HAR_CONTENT_KEYS = frozenset({"size", "compression", "mimeType", "text", "encoding", "comment"})
# The members whose value this module reads, by the values it reads. `encoding` is a HAR 1.2
# member of `content` only; sqlmap writes `postData.encoding` "base64" for a request body
# that is not UTF-8 (sqlmap lib/utils/har.py). `truncated` is in neither: it marks a body as
# incomplete (`_har_records` reads it, `_withhold_body` writes it). Any other value is never
# read as these members, so it is an extra member too: `"truncated": "<token>"` would
# otherwise attest and be written as it is.
_BODY_MEMBER_VALUES: dict[str, tuple[object, ...]] = {
    "encoding": (None, "", "base64"),
    "truncated": (True, False),
}
# The HAR 1.2 members of a body that are metadata, by the type HAR 1.2 gives them: text or
# null, a number (an integer: sqlmap writes `len(...)`; a boolean is no size) or null. Any
# other value under one is never read as that member, so it is an extra member too:
# `"compression": {"sid": "<token>"}` or `"mimeType": ["<token>"]` would otherwise attest
# and be written as it is (Mythos Iter6 R1 P2-1).
_BODY_MEMBER_TYPES: dict[str, str] = {
    "mimeType": "text", "comment": "text", "size": "integer", "compression": "integer",
}


def _typed_body_member(key: str, value: Any) -> bool:
    """Whether `value` has the type HAR 1.2 gives the body member `key`
    (`_BODY_MEMBER_TYPES`); a member without one (`text`, `params`) is checked where it is
    read (`_malformed_post_text`, `_dropped_items`)."""
    kind = _BODY_MEMBER_TYPES.get(key)
    if kind is None or value is None:
        return True
    if kind == "text":
        return isinstance(value, str)
    return isinstance(value, int) and not isinstance(value, bool)


def _extra_body_members(body: Any, kind: str) -> dict[str, Any]:
    """The members of a request `postData` (`kind` "postData") or response `content`
    (`kind` "content") object that are neither HAR 1.2 members of it (`_HAR_POSTDATA_KEYS`,
    `_HAR_CONTENT_KEYS`) holding a value of the member's type (`_typed_body_member`) nor
    `encoding` and `truncated` holding a value this module reads (`_BODY_MEMBER_VALUES`);
    none for a body that is not an object (read whole instead).

    Such a member (`"sid": ...` beside the text) is never read as the body, so the raw HAR is
    unattested (`_attestable_entry`), the member is harvested leaf by leaf
    (`_dropped_leaf_secrets`) and dropped from the artifact, and its entry's response is
    withheld (`_sanitize_har`), as for an unclosed header, cookie or form parameter."""
    if not isinstance(body, dict):
        return {}
    members = _HAR_POSTDATA_KEYS if kind == "postData" else _HAR_CONTENT_KEYS
    extra: dict[str, Any] = {}
    for key, value in body.items():
        allowed = _BODY_MEMBER_VALUES.get(key)
        if allowed is not None:
            # `type(...)`: 1 == True and 0 == False, but a number is not the flag.
            if not any(type(value) is type(ok) and value == ok for ok in allowed):
                extra[key] = value
        elif key not in members or not _typed_body_member(key, value):
            extra[key] = value
    return extra


@dataclass(slots=True, kw_only=True, frozen=True)
class _DroppedField:
    # What `_keep_field_items` drops from one HAR field (`_dropped_items`).
    items: list[Any]
    # The field itself was not a list (`cookies: {"sid": ...}`): its one item is a mapping of
    # names to values, never a single {name, value} field object (Astra Iter5 R2 #1).
    whole: bool
    # Its dicts may hold HAR field metadata (a cookie's `path`, a header's `comment`), the
    # target's own, never harvested. The extra members of a body (`_members_field`) hold
    # none: a `comment` there is one of another type than text, a credential's container
    # (Mythos Iter6 R1 P2-1).
    metadata: bool = True


def _dropped_field(value: Any, kind: str) -> _DroppedField:
    return _DroppedField(
        items=_dropped_items(value, kind), whole=value is not None and not isinstance(value, list)
    )


def _section_dropped_items(section: dict[str, Any], *, request: bool) -> dict[str, _DroppedField]:
    """The dropped items (`_dropped_field`) of a well-formed section's headers, cookies and,
    for a request, `postData.params`, a malformed `postData.text` (key "postText") and the
    members of `postData` outside its HAR 1.2 schema (key "postDataMembers", one mapping), or a
    `postData` that is not an object (kept whole); for a response, the members of `content`
    outside its schema (key "contentMembers"), or a `content` that is not an object (kept
    whole). By field; a field that drops nothing is left out."""
    fields = {key: _dropped_field(section.get(key), key) for key in ("headers", "cookies")}
    post = section.get("postData")
    if request and isinstance(post, dict):
        fields["params"] = _dropped_field(post.get("params"), "params")
        if _malformed_post_text(post):
            fields["postText"] = _DroppedField(items=[post["text"]], whole=True)
        fields["postDataMembers"] = _members_field(_extra_body_members(post, "postData"))
    elif request and _malformed_section(post):
        # A request body that is not an object (`"user=a&password=..."`) is replaced by {}.
        fields["postData"] = _DroppedField(items=[post], whole=True)
    content = section.get("content")
    if not request and isinstance(content, dict):
        fields["contentMembers"] = _members_field(_extra_body_members(content, "content"))
    elif not request and _malformed_section(content):
        # A response body that is not an object (`"sid=..."`) is never read as one: replaced
        # by {} and withheld (`_sanitize_har`).
        fields["content"] = _DroppedField(items=[content], whole=True)
    return {key: dropped for key, dropped in fields.items() if dropped.items}


def _members_field(extra: dict[str, Any]) -> _DroppedField:
    # The extra members of a body, read as one mapping of names to values (`whole`): a member
    # named "name" is a value, never a field label, and one named "comment" is no metadata.
    return _DroppedField(items=[extra] if extra else [], whole=True, metadata=False)


# ---------------------------------------------------------------------------------------------
# Dropped-item leaf harvester (Mythos 5.2 R3-2, R3-3)
#
# A dropped item is never read as a field, so nothing tells which of its values was the
# credential: every scalar leaf of it is one, whatever shape holds it (a mapping, a pair list,
# a nested object, a list of strings, a number). Its response is withheld (`_sanitize_har`);
# these values mask an echo of it elsewhere in the scan's artifacts. What is not harvested:
# values under HAR metadata keys (`_HAR_METADATA_KEYS`) and Set-Cookie attributes, which are
# the target's own host and paths; the value of a benign header line (`Host: ...`); a field
# label (a field object's short `name`, or a word of `_FIELD_LABELS` where a name stands: a
# bare list item or the first of a `[name, value]` pair, never a value under a key or after
# `=` or `:`); a value shorter than _MIN_AUTH_CREDENTIAL. Never a Python repr: a container
# is walked, never formatted. A leaf under a key (a mapping member, the value of a field object
# or of a pair) is also read as the header line `key: leaf`, so an Authorization scheme
# credential (`{"Authorization": ["Basic ..."]}`) is split as in a header (Mythos 5.2 R4).
# Every regex here is linear in the leaf's length: a hostile HAR cannot stall the scan.
# ---------------------------------------------------------------------------------------------

# Field names a dropped item may hold as a leaf (`[["Cookie", "sid=..."]]`, a bare
# "Authorization" item). Harvesting one would mask that word in every artifact, header names
# included, so a leaf equal to one (case-insensitively) in a name position is never harvested
# whole. A value is harvested whatever word it is: `{"password": "secret"}` (Mythos 5.2 R4).
_FIELD_LABELS = frozenset({
    *_SECRET_HEADERS, "set-cookie", "x-auth-token", "x-csrf-token", "x-xsrf-token",
    "x-session-id", "accept", "accept-encoding", "accept-language", "content-type",
    "content-length", "user-agent", "host", "origin", "referer", "location", "connection",
    "cache-control", "pragma", "password", "passwd", "pwd", "pass", "token", "access_token",
    "refresh_token", "id_token", "secret", "client_secret", "api_key", "api-key", "apikey",
    "session", "sessionid", "session_id", "phpsessid", "jsessionid", "auth", "csrf",
    "csrf_token", "csrftoken", "xsrf", "credential", "credentials", "user", "username", "login",
    "email",
})
# Header lines whose value is never a credential and often the target's own URL or host
# (`Host: 127.0.0.1:9`, `Referer: http://...`): a dropped item's such line harvests nothing.
_BENIGN_HEADERS = frozenset({
    "accept", "accept-encoding", "accept-language", "accept-charset", "content-type",
    "content-length", "content-encoding", "user-agent", "host", "origin", "referer",
    "location", "connection", "cache-control", "pragma", "date", "server", "vary",
    "transfer-encoding", "keep-alive", "last-modified", "expires",
})
# Set-Cookie attributes: the value after one is the cookie's scope, never its credential.
_COOKIE_ATTRIBUTES = frozenset({
    "path", "domain", "expires", "max-age", "samesite", "secure", "httponly", "priority",
    "partitioned", "comment", "version",
})
# A `name=value` pair inside text (a form, a cookie string, a sentence quoting one). The
# lookbehind starts a name only at the start of a run of name characters, so `finditer` is
# linear on a long run without `=` (it was quadratic: 6.5 s on 64 KB, Mythos 5.2 R4). The
# value stops at a space, comma or quote; `_text_pair_values` also reads it whole.
_TEXT_PAIR = re.compile(r"(?<![A-Za-z0-9_.\-\[\]%])([A-Za-z0-9_.\-\[\]%]+)=([^\s;&\"',]*)")
# A line that is an HTTP authentication scheme and its credential (`Basic dXNlcjpwYXNz`,
# `Token ...`, `ApiKey ...`, `Negotiate ...`): the credential is harvested apart from it.
_AUTH_SCHEME_LINE = re.compile(
    r"(?i)(?:basic|bearer|token|apikey|api-key|negotiate|digest|ntlm|hoba|mutual|dpop|"
    r"aws4-hmac-sha256|hawk|sharedkey)[ \t]+(\S.*)"
)
# Quoted text in a leaf that is not JSON (`{'sid': '...'}`, a log line quoting a value).
_QUOTED_TEXT = re.compile(r"'([^'\r\n]{4,})'|\"([^\"\r\n]{4,})\"")
_ABSOLUTE_URL = re.compile(r"(?i)^[a-z][a-z0-9+.-]*://\S+$")
# A field object's `name` is a label (`pref`, `user`), harvested whole only from this length.
_MIN_LABEL_SECRET = _MIN_CREDENTIAL_PART


def _number_text(value: int | float) -> str:
    """A JSON number as the text an echo of it holds; "" when it has none (an int past the
    interpreter's digit limit)."""
    try:
        return str(value)
    except ValueError:
        return ""


def _url_secrets(url: str) -> list[str]:
    """The query and matrix values and the userinfo password of an absolute URL, never the URL
    itself, its host or its path: those are the target's (Mythos 5.2 R3-3)."""
    try:
        parts = urlsplit(url)
        password = parts.password
    except ValueError:
        return []
    found = [password] if password else []
    for piece in (parts.query, *parts.path.split(";")[1:]):
        found.extend(value for _, value in parse_qsl(piece, keep_blank_values=True))
    return found


def _pair_value_secrets(value: str) -> tuple[list[str], bool]:
    """The credentials of one `name=value` value (a URL value by `_url_secrets`), and
    whether they cover it (it was harvested whole or read as a URL). A value is never a label:
    `password=secret` harvests "secret" (Mythos 5.2 R4)."""
    found: list[str] = []
    covered = True
    raw = value.strip().strip('"')
    for candidate in dict.fromkeys((raw, unquote_plus(raw))):
        if _ABSOLUTE_URL.match(candidate):
            found.extend(_url_secrets(candidate))
        elif len(candidate) >= _MIN_AUTH_CREDENTIAL:
            found.append(candidate)
        else:
            covered = False
    return found, covered


def _attribute_values(text: str) -> set[str]:
    """The values of the Set-Cookie attributes in a text (`Path=/account`, `Domain=...`):
    a cookie's scope, the target's own path and host, never a credential (Mythos 5.2 R3-3)."""
    values: set[str] = set()
    for piece in re.split(r"[;&\r\n]", text):
        name, separator, value = piece.partition("=")
        if separator and name.strip().lower() in _COOKIE_ATTRIBUTES:
            values.update((value, value.strip(), value.strip().strip('"')))
    return values


def _scoped_header_secrets(text: str) -> list[str]:
    """`_header_text_secrets` of a dropped item's text without the values of Set-Cookie
    attributes it holds: `Cookie: sid=...; Domain=127.0.0.1` never masks the host."""
    attributes = _attribute_values(text)
    return [value for value in _header_text_secrets(text) if value not in attributes]


def _text_pair_values(text: str) -> list[str]:
    """The whole value of each `name=value` pair of a text, read as a cookie string (split on
    `;` and `&`, each piece partitioned at its first `=`) and as a form (`parse_qsl` of each
    `;` piece), Set-Cookie attributes excepted. Unlike `_TEXT_PAIR`, a value keeps its commas,
    spaces and quotes: `sid=abcd1234,efgh5678` -> `abcd1234,efgh5678` (Mythos 5.2 R4)."""
    values: list[str] = []
    for piece in re.split(r"[;&\r\n]", text):
        name, separator, value = piece.partition("=")
        if separator and name.strip().lower() not in _COOKIE_ATTRIBUTES:
            values.append(value)
    for piece in re.split(r"[;\r\n]", text):
        values.extend(
            value
            for name, value in parse_qsl(piece, keep_blank_values=False)
            if name.strip().lower() not in _COOKIE_ATTRIBUTES
        )
    return values


def _only_pairs(text: str) -> bool:
    """Text that is nothing but `name=value` pairs separated by `;` or `&` (a form or a
    cookie string), each value non-empty and not only base64 padding (`dGVzdA==` is a token,
    not a pair)."""
    pieces = [piece.strip() for piece in re.split(r"[;&]", text) if piece.strip()]
    if not pieces:
        return False
    for piece in pieces:
        name, separator, value = piece.partition("=")
        pair = bool(separator and _TEXT_PAIR.fullmatch(piece) and value.strip("="))
        # A bare Set-Cookie attribute (`Secure`, `HttpOnly`) is part of a cookie string.
        if not pair and name.strip().lower() not in _COOKIE_ATTRIBUTES:
            return False
    return True


def _digest_scheme(text: str) -> bool:
    """A line whose first word is the Digest authentication scheme (`_auth_scheme`, the
    split `_credential_parts` uses) and which holds a credential after it."""
    scheme, credential = _auth_scheme(text)
    return scheme.lower() == "digest" and bool(credential)


def _pair_and_quoted_secrets(text: str, found: list[str]) -> bool:
    """Append to `found` the value of each `name=value` pair of a line, cut (`_TEXT_PAIR`) and
    whole (`_text_pair_values`), and its quoted substrings; whether the cut values cover their
    pairs (`_pair_value_secrets`)."""
    covered = True
    for match in _TEXT_PAIR.finditer(text):
        if match.group(1).lower() in _COOKIE_ATTRIBUTES:
            continue
        values, whole = _pair_value_secrets(match.group(2))
        found.extend(values)
        covered = covered and whole
    # The whole values (commas, spaces, quotes kept), only where they add to the cut ones. A
    # set, not the list: `v not in found` was quadratic on a leaf of distinct pairs (4.5 s on
    # 512 KB, Mythos 5.2 R5).
    seen = set(found)
    for value in _text_pair_values(text):
        for candidate in _pair_value_secrets(value)[0]:
            if candidate not in seen:
                seen.add(candidate)
                found.append(candidate)
    for single, double in _QUOTED_TEXT.findall(text):
        found.append(single or double)
    return covered


def _line_secrets(line: str, *, role: str, depth: int = 0) -> list[str]:
    """The credentials of one line of a dropped item's string leaf.

    A header line yields its credential parts (`_header_text_secrets`) and, unless the header
    is benign (`_BENIGN_HEADERS`), its value read as a line; an absolute URL its query
    values; any other text its bearer tokens, the credential after an authentication scheme
    (`_AUTH_SCHEME_LINE`), the value of each `name=value` pair in it, cut at a space, comma or
    quote and whole (`_text_pair_values`; Set-Cookie attributes excepted), its quoted
    substrings, and itself unless it is nothing but pairs that were all harvested.

    A Digest credential (`Digest username="...", ..., response="..."`, at least one auth-param
    of `_DIGEST_PARAMS`) is read by its own grammar instead of the pair and quoted readings: its
    secret auth-params (`_digest_secrets`) and itself. Those readings cut at the wrong places
    (`_QUOTED_TEXT` pairs the closing quote of a value under four characters with the next
    opening one and harvested `", response="`, never the response) and take `qop=auth` for a
    credential (Mythos 5.2 Iter10 10C).

    `role` is where the line stands: "value" (under a key, or after `:` or `=`), "item" (a
    bare list item, the first of a `[name, value]` pair) or "label" (a field object's name).
    Only an item or a label equal to a word of `_FIELD_LABELS` is left out, and a label is
    harvested whole only from _MIN_LABEL_SECRET characters."""
    text = line.strip()
    if not text:
        return []
    found: list[str] = []
    if _ABSOLUTE_URL.match(text):
        # Before the header-line reading: `http://host/...` is no `Name: value` line.
        return [*_BEARER_TEXT.findall(text), *_url_secrets(text)]
    header = _HEADER_LINE.fullmatch(text) if depth < 2 else None
    if header:
        name, value = header.group(1), _header_line_value(header)
        found.extend(_scoped_header_secrets(text))
        if name.lower() not in _BENIGN_HEADERS:
            found.extend(_line_secrets(value, role="value", depth=depth + 1))
        return [*found, *_BEARER_TEXT.findall(text)]
    found.extend(_BEARER_TEXT.findall(text))
    scheme = _AUTH_SCHEME_LINE.fullmatch(text)
    if scheme and scheme.group(1).strip() not in found:  # `Bearer` is read above
        found.append(scheme.group(1).strip())
    digest = _digest_params(scheme.group(1)) if scheme and _digest_scheme(text) else []
    if any(name in _DIGEST_PARAMS for name, _ in digest):
        found.extend(_digest_secrets(digest))
        covered = False  # never "nothing but pairs": the credential is harvested whole below
    else:
        covered = _pair_and_quoted_secrets(text, found)
    minimum = _MIN_LABEL_SECRET if role == "label" else _MIN_AUTH_CREDENTIAL
    if (
        not (covered and _only_pairs(text))
        and (role == "value" or text.lower() not in _FIELD_LABELS)
        and len(text) >= minimum
    ):
        found.append(text)
    return found


def _text_leaf_secrets(text: str, *, role: str, key: str | None = None) -> list[str]:
    """The credentials of a dropped item's string leaf: each of its lines read by
    `_line_secrets`, a multi-line leaf harvested whole too, and, under a `key` that is a
    header name (not a benign one), each line read as the header line `key: line` as well
    (`_header_text_secrets`: an Authorization scheme credential, a cookie value). What the
    header reading adds is appended after the leaf's own values, never repeated."""
    lines = text.splitlines()
    found = [text] if len(lines) > 1 else []
    for line in lines:
        found.extend(_line_secrets(line, role=role))
    if key is not None and _HEADER_NAME.fullmatch(key) and key.lower() not in _BENIGN_HEADERS:
        seen = set(found)
        for line in lines:
            for value in _scoped_header_secrets(f"{key}: {line.strip()}"):
                if value not in seen:
                    seen.add(value)
                    found.append(value)
    return found


def _member_role(key: Any, *, mapping: bool) -> str:
    """The role of a dict member in a dropped item (`_dropped_leaf_secrets`). A `name` is a
    name either way: a field object's label, or in a field that is a mapping (`mapping`) a
    cookie or header named "name", whose value is still never a bare field name."""
    if key == "name":
        return "item" if mapping else "label"
    return "benign" if str(key).lower() in _BENIGN_HEADERS else "value"


# (value, embedded-JSON decodes so far, its role, the field's own mapping, the key it is under)
_LeafFrame = tuple[Any, int, str, bool, str | None]


def _member_frames(
    value: dict[str, Any], decodes: int, mapping: bool, *, metadata: bool = True
) -> list[_LeafFrame]:
    """The members of a dict in a dropped item, in order, each under its own key; a field
    object's `value` is under its `name` when that is a string, so
    `{"name": "Authorization", "value": ["Basic ..."]}` is read as that header. Values under
    a HAR metadata key (`_HAR_METADATA_KEYS`, case-insensitively) are skipped where the item
    may hold field metadata (`metadata`, `_DroppedField.metadata`)."""
    name = value.get("name")
    frames: list[_LeafFrame] = []
    for key, member in value.items():
        if metadata and str(key).lower() in _METADATA_KEYS_LOWER:
            continue
        under = name if key == "value" and isinstance(name, str) else str(key)
        frames.append((member, decodes, _member_role(key, mapping=mapping), False, under))
    return frames


def _list_frames(
    value: list[Any] | tuple[Any, ...], decodes: int, role: str, key: str | None
) -> list[_LeafFrame]:
    """The members of a list in a dropped item, in order. A `[name, value]` pair whose name
    is a string reads its value under that name (`[["Authorization", "Basic ..."]]`), and its
    name as an item; any other list passes its own role and key to its members.

    Under a key, a two-item list is read both ways, since nothing tells a pair from two
    values: its second item under the key and under its first, and its first under the key
    unless it is a field name (`_FIELD_LABELS`) and the key is not (`_names_a_field`), when it
    is read as an item instead. So `{"password": ["secret", "x"]}` harvests "secret" and
    `{"Authorization": ["Custom T", "x"]}` splits "Custom T" as that header (Mythos 5.2 R5),
    while `{"jar": [["Authorization", "Custom T"]]}` splits "T" as that header and never
    harvests the name "Authorization" (Mythos Iter6 R1 P1-2)."""
    if len(value) == 2 and isinstance(value[0], str):
        name, second = value
        pair = (second, decodes, "value", False, name)
        if key is None:
            return [(name, decodes, "item", False, None), pair]
        if name.strip().lower() in _FIELD_LABELS and not _names_a_field(key):
            first: _LeafFrame = (name, decodes, "item", False, None)
        else:
            first = (name, decodes, role, False, key)
        if isinstance(second, (dict, list, tuple)):
            # Walk a nested container once: pushing it twice per level is O(2^depth) (Mythos R2).
            chosen = pair if first[2] == "item" else (second, decodes, role, False, key)
            return [first, chosen]
        return [first, (second, decodes, role, False, key), pair]
    return [(member, decodes, role, False, key) for member in value]


def _names_a_field(key: str) -> bool:
    """A key that is itself a header, cookie or parameter name (`sid`, `password`,
    `PHPSESSID`, `Authorization`) rather than a container's (`jar`, `0`): a list under it
    holds its values, so even a field-name word in it is a value (`{"sid": ["password",
    "x"]}`)."""
    return _credential_header_name(key) or key.strip().lower() in _FIELD_LABELS


def _dropped_leaf_secrets(item: Any, *, whole: bool, metadata: bool = True) -> list[str]:
    """Every credential a dropped item may carry, read from each scalar leaf it holds.

    Dicts, lists and tuples are walked (iteratively, so a deep value cannot exhaust the
    stack); a dict's keys are names, never leaves, and its values under a HAR metadata key
    are skipped (`_member_frames`) unless the item holds no field metadata (`metadata` false:
    a body's extra members, `_members_field`). A string leaf is read by `_text_leaf_secrets`,
    under the key it sits under (a mapping member's key, a field object's name, a pair's
    name), and one serializing a JSON object or array is walked as well (at most
    _MAX_EMBEDDED_JSON_DECODES nested decodes); a number (never a boolean) is read as its
    text. The `name` member of a dict inside the item is a field label; in a field that is a
    mapping instead of a list (`whole`), `name` is a cookie or header named "name", its value
    a value (Astra Iter5 R2 #1). A value under a benign header name (`{"Host": ...}`,
    `_BENIGN_HEADERS`) yields only the query values of a URL, never the target's host. The
    top-level item stands where a name may ("item"): a bare "Authorization" is not
    harvested, a value under a key always."""
    found: list[str] = []
    # The role is "value", "item", "label" (under a field object's name) or "benign" (under a
    # benign header name).
    stack: list[_LeafFrame] = [(item, 0, "item", whole, None)]
    while stack:
        value, decodes, role, mapping, key = stack.pop()
        if role == "benign":
            if isinstance(value, str) and _ABSOLUTE_URL.match(value.strip()):
                found.extend(_url_secrets(value.strip()))
            elif isinstance(value, (list, tuple)):
                stack.extend((member, decodes, role, False, key) for member in reversed(value))
            continue
        if isinstance(value, str):
            found.extend(_text_leaf_secrets(value, role=role, key=key))
            if decodes < _MAX_EMBEDDED_JSON_DECODES:
                parsed = _embedded_json(value)
                if parsed is not None:
                    stack.append((parsed, decodes + 1, "item", False, None))
        elif isinstance(value, bool) or value is None:
            continue  # a flag or null is not a credential (Mythos 5.2 F3)
        elif isinstance(value, (int, float)):
            text = _number_text(value)
            if len(text) >= (_MIN_LABEL_SECRET if role == "label" else _MIN_AUTH_CREDENTIAL):
                found.append(text)
        elif isinstance(value, dict):
            stack.extend(reversed(_member_frames(value, decodes, mapping, metadata=metadata)))
        elif isinstance(value, (list, tuple)):
            stack.extend(reversed(_list_frames(value, decodes, role, key)))
    return found


# ---------------------------------------------------------------------------------------------
# Artifact secret harvest
#
# `_artifact_secrets` is the one entry point: every credential a raw HAR and the raw traffic
# text carry in a place this module can name (credential headers, Set-Cookie and cookie values
# of well-formed sections, the leaves of what a section drops, the text of a malformed section,
# entry or container). The caller adds what only it can read: the scan's own arguments, form
# parameters and the record import (`sqlmap._masking_secrets`). Read before `_sanitize_har`,
# which drops what these read.
# ---------------------------------------------------------------------------------------------


def _section_text(section: Any) -> tuple[list[str], list[str]]:
    """The text lines a malformed HAR section holds, in order, and the values under its
    sensitive JSON keys. Each string leaf is split into lines, each {"name", "value"} item is
    read as the header line "name: value", and a string leaf serializing a JSON object or
    array is walked the same way (Astra Iter4 R3 #1)."""
    lines: list[str] = []
    keyed: list[str] = []
    stack: list[tuple[Any, int]] = [(section, 0)]
    while stack:
        value, decodes = stack.pop()
        if isinstance(value, str):
            lines.extend(value.splitlines())
            if decodes < _MAX_EMBEDDED_JSON_DECODES:
                parsed = _embedded_json(value)
                if parsed is not None:
                    stack.append((parsed, decodes + 1))
        elif isinstance(value, dict):
            name = value.get("name")
            if isinstance(name, str) and "value" in value:
                # One header line per string or number the value holds, never the value's
                # Python repr (`Cookie: ['sid=...']` masked "['sid=...']", Mythos 5.2 R3-3). A
                # non-string name is no header name: its leaves are read as text below.
                lines.extend(f"{name}: {leaf}" for leaf in _scalar_leaves(value["value"]))
            for name, item in value.items():
                # `True` is an int too: a flag is not a credential (Mythos 5.2 F3).
                if isinstance(item, bool):
                    continue
                if _SENSITIVE_NAME.search(str(name)) and isinstance(item, (str, int, float)):
                    keyed.append(str(item))
            stack.extend((item, decodes) for item in reversed(list(value.values())))
        elif isinstance(value, list):
            stack.extend((item, decodes) for item in reversed(value))
    return lines, keyed


def _malformed_section_secrets(section: Any) -> list[str]:
    """Credentials recognizable in a malformed HAR section. Its fields cannot be read as a
    request or response, so its text is read as header lines (any credential header name,
    as `_credential_header_name`), bearer tokens and sensitive JSON keys, including JSON
    serialized into a string; the section itself is replaced (`_sanitize_har`), but a copy
    echoed in another entry or field is masked with these."""
    lines, keyed = _section_text(section)
    text = "\n".join(lines)
    found = _header_text_secrets(text)
    for match in _HEADER_LINE.finditer(text):
        name, value = match.group(1), _header_line_value(match)
        # The fixed secret headers and Set-Cookie are split into parts above.
        if name.lower() in _SECRET_HEADERS or name.lower() == "set-cookie":
            continue
        if _credential_header_name(name) and len(value) >= _MIN_AUTH_CREDENTIAL:
            found.append(value)
    found.extend(
        token for token in _BEARER_TEXT.findall(text) if len(token) >= _MIN_AUTH_CREDENTIAL
    )
    # As the header-line and bearer values: a short keyed value (`5`, `"a"`) would corrupt
    # unrelated artifact text (Mythos 5.2 F3).
    found.extend(value for value in keyed if len(value) >= _MIN_AUTH_CREDENTIAL)
    return found


def _dropped_field_secrets(dropped: _DroppedField) -> list[str]:
    """Credentials recognizable in the items a well-formed section's field drops (Mythos 5.2
    F2, R3-2): every leaf of every item (`_dropped_leaf_secrets`), whatever the field. Values
    shorter than _MIN_AUTH_CREDENTIAL are left out: the item itself is dropped from the
    artifact and its response withheld (`_sanitize_har`), so only an echo elsewhere is masked
    with these."""
    found: list[str] = []
    for item in dropped.items:
        found.extend(_dropped_leaf_secrets(item, whole=dropped.whole, metadata=dropped.metadata))
    return [value for value in found if len(value) >= _MIN_AUTH_CREDENTIAL]


def _scalar_leaves(value: Any) -> list[str]:
    """The strings and numbers (as text) a JSON value holds, in order; booleans and null are
    not credentials (Mythos 5.2 F3). Object keys are not leaves. Iterative, so a deeply nested
    value cannot exhaust the stack."""
    leaves: list[str] = []
    stack: list[Any] = [value]
    while stack:
        item = stack.pop()
        if isinstance(item, str):
            leaves.append(item)
        elif isinstance(item, (int, float)) and not isinstance(item, bool):
            leaves.append(_number_text(item))
        elif isinstance(item, dict):
            stack.extend(reversed(list(item.values())))
        elif isinstance(item, list):
            stack.extend(reversed(item))
    return leaves


def _artifact_secrets(har: dict[str, Any] | None, traffic: str) -> list[str]:
    found = _malformed_container_secrets(har)
    for entry in _har_entry_list(har):
        if not isinstance(entry, dict):
            # Dropped from the artifact (`_sanitize_har`); what it quotes may be echoed in
            # another entry (Astra Iter5 R1 #2).
            found.extend(_malformed_section_secrets(entry))
            continue
        for section in (entry.get("request"), entry.get("response")):
            # A HAR entry may hold a null or malformed request or response (no answer read).
            # A malformed one is read as text (Astra Iter4 R2 #1): its fields are unreadable,
            # but a credential it quotes may be echoed elsewhere in the HAR.
            if _malformed_section(section):
                found.extend(_malformed_section_secrets(section))
            if not isinstance(section, dict):
                continue
            # A non-dict header or cookie is not read as a field: `_attestable_entry` leaves
            # such a HAR unattested, and `_sanitize_har` drops the item and withholds the
            # response. What it carries is harvested as text below, for an echo elsewhere.
            for header in _field_items(section.get("headers", []), "headers"):
                name = str(header.get("name", "")).lower()
                value = str(header.get("value", ""))
                if name in _SECRET_HEADERS and value:
                    found.extend(_credential_parts(name, value))
                elif name == "set-cookie" and value:
                    cookie = value.split(";", 1)[0].partition("=")[2]
                    if cookie:
                        found.append(cookie)
            found.extend(
                str(cookie.get("value"))
                for cookie in _field_items(section.get("cookies", []), "cookies")
                if cookie.get("value")
            )
            dropped = _section_dropped_items(section, request=section is entry.get("request"))
            for field in dropped.values():
                found.extend(_dropped_field_secrets(field))
    found.extend(_header_text_secrets(traffic))
    return list(dict.fromkeys(value for value in found if value))


def _malformed_container_secrets(har: Any) -> list[str]:
    """Credentials recognizable in a `log` that is not an object or `entries` that is not a
    list (`{"log": [{"Authorization": "Bearer ..."}]}`). No entry is read from either, and
    `_sanitize_har` replaces it by an empty one, so these mask an echo elsewhere in the scan's
    artifacts (Astra Iter5 R1 #2)."""
    log = har.get("log") if isinstance(har, dict) else None
    if _malformed_section(log):
        return _malformed_section_secrets(log)
    entries = log.get("entries") if isinstance(log, dict) else None
    if entries is not None and not isinstance(entries, list):
        return _malformed_section_secrets(entries)
    return []


def _dict_items(value: Any) -> list[dict[str, Any]]:
    """The dict items of a HAR list field; nothing when the field is not a list."""
    return [item for item in value if isinstance(item, dict)] if isinstance(value, list) else []


def _keep_field_items(section: dict[str, Any], key: str) -> list[dict[str, Any]]:
    """Drop the items of a HAR list field (`key` "headers", "cookies" or "params") that are
    not valid HAR 1.2 fields (`_is_valid_har_field`), and a field that is not a list, in place.

    Such an item is never read as a field, only leaf by leaf (`_dropped_field_secrets`), so the
    artifact cannot keep it: a header written as the string "Authorization: ..." or with the
    value ["sid=..."], or a cookie carrying a sibling member `"sid": ...` beside its name and
    value, would otherwise survive unmasked, and its entry's response is withheld
    (`_sanitize_har`)."""
    if key not in section:
        return []
    kept = section[key] = _field_items(section[key], key)
    return kept


def _drop_unrepresentable_int(section: dict[str, Any], key: str) -> None:
    """Remove a numeric HAR field `int()` cannot read (`1e400` loads as inf, NaN, text), so
    the artifact keeps no value the record import (`_har_int`) would read as 0 anyway."""
    if key not in section:
        return
    try:
        int(section[key])
    except (TypeError, ValueError, OverflowError):
        del section[key]


def _sanitize_har(har: dict[str, Any], secrets: list[str]) -> dict[str, Any]:
    """Mask the credential fields of a canonical HAR in place.

    A malformed raw HAR never makes this raise: a `log` that is not an object or `entries`
    that is not a list is replaced by an empty one, non-dict entries are dropped (also by
    `_canonicalize_har`), a non-dict request or response is replaced by {}, every non-finite
    number becomes null (`_drop_non_finite`), headers, cookies and form parameters that are
    not valid HAR 1.2 fields (`_is_valid_har_field`) are dropped, and a body text that is neither a
    string nor null becomes "". The raw HAR stays unattested (`_attestable_entry`); only the
    artifact is made safe to write and import."""
    # A `log` that is not an object or `entries` that is not a list holds no entry the
    # sanitizer can read: it is replaced by an empty one, never written as it is (Astra Iter5
    # R1 #2; its credentials are harvested by `_malformed_container_secrets`).
    if "log" in har and not isinstance(har["log"], dict):
        har["log"] = {"entries": []}
    log = har.get("log")
    if isinstance(log, dict) and "entries" in log:
        # A non-dict entry is dropped (harvested by `_artifact_secrets`).
        entries = log["entries"]
        log["entries"] = _dict_items(entries) if isinstance(entries, list) else []
    for entry in _har_entry_list(har):
        _drop_unrepresentable_int(entry, "time")
        # A malformed request cannot tell which credentials it carried: only what
        # `_malformed_section_secrets` recognizes is masked, so an echo of anything else in
        # the response is withheld (as for an unreadable base64 request body).
        unreadable_request = _malformed_section(entry.get("request"))
        # A malformed section is never harvested, so it is replaced on the entry itself: a
        # request list or a response string holding "Authorization: ..." would otherwise be
        # written verbatim. An empty response keeps the exchange incomplete (`_har_records`).
        for key in ("request", "response"):
            if key in entry and not isinstance(entry[key], dict):
                entry[key] = {}
        request, response = _dict_section(entry, "request"), _dict_section(entry, "response")
        # A header, cookie or form parameter list holding what cannot be read as a field (a
        # string, an object instead of a list, Mythos 5.2 F2; a field whose name or value is
        # not a string, or a body text that is neither a string nor null, Astra Iter5 R1 #1) is
        # unreadable as well: its credentials are only what `_dropped_field_secrets`
        # recognizes. Read before `_keep_field_items` drops them; the response side too, as
        # its Set-Cookie may be echoed.
        unreadable_request = unreadable_request or any(
            _section_dropped_items(section, request=section is request)
            for section in (request, response)
        )
        _drop_unrepresentable_int(response, "status")
        for section in (request, response):
            for header in _keep_field_items(section, "headers"):
                name = str(header.get("name", "")).lower()
                if name in _SECRET_HEADERS:
                    header["value"] = _MASK
                elif name == "set-cookie":
                    value = str(header.get("value", ""))
                    cookie, separator, rest = value.partition(";")
                    key, equals, _ = cookie.partition("=")
                    header["value"] = f"{key}{equals}{_MASK}{separator}{rest}"
            for cookie in _keep_field_items(section, "cookies"):
                cookie["value"] = _MASK
        if _malformed_section(request.get("postData")):
            # Never read as a body (`_request_body_text`), so never masked: replaced, as a
            # malformed section is (its credentials harvested by `_dropped_field_secrets`).
            request["postData"] = {}
        post = request.get("postData")
        # Members outside the HAR 1.2 `postData` and `content` schema are dropped (Mythos 5.2
        # R5): read above as dropped items, so harvested (`_dropped_field_secrets`) and the
        # response withheld; a member beside the body would otherwise be written as it is.
        for key in _extra_body_members(post, "postData"):
            del post[key]
        for key in _extra_body_members(response.get("content"), "content"):
            del response["content"][key]
        if _malformed_post_text(post):
            # A body that is a list or an object is never read as one: replaced, as a
            # malformed `postData` is (its credentials harvested by `_dropped_field_secrets`).
            post["text"] = ""
        if isinstance(post, dict):
            for param in _keep_field_items(post, "params"):
                if _sensitive_form_param(param):
                    param["value"] = _MASK
        content = response.get("content")
        # A request body the masking decoder cannot read as UTF-8 text gave the masking list
        # nothing (or only what a lossy decode kept): an echo of it in the response could not
        # be redacted, so the response body is withheld too.
        opaque = (
            isinstance(post, dict)
            and post.get("encoding") == "base64"
            and _lenient_utf8_base64(post.get("text", "")) is None
        )
        for body in (post, content):
            if isinstance(body, dict) and body.get("encoding") == "base64":
                _unwrap_base64_body(body)
        if opaque or unreadable_request:
            if "content" in response and not isinstance(content, dict):
                content = response["content"] = {}
            if isinstance(content, dict):
                _withhold_body(content)
    _drop_non_finite(har)
    return har


def _drop_non_finite(value: Any) -> Any:
    """Replace every non-finite float (inf, -inf, NaN) of a JSON value by None, in place.

    A JSON number past the float range (`1e400`) loads as inf anywhere in the raw HAR
    (`timings.wait`, a custom field), and `json.dumps` would write the bare literal
    `Infinity`, which strict JSON readers reject."""
    if isinstance(value, dict):
        items = list(value.items())
    elif isinstance(value, list):
        items = list(enumerate(value))
    else:
        return value
    for key, item in items:
        if isinstance(item, float) and not math.isfinite(item):
            value[key] = None
        else:
            _drop_non_finite(item)
    return value


def _unwrap_base64_body(body: dict[str, Any]) -> None:
    """Leave no credential recoverable from a base64 HAR body (request or response).

    A UTF-8 body is stored as its text, so the artifact redaction that follows reaches the
    credentials inside it. Any other body is withheld and marked truncated: bytes that are
    not UTF-8 may carry a credential in another encoding (UTF-16, latin-1, compressed) that
    masking its UTF-8 bytes would miss, and a body that is not valid base64 could still be
    read by a lenient decoder."""
    decoded = _utf8_base64(body.get("text", ""))
    if decoded is None:
        _withhold_body(body)
        return
    body["text"] = decoded
    body.pop("encoding")


def _withhold_body(body: dict[str, Any]) -> None:
    """Replace a HAR body's text by the mask and mark it truncated (incomplete, not empty)."""
    body["text"] = _MASK
    body.pop("encoding", None)
    body["truncated"] = True


def _dict_section(section: dict[str, Any], key: str) -> dict[str, Any]:
    value = section.get(key)
    return value if isinstance(value, dict) else {}


# ---------------------------------------------------------------------------------------------
# Artifact redaction
#
# Plain substring replacement of the harvested secrets by `_MASK`, over text, a JSON value's
# string leaves (never its keys) and raw traffic (whose credential header lines are masked
# whole as well, whatever was harvested).
# ---------------------------------------------------------------------------------------------


def _redact_text(text: str, secrets: list[str]) -> str:
    # Longest first: a token that is also part of its own "Bearer <token>" header value must
    # not be masked first, which would leave the longer value unmatched around the mask.
    for secret in sorted(dict.fromkeys(s for s in secrets if s), key=len, reverse=True):
        text = text.replace(secret, _MASK)
    return text


def _redact_json(value: Any, secrets: list[str]) -> Any:
    if isinstance(value, dict):
        return {key: _redact_json(item, secrets) for key, item in value.items()}
    if isinstance(value, list):
        return [_redact_json(item, secrets) for item in value]
    if isinstance(value, str):
        return _redact_text(value, secrets)
    return value


def _redact_traffic(text: str, secrets: list[str]) -> str:
    text = _redact_text(text, secrets)
    for name in _SECRET_HEADERS:
        text = re.sub(rf"(?im)^({re.escape(name)}\s*:\s*).*$", rf"\1{_MASK}", text)
    text = re.sub(r"(?im)^(set-cookie\s*:\s*[^=;\r\n]+)=([^;\r\n]*)(.*)$", rf"\1={_MASK}\3", text)
    return text
