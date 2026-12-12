"""The recorded request a machine oracle call is rebuilt from."""

from __future__ import annotations

import json
from collections.abc import Mapping, Sequence
from dataclasses import dataclass, field
from typing import Any
from urllib.parse import parse_qsl, quote, unquote, urlencode, urlsplit

from base_harness.redaction import MASK, is_sensitive_name, mask_known_secrets, mask_text
from base_harness.tools.transactions import REFERENCE_KEY, TransactionStore
from base_harness.types import ToolContext

from ..common.multipart_form import (
    MULTIPART_MEDIA_TYPE,
    multipart_boundary,
    parse_multipart,
    replace_text_field,
    text_fields_only,
)
from .catalog import BODY_MEDIA_TYPES, LOCATION_METHODS

# A multipart form body is read here for the stored XSS flow only. It is deliberately not in
# the oracle catalog: no oracle kind or its schema lists it, so no oracle replays one.
MULTIPART_LOCATION = "multipart_body"
_LOCATION_METHODS: Mapping[str, str] = {**LOCATION_METHODS, MULTIPART_LOCATION: "POST"}

# The only request headers copied from a record. Credentials never are: authentication
# enters through an auth context.
REPLAY_HEADERS: tuple[str, ...] = ("Accept", "Accept-Language", "X-Requested-With")

BASELINE_NOT_FOUND = "BASELINE_NOT_FOUND"
BASELINE_AMBIGUOUS = "BASELINE_AMBIGUOUS"
BASELINE_NOT_A_REAL_EXCHANGE = "BASELINE_NOT_A_REAL_EXCHANGE"
BASELINE_METHOD_UNSUPPORTED = "BASELINE_METHOD_UNSUPPORTED"
BASELINE_OUT_OF_SCOPE = "BASELINE_OUT_OF_SCOPE"
TARGET_PARAM_NOT_FOUND = "TARGET_PARAM_NOT_FOUND"
TARGET_PARAM_REPEATED = "TARGET_PARAM_REPEATED"
BASELINE_LOCATION_MISMATCH = "BASELINE_LOCATION_MISMATCH"
BASELINE_BODY_UNSUPPORTED = "BASELINE_BODY_UNSUPPORTED"


@dataclass(frozen=True, slots=True)
class BaselineRequest:
    """One recorded normal request, reduced to what the host may replay.

    It holds no credential: `headers` is the fixed allowlist of non-secret request headers,
    and authentication enters only through an auth context the gateway injects in process."""

    call_id: str
    owned: bool  # False: a read-only reference copy of another worker's record
    method: str
    scheme: str
    host: str
    port: int
    path: str  # as it appears in the recorded URL (still percent-encoded)
    query: tuple[tuple[str, str], ...]  # decoded name/value pairs, in recorded order
    headers: tuple[tuple[str, str], ...]  # allowlisted names only
    status: int  # the recorded response status
    content_type: str
    location: str = "query"  # where the target parameter lies (catalog.LOCATION_METHODS)
    # The fields of a recorded POST body, in recorded order; empty for "query". A form field
    # holds its decoded value, a JSON member its literal as it is written back (`"text"`,
    # `5`, `true`, `null`): the object is flat, so every member is a scalar.
    body: tuple[tuple[str, str], ...] = ()
    body_content_type: str = ""  # the recorded request Content-Type, sent again unchanged
    # The recorded body text of a multipart form, replayed character for character apart from
    # the target value (file parts, part headers and the boundary framing included). The
    # fields in `body` are then its parts, each with its value as it appears in the body.
    body_raw: str = field(default="", repr=False)
    # The auth context the baseline was sent with, as recorded: the raw id in an own record,
    # the mask in a reference copy (then `context_ref` names it under `context_scope`, the
    # capturing worker run). Never replayed or shown; the adapter binds the caller's id to it.
    auth_context_id: str = field(default="", repr=False)
    context_ref: str = field(default="", repr=False)
    context_scope: str = field(default="", repr=False)

    @property
    def origin(self) -> str:
        """Scheme and authority of the real target, with the port only when it is not default."""
        default = {"http": 80, "https": 443}.get(self.scheme)
        host = f"[{self.host}]" if ":" in self.host else self.host
        return f"{self.scheme}://{host}" + ("" if self.port == default else f":{self.port}")

    @property
    def url_without_query(self) -> str:
        return f"{self.origin}{self.path or '/'}"

    @property
    def fields(self) -> tuple[tuple[str, str], ...]:
        """The name/value pairs of the location the target parameter lies in."""
        return self.query if self.location == "query" else self.body

    def value_of(self, name: str) -> str | None:
        """The recorded string value of a parameter that occurs exactly once at this
        baseline's location, else None."""
        values = [value for key, value in self.fields if key == name]
        if len(values) != 1:
            return None
        return _json_string(values[0]) if self.location == "json_body" else values[0]

    @property
    def replay_headers(self) -> tuple[tuple[str, str], ...]:
        """The allowlisted headers, and the recorded Content-Type of a request with a body."""
        if self.location == "query":
            return self.headers
        return (*self.headers, ("Content-Type", self.body_content_type))

    def rebuilt(self, target_param: str | None = None, value: str = "") -> tuple[str, str | None]:
        """URL and body of the request the host sends: the recorded request with only the
        value of `target_param` replaced (None: exactly as recorded). The body is None for a
        request without one. Every other field keeps its recorded name, value and order."""
        def swapped(pairs: tuple[tuple[str, str], ...], new: str) -> list[tuple[str, str]]:
            return [(name, new if name == target_param else old) for name, old in pairs]

        if self.location == MULTIPART_LOCATION:
            if target_param is None:
                return self.url_without_query, self.body_raw
            recorded = self.value_of(target_param)
            body = (
                replace_text_field(
                    self.body_raw, self.body_content_type, target_param, recorded, value
                )
                if recorded is not None else None
            )
            if body is None:
                raise ValueError("the multipart field cannot be replaced without changing framing")
            return self.url_without_query, body
        in_query = self.location == "query"
        query = urlencode(
            swapped(self.query, value) if in_query else list(self.query),
            quote_via=quote, safe="",
        )
        url = self.url_without_query + (f"?{query}" if self.query else "")
        if in_query:
            return url, None
        if self.location == "json_body":
            members = swapped(self.body, json.dumps(value))
            return url, "{" + ",".join(
                f"{json.dumps(name)}:{literal}" for name, literal in members
            ) + "}"
        return url, urlencode(swapped(self.body, value), quote_via=quote, safe="")


@dataclass(frozen=True, slots=True)
class BaselineError:
    """Why no baseline was resolved. A tool error the model may correct; nothing was sent."""

    code: str
    detail: str


def _json_string(literal: str) -> str | None:
    """The text of a JSON string literal; None for a number, true, false or null."""
    if not literal.startswith('"'):
        return None
    try:
        decoded = json.loads(literal)
    except ValueError:
        return None
    return decoded if isinstance(decoded, str) else None


_HEX = frozenset("0123456789abcdefABCDEF")


def _stray_percent(text: str) -> bool:
    """True when a % is not followed by two hex digits."""
    return any(
        ch == "%" and not (len(text) > i + 2 and text[i + 1] in _HEX and text[i + 2] in _HEX)
        for i, ch in enumerate(text)
    )


class _Object(list):  # type: ignore[type-arg]
    """The members of one JSON object, in order and with repeated names kept."""


class _Number(str):
    """A JSON number as it was written, so it is sent again digit for digit."""


def _no_constant(name: str) -> Any:
    raise ValueError(f"{name} is not JSON")


def _body_fields(
    request: Mapping[str, Any], location: str
) -> tuple[str, tuple[tuple[str, str], ...]] | BaselineError:
    """Content-Type and fields of a recorded POST body the host can write back unchanged."""
    def refuse(detail: str) -> BaselineError:
        return BaselineError(BASELINE_BODY_UNSUPPORTED, detail)

    raw = request.get("body")
    text = raw.get("text") if isinstance(raw, Mapping) else None
    if (
        not isinstance(raw, Mapping)
        or raw.get("state") != "captured"
        or raw.get("truncated") is not False
        or raw.get("text_lossy")
        or not isinstance(text, str)
    ):
        return refuse("the baseline request body was not recorded completely")
    if _header_count(request.get("headers"), "Content-Type") > 1:
        # Competing lines have no single reading: a server may use either one.
        return refuse("the baseline request records more than one Content-Type header")
    content_type = _header(request.get("headers"), "Content-Type")
    if _joined_field_value(content_type):
        # A recorder that joined repeated lines (as httpx items() did before the capture
        # kept every line) leaves one value with no single reading either.
        return refuse(
            "the baseline request Content-Type joins more than one value with a comma"
        )
    if location == MULTIPART_LOCATION:
        boundary = multipart_boundary(content_type)
        if boundary is None:
            return refuse(
                f"location {location} needs a recorded {MULTIPART_MEDIA_TYPE} request body "
                "with exactly one valid boundary"
            )
        parts = parse_multipart(text, boundary)
        if parts is None:
            return refuse(
                "the baseline multipart body is not a complete, strictly framed form"
            )
        if not text_fields_only(parts):
            return refuse(
                "the baseline multipart body has a file or binary part, which is never resent"
            )
        return content_type, tuple((part.name, part.value(text)) for part in parts)
    # A media type has no quote, so the first ";" ends it; the rest is read quote-aware.
    media, separator, rest = content_type.partition(";")
    expected = BODY_MEDIA_TYPES[location]
    if media.strip().lower() != expected or "\r" in content_type or "\n" in content_type:
        return refuse(f"location {location} needs a recorded {expected} request body")
    parameters = _media_type_parameters(separator + rest)
    if parameters is None:
        return refuse("the baseline request Content-Type has a malformed parameter")
    for name, value in parameters:
        if name.lower() == "charset" and value.lower() not in {"utf-8", "utf8"}:
            return refuse("the baseline request body is not UTF-8")
    if location == "form_body":
        if _stray_percent(text):
            # Kept literally by parse_qsl but written back as %25: a sibling would change.
            return refuse("the baseline request body is not a well-formed form")
        try:
            pairs = parse_qsl(text, keep_blank_values=True, strict_parsing=True, errors="strict")
        except ValueError:
            return refuse("the baseline request body is not a well-formed form")
        return content_type, tuple(pairs)
    try:
        document = json.loads(
            text, object_pairs_hook=_Object, parse_float=_Number, parse_int=_Number,
            parse_constant=_no_constant,
        )
    except (ValueError, RecursionError):
        return refuse("the baseline request body is not well-formed JSON")
    if not isinstance(document, _Object):
        return refuse("the baseline request body is not a JSON object")
    names = [name for name, _ in document]
    if len(set(names)) != len(names):
        return refuse("the baseline JSON object repeats a member name")
    members: list[tuple[str, str]] = []
    for name, value in document:
        if isinstance(value, list):  # an array or a nested object
            return refuse("the baseline JSON object is not flat (a member is an object or array)")
        members.append((name, str(value) if isinstance(value, _Number) else json.dumps(value)))
    return content_type, tuple(members)


def _glob(pattern: str, value: str) -> bool:
    """Whole-string match where `*` stands for any run of characters."""
    head, *rest = pattern.split("*")
    if not rest:
        return pattern == value
    if not value.startswith(head):
        return False
    position = len(head)
    for part in rest[:-1]:
        found = value.find(part, position)
        if found < 0:
            return False
        position = found + len(part)
    tail = rest[-1]
    return len(value) - position >= len(tail) and value.endswith(tail)


def _port(parts: Any) -> int | None:
    try:
        return parts.port or {"http": 80, "https": 443}.get(parts.scheme.lower())
    except ValueError:
        return None


def in_approved_scope(approval_url: str, url: str) -> bool:
    """Same scheme, host and port as the approval URL, and a path its pattern covers."""
    approved, actual = urlsplit(approval_url), urlsplit(url)
    return (
        approved.scheme.lower() in {"http", "https"}
        and approved.scheme.lower() == actual.scheme.lower()
        and bool(approved.hostname)
        and (approved.hostname or "").lower() == (actual.hostname or "").lower()
        and _port(approved) is not None
        and _port(approved) == _port(actual)
        and _glob(approved.path or "/", actual.path or "/")
    )


def _header_count(headers: Any, name: str) -> int:
    """How many recorded header lines carry `name`, whatever their values."""
    if not isinstance(headers, Sequence) or isinstance(headers, str):
        return 0
    return sum(
        1 for item in headers
        if isinstance(item, Mapping) and str(item.get("name", "")).lower() == name.lower()
    )


def _joined_field_value(value: str) -> bool:
    """True when a comma stands outside a quoted-string, or a quoted-string is left open.

    A single media type (RFC 9110 8.3.1) has a comma only inside a quoted parameter value;
    several header lines combined into one field value (RFC 9110 5.3) are comma-separated.
    """
    quoted = escaped = False
    for ch in value:
        if escaped:
            escaped = False
        elif quoted and ch == "\\":
            escaped = True
        elif ch == '"':
            quoted = not quoted
        elif ch == "," and not quoted:
            return True
    return quoted


# RFC 9110 5.6.2 tchar.
_TCHARS = frozenset(
    "!#$%&'*+.^_`|~0123456789ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz-"
)


def _is_qdtext(ch: str) -> bool:
    """RFC 9110 5.6.4 qdtext, obs-text included: HTAB, SP, ! and %x23-5B, %x5D-7E, %x80-FF."""
    return (
        ch in "\t !" or "\x23" <= ch <= "\x5b" or "\x5d" <= ch <= "\x7e"
        or "\x80" <= ch <= "\xff"
    )


def _is_quotable(ch: str) -> bool:
    """The character after a backslash in a quoted-pair: HTAB, SP, VCHAR, obs-text."""
    return ch in "\t " or "\x21" <= ch <= "\x7e" or "\x80" <= ch <= "\xff"


def _token_end(text: str, start: int) -> int:
    end = start
    while end < len(text) and text[end] in _TCHARS:
        end += 1
    return end


def _quoted_string_end(text: str, start: int) -> int | None:
    """The index after the quoted-string that opens at `start`, else None (none opens there,
    or it is left open or holds a character a quoted-string cannot)."""
    if start >= len(text) or text[start] != '"':
        return None
    position = start + 1
    while position < len(text):
        ch = text[position]
        if ch == '"':
            return position + 1
        if ch == "\\":
            if position + 1 < len(text) and _is_quotable(text[position + 1]):
                position += 2
                continue
            return None
        if not _is_qdtext(ch):
            return None
        position += 1
    return None


def _unquoted(inner: str) -> str:
    """The text of a quoted-string's inside with each quoted-pair replaced by its character."""
    out: list[str] = []
    position = 0
    while position < len(inner):
        if inner[position] == "\\" and position + 1 < len(inner):
            out.append(inner[position + 1])
            position += 2
        else:
            out.append(inner[position])
            position += 1
    return "".join(out)


def _blank_end(text: str, start: int) -> int:
    while start < len(text) and text[start] in " \t":
        start += 1
    return start


def _media_type_parameters(text: str) -> list[tuple[str, str]] | None:
    """The (name, unquoted value) parameters after a media type; None when one is malformed.

    RFC 9110 8.3.1: each parameter is a token, "=" and a token or a whole quoted-string,
    so a ";" or "," inside quotes is part of a value, never a delimiter. A quote inside a
    token, text after a closing quote, an open quoted-string or a name with no value reads
    as None: where a value ends has no single reading there, so a charset could hide.
    Plain Python, not `re`: this module's import allowlist (tests/test_oracle_catalog.py).
    """
    parameters: list[tuple[str, str]] = []
    position = 0
    while position < len(text):
        # Each step reads [ \t]* ";" [ \t]* (name "=" value)? [ \t]*.
        position = _blank_end(text, position)
        if position >= len(text) or text[position] != ";":
            return None
        position = _blank_end(text, position + 1)
        name_end = _token_end(text, position)
        if name_end > position and name_end < len(text) and text[name_end] == "=":
            value_start = name_end + 1
            value_end: int | None = _token_end(text, value_start)
            if value_end == value_start:
                value_end = _quoted_string_end(text, value_start)
            if value_end is not None:
                value = text[value_start:value_end]
                if value.startswith('"'):
                    value = _unquoted(value[1:-1])
                parameters.append((text[position:name_end], value))
                position = value_end
        position = _blank_end(text, position)
    return parameters


def _header(headers: Any, name: str) -> str:
    if not isinstance(headers, Sequence) or isinstance(headers, str):
        return ""
    for item in headers:
        if (
            isinstance(item, Mapping)
            and str(item.get("name", "")).lower() == name.lower()
            and isinstance(item.get("value"), str)
        ):
            return item["value"]
    return ""


_OUTSIDE_SCOPE = "outside this run's objective scope"
# Appended to every BASELINE_NOT_FOUND (BUG-21): a model told only "unknown transaction_id"
# went on to try other transaction IDs, when the argument it had wrong was the selector.
_BASELINE_ID_HINT = (
    "baseline_call_id is the transaction_id a recording tool printed (http_request, "
    "verifier_baseline), never a worker run ID; source_worker_run_id is optional, needed only "
    "for another worker's recording, and names that worker run or the intent label it ran as"
)


def _reference(
    store: TransactionStore, context: ToolContext, call_id: str, source: Any,
) -> tuple[Mapping[str, Any] | None, str]:
    """Another worker's record of this run, read through the store, or why there is none.

    The store selects by the capturing worker run. A planner hands a worker the capturing
    *intent* (`prior_intent_refs`: "sqli_terms_r11"), and a model puts that label in
    `source_worker_run_id` (BUG-21, run 27b5430f: 20 of 26 errors). So when the selector
    finds nothing, the unselected lookup runs, and its one record is taken only when the
    selector is exactly the intent that record was captured under. Same run, objective scope
    and masking are the store's in both lookups; a transaction several workers captured stays
    ambiguous, and one captured under another intent is refused with the selector to use."""
    record, reason = store.resolve_reference(context.run_id, call_id, source)
    if (
        record is not None or not isinstance(source, str) or not source
        or reason.startswith("ambiguous") or _OUTSIDE_SCOPE in reason
    ):
        return record, reason
    found, found_reason = store.resolve_reference(context.run_id, call_id, None)
    if found is None:
        named = found_reason.startswith("ambiguous") or _OUTSIDE_SCOPE in found_reason
        return None, found_reason if named else reason
    provenance = found.get(REFERENCE_KEY)
    provenance = provenance if isinstance(provenance, Mapping) else {}
    worker = _text(provenance.get("source_worker_run_id"))
    intent = _text(provenance.get("source_intent_id"))
    if intent and source == intent:
        return found, ""
    return None, (
        f"transaction_id {call_id!r} was recorded by worker run {mask_text(worker)!r} "
        f"(intent {mask_text(intent)!r}), not by {mask_text(source)[:64]!r}; pass "
        f"source_worker_run_id {mask_text(worker)!r} or leave it out"
    )


@dataclass(frozen=True, slots=True)
class _Exchange:
    """A recorded real exchange: what every replay of a record starts from."""

    call_id: str
    owned: bool
    record: Mapping[str, Any]
    request: Mapping[str, Any]
    response: Mapping[str, Any]
    status: int
    url: str
    parts: Any
    method: str


def _recorded_exchange(
    store: TransactionStore,
    context: ToolContext,
    call_id: str,
    source_worker_run_id: Any,
) -> _Exchange | BaselineError:
    """This worker's own record, else a read-only reference to another worker's record of the
    same run (masked, scope-checked by the store), if it is a real exchange with a plain
    HTTP(S) URL. Reads only."""
    record: Mapping[str, Any] | None = store.get(context.run_id, call_id)
    owned = record is not None
    if record is None:
        record, reason = _reference(store, context, call_id, source_worker_run_id)
        if record is None:
            if reason.startswith("ambiguous"):
                return BaselineError(BASELINE_AMBIGUOUS, reason)
            if _OUTSIDE_SCOPE in reason:
                return BaselineError(BASELINE_OUT_OF_SCOPE, reason)
            return BaselineError(BASELINE_NOT_FOUND, f"{reason}; {_BASELINE_ID_HINT}")
    owned = owned and REFERENCE_KEY not in record

    request, response = record.get("request"), record.get("response")
    execution = record.get("execution")
    status = response.get("status") if isinstance(response, Mapping) else None
    if (
        record.get("synthetic")
        or not isinstance(request, Mapping)
        or type(status) is not int
        or not 200 <= status <= 599
        or not isinstance(execution, Mapping)
        or execution.get("error") is not None
        or execution.get("timeout")
    ):
        return BaselineError(
            BASELINE_NOT_A_REAL_EXCHANGE,
            "the baseline must be a recorded request with a real HTTP response",
        )
    assert isinstance(response, Mapping)
    url = request.get("url")
    parts = urlsplit(url) if isinstance(url, str) else None
    if (
        parts is None
        or parts.scheme.lower() not in {"http", "https"}
        or not parts.hostname
        or parts.username is not None
        or parts.password is not None
        or _port(parts) is None
    ):
        return BaselineError(
            BASELINE_NOT_A_REAL_EXCHANGE, "the baseline URL is not a plain HTTP(S) URL"
        )
    assert isinstance(url, str)
    return _Exchange(
        call_id=call_id, owned=owned, record=record, request=request, response=response,
        status=status, url=url, parts=parts, method=str(request.get("method", "")).upper(),
    )


def _location_mismatch(location: str, method: str) -> BaselineError | None:
    if _LOCATION_METHODS.get(location) == method:
        return None
    return BaselineError(
        BASELINE_LOCATION_MISMATCH,
        f"location {location} is replayed from a recorded "
        f"{_LOCATION_METHODS.get(location, 'supported')} request; the baseline is a {method}",
    )


def _recorded_fields(
    request: Mapping[str, Any], location: str
) -> tuple[tuple[tuple[str, str], ...], str, tuple[tuple[str, str], ...], str] | BaselineError:
    """The recorded query pairs, and for a body location the body Content-Type and fields,
    and for a multipart body its recorded text."""
    raw_query = request.get("query")
    if not isinstance(raw_query, Sequence) or isinstance(raw_query, str) or not all(
        isinstance(item, Mapping)
        and isinstance(item.get("name"), str)
        and isinstance(item.get("value"), str)
        for item in raw_query
    ):
        return BaselineError(BASELINE_NOT_A_REAL_EXCHANGE, "the baseline query is not recorded")
    query = tuple((item["name"], item["value"]) for item in raw_query)
    body: tuple[tuple[str, str], ...] = ()
    body_content_type = ""
    body_raw = ""
    if location != "query":
        if query:
            # One place for the parameter, and the approval covers the URL without a query.
            return BaselineError(
                BASELINE_BODY_UNSUPPORTED,
                "a POST baseline whose URL has a query string is not replayed",
            )
        fields = _body_fields(request, location)
        if isinstance(fields, BaselineError):
            return fields
        body_content_type, body = fields
        if location == MULTIPART_LOCATION:
            body_raw = request["body"]["text"]
    return query, body_content_type, body, body_raw


def _baseline_request(
    exchange: _Exchange,
    context: ToolContext,
    location: str,
    query: tuple[tuple[str, str], ...],
    body_content_type: str,
    body: tuple[tuple[str, str], ...],
    body_raw: str = "",
) -> BaselineRequest:
    request, parts = exchange.request, exchange.parts
    headers = tuple(
        (name, value)
        for name in REPLAY_HEADERS
        if (value := _header(request.get("headers"), name)) and MASK not in value
    )
    return BaselineRequest(
        call_id=exchange.call_id,
        owned=exchange.owned,
        method=exchange.method,
        scheme=parts.scheme.lower(),
        host=parts.hostname.lower(),
        port=int(_port(parts) or 0),
        path=parts.path or "/",
        query=query,
        headers=headers,
        status=exchange.status,
        content_type=_header(exchange.response.get("headers"), "Content-Type"),
        location=location,
        body=body,
        body_content_type=body_content_type,
        body_raw=body_raw,
        auth_context_id=_text(request.get("auth_context_id")),
        context_ref=_text(request.get("context_ref")),
        context_scope=(
            _context_scope(exchange.record, context)
            if _text(request.get("auth_context_id")) else ""
        ),
    )


def recorded_request(
    store: TransactionStore,
    context: ToolContext,
    call_id: str,
    source_worker_run_id: str | None,
    *,
    location: str,
) -> BaselineRequest | BaselineError:
    """The recorded request `call_id` reduced to what the host may replay, without the oracle's
    method, approval-scope and target-parameter checks: a GET for `location` "query", a flat
    JSON or form POST body for "json_body" / "form_body". Reads only: nothing is sent."""
    resolved = recorded_request_and_record(
        store, context, call_id, source_worker_run_id, location=location
    )
    return resolved if isinstance(resolved, BaselineError) else resolved[0]


def recorded_request_and_record(
    store: TransactionStore,
    context: ToolContext,
    call_id: str,
    source_worker_run_id: str | None,
    *,
    location: str,
) -> tuple[BaselineRequest, Mapping[str, Any]] | BaselineError:
    """`recorded_request` and the record (own, or the masked reference copy) it was read from,
    from one resolution."""
    exchange = _recorded_exchange(store, context, call_id, source_worker_run_id)
    if isinstance(exchange, BaselineError):
        return exchange
    mismatch = _location_mismatch(location, exchange.method)
    if mismatch is not None:
        return mismatch
    fields = _recorded_fields(exchange.request, location)
    if isinstance(fields, BaselineError):
        return fields
    return _baseline_request(exchange, context, location, *fields), exchange.record


def resolve_baseline(
    store: TransactionStore,
    context: ToolContext,
    arguments: Mapping[str, Any],
    spec: Any,
    *,
    approval_url: str,
    methods: Sequence[str] = ("GET",),
) -> BaselineRequest | BaselineError:
    """Turn `baseline_call_id` into the request the host may replay (design 5.3).

    This worker's own record first, else a read-only reference to another worker's record of
    the same run (masked, scope-checked by the store). Reads only: nothing is sent."""
    call_id = str(arguments["baseline_call_id"])
    target_param = str(arguments["target_param"])
    location = str(arguments.get("location", "query"))
    exchange = _recorded_exchange(
        store, context, call_id, arguments.get("source_worker_run_id")
    )
    if isinstance(exchange, BaselineError):
        return exchange
    method = exchange.method
    if method not in spec.methods or method not in methods:
        allowed = "/".join(item for item in spec.methods if item in methods) or "no"
        return BaselineError(
            BASELINE_METHOD_UNSUPPORTED,
            f"oracle kind {spec.kind} replays {allowed} requests only in this run",
        )
    mismatch = _location_mismatch(location, method)
    if mismatch is not None:
        return mismatch
    if not in_approved_scope(approval_url, exchange.url):
        return BaselineError(
            BASELINE_OUT_OF_SCOPE, "the baseline request is outside the approved oracle scope"
        )
    fields = _recorded_fields(exchange.request, location)
    if isinstance(fields, BaselineError):
        return fields
    query, body_content_type, body, body_raw = fields
    where = "query" if location == "query" else "body"
    found = [value for name, value in (query if where == "query" else body)
             if name == target_param]
    if not found:
        return BaselineError(
            TARGET_PARAM_NOT_FOUND,
            _missing_target_detail(
                target_param, [name for name, _ in (query if where == "query" else body)],
                where, exchange.method,
            ),
        )
    if len(found) > 1:
        return BaselineError(
            TARGET_PARAM_REPEATED, f"target_param occurs more than once in the baseline {where}"
        )
    if location == "json_body" and _json_string(found[0]) is None:
        return BaselineError(
            BASELINE_BODY_UNSUPPORTED,
            "target_param must be a string member of the baseline JSON object",
        )
    if location == MULTIPART_LOCATION and not _multipart_text_field(
        body_raw, body_content_type, target_param
    ):
        return BaselineError(
            BASELINE_BODY_UNSUPPORTED,
            "target_param must be a text field of the baseline multipart body, not a file part",
        )
    return _baseline_request(
        exchange, context, location, query, body_content_type, body, body_raw
    )


_LISTED_NAMES = 20


def _missing_target_detail(target_param: str, names: Sequence[str], where: str, method: str) -> str:
    """TARGET_PARAM_NOT_FOUND with what the baseline does hold and the next step (BUG-21).

    Live runs named a baseline recorded without the parameter (`GET /api/terms` for
    `context`, `.../stats` for `groupBy`) and retried it or gave up. The recorded names are
    listed (masked, bounded); values never are. The host does not add the parameter itself: a
    baseline is a request the target answered as recorded, never one the host composed."""
    shown = list(dict.fromkeys(mask_text(name)[:64] for name in names))
    listing = ", ".join(shown[:_LISTED_NAMES]) + (", ..." if len(shown) > _LISTED_NAMES else "")
    near = [
        name for name in shown
        if name != target_param and name.casefold() == target_param.casefold()
    ]
    if where == "query":
        head = (
            f"target_param is not a query parameter of the baseline {method} "
            f"(its recorded query parameters: {listing or 'none'})"
        )
        carry = "whose recorded URL carries that parameter with a normal value"
    else:
        head = (
            "target_param is not a top-level field of the baseline body "
            f"(its recorded fields: {listing or 'none'})"
        )
        carry = "whose recorded body has that field"
    return (
        head
        + (f"; did you mean {near[0]!r}?" if len(near) == 1 else "")
        + f"; pass one of those names, or name a recorded request {carry} (record one "
        "first with verifier_baseline or http_request if none exists)"
    )


def _multipart_text_field(body: str, content_type: str, name: str) -> bool:
    boundary = multipart_boundary(content_type)
    parts = parse_multipart(body, boundary) if boundary is not None else None
    return parts is not None and [
        part.is_text_field for part in parts if part.name == name
    ] == [True]


def _text(value: Any) -> str:
    return value if isinstance(value, str) else ""


def _context_scope(record: Mapping[str, Any], context: ToolContext) -> str:
    """The run a durable copy's context_ref was issued under: the capturing worker's run for
    a reference copy, this worker's run for an own record (whose id is raw anyway)."""
    reference = record.get(REFERENCE_KEY)
    if isinstance(reference, Mapping):
        return _text(reference.get("source_worker_run_id"))
    return context.run_id


_BASE64URL = frozenset("ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789_-")


def _is_jwt(segment: str) -> bool:
    parts = segment.split(".")
    return (
        len(parts) == 3
        and parts[0].startswith("eyJ")
        and len(parts[0]) >= 11
        and len(parts[1]) >= 8
        and all(set(part) <= _BASE64URL for part in parts)
    )


def path_holds_secret(path: str, known_secrets: Sequence[str] = ()) -> bool:
    """True when the URL path carries a secret the host can recognise.

    Recognised, in the path as recorded and percent-decoded, whole and segment by segment: a
    known secret of the run or of the baseline record (`/reset/<token>` when the token is
    one), anything the redaction rules mask, a JSON Web Token, and a path parameter with a
    credential name (`;jsessionid=...`). An opaque token that is registered nowhere and is
    no credential of the record cannot be told from an object ID and is not recognised."""
    whole = {path, unquote(path)}
    segments = {segment for form in whole for segment in form.split("/") if segment}
    for form in whole | segments:
        if mask_known_secrets(form, known_secrets) != form or mask_text(form) != form:
            return True
    for segment in segments:
        if _is_jwt(segment):
            return True
        for parameter in segment.split(";")[1:]:
            name, separator, value = parameter.partition("=")
            if separator and value and (is_sensitive_name(name) or "session" in name.lower()):
                return True
    return False


def _multipart_replayable(baseline: BaselineRequest, known_secrets: Sequence[str]) -> bool:
    """A multipart body is replayed whole, so its part headers (names, filenames, part types)
    are held to the same rules as its values; `body` alone covers names and values."""
    if baseline.location != MULTIPART_LOCATION:
        return True
    raw = baseline.body_raw
    boundary = multipart_boundary(baseline.body_content_type)
    parts = parse_multipart(raw, boundary) if boundary is not None else None
    return (
        parts is not None
        and MASK not in raw
        and mask_known_secrets(raw, known_secrets) == raw
        and mask_text(raw) == raw
        and not any(
            part.filename is not None and is_sensitive_name(part.filename) for part in parts
        )
    )


def is_replayable(baseline: BaselineRequest, known_secrets: Sequence[str] = ()) -> bool:
    """False when the host must not rebuild the request for a child process: a masking mark
    stands where a value the replay needs was (a reference copy), or the path itself holds a
    secret. The path is given to the child and written into the capsule, unlike credentials,
    so a secret in it has no safe way through.

    A recorded body is held to more: the host would send it again as a state-changing request,
    so a field with a credential name (password, token, secret), a known secret of the run or
    a value the redaction rules mask makes the whole baseline unreplayable."""
    return (
        MASK not in baseline.path
        and not any(MASK in name or MASK in value for name, value in baseline.query)
        and not path_holds_secret(baseline.path, known_secrets)
        and MASK not in baseline.body_content_type
        and _multipart_replayable(baseline, known_secrets)
        and not any(
            MASK in name
            or MASK in text
            or is_sensitive_name(name)
            or mask_known_secrets(text, known_secrets) != text
            or mask_text(text) != text
            for name, literal in baseline.body
            for text in (
                (_json_string(literal) or literal)
                if baseline.location == "json_body" else literal,
            )
        )
    )
