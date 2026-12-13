"""HTTP 수집·추출·비교 도구.

요청을 보내는 도구(`http_request`, `http_send`)는 원본을 트랜잭션 저장소에 남기고 모델에는
요약만 준다. 저장된 응답은 `http_extract`와 `http_compare`로 다시 요청 없이 조회한다.
리다이렉트는 따라가지 않는다(허용 호스트 우회 방지).
"""

from __future__ import annotations

import json
import re
import ssl
import subprocess
import sys
import time
import zlib
from collections.abc import Callable, Iterator, Sequence
from contextlib import closing, contextmanager, nullcontext
from copy import copy
from dataclasses import dataclass
from datetime import UTC, datetime
from http.cookiejar import eff_request_host
from threading import Lock
from typing import Any
from urllib.parse import parse_qsl, urlsplit
from urllib.request import Request

import httpx

from base_harness.bola_post_gate import (
    CORRELATION_HEADERS,
    BolaPostGate,
    prepared_request_digest,
)
from base_harness.bola_read_gate import BolaReadGate
from base_harness.config import ToolLimits
from base_harness.policy.write_policy import WritePolicy, canonical_multipart_body
from base_harness.protocols import HttpProxy
from base_harness.redaction import (
    MASK,
    harvest_record_secrets,
    is_sensitive_name,
    mask_header_value,
    mask_known_secrets,
    mask_text,
    mask_url,
)
from base_harness.tools.auth import (
    CREDENTIAL_VARIANT_UNAVAILABLE,
    AuthContextError,
    AuthContextStore,
    CredentialVariant,
    public_auth_reason,
)
from base_harness.tools.transactions import (
    REFERENCE_KEY,
    SCHEMA_VERSION,
    TIMING_DEFINITION,
    PointerError,
    Record,
    TransactionStore,
    resolve_pointer,
)
from base_harness.types import PublicBound, ToolContext, ToolOutput, ToolSpec

from .request_budget import NetworkRequestBudget

READ_METHODS = ("GET", "HEAD", "OPTIONS")  # day2 6.3: 자동 전송 기본 허용 메서드
WRITE_METHODS = ("POST", "PUT", "PATCH", "DELETE")
PREVIEW_CHARS = 4000
MAX_SLICE_CHARS = 8000
MAX_PATTERN_CHARS = 300
MAX_MATCHES = 20
MAX_DIFFS = 50
# part=search: bounded pattern search inside one stored body (substring or guarded regex).
SEARCH_DEFAULT_MATCHES = 10
SEARCH_DEFAULT_CONTEXT = 120
SEARCH_MAX_CONTEXT = 400
SEARCH_MATCH_PREVIEW = 300
SEARCH_COUNT_CAP = 1000  # matches counted past the shown ones before reporting "N+"
REGEX_TIMEOUT_S = 2.0  # wall-clock cap of the isolated regex scan (catastrophic backtracking)

# Iter43 B-fix (RFC revision 6, section 5). The executor applies these bounds after its own
# masking, so every cut is made on the text that actually leaves the host (rule 2.1).
JSON_PART_MAX_BYTES = 16_000
EXTRACT_ERROR_MAX_BYTES = 4_800
MAX_LABEL_CHARS = 800
MAX_ERROR_MESSAGE_CHARS = 300
LOOKUP_LISTED_IDS = 20
JSON_OVERFLOW = (
    "[json value could not be shown within the output bound; use a deeper pointer]"
)
EXTRACT_ERROR_OVERFLOW = (
    "[extract failed; the error text could not be shown within the output bound]"
)
_EXTRACT_FAILED = "extract failed: "
# The fixed first clause of a reference label, without any identifier.
_REFERENCE_CLAUSE = "[read-only reference to an earlier capture; NO HTTP request was sent]"

_HEADERS_SCHEMA = {"type": "object", "additionalProperties": {"type": "string"}}
_AUTH_SCHEMA = {
    "type": "string",
    "minLength": 1,
    "description": "Registered authentication context. Never pass raw credentials.",
}
_SESSION_SCHEMA = {
    "type": "string",
    "minLength": 1,
    "maxLength": 64,
    "pattern": "^[A-Za-z0-9._-]+$",
    "description": (
        "Optional cookie session for this planner run. Use the same ID on login and later "
        "requests to reuse cookies; omit it for an anonymous request. Separate accounts "
        "must use different IDs. Cookie values are never returned."
    ),
}
_ID_SCHEMA = {
    "type": "string",
    "description": (
        "transaction_id of an HTTP call of this worker or of an earlier worker/round of the "
        "same run (read-only reference; no request is sent)"
    ),
}


class _NetworkRequestBudgetExceeded(Exception):
    """A scoped request was stopped before HTTPX could dispatch it."""


class _BolaPostDenied(Exception):
    """The exact observed-POST grant did not match the prepared request."""


class _BolaReadDenied(Exception):
    """The claimed read case did not match the prepared request."""


_SOURCE_SCHEMA = {
    "type": "string",
    "description": (
        "worker_run_id that captured the transaction; needed only when the same "
        "transaction_id was captured by several earlier workers (the error lists them)"
    ),
}
_INTERNAL_HEADER_NAMES = CORRELATION_HEADERS
_AUTH_NOT_CONFIGURED = "Authentication contexts are not configured"
# Fixed execution error when the client cannot be built (proxy/TLS configuration).
_CLIENT_CONFIGURATION_INVALID = "HTTP_CLIENT_CONFIGURATION_INVALID"

ProxySource = str | HttpProxy | Callable[[], str | HttpProxy | None]


def http_tools(
    store: TransactionStore,
    limits: ToolLimits,
    *,
    auth_store: AuthContextStore | None = None,
    transport: httpx.BaseTransport | None = None,
    proxy: ProxySource | None = None,
    network_budget: NetworkRequestBudget | None = None,
    bola_post_gate: BolaPostGate | None = None,
    bola_read_gate: BolaReadGate | None = None,
    write_policy: WritePolicy | None = None,
    write_policy_redactions: Sequence[str] = (),
) -> list[ToolSpec]:
    """같은 저장소를 공유하는 HTTP 도구 네 개를 만든다. `transport`는 테스트용이다.

    `write_policy` is only carried as `http_send`'s non-wire `declared_write_policy` for the
    planner manifest (masking `write_policy_redactions` out of its paths); enforcement stays
    with the policy guard and the run's write ledger."""
    return [
        _request_tool(
            store, limits, transport, proxy,
            auth_store=auth_store, network_budget=network_budget,
            bola_post_gate=bola_post_gate,
            bola_read_gate=bola_read_gate,
        ),
        _send_tool(
            store, limits, transport, proxy,
            auth_store=auth_store, network_budget=network_budget,
            bola_post_gate=bola_post_gate,
            bola_read_gate=bola_read_gate,
            write_policy=write_policy,
            write_policy_redactions=write_policy_redactions,
        ),
        _extract_tool(store),
        _compare_tool(store),
    ]


def send_private_post_bytes(
    *, store: TransactionStore, limits: ToolLimits, auth_store: AuthContextStore,
    bola_post_gate: BolaPostGate, context: ToolContext, auth_context_id: str,
    url: str, headers: dict[str, str], raw_body: bytes,
    transport: httpx.BaseTransport | None = None,
    proxy: ProxySource | None = None,
    network_budget: NetworkRequestBudget | None = None,
) -> ToolOutput:
    """Internal exact-byte POST; deliberately absent from model-callable ToolSpecs.

    UTF-8 is required to preserve the existing text transaction contract;
    unsupported binary bodies fail before any request budget or gate use.
    """
    if (
        not isinstance(raw_body, bytes) or len(raw_body) > 65_536
        or not isinstance(headers, dict)
    ):
        return ToolOutput("Unsupported private POST body", is_error=True)
    try:
        raw_body.decode("utf-8")
    except UnicodeDecodeError:
        return ToolOutput("Binary POST body is not supported", is_error=True)
    return _capture(
        {"method": "POST", "url": url, "headers": headers,
         "auth_context_id": auth_context_id},
        raw_body, context, store, limits, transport, proxy, auth_store,
        network_budget, bola_post_gate,
    )


# --------------------------------------------------------------------------- 전송


def _request_tool(
    store: TransactionStore,
    limits: ToolLimits,
    transport: httpx.BaseTransport | None,
    proxy: ProxySource | None = None,
    *,
    auth_store: AuthContextStore | None = None,
    network_budget: NetworkRequestBudget | None = None,
    bola_post_gate: BolaPostGate | None = None,
    bola_read_gate: BolaReadGate | None = None,
) -> ToolSpec:
    def handler(arguments: dict[str, Any], context: ToolContext) -> ToolOutput:
        return _capture(
            arguments, None, context, store, limits, transport, proxy, auth_store,
            network_budget, bola_post_gate, bola_read_gate,
        )

    return ToolSpec(
        name="http_request",
        description=(
            "Send a read-only HTTP request (GET, HEAD or OPTIONS) to an allowed target and "
            "store the full exchange as a transaction. Redirects are not followed. Returns a "
            "summary; use http_extract to read stored details. Credential header values "
            "(e.g. Set-Cookie, Authorization) are shown as [masked]. Set session_id to "
            "reuse cookies within this planner run; omit it for an anonymous request. When "
            "interactive approval is active, each read needs an operator approval mapped to "
            "this worker and spends one approved call when it passes policy, including calls "
            "that time out; spent calls are not returned. A planner-approved GET covers its "
            "approved scheme, host and path with any query values, and each such GET spends "
            "one approved call. Check your approved list "
            "before sending and do not repeat a request to re-read it; use http_extract."
        ),
        parameters={
            "type": "object",
            "properties": {
                "url": {"type": "string"},
                "method": {"type": "string", "enum": list(READ_METHODS), "default": "GET"},
                "headers": _HEADERS_SCHEMA,
                "session_id": _SESSION_SCHEMA,
                "auth_context_id": _AUTH_SCHEMA,
            },
            "required": ["url"],
            "additionalProperties": False,
            "not": {"required": ["session_id", "auth_context_id"]},
        },
        handler=handler,
        url_params=("url",),
        resolve_arguments=_require_ascii_headers,
    )


def _send_tool(
    store: TransactionStore,
    limits: ToolLimits,
    transport: httpx.BaseTransport | None,
    proxy: ProxySource | None = None,
    *,
    auth_store: AuthContextStore | None = None,
    network_budget: NetworkRequestBudget | None = None,
    bola_post_gate: BolaPostGate | None = None,
    bola_read_gate: BolaReadGate | None = None,
    write_policy: WritePolicy | None = None,
    write_policy_redactions: Sequence[str] = (),
) -> ToolSpec:
    def handler(arguments: dict[str, Any], context: ToolContext) -> ToolOutput:
        return _capture(
            arguments,
            arguments.get("body", ""),
            context,
            store,
            limits,
            transport,
            proxy,
            auth_store,
            network_budget, bola_post_gate, bola_read_gate,
        )

    return ToolSpec(
        name="http_send",
        description=(
            "Send a state-changing HTTP request (POST, PUT, PATCH or DELETE). Blocked unless "
            "an approval mapped to this worker covers this method and URL; a URL with a "
            "query string needs an exact one-call approval for that full URL. Each allowed "
            "call spends one approved call even if it fails or times out; spent calls are "
            "not returned and a timed-out write must never be repeated. Set session_id to "
            "reuse cookies within this planner run; omit it for an anonymous request. "
            "A multipart/form-data body needs a Content-Type with boundary=... and CRLF line "
            "breaks."
        ),
        parameters={
            "type": "object",
            "properties": {
                "url": {"type": "string"},
                "method": {"type": "string", "enum": list(WRITE_METHODS)},
                "headers": _HEADERS_SCHEMA,
                "session_id": _SESSION_SCHEMA,
                "auth_context_id": _AUTH_SCHEMA,
                "body": {"type": "string", "default": ""},
            },
            "required": ["url", "method"],
            "additionalProperties": False,
            "not": {"required": ["session_id", "auth_context_id"]},
        },
        handler=handler,
        mutating=True,
        url_params=("url",),
        resolve_arguments=(
            _resolve_policy_write if write_policy is not None and write_policy.active
            else _require_ascii_headers
        ),
        declared_write_policy=write_policy,
        declared_write_policy_redactions=tuple(write_policy_redactions),
    )


# The same store can be shared by multiple registries and executor threads.
_active_lock = Lock()
_active_calls: set[tuple[TransactionStore, str, str]] = set()
_active_auth: set[tuple[AuthContextStore, str]] = set()


class _WireProgress:
    """How far one exchange got toward the wire (Iter58a); private to `send_recorded`.

    Credential preparation may create private headers or derived values before the
    injector returns. Only a refusal attested by its preflight clears that signal.
    """

    __slots__ = ("credential_preparation_started", "transport_attempted")

    def __init__(self) -> None:
        self.credential_preparation_started = False
        self.transport_attempted = False

    @contextmanager
    def preparing_credentials(self) -> Iterator[None]:
        self.credential_preparation_started = True
        try:
            yield
        except AuthContextError as exc:
            if exc.refused_before_credentials:
                self.credential_preparation_started = False
            raise


def _refused_before_wire(record: Record, wire: _WireProgress) -> bool:
    """A strictly pre-send host refusal: nothing was injected, built, sent or received.

    Every signal must agree; any one of them (an injected credential, a client entered, a
    prepared request digest, a response) keeps the exchange on the fail-closed path."""
    execution = record.get("execution") or {}
    return (
        not wire.credential_preparation_started
        and not wire.transport_attempted
        and record.get("response") is None
        and "prepared_request_sha256" not in execution
        and execution.get("error") is not None
    )


class RecordedSendRefused(Exception):
    """`send_recorded` did not send: the transaction ID or the auth context is already in use."""


def send_recorded(
    arguments: dict[str, Any],
    body: str | bytes | None,
    context: ToolContext,
    *,
    store: TransactionStore,
    limits: ToolLimits,
    transport: httpx.BaseTransport | None,
    proxy: ProxySource | None,
    auth_store: AuthContextStore | None,
    network_budget: NetworkRequestBudget | None = None,
    producer_call_id: str = "",
    bola_post_gate: BolaPostGate | None = None,
    bola_read_gate: BolaReadGate | None = None,
    credential_variant: CredentialVariant | None = None,
) -> Record:
    """Send one request and store its record under `context.call_id`; the one sending path.

    `http_request` and `http_send` use it through `_capture`, and a host verifier's gateway
    calls it for each request it forwards, so both leave the same record: the same proxy
    binding, auth context injection, redirect policy, body cap and secret capture provenance
    (`raw`, or `unattested` when a credential was used and no response was read). A host
    refusal before any credential was prepared or the client was entered (Iter58a: an
    `AuthContextError` from `inject`, a configuration error) sent nothing and stays `raw`:
    its record holds only the caller's own request, so it cannot hide a secret. A failed
    exchange is stored too and returned with `response` None or `execution.error` set.

    `producer_call_id`, when given, is written to the record: the tool call that caused this
    request, which may differ from the transaction ID. Raises :class:`RecordedSendRefused`
    before anything is sent when the transaction ID was already used or is in progress in this
    run, or when the auth context is busy.

    `credential_variant` (Coverage Unlock seam, host verifiers only): None sends exactly what
    it always did. A variant needs `auth_context_id` and no `session_id`; the credential is
    then built by `AuthContextStore.inject_variant`, which registers every forged value in
    this run's secret index before the send, and the exchange never touches the stored context
    (no cookie update, identity attempt or invalidation). Its record carries the variant's
    public label under `request.credential_variant` instead of `request.auth_context_id`, so
    no reader can take it for a capture made with the context's own credential.
    """
    key = (store, context.run_id, context.call_id)
    auth_key = (
        (auth_store, arguments["auth_context_id"])
        if auth_store is not None and "auth_context_id" in arguments
        else None
    )
    with _active_lock:
        if key in _active_calls:
            raise RecordedSendRefused("duplicate transaction_id in progress")
        duplicate = _duplicate_transaction(store, context)
        if duplicate is not None:
            raise RecordedSendRefused(duplicate.content)
        if auth_key is not None and auth_key in _active_auth:
            raise RecordedSendRefused("Authentication context is busy; request was not sent")
        _active_calls.add(key)
        if auth_key is not None:
            _active_auth.add(auth_key)
    try:
        wire = _WireProgress()
        record = _exchange(
            arguments,
            body,
            context,
            limits,
            transport,
            store=store,
            proxy=proxy,
            auth_store=auth_store,
            network_budget=network_budget,
            bola_post_gate=bola_post_gate,
            bola_read_gate=bola_read_gate,
            credential_variant=credential_variant,
            wire=wire,
        )
        if producer_call_id:
            record["producer_call_id"] = producer_call_id
        credentialed = "auth_context_id" in arguments or "session_id" in arguments
        attested = record["response"] is not None and record["execution"]["error"] is None
        # Iter58a: a refusal before the wire sent zero bytes and put no credential in a
        # header, so its record is a complete raw capture; it must not poison the run.
        refused_before_wire = not attested and _refused_before_wire(record, wire)
        store.add(
            context.run_id, record,
            raw_request_body=(
                body if isinstance(body, bytes)
                else body.encode("utf-8") if body is not None else None
            ),
            secret_capture_provenance=(
                "unattested" if credentialed and not attested and not refused_before_wire
                else "raw"
            ),
        )
    finally:
        with _active_lock:
            _active_calls.discard(key)
            if auth_key is not None:
                _active_auth.discard(auth_key)
    return record


def _capture(
    arguments: dict[str, Any],
    body: str | bytes | None,
    context: ToolContext,
    store: TransactionStore,
    limits: ToolLimits,
    transport: httpx.BaseTransport | None,
    proxy: ProxySource | None,
    auth_store: AuthContextStore | None,
    network_budget: NetworkRequestBudget | None = None,
    bola_post_gate: BolaPostGate | None = None,
    bola_read_gate: BolaReadGate | None = None,
) -> ToolOutput:
    conflict = _session_header_conflict(arguments)
    if conflict is not None:
        return conflict
    try:
        record = send_recorded(
            arguments, body, context,
            store=store, limits=limits, transport=transport, proxy=proxy,
            auth_store=auth_store, network_budget=network_budget,
            bola_post_gate=bola_post_gate, bola_read_gate=bola_read_gate,
        )
    except RecordedSendRefused as refused:
        return ToolOutput(str(refused), is_error=True)
    text = _summary(record)
    if body is not None and record["execution"]["timeout"]:
        text += (
            "\noutcome indeterminate: the server may have processed this request. "
            "Do not retry; verify server state with a read-only request."
        )
    return ToolOutput(
        text, is_error=record["response"] is None or record["execution"]["error"] is not None
    )


def _duplicate_transaction(store: TransactionStore, context: ToolContext) -> ToolOutput | None:
    """동일 실행의 call_id 재사용으로 원본이 덮어써지는 것을 전송 전에 막는다."""
    if (
        store.get(context.run_id, context.call_id) is None
        and store.get_reference(context.run_id, context.call_id) is None
    ):
        return None
    return ToolOutput(
        f"duplicate transaction_id in this run: {context.call_id}; use a unique tool call id",
        is_error=True,
    )


# RFC 9110 field-name token characters.
_HEADER_NAME = re.compile(r"[!#$%&'*+.^_`|~0-9A-Za-z-]+")


def _require_ascii_headers(arguments: dict[str, Any], context: ToolContext) -> dict[str, Any]:
    """Reject a model-supplied header that cannot be sent, before policy or approval is spent.

    httpx encodes header names and values as ASCII and raises UnicodeEncodeError otherwise;
    HTTP/1.1 gives non-ASCII field text no defined charset. The executor reports the
    ValueError as invalid_args. Neither the name nor the value is echoed: a header may carry
    a credential. Non-ASCII text in the URL needs no check, as httpx percent-encodes it.
    """
    headers = arguments.get("headers")
    if isinstance(headers, dict):
        for position, (name, value) in enumerate(headers.items()):
            if not isinstance(name, str) or not _HEADER_NAME.fullmatch(name):
                raise ValueError(
                    f"headers: name #{position + 1} is not an HTTP token (ASCII letters, "
                    "digits and !#$%&'*+.^_`|~- only)"
                )
            if isinstance(value, str) and not value.isascii():
                raise ValueError(
                    f"headers: value #{position + 1} contains non-ASCII characters, which "
                    "HTTP/1.1 header fields cannot carry; send such text percent-encoded in "
                    "the URL or body instead"
                )
    return arguments


def _resolve_policy_write(arguments: dict[str, Any], context: ToolContext) -> dict[str, Any]:
    """`http_send` arguments under an active write policy (BUG-31).

    Besides the header check, an LF-only multipart/form-data body is respelled with CRLF.
    The executor runs this before the policy guard and hands the same arguments to the
    handler, so the write policy screens exactly the bytes that are sent."""
    arguments = _require_ascii_headers(arguments, context)
    if "body" in arguments:
        arguments["body"] = canonical_multipart_body(arguments["body"], arguments.get("headers"))
    return arguments


def _session_header_conflict(arguments: dict[str, Any]) -> ToolOutput | None:
    if "session_id" in arguments and "auth_context_id" in arguments:
        return ToolOutput("session_id and auth_context_id are mutually exclusive", is_error=True)
    if arguments.get("session_id") and any(
        name.lower() in {"cookie", "host"} for name in arguments.get("headers", {})
    ):
        return ToolOutput(
            "session_id cannot be combined with an explicit Cookie or Host header", is_error=True
        )
    return None


def _exchange(
    arguments: dict[str, Any],
    body: str | bytes | None,
    context: ToolContext,
    limits: ToolLimits,
    transport: httpx.BaseTransport | None,
    *,
    store: TransactionStore | None = None,
    proxy: ProxySource | None = None,
    auth_store: AuthContextStore | None = None,
    network_budget: NetworkRequestBudget | None = None,
    bola_post_gate: BolaPostGate | None = None,
    bola_read_gate: BolaReadGate | None = None,
    credential_variant: CredentialVariant | None = None,
    wire: _WireProgress | None = None,
) -> Record:
    """요청 1건을 보내고 결과(실패 포함)를 트랜잭션 레코드로 만든다."""
    if wire is None:
        wire = _WireProgress()
    method = arguments.get("method", "GET")
    url = arguments["url"]
    headers = dict(arguments.get("headers", {}))
    session_id = arguments.get("session_id")
    auth_context_id = arguments.get("auth_context_id")
    # Proxy resolution and the inspection TLS context run before the client is built; either
    # can raise with the proxy URL, a user name or a CA path in its message. A failure is held
    # here and raised inside the try below as the fixed HTTP_CLIENT_CONFIGURATION_INVALID,
    # before any auth context, budget or network is spent (BUG-15).
    client_configuration_failed = False
    proxy_url: str | HttpProxy | None = None
    proxy_instance: HttpProxy | None = None
    proxy_verify: ssl.SSLContext | None = None
    try:
        proxy_url = (proxy() if callable(proxy) else proxy) if transport is None else None
        if isinstance(proxy_url, HttpProxy):
            proxy_instance = proxy_url
            proxy_url = proxy_instance.proxy_url
            proxy_verify = proxy_instance.client_ssl_context()
    except Exception:
        client_configuration_failed = True
        proxy_url, proxy_instance, proxy_verify = None, None, None
    wire_headers = {
        name: value for name, value in headers.items()
        if name.lower() not in _INTERNAL_HEADER_NAMES
        and not name.lower().startswith("x-base-harness-")
    }
    if proxy_url:
        binding = store.get_worker_binding(context.run_id) if store is not None else None
        if binding is not None:
            corr_run_id, corr_intent_id = binding
            corr_worker_run_id = context.run_id
        else:
            corr_run_id = context.run_id
            corr_intent_id = ""
            corr_worker_run_id = context.run_id
        wire_headers["X-Harness-Run-Id"] = corr_run_id
        if corr_intent_id:
            wire_headers["X-Harness-Intent-Id"] = corr_intent_id
        wire_headers["X-Harness-Worker-Run-Id"] = corr_worker_run_id
        wire_headers["X-Harness-Transaction-Id"] = context.call_id

    record: Record = {
        "schema_version": SCHEMA_VERSION,
        "transaction_id": context.call_id,
        "run_id": context.run_id,
        "request": {
            "method": method,
            "url": url,
            "headers": _pairs(headers.items()),
            "query": _query(url),
            "body": {"state": "not_applicable", "text": "", "truncated": False}
            if body is None
            else {"state": "captured", "text": (
                body.decode("utf-8", errors="replace") if isinstance(body, bytes) else body
            ), "truncated": False},
        },
        "response": None,
        "timing": {"duration_ms": 0, "definition": TIMING_DEFINITION},
        "execution": {
            "sent_at": datetime.now(UTC).isoformat(),
            "redirects": [],
            "error": None,
            "timeout": False,
        },
    }
    if isinstance(body, bytes):
        try:
            body.decode("utf-8")
        except UnicodeDecodeError:
            record["request"]["body"]["text_lossy"] = True
    started = time.monotonic()
    client_kwargs: dict[str, Any] = {
        "transport": transport,
        "follow_redirects": False,
        "timeout": context.timeout_s,
    }
    if proxy_url:
        client_kwargs["proxy"] = proxy_url
        if proxy_verify is not None:
            client_kwargs["verify"] = proxy_verify
        client_kwargs["trust_env"] = False
    identity_check = False
    try:
        if client_configuration_failed:
            raise _ClientConfigurationInvalid()
        if credential_variant is not None:
            # Seam (Coverage Unlock R1-R3): the variant's credential, its forged values
            # registered before the send; no identity attempt is reserved for it.
            if (
                auth_context_id is None or session_id is not None or auth_store is None
                or store is None
            ):
                raise AuthContextError(CREDENTIAL_VARIANT_UNAVAILABLE)
            # Recorded first, so a refused variant is never read as the context's own capture.
            record["request"]["credential_variant"] = credential_variant.label
            secret_store = store
            with wire.preparing_credentials():
                headers = auth_store.inject_variant(
                    auth_context_id, url, headers, credential_variant, method=method,
                    register_secrets=lambda values: secret_store.register_run_secrets(
                        context.run_id, *values
                    ),
                )
        elif auth_context_id is not None:
            if auth_store is None:
                raise AuthContextError(_AUTH_NOT_CONFIGURED)
            with wire.preparing_credentials():
                headers = auth_store.inject(
                    auth_context_id, url, headers, method=method,
                    identity_proof_id=f"{context.run_id}:{context.call_id}",
                )
            identity_check = method == "GET" and auth_store.is_identity_url(auth_context_id, url)
        if auth_context_id is not None:
            wire_headers.update(
                {
                    name: value
                    for name, value in headers.items()
                    if name.lower() not in _INTERNAL_HEADER_NAMES
                    and not name.lower().startswith("x-base-harness-")
                }
            )
            if credential_variant is None:
                record["request"]["auth_context_id"] = auth_context_id
        session_scope = (
            store.cookie_sessions.use(store.cookie_run_id(context.run_id), session_id)
            if session_id is not None and store is not None
            else nullcontext(None)
        )
        with session_scope as session:
            if session is not None:
                wire.credential_preparation_started = True
                session_jar = _cookies_for_url(session.cookies, url)
                client_kwargs["cookies"] = session_jar
            if network_budget is not None and not network_budget.reserve("http_tool"):
                raise _NetworkRequestBudgetExceeded()
            identity_context_id = auth_context_id if credential_variant is None else None
            snapshot_id = (
                auth_store.snapshot_id(identity_context_id, url)
                if identity_context_id is not None and auth_store is not None else ""
            )
            wire.transport_attempted = True
            with (
                _client(client_kwargs) as client,
                closing(_send_prepared(
                    client, method, url, wire_headers, body, bola_post_gate,
                    context.run_id, context.call_id, auth_context_id or "", snapshot_id,
                    auth_store.principal_id(identity_context_id) if identity_context_id is not None
                    and auth_store is not None else "", record,
                    bola_read_gate=bola_read_gate,
                    require_read_proxy_attestation=bool(proxy_url),
                    reject_host_override=proxy_url is None,
                    proxy_instance=proxy_instance,
                    parent_run_id=corr_run_id if proxy_url else context.run_id,
                    intent_id=corr_intent_id if proxy_url else "",
                )) as response,
            ):
                # One record entry per header line as sent: items() would join repeated
                # lines (two Content-Types, say) into one comma-separated value.
                filtered_req_headers = [
                    (name, value)
                    for name, value in response.request.headers.multi_items()
                    if name.lower() not in _INTERNAL_HEADER_NAMES
                    and not name.lower().startswith("x-base-harness-")
                ]
                record["request"]["headers"] = _pairs(filtered_req_headers)
                if identity_check and auth_context_id is not None and (
                    response.status_code == 401
                ):
                    # The status alone invalidates the context, before the body is read: a 401
                    # whose body read fails (a reset, a decode error) must never leave a usable
                    # context behind (Astra 6.2 re-review, item 5).
                    auth_store.invalidate(auth_context_id)
                raw, truncated = _read_capped(response, limits.max_response_bytes)
                record["response"] = {
                    "status": response.status_code,
                    "reason": response.reason_phrase,
                    "http_version": response.http_version,
                    "headers": _pairs(response.headers.multi_items()),
                    "body": {
                        "state": "captured",
                        "text": _decode_body(raw, response.charset_encoding),
                        "bytes": len(raw),
                        "truncated": truncated,
                    },
                }
                if session is not None:
                    _update_session_cookies(session.cookies, session_jar, response)
                if auth_context_id is not None and credential_variant is None:
                    auth_store.update_cookies(auth_context_id, url, response)
    except _NetworkRequestBudgetExceeded:
        record["execution"]["error"] = "XSS_NETWORK_REQUEST_BUDGET_EXHAUSTED"
    except _BolaPostDenied:
        record["execution"]["error"] = "BOLA_POST_EXACT_GRANT_REQUIRED"
    except _BolaReadDenied:
        record["execution"]["error"] = "BOLA_READ_EXACT_GRANT_REQUIRED"
    except AuthContextError as exc:
        record["execution"]["error"] = _auth_error_text(exc)
    except _ClientConfigurationInvalid:
        record["execution"]["error"] = _CLIENT_CONFIGURATION_INVALID
    except httpx.HTTPError as exc:
        # Even without a session, transport exceptions may quote proxy credentials.
        record["execution"].update(
            timeout=isinstance(exc, httpx.TimeoutException), error=type(exc).__name__
        )
    except Exception as exc:
        # Anything else (an invalid URL, a cookie or hook failure) may quote the request URL,
        # a header, a proxy URL or response text: only the class name is recorded (BUG-15).
        record["execution"]["error"] = type(exc).__name__

    if identity_check:
        response_record = record["response"]
        auth_store.finish_identity_attempt(
            auth_context_id, f"{context.run_id}:{context.call_id}",
            complete=(
                isinstance(response_record, dict)
                and response_record.get("status") == 200
                and response_record.get("body", {}).get("state") == "captured"
                and not response_record.get("body", {}).get("truncated")
            ),
        )

    if bola_post_gate is not None and method == "POST":
        record["execution"]["proxy_attested"] = bola_post_gate.proxy_attested(
            context.run_id, context.call_id
        )
        record["execution"]["upstream_dispatched"] = record["execution"]["proxy_attested"]
    if bola_read_gate is not None and method == "GET" and bola_read_gate.claim_for(
        context.run_id
    ) is not None and proxy_url:
        record["execution"]["proxy_attested"] = bola_read_gate.proxy_attested(
            context.run_id, context.call_id
        )
        record["execution"]["upstream_dispatched"] = record["execution"]["proxy_attested"]

    if bola_read_gate is not None:
        bola_read_gate.cancel(context.run_id, context.call_id)

    record["timing"]["duration_ms"] = int((time.monotonic() - started) * 1000)
    return record


class _ClientConfigurationInvalid(Exception):
    """The HTTP client could not be built from the proxy or TLS configuration."""


def _client(client_kwargs: dict[str, Any]) -> httpx.Client:
    """An httpx client for one exchange. A construction failure (an unknown proxy scheme, a
    malformed proxy URL, a missing SOCKS extra) is raised as :class:`_ClientConfigurationInvalid`
    without its message or cause, since httpx quotes the proxy URL, user name included."""
    try:
        return httpx.Client(**client_kwargs)
    except Exception:
        raise _ClientConfigurationInvalid() from None


def _decode_body(raw: bytes, charset: str | None) -> str:
    """Response text in the server-declared charset, else UTF-8 with replacement.

    The charset is server-controlled: an unknown name raises LookupError quoting it, and a
    non-text codec (base64, rot13, idna) can raise anyway. Either falls back to UTF-8 so the
    exchange is still captured and no exception text built from the header reaches a worker."""
    if charset:
        try:
            return raw.decode(charset, errors="replace")
        except (LookupError, UnicodeError, ValueError, TypeError):
            pass
    return raw.decode("utf-8", errors="replace")


def _auth_error_text(exc: AuthContextError) -> str:
    """The worker-visible error of a refused auth context: the store's fixed reason, so a
    worker can tell an expired lease from an unknown or invalidated context, never the raw
    message (BUG-15). A reason outside the public list stays the bare class name."""
    if exc.args == (_AUTH_NOT_CONFIGURED,):
        return _AUTH_NOT_CONFIGURED
    reason = public_auth_reason(exc)
    return f"AuthContextError: {reason}" if reason else "AuthContextError"


def _send_prepared(
    client: httpx.Client, method: str, url: str, headers: dict[str, str], body: str | bytes | None,
    gate: BolaPostGate | None, run_id: str, call_id: str, auth_context_id: str,
    auth_snapshot_id: str, principal_id: str, record: Record,
    *, reject_host_override: bool = False,
    bola_read_gate: BolaReadGate | None = None,
    require_read_proxy_attestation: bool = False,
    proxy_instance: HttpProxy | None = None,
    parent_run_id: str = "",
    intent_id: str = "",
) -> httpx.Response:
    # The digest excludes transport-generated Host; a caller override must not
    # inherit authorization from the ordinary URL-derived Host.
    if (
        gate is not None and method.upper() == "POST" and reject_host_override
        and any(name.lower() == "host" for name in headers)
    ):
        raise _BolaPostDenied()
    if (
        bola_read_gate is not None and bola_read_gate.claim_for(run_id) is not None
        and reject_host_override and any(name.lower() == "host" for name in headers)
    ):
        raise _BolaReadDenied()
    request = client.build_request(method, url, headers=headers, content=body)
    record["execution"]["prepared_request_sha256"] = prepared_request_digest(
        request.method, str(request.url), request.headers.multi_items(), request.content
    )
    if auth_snapshot_id:
        record["execution"]["auth_snapshot_id"] = auth_snapshot_id
    if gate is not None and not gate.check(
        channel="tool", run_id=run_id, call_id=call_id,
        method=request.method, url=str(request.url),
        headers=request.headers.multi_items(), body=request.content,
        auth_context_id=auth_context_id, auth_snapshot_id=auth_snapshot_id,
        principal_id=principal_id,
    ):
        raise _BolaPostDenied()
    if bola_read_gate is not None and not bola_read_gate.check_tool(
        run_id, call_id, request.method, str(request.url),
        auth_context_id, auth_snapshot_id, allow_reserved=True,
    ):
        raise _BolaReadDenied()
    if bola_read_gate is not None:
        bola_read_gate.bind_prepared(
            run_id, call_id, record["execution"]["prepared_request_sha256"]
        )
    binding_ticket = ""
    register_ticket = getattr(proxy_instance, "register_binding_ticket", None)
    if callable(register_ticket):
        binding_ticket = register_ticket(
            run_id, call_id, request.method, str(request.url),
            record["execution"]["prepared_request_sha256"],
            parent_run_id, intent_id,
        )
        request.headers["X-Harness-Binding-Ticket"] = binding_ticket
    send_started = False
    try:
        if bola_read_gate is not None and not require_read_proxy_attestation:
            # With a direct transport the sender cannot independently attest
            # whether a timed-out request reached its target. Charge at send.
            bola_read_gate.dispatched(run_id, call_id)
        send_started = True
        response = client.send(request, stream=True)
        if (
            bola_read_gate is not None and require_read_proxy_attestation
            and bola_read_gate.claim_for(run_id) is not None
            and not bola_read_gate.proxy_attested(run_id, call_id)
        ):
            response.close()
            raise _BolaReadDenied()
        if bola_read_gate is not None:
            bola_read_gate.dispatched(run_id, call_id)
        return response
    except Exception as exc:
        if bola_read_gate is not None:
            if require_read_proxy_attestation and send_started and not isinstance(
                exc, _BolaReadDenied
            ):
                # A proxy send failure cannot prove that upstream dispatch
                # did not occur. Keep its exact grant spent conservatively.
                bola_read_gate.dispatched(run_id, call_id)
            else:
                bola_read_gate.cancel(run_id, call_id)
        raise
    finally:
        revoke_ticket = getattr(proxy_instance, "revoke_binding_ticket", None)
        if binding_ticket and callable(revoke_ticket):
            revoke_ticket(binding_ticket)


# Raw (still encoded) bytes read past the decoded cap before the body is called truncated:
# deflate can emit almost nothing per input byte, so the wire read is bounded too.
_RAW_READ_SLACK = 65_536
# Output bound of one decompression step, at every stage of a stacked encoding.
_INFLATE_PIECE = 65_536
_SUPPORTED_CODINGS = frozenset({"gzip", "x-gzip", "deflate"})
_MAX_STACKED_CODINGS = 4


class _BodyFull(Exception):
    """The decoded body passed the cap."""


class _Inflater:
    """One bounded incremental decoder of a gzip or deflate layer."""

    def __init__(self, coding: str) -> None:
        self._gzip = coding != "deflate"
        self._obj = zlib.decompressobj(zlib.MAX_WBITS | 16 if self._gzip else zlib.MAX_WBITS)
        self._first = True

    def pieces(self, data: bytes) -> Iterator[bytes]:
        """The output of `data`, at most _INFLATE_PIECE bytes per piece; the rest of the input
        waits in `unconsumed_tail` until the consumer has taken the piece."""
        while data:
            if self._obj.eof:
                # The layer's stream has ended: bytes after it are dropped, never left to
                # pile up in zlib's unused_data.
                return
            try:
                piece = self._obj.decompress(data, _INFLATE_PIECE)
            except zlib.error:
                if self._gzip or not self._first:
                    raise
                # A raw deflate stream without the zlib header (as httpx accepts).
                self._obj = zlib.decompressobj(-zlib.MAX_WBITS)
                piece = self._obj.decompress(data, _INFLATE_PIECE)
            self._first = False
            data = self._obj.unconsumed_tail
            if piece:
                yield piece
            elif not data:
                break

    def drain(self) -> Iterator[bytes]:
        """What is still buffered once the input has ended, in bounded pieces."""
        while True:
            piece = self._obj.decompress(b"", _INFLATE_PIECE)
            if not piece:
                break
            yield piece
        rest = self._obj.flush()
        if rest:
            yield rest


def _read_capped(response: httpx.Response, limit: int) -> tuple[bytes, bool]:
    """At most `limit` decoded body bytes, and whether the body was longer.

    The limit holds before decompression: raw bytes are read with `iter_raw` and every layer
    of the Content-Encoding (stacked ones too, e.g. "gzip, deflate", decoded in reverse order)
    is inflated in pieces of at most _INFLATE_PIECE bytes that the next layer consumes before
    more is decoded, so a small compressed response never expands past `limit` (plus one
    piece) in memory. Encodings other than identity, gzip and deflate (which this client
    neither advertises nor can decode) are a decoding error, as with httpx's own decoder."""
    codings = [
        coding.strip().lower()
        for coding in response.headers.get_list("content-encoding", split_commas=True)
        if coding.strip() and coding.strip().lower() != "identity"
    ]
    if response.is_stream_consumed:
        # Already read in full before this point (a transport or hook read it): nothing is
        # left to bound, only to cut.
        content = response.content
        return content[:limit], len(content) > limit
    if not codings:
        chunks: list[bytes] = []
        size = 0
        for chunk in response.iter_raw():
            chunks.append(chunk)
            size += len(chunk)
            if size > limit:
                return b"".join(chunks)[:limit], True
        return b"".join(chunks), False
    if len(codings) > _MAX_STACKED_CODINGS or not set(codings) <= _SUPPORTED_CODINGS:
        raise httpx.DecodingError(
            f"unsupported content-encoding: {', '.join(codings)}", request=response.request
        )
    stages = [_Inflater(coding) for coding in reversed(codings)]
    out = bytearray()

    def emit(index: int, data: bytes) -> None:
        if index == len(stages):
            out.extend(data)
            if len(out) > limit:
                raise _BodyFull
            return
        for piece in stages[index].pieces(data):
            emit(index + 1, piece)

    raw_size = 0
    try:
        for chunk in response.iter_raw():
            raw_size += len(chunk)
            emit(0, chunk)
            if raw_size > limit + _RAW_READ_SLACK:
                return bytes(out[:limit]), True
        for index, stage in enumerate(stages):
            for piece in stage.drain():
                emit(index + 1, piece)
    except _BodyFull:
        return bytes(out[:limit]), True
    except zlib.error as exc:
        raise httpx.DecodingError(str(exc), request=response.request) from exc
    return bytes(out), False


def _cookies_for_url(cookies: httpx.Cookies, url: str) -> httpx.Cookies:
    """Keep host-only cookies on their exact host before HTTPX selects path and secure flags."""
    host = httpx.URL(url).raw_host.decode("ascii")
    selected = httpx.Cookies()
    effective = eff_request_host(Request(str(httpx.URL(url))))[1]
    for cookie in cookies.jar:
        if cookie.domain_specified or cookie.domain == host:
            projected = copy(cookie)
            if not projected.domain_specified:
                projected.domain = effective
            selected.jar.set_cookie(projected)
    return selected


def _update_session_cookies(
    cookies: httpx.Cookies, selected: httpx.Cookies, response: httpx.Response
) -> None:
    # CookieJar uses synthetic domains for single-label hosts. Persist the wire host
    # instead, so a cookie for "service" cannot collide with one for "service.local".
    host = response.request.url.raw_host.decode("ascii")
    selected.extract_cookies(response)
    for cookie in list(cookies.jar):
        if cookie.domain_specified or cookie.domain == host:
            cookies.jar.clear(cookie.domain, cookie.path, cookie.name)
    for cookie in selected.jar:
        stored = copy(cookie)
        if not stored.domain_specified:
            stored.domain = host
        cookies.jar.set_cookie(stored)


def _pairs(items: Any) -> list[dict[str, str]]:
    return [{"name": str(name), "value": str(value)} for name, value in items]


def _query(url: str) -> list[dict[str, Any]]:
    seen: dict[str, int] = {}
    query = []
    for name, value in parse_qsl(urlsplit(url).query, keep_blank_values=True):
        query.append({"name": name, "value": value, "occurrence": seen.get(name, 0)})
        seen[name] = seen.get(name, 0) + 1
    return query


@dataclass(frozen=True)
class CapturedRecord:
    """A display view of the persisted dictionary, classified by response availability."""

    raw: Record

    @staticmethod
    def from_record(record: Record) -> _ResponseCapture | _FailedCapture:
        response = record["response"]
        if response is None:
            return _FailedCapture(record, record["execution"]["error"])
        return _ResponseCapture(record, response)

    @property
    def reference_label(self) -> str:
        return _reference_label(self.raw)


@dataclass(frozen=True)
class _FailedCapture(CapturedRecord):
    error: str | None


@dataclass(frozen=True)
class _ResponseCapture(CapturedRecord):
    response: Record

    @property
    def duration_ms(self) -> int:
        return self.raw["timing"]["duration_ms"]

    @property
    def body_text(self) -> str:
        return self.response["body"]["text"]


@dataclass(frozen=True)
class DisplayRedactor:
    """Credential masking shared by all display operations on the selected records."""

    secrets: tuple[str, ...]

    @classmethod
    def from_records(cls, *records: Record) -> DisplayRedactor:
        secrets = set(harvest_record_secrets(records, min_length=1))
        # Report-oriented harvesting skips short tokens. HTTP reflection has no minimum.
        for record in records:
            for part in ("request", "response"):
                for h in (record.get(part) or {}).get("headers", ()):
                    name, value = h["name"].lower(), h["value"]
                    if name in {"cookie", "set-cookie"}:
                        pairs = value.split(";") if name == "cookie" else [value.partition(";")[0]]
                        for pair in pairs:
                            token = pair.partition("=")[2].strip()
                            secrets.update((token, token.strip('"')))
                    elif is_sensitive_name(name):
                        secrets.add(value)
                        if value.lower().startswith(("basic ", "bearer ")):
                            secrets.add(value.partition(" ")[2].strip())
        return cls(tuple(sorted(secrets - {"", MASK}, key=len, reverse=True)))

    def mask(self, text: str) -> str:
        return mask_known_secrets(text, self.secrets)

    def display_response(self, response: Record) -> Record:
        secrets = self.secrets
        body = response["body"]
        text = body["text"]
        if secrets and "\\" in text:
            # JSON can represent reflected credentials with escapes.
            try:
                document = json.loads(text)
            except (ValueError, RecursionError):
                pass
            else:
                decoded = json.dumps(document, ensure_ascii=False)
                encoded = tuple(json.dumps(secret, ensure_ascii=False)[1:-1] for secret in secrets)
                masked = mask_known_secrets(decoded, encoded)
                if masked != decoded:
                    text = masked
        text = self.mask(text)
        if secrets and body.get("truncated"):
            # Complete matches must be removed before cutting off a possible partial token.
            tail = len(secrets[0]) - 1
            if tail:
                text = text[: max(0, len(text) - tail)]
        return {**response, "body": {**body, "text": text}}

    @classmethod
    def compare(cls, baseline: _ResponseCapture, test: _ResponseCapture) -> str:
        redactor = cls.from_records(baseline.raw, test.raw)
        raw_equal = baseline.body_text == test.body_text
        comparison = _compare(
            redactor.display_response(baseline.response),
            redactor.display_response(test.response),
            [baseline.duration_ms, test.duration_ms],
            raw_equal,
        )
        return redactor.mask(comparison)


def _display_secrets(*records: Record) -> tuple[str, ...]:
    return DisplayRedactor.from_records(*records).secrets


def display_secrets(*records: Record) -> tuple[str, ...]:
    """The credential values these records hold, longest first: what an HTTP tool masks
    before it shows a response to the model."""
    return _display_secrets(*records)


def display_body_text(record: Record, secrets: tuple[str, ...]) -> str:
    """The response body of a record as an HTTP tool would show it with these secrets masked."""
    response = record.get("response")
    if not isinstance(response, dict):
        return ""
    return _display_response(response, secrets)["body"]["text"]


def _display_response(response: Record, secrets: tuple[str, ...]) -> Record:
    return DisplayRedactor(secrets).display_response(response)


def _summary(record: Record) -> str:
    capture = CapturedRecord.from_record(record)
    request = record["request"]
    redactor = DisplayRedactor.from_records(record)
    lines = [
        f"transaction_id: {record['transaction_id']}",
        f"{request['method']} {redactor.mask(mask_url(request['url']))}",
    ]
    if isinstance(capture, _FailedCapture):
        lines.append(f"request failed: {capture.error}")
        return redactor.mask("\n".join(lines))
    response = redactor.display_response(capture.response)
    body = response["body"]
    reason = redactor.mask(response["reason"])
    lines.append(
        f"{response['http_version']} {response['status']} {reason} "
        f"({capture.duration_ms} ms)"
    )
    lines.extend(redactor.mask(line) for line in _header_lines(response))
    lines.extend(["", body["text"][:PREVIEW_CHARS]])
    notes = [f"body: {body['bytes']} bytes"]
    if body["truncated"]:
        notes.append("capture truncated at the size limit")
    if len(body["text"]) > PREVIEW_CHARS:
        notes.append(
            "preview shortened; use http_extract with this transaction_id: part=search "
            "(substring or regex) to find text in a large body, then part=body offset/length"
        )
    lines.append(f"[{'; '.join(notes)}]")
    return "\n".join(lines)


def _header_lines(response: Record) -> list[str]:
    """모델에 보여 줄 응답 헤더. 자격 증명 헤더 값은 가리고 원본은 저장소에만 남긴다."""
    return [f"{h['name']}: {mask_header_value(h['name'], h['value'])}" for h in response["headers"]]


# --------------------------------------------------------------------------- 추출


def _extract_tool(store: TransactionStore) -> ToolSpec:
    def handler(arguments: dict[str, Any], context: ToolContext) -> ToolOutput:
        record, error = _stored_capture(
            store,
            context.run_id,
            arguments["transaction_id"],
            arguments.get("source_worker_run_id"),
        )
        if record is None:
            # The message is already bounded by `_stored_capture`; the bound checks it again
            # after the executor's masking.
            return ToolOutput(error, is_error=True, public_bound=_LOOKUP_ERROR_BOUND)
        # The host remembers which transaction this call read, so a finding that cites this
        # call can be bound to the capture itself (report_finding).
        store.note_read_call(context.run_id, context.call_id, arguments["transaction_id"])
        label = record.reference_label
        redactor = DisplayRedactor.from_records(record.raw)
        response = redactor.display_response(record.response)
        try:
            if arguments["part"] == "json":
                # Serialized whole; the cut is the bound's projection, after the last masking.
                text, shape = _extract_json(response, arguments)
                return ToolOutput(
                    f"{label}{redactor.mask(text)}",
                    public_bound=PublicBound(
                        JSON_PART_MAX_BYTES, JSON_OVERFLOW, project=fit_json_part(shape)
                    ),
                )
            text = _extract(response, arguments)
        except (PointerError, ValueError, re.error) as exc:
            return ToolOutput(
                redactor.mask(f"{label}{_EXTRACT_FAILED}{exc}"),
                is_error=True,
                public_bound=_EXTRACT_ERROR_BOUND,
            )
        return ToolOutput(f"{label}{redactor.mask(text)}")

    return ToolSpec(
        name="http_extract",
        description=(
            "Read part of a stored HTTP response without sending a request. part: status | "
            "headers | header (needs name) | body (offset, length) | json (needs pointer, an "
            "RFC 6901 JSON Pointer into the JSON body) | regex (needs pattern) | search (needs "
            "pattern; substring by default, regex=true for a regular expression; returns each "
            "match offset with context chars before/after, at most max_matches matches from "
            "offset). For a large body such as a JavaScript bundle or long HTML, do not read "
            "it sequentially with part=body: search for the routes, paths or keywords you need "
            "and read only the surrounding range. The "
            "transaction_id may be one of this worker's calls or a transaction captured by an "
            "earlier worker/round of this run: it is then returned as a labeled read-only "
            "reference (no request is sent; use source_worker_run_id only if the id is "
            "ambiguous). Use this instead of refetching earlier responses."
        ),
        parameters={
            "type": "object",
            "properties": {
                "transaction_id": _ID_SCHEMA,
                "source_worker_run_id": _SOURCE_SCHEMA,
                "part": {
                    "type": "string",
                    "enum": ["status", "headers", "header", "body", "json", "regex", "search"],
                },
                "name": {"type": "string"},
                "pointer": {"type": "string"},
                "pattern": {"type": "string", "maxLength": MAX_PATTERN_CHARS},
                "regex": {
                    "type": "boolean",
                    "default": False,
                    "description": "part=search: treat pattern as a regular expression",
                },
                "ignore_case": {"type": "boolean", "default": False},
                "context": {
                    "type": "integer",
                    "minimum": 0,
                    "maximum": SEARCH_MAX_CONTEXT,
                    "default": SEARCH_DEFAULT_CONTEXT,
                    "description": "part=search: characters shown before and after each match",
                },
                "max_matches": {
                    "type": "integer",
                    "minimum": 1,
                    "maximum": MAX_MATCHES,
                    "default": SEARCH_DEFAULT_MATCHES,
                },
                "offset": {"type": "integer", "minimum": 0, "default": 0},
                "length": {
                    "type": "integer",
                    "minimum": 1,
                    "maximum": MAX_SLICE_CHARS,
                    "default": PREVIEW_CHARS,
                },
            },
            "required": ["transaction_id", "part"],
            "additionalProperties": False,
        },
        handler=handler,
    )


def _stored_record(
    store: TransactionStore,
    run_id: str,
    transaction_id: str,
    source_worker_run_id: str | None = None,
) -> tuple[Record | None, str]:
    capture, error = _stored_capture(store, run_id, transaction_id, source_worker_run_id)
    return (capture.raw if capture is not None else None), error


def _stored_capture(
    store: TransactionStore,
    run_id: str,
    transaction_id: str,
    source_worker_run_id: str | None = None,
) -> tuple[_ResponseCapture | None, str]:
    """워커 로컬 → (미스 시) 같은 실행의 이전 워커 참조 순으로 응답이 있는 레코드를 찾는다.

    선택자(`source_worker_run_id`)가 있으면 로컬을 건너뛰지 않되, 로컬 hit는 로컬이 우선한다.
    """
    record = store.get(run_id, transaction_id)
    if record is None:
        record, error = store.resolve_reference(run_id, transaction_id, source_worker_run_id)
        if record is None:
            return None, _lookup_failure(error, store.ids(run_id))
    capture = CapturedRecord.from_record(record)
    if isinstance(capture, _FailedCapture):
        error = mask_text(str(capture.error), DisplayRedactor.from_records(record).secrets)
        return None, f"transaction {transaction_id} has no response: {error}"
    return capture, ""


def _cut_chars(text: str, limit: int) -> str:
    """At most `limit` chars; a cut ends with `…` inside the limit."""
    return text if len(text) <= limit else text[: limit - 1] + "…"


def _lookup_failure(error: str, local_ids: list[str]) -> str:
    """The resolver's reason and the most recently stored local IDs, both bounded.

    Listing every ID a worker holds grew without limit (RFC 6 section 5). The newest
    `LOOKUP_LISTED_IDS` are listed in storage order; the rest are only counted.
    """
    shown = local_ids[-LOOKUP_LISTED_IDS:]
    listing = ", ".join(shown) or "none"
    hidden = len(local_ids) - len(shown)
    more = f"; {hidden} more not listed" if hidden else ""
    return f"{_cut_chars(error, MAX_ERROR_MESSAGE_CHARS)}; stored: {listing}{more}"


def _fit_label(label: str) -> str:
    """A label line of at most `MAX_LABEL_CHARS`, else its fixed clause without identifiers."""
    if len(label) <= MAX_LABEL_CHARS:
        return label
    return _REFERENCE_CLAUSE + "\n"


def json_shape(value: Any) -> str:
    """Host-made shape line of a parsed JSON value: its type and, for containers, its size."""
    if isinstance(value, dict):
        return f"[json shape: object with {len(value)} members]"
    if isinstance(value, list):
        return f"[json shape: array with {len(value)} items]"
    if isinstance(value, bool):
        return "[json shape: boolean]"
    if isinstance(value, (int, float)):
        return "[json shape: number]"
    if value is None:
        return "[json shape: null]"
    return "[json shape: string]"


def _json_cut_marker(shown: int, total: int) -> str:
    return f"[json value cut: {shown} of {total} chars shown; use a deeper pointer]"


def fit_json_part(shape: str) -> Callable[[str], str]:
    """Projection of a masked `http_extract part=json` result: `label + value`.

    Runs inside the executor's rule 2.1, after its masking. The value is one line (JSON
    escapes every newline), so the label is everything up to the last newline. The value is
    kept whole when it has at most `MAX_SLICE_CHARS` chars and the text fits
    `JSON_PART_MAX_BYTES`; otherwise its longest prefix that satisfies both is kept, followed
    by a marker line naming the shown and the full size and by the shape line. Steps 2 to 4
    of the rule then check the cut text.
    """

    def project(text: str) -> str:
        head, newline, value = text.rpartition("\n")
        label = _fit_label(head + newline)
        full = label + value
        if len(value) <= MAX_SLICE_CHARS and len(full.encode("utf-8")) <= JSON_PART_MAX_BYTES:
            return full
        # The marker for K = N is the longest one this value can get.
        tail = f"\n{_json_cut_marker(len(value), len(value))}\n{shape}"
        budget = JSON_PART_MAX_BYTES - len((label + tail).encode("utf-8"))
        prefix = value[:MAX_SLICE_CHARS]
        encoded = prefix.encode("utf-8")
        if len(encoded) > budget:
            # Cut on a character boundary: drop a partial trailing UTF-8 sequence.
            prefix = encoded[: max(budget, 0)].decode("utf-8", errors="ignore")
        return f"{label}{prefix}\n{_json_cut_marker(len(prefix), len(value))}\n{shape}"

    return project


def _fit_extract_error(text: str) -> str:
    """Projection of a masked extraction error: label, fixed prefix, 300 chars of message."""
    at = text.find(_EXTRACT_FAILED)
    if at < 0:
        # Masking rewrote the fixed prefix; the overflow text is emitted instead.
        raise ValueError("extract error prefix not found")
    label, message = text[:at], text[at + len(_EXTRACT_FAILED) :]
    return f"{_fit_label(label)}{_EXTRACT_FAILED}{_cut_chars(message, MAX_ERROR_MESSAGE_CHARS)}"


_EXTRACT_ERROR_BOUND = PublicBound(
    EXTRACT_ERROR_MAX_BYTES, EXTRACT_ERROR_OVERFLOW, project=_fit_extract_error
)
# A lookup failure has no label and no prefix: `_stored_capture` composes it within bounds.
_LOOKUP_ERROR_BOUND = PublicBound(EXTRACT_ERROR_MAX_BYTES, EXTRACT_ERROR_OVERFLOW)


def _reference_label(record: Record) -> str:
    """참조 레코드이면 신규 요청이 아님을 밝히는 머리말(아니면 빈 문자열)."""
    ref = record.get(REFERENCE_KEY)
    if not isinstance(ref, dict):
        return ""
    return (
        "[read-only reference to an earlier capture; NO HTTP request was sent: "
        f"source_worker_run_id={mask_text(str(ref['source_worker_run_id']))} "
        f"intent_id={mask_text(str(ref['source_intent_id']))} "
        f"transaction_id={mask_text(str(ref['source_transaction_id']))}]\n"
    )


def _extract_json(response: Record, arguments: dict[str, Any]) -> tuple[str, str]:
    """The whole serialized value at `pointer` and its shape line. Never cut here."""
    try:
        document = json.loads(response["body"]["text"])
    except json.JSONDecodeError as exc:
        raise ValueError(f"response body is not JSON: {exc.msg}") from exc
    value = resolve_pointer(document, _required(arguments, "pointer"))
    return json.dumps(value, ensure_ascii=False), json_shape(value)


def _extract(response: Record, arguments: dict[str, Any]) -> str:
    part = arguments["part"]
    text = response["body"]["text"]
    if part == "status":
        return f"{response['status']} {response['reason']}"
    if part == "headers":
        return "\n".join(_header_lines(response))
    if part == "header":
        name = _required(arguments, "name").lower()
        values = [
            mask_header_value(h["name"], h["value"])
            for h in response["headers"]
            if h["name"].lower() == name
        ]
        return "\n".join(values) if values else f"header {name!r} is absent"
    if part == "body":
        offset = arguments.get("offset", 0)
        chunk = text[offset : offset + arguments.get("length", PREVIEW_CHARS)]
        return f"[chars {offset}-{offset + len(chunk)} of {len(text)}]\n{chunk}"
    if part == "json":
        return _extract_json(response, arguments)[0]
    if part == "search":
        return _search(text, arguments)
    spans, total, capped = _regex_spans(_required(arguments, "pattern"), 0, text, 0, MAX_MATCHES)
    if not spans:
        return "no match"
    lines = [f"{total}{'+' if capped else ''} match(es), showing up to {MAX_MATCHES}"]
    lines.extend(f"@{start}: {text[start:end][:300]}" for start, end in spans)
    return "\n".join(lines)


# Executed in a separate interpreter so a catastrophic-backtracking pattern can be killed:
# CPython's re has no timeout and a thread cannot be interrupted.
_REGEX_CHILD = r"""
import json, re, sys
job = json.loads(sys.stdin.read())
text = job["text"]
spans = []
total = 0
for m in re.compile(job["pattern"], job["flags"]).finditer(text, job["start"]):
    total += 1
    if len(spans) < job["limit"]:
        spans.append([m.start(), m.end()])
    if total >= job["cap"]:
        break
sys.stdout.write(json.dumps([spans, total]))
"""


def _check_regex(pattern: str, flags: int) -> None:
    """Reject invalid patterns and constructs with super-linear backtracking risk."""
    if not pattern:
        raise ValueError("pattern must not be empty")
    if len(pattern) > MAX_PATTERN_CHARS:
        raise ValueError(f"pattern exceeds {MAX_PATTERN_CHARS} characters")
    try:
        parsed = re._parser.parse(pattern, flags)  # type: ignore[attr-defined]
    except re.error as exc:
        raise ValueError(f"invalid regular expression: {exc}") from None
    constants = re._constants  # type: ignore[attr-defined]
    repeats = {constants.MAX_REPEAT, constants.MIN_REPEAT, constants.POSSESSIVE_REPEAT}

    def walk(items: Any, inside_unbounded: bool) -> None:
        for op, value in items:
            if op is constants.GROUPREF or op is constants.GROUPREF_EXISTS:
                raise ValueError("backreferences are not allowed in search patterns")
            if op in repeats:
                low, high, sub = value
                unbounded = high is constants.MAXREPEAT or high > 1000
                if unbounded and inside_unbounded:
                    raise ValueError(
                        "nested unbounded repetition (e.g. (a+)+) is not allowed; "
                        "simplify the pattern"
                    )
                walk(sub, inside_unbounded or unbounded)
            elif op is constants.SUBPATTERN:
                walk(value[-1], inside_unbounded)
            elif op is constants.BRANCH:
                for branch in value[1]:
                    walk(branch, inside_unbounded)
            elif op is constants.ASSERT or op is constants.ASSERT_NOT:
                walk(value[1], inside_unbounded)
            elif op is constants.ATOMIC_GROUP:
                walk(value, inside_unbounded)

    walk(parsed, False)


def _regex_spans(
    pattern: str, flags: int, text: str, start: int, limit: int
) -> tuple[list[tuple[int, int]], int, bool]:
    """Match spans from `start`: (first `limit` spans, counted total, total capped)."""
    _check_regex(pattern, flags)
    job = json.dumps(
        {
            "pattern": pattern,
            "flags": flags,
            "text": text,
            "start": start,
            "limit": limit,
            "cap": SEARCH_COUNT_CAP,
        }
    )
    try:
        done = subprocess.run(
            [sys.executable, "-I", "-S", "-c", _REGEX_CHILD],
            input=job,
            capture_output=True,
            text=True,
            encoding="utf-8",
            timeout=REGEX_TIMEOUT_S,
            check=False,
        )
    except subprocess.TimeoutExpired:
        raise ValueError(
            f"regex search exceeded {REGEX_TIMEOUT_S:g}s (pattern too expensive); use a "
            "substring search or a more specific pattern"
        ) from None
    except OSError as exc:
        raise ValueError(f"regex search unavailable: {exc}") from None
    if done.returncode != 0:
        raise ValueError("regex search failed")
    spans, total = json.loads(done.stdout)
    return [(int(a), int(b)) for a, b in spans], int(total), int(total) >= SEARCH_COUNT_CAP


def _substring_spans(
    needle: str, text: str, start: int, limit: int, ignore_case: bool
) -> tuple[list[tuple[int, int]], int, bool]:
    if not needle:
        raise ValueError("pattern must not be empty")
    haystack, folded = (text.casefold(), needle.casefold()) if ignore_case else (text, needle)
    if len(haystack) != len(text) or len(folded) != len(needle):
        # casefold changed lengths (e.g. "ß"): keep offsets exact through the guarded regex path
        return _regex_spans(re.escape(needle), re.IGNORECASE, text, start, limit)
    needle = folded
    spans: list[tuple[int, int]] = []
    total = 0
    position = haystack.find(needle, start)
    while position != -1 and total < SEARCH_COUNT_CAP:
        total += 1
        if len(spans) < limit:
            spans.append((position, position + len(needle)))
        position = haystack.find(needle, position + max(1, len(needle)))
    return spans, total, total >= SEARCH_COUNT_CAP


def _one_line(value: str) -> str:
    return value.replace("\\", "\\\\").replace("\r", "\\r").replace("\n", "\\n")


def _search(text: str, arguments: dict[str, Any]) -> str:
    """part=search: match offsets with surrounding context, bounded in count and size."""
    pattern = _required(arguments, "pattern")
    start = arguments.get("offset", 0)
    limit = min(arguments.get("max_matches", SEARCH_DEFAULT_MATCHES), MAX_MATCHES)
    context = min(arguments.get("context", SEARCH_DEFAULT_CONTEXT), SEARCH_MAX_CONTEXT)
    ignore_case = bool(arguments.get("ignore_case", False))
    if arguments.get("regex", False):
        spans, total, capped = _regex_spans(
            pattern, re.IGNORECASE if ignore_case else 0, text, start, limit
        )
    else:
        spans, total, capped = _substring_spans(pattern, text, start, limit, ignore_case)
    scope = f"chars {start}-{len(text)} of {len(text)}"
    if not spans:
        return f"[search {scope}] no match"
    header = (
        f"[search {scope}] {total}{'+' if capped else ''} match(es), showing {{shown}}; "
        "each line: @start-end: …before[[match]]after…"
    )
    lines: list[str] = []
    # Reserve room for the header and the two trailer notes so the whole output stays bounded.
    used = len(header) + 200
    shown = 0
    for begin, end in spans:
        before = text[max(0, begin - context) : begin]
        matched = text[begin:end]
        if len(matched) > SEARCH_MATCH_PREVIEW:
            matched = matched[:SEARCH_MATCH_PREVIEW] + "…"
        after = text[end : end + context]
        line = (
            f"@{begin}-{end}: {'…' if begin - context > 0 else ''}{_one_line(before)}"
            f"[[{_one_line(matched)}]]{_one_line(after)}{'…' if end + context < len(text) else ''}"
        )
        if used + len(line) + 1 > MAX_SLICE_CHARS:
            break
        lines.append(line)
        used += len(line) + 1
        shown += 1
    if shown < len(spans):
        lines.append(f"[output limit {MAX_SLICE_CHARS} chars reached after {shown} match(es)]")
    if shown and (shown < total or capped):
        lines.append(
            f"[more matches: repeat with offset={spans[shown - 1][1]} or narrow the pattern]"
        )
    return "\n".join([header.format(shown=shown), *lines])


def _required(arguments: dict[str, Any], key: str) -> str:
    if key not in arguments:
        raise ValueError(f"part={arguments['part']} requires '{key}'")
    return arguments[key]


# --------------------------------------------------------------------------- 비교


def _compare_tool(store: TransactionStore) -> ToolSpec:
    def handler(arguments: dict[str, Any], context: ToolContext) -> ToolOutput:
        baseline_rec, error = _stored_capture(
            store,
            context.run_id,
            arguments["baseline_id"],
            arguments.get("baseline_source_worker_run_id"),
        )
        if baseline_rec is None:
            return ToolOutput(error, is_error=True)
        test_rec, error = _stored_capture(
            store,
            context.run_id,
            arguments["test_id"],
            arguments.get("test_source_worker_run_id"),
        )
        if test_rec is None:
            return ToolOutput(error, is_error=True)
        prefix = ""
        if label := baseline_rec.reference_label:
            prefix += f"baseline: {label}"
        if label := test_rec.reference_label:
            prefix += f"test: {label}"
        return ToolOutput(prefix + DisplayRedactor.compare(baseline_rec, test_rec))

    return ToolSpec(
        name="http_compare",
        description=(
            "Compare two stored HTTP responses (baseline vs test): status, headers, body size "
            "and content. A difference is an observation, not proof of a vulnerability. "
            "Either id may be an earlier worker's transaction of this run (labeled read-only "
            "reference; no request is sent)."
        ),
        parameters={
            "type": "object",
            "properties": {
                "baseline_id": _ID_SCHEMA,
                "test_id": _ID_SCHEMA,
                "baseline_source_worker_run_id": _SOURCE_SCHEMA,
                "test_source_worker_run_id": _SOURCE_SCHEMA,
            },
            "required": ["baseline_id", "test_id"],
            "additionalProperties": False,
        },
        handler=handler,
    )


def _compare(baseline: Record, test: Record, timing: list[int], raw_equal: bool) -> str:
    lines = [
        _line("status", baseline["status"], test["status"]),
        _line("body_bytes", baseline["body"]["bytes"], test["body"]["bytes"]),
        f"duration_ms: baseline={timing[0]} test={timing[1]} (single samples; not a timing test)",
    ]
    base_headers, test_headers = _header_map(baseline), _header_map(test)
    for name in sorted(base_headers.keys() | test_headers.keys()):
        if base_headers.get(name) != test_headers.get(name):
            left, right = _shown_values(name, base_headers), _shown_values(name, test_headers)
            note = " (masked values differ)" if left == right else ""
            lines.append(f"header {name}: baseline={left!r} test={right!r}{note}")
    base_text, test_text = baseline["body"]["text"], test["body"]["text"]
    if base_text == test_text:
        lines.append("body: identical" if raw_equal else "body: differs in withheld content")
        return "\n".join(lines)
    try:
        diffs = list(_json_diff(json.loads(base_text), json.loads(test_text), ""))
    except json.JSONDecodeError:
        lines.append("body: differs (not both JSON; use http_extract to inspect)")
        return "\n".join(lines)
    lines.append(f"body: JSON differs at {len(diffs)} location(s), showing up to {MAX_DIFFS}")
    lines.extend(diffs[:MAX_DIFFS])
    return "\n".join(lines)


def _line(label: str, baseline: Any, test: Any) -> str:
    verdict = "same" if baseline == test else "DIFFERENT"
    return f"{label}: baseline={baseline} test={test} ({verdict})"


def _header_map(response: Record) -> dict[str, list[str]]:
    headers: dict[str, list[str]] = {}
    for header in response["headers"]:
        headers.setdefault(header["name"].lower(), []).append(header["value"])
    return headers


def _shown_values(name: str, headers: dict[str, list[str]]) -> list[str] | None:
    values = headers.get(name)
    return None if values is None else [mask_header_value(name, value) for value in values]


def _json_diff(baseline: Any, test: Any, pointer: str) -> Any:
    """값이 다른 위치를 JSON Pointer로 나열한다. 배열 순서는 정렬하지 않는다(day2 7.2)."""
    if isinstance(baseline, dict) and isinstance(test, dict):
        for key in sorted(baseline.keys() | test.keys()):
            child = f"{pointer}/{key.replace('~', '~0').replace('/', '~1')}"
            if key not in baseline:
                yield f"{child}: only in test"
            elif key not in test:
                yield f"{child}: only in baseline"
            else:
                yield from _json_diff(baseline[key], test[key], child)
    elif isinstance(baseline, list) and isinstance(test, list) and len(baseline) == len(test):
        for index, (left, right) in enumerate(zip(baseline, test, strict=True)):
            yield from _json_diff(left, right, f"{pointer}/{index}")
    elif baseline != test:
        left = json.dumps(baseline, ensure_ascii=False)[:120]
        right = json.dumps(test, ensure_ascii=False)[:120]
        yield f"{pointer or '/'}: baseline={left} test={right}"
