"""Verified, run-local account context handoff between workers."""

from __future__ import annotations

import json
import re
import unicodedata
from collections.abc import Callable, Iterator, Mapping
from contextlib import contextmanager, suppress
from copy import deepcopy
from dataclasses import dataclass, replace
from datetime import UTC, datetime, timedelta
from threading import Lock
from typing import TYPE_CHECKING, Any, Protocol
from uuid import UUID
from weakref import WeakKeyDictionary

from jsonschema import Draft202012Validator

from base_harness.call_scope import (
    CallScope,
    HostPolicyEvent,
    current_scope,
    report_host_policy_event,
)
from base_harness.protocols import OracleAuthorize
from base_harness.tools.auth import (
    PUBLIC_AUTH_REASONS,
    AuthContextError,
    AuthContextStore,
    CredentialVariant,
    canonical_http_origin,
    public_auth_reason,
)
from base_harness.tools.transactions import TransactionStore
from base_harness.types import (
    CompactionPolicy,
    PolicyDecision,
    ToolContext,
    ToolOutput,
    ToolSpec,
)

from .http import RecordedSendRefused

if TYPE_CHECKING:
    from base_harness.bola_read_gate import BolaReadGate

LEASE_EXPIRED_MESSAGE = (
    "Account context lease expired; call auth_context_handoff with action='revalidate' "
    "(not browser_login)"
)
AWAITING_PUBLICATION_MESSAGE = (
    "Account context is logged in but awaiting publication by its login worker; retry "
    "auth_context_handoff with action='acquire' shortly (not browser_login)"
)
NO_CONTEXT_MESSAGE = "No verified account context is available"
# Binding refusals are fixed text: the bound account's label is never echoed (BUG-15), so a
# worker that guessed or was handed a context ID learns nothing about whose context it is.
CONTEXT_ID_AS_ACCOUNT_MESSAGE = (
    "account_id received an auth_context_id instead of a login account_id; pass the account "
    "label the planner listed or this tool returned"
)
ACCOUNT_MISMATCH_MESSAGE = (
    "account_id does not match the account bound to this auth_context_id; publish with the "
    "account_id used for its browser_login"
)
LEASE_FRESH_MESSAGE = (
    "Account context lease is still fresh and needs no revalidation; call "
    "auth_context_handoff with action='acquire'"
)
# publish of the account's own context while its lease is fresh: nothing to publish (no
# identity GET was reserved, so verify_account would only say "not the scoped check").
PUBLISH_LEASE_FRESH_MESSAGE = (
    "Account context is already published and its lease is still fresh; no publish is "
    "needed: use this auth_context_id as is, or acquire it again later (not browser_login)"
)
# `ensure` (Iter42 slice 2): fixed text only, like every other refusal of this tool.
ENSURE_UNAVAILABLE_MESSAGE = (
    "action='ensure' is unavailable in this run; use acquire, revalidate and publish"
)
ENSURE_ACCOUNT_REQUIRED_MESSAGE = (
    "ensure without account_id needs exactly one account login on this origin; pass the "
    "account label the planner listed or this tool returned"
)
ENSURE_BUSY_MESSAGE = (
    "Account context is busy with another identity check; retry auth_context_handoff with "
    "action='ensure' shortly (not browser_login)"
)
# The identity GET ensure would send is already reserved on the context by another call (a
# GET still in flight, or another worker's completed GET awaiting its own publish). Nothing
# was sent or spent. Fixed text.
ENSURE_IDENTITY_PENDING_MESSAGE = (
    f"{NO_CONTEXT_MESSAGE}: identity attempt is pending; another identity "
    "GET of this account is awaiting publication, so nothing was sent and no approval was "
    "spent. Retry auth_context_handoff with action='ensure' shortly or acquire (not "
    "browser_login)"
)
# Appended to a guard refusal of ensure's identity GET for a missing or other-intent grant.
# The block code prefix (`blocked by policy [permission:CODE]`) is kept intact. Fixed text:
# never the other intent's grant, URL or reference.
ENSURE_PERMISSION_HINT = (
    " (ensure sends this account's identity GET as your own http_request GET, so it needs "
    "an http_request GET approval of the identity endpoint mapped to your intent in "
    "permission_intents; tell the planner to map this intent to that approval. Do not log "
    "in again)"
)
_ENSURE_PERMISSION_CODES = ("PERMISSION_OTHER_INTENT", "PERMISSION_NOT_GRANTED")
# The same text the executor returns when it blocks a direct http_request call.
XSS_GET_SCOPE_BLOCK = "blocked by XSS exact GET scope"
BOLA_READ_CLAIM_BLOCK = "blocked by BOLA read case grant"
# A host GET rides on the calling worker's own http_request: none in its tools, or a GET its
# (possibly narrowed) http_request schema would not accept, sends nothing. Fixed text.
HTTP_REQUEST_TOOL = "http_request"
HTTP_REQUEST_UNAVAILABLE_BLOCK = (
    "blocked: http_request is not among this worker's tools, so the host sends no GET for it"
)
HTTP_REQUEST_SCOPE_BLOCK = "blocked: the GET does not fit this worker's http_request tool"
# The executor stopped waiting for this call, or too little of its time is left to start
# another request: nothing is sent (no request outlives its call).
CALL_TIME_EXHAUSTED = (
    "not started: this tool call has no time left for another request; nothing was sent"
)
MIN_REQUEST_SECONDS = 0.5
# Coverage Unlock seam (RFC section 5): the only header a host tool may add to a host GET, and
# its one value shape (an http(s) origin; the CORS probe uses a per-run name under .invalid).
# Both refusals are checked before any gate, grant or request. Fixed text.
HOST_GET_EXTRA_HEADERS = frozenset({"origin"})
HOST_GET_HEADER_REFUSED = (
    "blocked: a host GET may add only one Origin header holding an http(s) origin; nothing "
    "was sent"
)
HOST_GET_VARIANT_REFUSED = (
    "blocked: a credential variant needs the auth_context_id it varies; nothing was sent"
)
_HOST_ORIGIN_VALUE = re.compile(
    r"https?://[A-Za-z0-9](?:[A-Za-z0-9.-]{0,251}[A-Za-z0-9])?(?::\d{1,5})?"
)
# What an ensure's identity GET showed (EnsureOutcome.identity; browser_login reports the
# two failures as `identity_check`). Logged strings: a compatibility contract.
IDENTITY_VERIFIED = "verified"
IDENTITY_UNVERIFIED = "unverified"
IDENTITY_INVALIDATED = "invalidated"
ENSURE_DESCRIPTION = (
    " Prefer action='ensure' (origin and account_id): one call returns a fresh lease, or "
    "the host itself sends the one identity GET and publishes it for an expired lease or "
    "for your own unpublished browser_login, under the same scope and approval as your "
    "http_request GET of that endpoint. Omit account_id only when one account has logged in "
    "on the origin. ensure never logs in; its refusals match acquire's."
)
# Why acquire or revalidate found no usable context, by `AuthContextStore` account state.
# Each keeps the NO_CONTEXT_MESSAGE lead-in (the tool description's "no verified account
# context", after which browser_login may log in again) and names the account's actual
# state. Fixed text only: no account name, context ID, principal or credential.
_NO_CONTEXT_DETAIL = {
    "missing": (
        "no login or published context exists for this account_id on this origin; use the "
        "account label the planner listed or this tool returned, or log in with browser_login"
    ),
    "invalidated": (
        "the account context was invalidated; browser_login may log the account in again"
    ),
    "unpublished_expired": (
        "the account's login was never published in time; browser_login may log it in again"
    ),
    "revalidation_exhausted": (
        "the identity check retry limit was reached; browser_login may log the account in again"
    ),
}
# Host-authored publish refusals raised in this module; each is fixed text.
_PUBLIC_PUBLISH_REASONS = frozenset({
    "account binding no longer available",
    "invalid account or origin",
    "identity transaction is not in this worker",
    "identity response does not match context",
    "identity response was incomplete",
    "identity response has no timestamp zone",
    "identity response is stale",
    "ambiguous identity response",
    "identity principal mismatch",
    "unknown handoff action",
    "identity request was not answered",
})


def _ensure_refusal(refusal: str) -> str:
    """A host GET refusal of ensure's identity GET, with the permission_intents remediation
    when the guard found no grant of this worker's intent for it."""
    if any(f"[permission:{code}]" in refusal for code in _ENSURE_PERMISSION_CODES):
        return refusal + ENSURE_PERMISSION_HINT
    return refusal


# BUG-28 (run 8edbb858): after the account contexts expired, later workers guessed the login
# form for 15 rounds although a browser_login had succeeded on that origin. A refusal that
# points to browser_login also names that verified recipe, when the run has one. Fixed text
# around the store's sanitized, allowlisted fields: no account, credential, token, principal or
# context ID.
LOGIN_RECIPE_HINT = (
    ". A browser_login already succeeded on this origin in this run with these non-secret "
    "form arguments (URLs without query or fragment); reuse them, adding this account's own "
    "credentials (user_id and password, or credential_id) and a new context_id: "
)
# Appended after the recipe when it holds no storage field (the sanitizer dropped it).
LOGIN_RECIPE_STORAGE_NOTE = (
    "; {fields} not recorded: derive it from the observed sessionStorage.setItem write"
)
_RECIPE_STORAGE_FIELDS = ("storage_key", "token_field")


def _no_context(
    state: str, auth: AuthContextStore | None = None, run_id: str = "", origin: str = "",
) -> str:
    detail = _NO_CONTEXT_DETAIL.get(state)
    if not detail:
        return NO_CONTEXT_MESSAGE
    message = f"{NO_CONTEXT_MESSAGE}: {detail}"
    recipe = auth.login_recipe(run_id, origin) if auth is not None and run_id else None
    if recipe:
        message += LOGIN_RECIPE_HINT + login_recipe_text(recipe)
    return message


def login_recipe_text(recipe: Mapping[str, Any]) -> str:
    """The recipe as one stable JSON object (sorted keys), as browser_login arguments, then
    which storage field it lacks, if any.

    Control, format (bidi), separator and private-use characters are written as JSON `\\u`
    escapes, so a selector cannot reorder or hide the surrounding text where it is displayed;
    the JSON still parses to the recorded value."""
    text = "".join(
        _json_escape(char) if unicodedata.category(char) in _ESCAPED_CATEGORIES else char
        for char in json.dumps(dict(recipe), sort_keys=True, ensure_ascii=False)
    )
    missing = [name for name in _RECIPE_STORAGE_FIELDS if name not in recipe]
    if missing:
        text += LOGIN_RECIPE_STORAGE_NOTE.format(fields=" and ".join(missing))
    return text


def _json_escape(char: str) -> str:
    """One character as JSON `\\u` escapes (a surrogate pair outside the BMP)."""
    return json.dumps(char, ensure_ascii=True)[1:-1]


# Cc, Cf (bidi controls among them), Zl, Zp, Co, Cs: never shown raw in a recipe hint.
_ESCAPED_CATEGORIES = frozenset({"Cc", "Cf", "Zl", "Zp", "Co", "Cs"})


def _refusal(exc: Exception) -> str:
    """The worker-visible reason a handoff failed: a fixed host reason or none (BUG-15).

    A JSON or UUID parse error, a missing record field or any message not authored here
    is reduced to the plain NO_CONTEXT_MESSAGE, so response text, tokens or cookies quoted
    by an exception never reach the worker."""
    if isinstance(exc, json.JSONDecodeError):
        reason = "identity response is not JSON"
    elif (
        type(exc) in (ValueError, AuthContextError)
        and len(exc.args) == 1 and exc.args[0] in _PUBLIC_PUBLISH_REASONS
    ):
        reason = exc.args[0]
    elif isinstance(exc, AuthContextError):
        reason = public_auth_reason(exc)
    else:
        reason = ""
    return f"{NO_CONTEXT_MESSAGE}: {reason}" if reason else NO_CONTEXT_MESSAGE


def _verified_principal(
    record: dict[str, Any], *, auth: AuthContextStore, origin: str, context_id: str,
    identity_field: str,
) -> str:
    """The canonical UUID principal of a stored identity GET, or a fixed refusal.

    The one validator of an identity transaction, shared by `publish` and `ensure` so the
    host-sent check can never be weaker than the worker's own: a GET under this context to
    the canonical origin's identity endpoint, the expected identity field, status 200, a
    complete captured body, a timezone-aware send time at most 60 s old, duplicate-free JSON
    and a canonical UUID `id`. Raises `ValueError` with a fixed reason (or a parse error)."""
    request = record["request"]
    response = record["response"]
    if (
        request.get("method") != "GET"
        or request.get("auth_context_id") != context_id
        or canonical_http_origin(request["url"]) != origin
        or auth.identity_field(context_id, request["url"]) != identity_field
        or not isinstance(response, dict)
        or response.get("status") != 200
    ):
        raise ValueError("identity response does not match context")
    body = response.get("body", {})
    if body.get("state") != "captured" or body.get("truncated"):
        raise ValueError("identity response was incomplete")
    captured_at = datetime.fromisoformat(record["execution"]["sent_at"])
    if captured_at.tzinfo is None:
        raise ValueError("identity response has no timestamp zone")
    age = datetime.now(UTC) - captured_at
    if not timedelta(0) <= age <= timedelta(minutes=1):
        raise ValueError("identity response is stale")

    def unique_pairs(pairs: list[tuple[str, Any]]) -> dict[str, Any]:
        result = dict(pairs)
        if len(result) != len(pairs):
            raise ValueError("ambiguous identity response")
        return result

    identity = json.loads(body["text"], object_pairs_hook=unique_pairs)
    principal_id = identity.get("id") if isinstance(identity, dict) else None
    try:
        canonical_principal = str(UUID(principal_id))
    except (TypeError, ValueError, AttributeError):
        canonical_principal = ""
    if not isinstance(principal_id, str) or canonical_principal != principal_id:
        raise ValueError("identity principal mismatch")
    return principal_id


class SendRecordedGet(Protocol):
    """Sends one GET through `send_recorded` with the composition root's HTTP bindings.

    The third argument is the producer call ID written to the record when it differs from the
    transaction. `credential_variant` is passed (as a keyword) only when a host verifier asked
    for one, so a sender written before the Coverage Unlock seam keeps working unchanged."""

    def __call__(
        self, arguments: dict[str, Any], context: ToolContext, producer_call_id: str = "", /,
        *, credential_variant: CredentialVariant | None = None,
    ) -> dict[str, Any]: ...


@dataclass(frozen=True, slots=True)
class HostGet:
    """What one `HostGetSender.get` did: a stored record, or a refusal with nothing sent.

    `approval_ref` / `approval_remaining` name the worker's http_request grant call the guard
    spent (empty when the run needs no grant); a self-authorizing tool returns them."""

    record: dict[str, Any] | None = None
    refusal: str = ""
    policy_blocked: bool = False
    approval_ref: str = ""
    approval_remaining: int | None = None


@dataclass(frozen=True, slots=True)
class HostGetSender:
    """One host-sent GET under exactly the gates of the worker's own `http_request` GET.

    The parity invariant of Iter42 (RFC section 2.3): a host tool sends nothing that this
    worker's `http_request` GET of the same URL and context would be refused. Built once by
    `default_tools`, so every field is the binding `http_request` itself gets:

    - `send`: `send_recorded` over the same store, limits, transport, proxy, auth store,
      network budget and BOLA gates as `http_tools` (proxy binding, redirect policy, body cap,
      auth injection and the identity attempt budget live there);
    - the worker's own `http_request`: the spec its executor would dispatch (the call scope's
      narrowed catalog). None, or a GET that spec's schema refuses, sends nothing; no executor
      serving the call (no scope) is the same refusal;
    - `authorize`: the guard check of the registry's `http_request` spec `http_spec` (scope,
      the intent-bound interactive grant and its spend), as `param_discover` uses it, and
      `authorize_for` the same check of another (narrowed) spec the worker holds;
    - `url_check`: the run's XSS exact-GET scope check (the executor applies it to
      `http_request` by name; a host tool must apply it itself);
    - `bola_read_gate`: a worker holding a BOLA read case grant sends no host GET at all,
      because its reads belong to the case tools (stricter than the executor's preflight).

    Every refusal and every spent grant is also reported to the call scope, so the loop
    writes a POLICY_BLOCK / APPROVAL_USED event the tool result itself does not carry.
    """

    send: SendRecordedGet
    authorize: OracleAuthorize
    url_check: Callable[[str], bool] | None = None
    bola_read_gate: BolaReadGate | None = None
    http_spec: ToolSpec | None = None
    authorize_for: Callable[[ToolSpec], OracleAuthorize] | None = None

    def precheck(
        self, url: str, context: ToolContext, *, auth_context_id: str | None = None,
        headers: Mapping[str, str] | None = None,
    ) -> HostGet | None:
        """The gates that spend nothing, in the executor's order; None when all pass.
        `headers` is the worker's own `http_request` headers argument (see `get`)."""
        scope = current_scope()
        if scope is None:
            return _blocked(HTTP_REQUEST_UNAVAILABLE_BLOCK)
        with scope.deciding() as open_:
            if not open_:
                return HostGet(refusal=CALL_TIME_EXHAUSTED)
            gated = self._gates(scope, url, context, auth_context_id, headers)
            return gated if isinstance(gated, HostGet) else None

    def _gates(
        self, scope: CallScope, url: str, context: ToolContext, auth_context_id: str | None,
        headers: Mapping[str, str] | None = None,
    ) -> HostGet | dict[str, Any]:
        """`precheck` under the scope's decision gate (held by the caller): the refusal, or the
        request to send, which is what the dispatching `http_request` spec resolved the GET to
        (resolver-added headers included), as a direct call would send it."""
        specs = scope.tool_specs(HTTP_REQUEST_TOOL)
        if not specs:
            return _blocked(HTTP_REQUEST_UNAVAILABLE_BLOCK)
        request: dict[str, Any] | None = None
        for spec in specs:
            request = _http_request_arguments(spec, url, auth_context_id, context, headers)
            if request is None:
                return _blocked(HTTP_REQUEST_SCOPE_BLOCK)
        assert request is not None  # `specs` is not empty; the last one dispatches
        if self.url_check is not None and not self.url_check(url):
            return _blocked(XSS_GET_SCOPE_BLOCK)
        if (
            self.bola_read_gate is not None
            and self.bola_read_gate.claim_for(context.run_id) is not None
        ):
            return _blocked(BOLA_READ_CLAIM_BLOCK)
        return request

    def _authorizer(self, spec: ToolSpec) -> OracleAuthorize | None:
        if self.http_spec is None or spec is self.http_spec:
            return self.authorize
        return self.authorize_for(spec) if self.authorize_for is not None else None

    def get(
        self, url: str, context: ToolContext, *, transaction_id: str,
        auth_context_id: str | None = None,
        extra_headers: Mapping[str, str] | None = None,
        credential_variant: CredentialVariant | None = None,
        headers: Mapping[str, str] | None = None,
    ) -> HostGet:
        """Gate, authorize (one grant call when the run needs one), then send one GET stored
        under `transaction_id` in this worker. No retry and no redirect is followed, and no
        request starts once the call is out of time, also when the authorization itself took
        that time (the deadline is checked again after the guard answers).

        Coverage Unlock seam (RFC section 5), both host-only and absent from every model
        schema; with neither given the request is exactly the one sent before the seam:

        - `extra_headers`: at most one `Origin` (any case) whose value is an http(s) origin,
          added after the worker's own http_request resolved the GET (the CORS probe of
          ENH-10). Any other name or value is refused before any gate: nothing is spent or sent.
        - `credential_variant`: an opaque `CredentialVariant` handed to `send_recorded`,
          which builds the credential through `AuthContextStore.inject_variant` (ENH-09). It
          needs `auth_context_id`; without one it is refused before any gate. The guard sees
          the same GET as for the context's own credential.

        `headers` is not a seam: it is the `headers` argument of the worker's own
        `http_request` GET (for example the Authorization header a worker sent on an observed
        request that a host verifier replays), checked by that spec's schema and resolver
        exactly as a direct call's would be; a spec that refuses it sends nothing."""
        refusal = _seam_refusal(extra_headers, auth_context_id, credential_variant)
        if refusal:
            return HostGet(refusal=refusal)
        scope = current_scope()
        if scope is None:
            return _blocked(HTTP_REQUEST_UNAVAILABLE_BLOCK)
        # Gates, guard and the record of the grant it spends form one decision the executor's
        # final audit snapshot either holds whole or never sees made (item 2).
        with scope.deciding() as open_:
            if not open_:
                return HostGet(refusal=CALL_TIME_EXHAUSTED)
            decided = self._decide(scope, url, context, auth_context_id, headers)
        if isinstance(decided, HostGet):
            return decided
        decision, request = decided
        if extra_headers:
            request = _with_extra_headers(request, extra_headers)
        producer = context.call_id if transaction_id != context.call_id else ""
        try:
            sent_context = replace(context, call_id=transaction_id)
            record = (
                self.send(request, sent_context, producer)
                if credential_variant is None
                else self.send(
                    request, sent_context, producer, credential_variant=credential_variant,
                )
            )
        except RecordedSendRefused:
            return HostGet(
                refusal=ENSURE_BUSY_MESSAGE, approval_ref=decision.approval_ref,
                approval_remaining=decision.approval_remaining,
            )
        return HostGet(
            record=record, approval_ref=decision.approval_ref,
            approval_remaining=decision.approval_remaining,
        )

    def _decide(
        self, scope: CallScope, url: str, context: ToolContext, auth_context_id: str | None,
        headers: Mapping[str, str] | None = None,
    ) -> HostGet | tuple[PolicyDecision, dict[str, Any]]:
        """Under the decision gate: the refusal, or the guard's allowing decision for a GET
        that may start now with the request to send."""
        request = self._gates(scope, url, context, auth_context_id, headers)
        if isinstance(request, HostGet):
            return request
        if scope.time_left() < MIN_REQUEST_SECONDS:
            return HostGet(refusal=CALL_TIME_EXHAUSTED)
        # The guard of the spec the executor dispatches; every outer narrowing was checked in
        # `_gates`.
        spec = scope.tool_spec(HTTP_REQUEST_TOOL)
        authorize = self._authorizer(spec) if spec is not None else None
        if authorize is None:
            return _blocked(HTTP_REQUEST_SCOPE_BLOCK)
        decision = authorize("GET", url, context.run_id)
        if not decision.allowed:
            label = f"{decision.rule}:{decision.code}" if decision.code else decision.rule
            return _blocked(f"blocked by policy [{label}]: {decision.reason}")
        if decision.approval_ref:
            report_host_policy_event(HostPolicyEvent(
                approval_ref=decision.approval_ref,
                approval_remaining=decision.approval_remaining,
            ))
        if scope.time_left() < MIN_REQUEST_SECONDS:
            # The authorization itself used up the call (item 3): the grant is spent and
            # reported, but no request starts past the deadline.
            return HostGet(
                refusal=CALL_TIME_EXHAUSTED, approval_ref=decision.approval_ref,
                approval_remaining=decision.approval_remaining,
            )
        return decision, request


def _seam_refusal(
    extra_headers: Mapping[str, str] | None, auth_context_id: str | None,
    credential_variant: CredentialVariant | None,
) -> str:
    """The fixed refusal of a malformed seam argument, or "" when the request may proceed."""
    if extra_headers and (
        not isinstance(extra_headers, Mapping)
        or len(extra_headers) != 1
        or not all(
            isinstance(name, str) and name.lower() in HOST_GET_EXTRA_HEADERS
            and isinstance(value, str) and _HOST_ORIGIN_VALUE.fullmatch(value) is not None
            for name, value in extra_headers.items()
        )
    ):
        return HOST_GET_HEADER_REFUSED
    if credential_variant is not None and (
        not isinstance(credential_variant, CredentialVariant) or not auth_context_id
    ):
        return HOST_GET_VARIANT_REFUSED
    return ""


def _with_extra_headers(request: dict[str, Any], extra: Mapping[str, str]) -> dict[str, Any]:
    """The resolved GET with the host's checked headers; a resolver-added header of the same
    name (any case) is replaced, never sent twice."""
    names = {name.lower() for name in extra}
    headers = {
        name: value for name, value in dict(request.get("headers") or {}).items()
        if name.lower() not in names
    }
    headers.update(extra)
    return {**request, "headers": headers}


def _blocked(refusal: str) -> HostGet:
    report_host_policy_event(HostPolicyEvent(blocked_reason=refusal))
    return HostGet(refusal=refusal, policy_blocked=True)


def _http_request_arguments(
    spec: ToolSpec, url: str, auth_context_id: str | None, context: ToolContext,
    headers: Mapping[str, str] | None = None,
) -> dict[str, Any] | None:
    """The arguments this `http_request` spec would dispatch for the GET as a direct call, or
    None when it refuses it, as the executor checks one (executor.py `_execute`): its
    schema, then its `resolve_arguments` on a copy, then the schema again on what it
    resolved. A resolver that raises, returns no object or resolves to another URL, method or
    context refuses the GET. Whatever else it resolved (headers it added, for example) is
    sent with the host GET, as the handler of a direct call receives it (Astra 6.2,
    BLOCK 1); the method is always the GET itself."""
    parameters = spec.parameters if isinstance(spec.parameters, dict) else {}
    properties = parameters.get("properties")
    arguments: dict[str, Any] = {"url": url}
    if isinstance(properties, dict) and "method" in properties:
        arguments["method"] = "GET"
    if auth_context_id is not None:
        arguments["auth_context_id"] = auth_context_id
    if headers:
        # The worker's own headers argument: its schema and resolver judge it as they would
        # a direct call's (a spec without `headers` refuses the GET).
        arguments["headers"] = dict(headers)
    validator = Draft202012Validator(parameters)
    if not validator.is_valid(arguments):
        return None
    resolved: object = arguments
    if spec.resolve_arguments is not None:
        try:
            resolved = spec.resolve_arguments(deepcopy(arguments), context)
        except Exception:
            return None
    if not (
        isinstance(resolved, dict)
        and validator.is_valid(resolved)
        and resolved.get("url") == url
        and str(resolved.get("method", "GET")).upper() == "GET"
        and resolved.get("auth_context_id") == auth_context_id
        and (not headers or _keeps_headers(resolved.get("headers"), headers))
    ):
        return None
    request = {**resolved, "url": url, "method": "GET"}
    if auth_context_id is None:
        request.pop("auth_context_id", None)
    return request


def _keeps_headers(resolved: object, headers: Mapping[str, str]) -> bool:
    """Whether a resolver kept every header the host asked for, byte for byte (it may add
    others, as for a direct call)."""
    return isinstance(resolved, dict) and all(
        resolved.get(name) == value for name, value in headers.items()
    )


# One `ensure` at a time per account binding, so two concurrent calls send one identity GET.
_ensure_locks: WeakKeyDictionary[AuthContextStore, dict[tuple[str, str, str], Lock]] = (
    WeakKeyDictionary()
)
_ensure_locks_guard = Lock()


@contextmanager
def _account_turn(
    auth: AuthContextStore, key: tuple[str, str, str], timeout_s: float,
) -> Iterator[bool]:
    with _ensure_locks_guard:
        lock = _ensure_locks.setdefault(auth, {}).setdefault(key, Lock())
    acquired = lock.acquire(timeout=max(0.0, timeout_s))
    try:
        yield acquired
    finally:
        if acquired:
            lock.release()


def _failed_exchange(record: dict[str, Any], *, invalidated: bool) -> None:
    """Raise the fixed reason of an identity GET that got no usable answer.

    `invalidated`: the context is no longer usable after the GET. The sender invalidates on
    the 401 status itself, before and whatever the body read does, so a 401 whose body could
    not be read is reported as the invalidation it is, never as an unanswered request."""
    if invalidated:
        raise AuthContextError("auth context was invalidated")
    error = (record.get("execution") or {}).get("error")
    if error is None:
        response = record.get("response")
        if isinstance(response, dict) and response.get("status") == 401:
            # The sender invalidated the context on this 401 (identity check).
            raise AuthContextError("auth context was invalidated")
        return
    prefix = "AuthContextError: "
    if isinstance(error, str) and error.startswith(prefix):
        reason = error.removeprefix(prefix)
        if reason in PUBLIC_AUTH_REASONS:
            raise AuthContextError(reason)
    raise ValueError("identity request was not answered")


def _with_approval(output: ToolOutput, sent: HostGet | None) -> ToolOutput:
    if sent is None or not sent.approval_ref:
        return output
    return replace(
        output, approval_ref=sent.approval_ref, approval_remaining=sent.approval_remaining,
    )


@dataclass(frozen=True, slots=True)
class EnsureOutcome:
    """`ensure_account_context` and what its identity GET showed (browser_login A2 reads it).

    `identity`: "" when no identity GET was answered (fresh lease, a refusal before sending,
    a transport failure); IDENTITY_VERIFIED when it published or revalidated the context;
    IDENTITY_INVALIDATED when the answer invalidated the context (401); IDENTITY_UNVERIFIED
    when it was answered but failed the publish validator."""

    output: ToolOutput
    identity: str = ""


def ensure_account_context(
    auth: AuthContextStore,
    traffic: TransactionStore,
    sender: HostGetSender | None,
    context: ToolContext,
    origin: str,
    account_id: str | None,
    *,
    identity_call_id: str = "",
) -> ToolOutput:
    """Acquire, revalidate or publish an account context in one host-side call.

    `origin` must already be canonical. `account_id` None asks for the only account logged
    in on (run, origin) and is refused when there is not exactly one, both when it is chosen
    and when it is used (one locked compare-and-select). The flow and its request count:

    - lease fresh: the context, state `fresh`, nothing sent;
    - lease expired (`needs_revalidate` / `revalidation_pending`): the revalidation candidate,
      one identity GET, the publish validator and `verify_account`, state `revalidated`;
    - this worker's own unpublished login: one identity GET, validator, `verify_account`,
      state `published`;
    - another worker's unpublished login, or a login in progress: AWAITING_PUBLICATION_MESSAGE;
    - anything else: the `acquire` refusal for that state. `ensure` never logs in.

    The GET goes through `sender` (same gates as `http_request`), is stored in this worker
    under `identity_call_id` (default: this call's ID) and spends the identity attempt budget
    in `inject`; a failure releases the attempt. The output names the context, its display
    label, the state and the identity transaction; never a token, cookie, principal or
    response text."""
    return ensure_account_context_outcome(
        auth, traffic, sender, context, origin, account_id, identity_call_id=identity_call_id,
    ).output


def ensure_account_context_outcome(
    auth: AuthContextStore,
    traffic: TransactionStore,
    sender: HostGetSender | None,
    context: ToolContext,
    origin: str,
    account_id: str | None,
    *,
    identity_call_id: str = "",
) -> EnsureOutcome:
    """`ensure_account_context` with what the identity GET showed (`EnsureOutcome`)."""
    if sender is None:
        return EnsureOutcome(ToolOutput(ENSURE_UNAVAILABLE_MESSAGE, is_error=True))
    sent: HostGet | None = None
    run_id = ""
    candidate = ""
    proof_id = ""
    answered = False
    try:
        run_id = traffic.cookie_run_id(context.run_id)
        sole = account_id is None
        if account_id is None:
            account_id = auth.sole_account_id(run_id, origin)
            if account_id is None:
                return EnsureOutcome(ToolOutput(ENSURE_ACCOUNT_REQUIRED_MESSAGE, is_error=True))
        key = (run_id, origin, auth.resolve_account_id(run_id, origin, account_id))
        with _account_turn(auth, key, context.timeout_s / 2) as turn:
            if not turn:
                return EnsureOutcome(ToolOutput(ENSURE_BUSY_MESSAGE, is_error=True))
            # Selection and use in one store-locked section (A3): an account that logged in
            # after the sole account was chosen makes the omission ambiguous again.
            with auth.exclusive():
                if sole and auth.sole_account_id(run_id, origin) != account_id:
                    return EnsureOutcome(
                        ToolOutput(ENSURE_ACCOUNT_REQUIRED_MESSAGE, is_error=True)
                    )
                chosen = _ensure_candidate(auth, context, run_id, origin, account_id)
                if isinstance(chosen, ToolOutput):
                    return EnsureOutcome(chosen)
                candidate, outcome = chosen
                url = auth.identity_url(candidate)
                identity_field = auth.identity_field(candidate, url)
                pending = auth.pending_identity_proof(candidate)
            own_prefix = f"{context.run_id}:"
            if pending is not None:
                # `inject` would refuse a second identity GET ("identity attempt is pending")
                # only after the guard spent an approval on it (run 11023254), so decide here,
                # before asking the guard. This worker's own completed GET (for example its
                # http_request after `revalidate`) is published as `publish` would, through
                # the same validator; any other pending GET is waited for. Nothing is sent.
                pending_proof, ready = pending
                if not (ready and pending_proof.startswith(own_prefix)):
                    return EnsureOutcome(
                        ToolOutput(ENSURE_IDENTITY_PENDING_MESSAGE, is_error=True)
                    )
                transaction_id = pending_proof.removeprefix(own_prefix)
            else:
                transaction_id = identity_call_id or context.call_id
                sent = sender.get(url, context, transaction_id=transaction_id,
                                  auth_context_id=candidate)
                if sent.record is None:
                    return EnsureOutcome(_with_approval(
                        ToolOutput(
                            _ensure_refusal(sent.refusal), is_error=True,
                            policy_blocked=sent.policy_blocked,
                        ),
                        sent,
                    ))
            proof_id = f"{own_prefix}{transaction_id}"
            record = traffic.get(context.run_id, transaction_id)
            if record is None:
                raise ValueError("identity transaction is not in this worker")
            answered = isinstance(record.get("response"), dict)
            _failed_exchange(
                record, invalidated=not auth.usable_for(candidate, run_id=run_id, origin=origin),
            )
            principal_id = _verified_principal(
                record, auth=auth, origin=origin, context_id=candidate,
                identity_field=identity_field,
            )
            auth.verify_account(
                run_id, origin, account_id, candidate,
                principal_id=principal_id, proof_id=proof_id,
            )
            return EnsureOutcome(
                _with_approval(
                    _ensured(auth, run_id, origin, candidate, outcome, transaction_id), sent,
                ),
                IDENTITY_VERIFIED,
            )
    except (AuthContextError, KeyError, TypeError, ValueError, json.JSONDecodeError) as exc:
        if candidate and proof_id:
            with suppress(AuthContextError):
                auth.finish_identity_attempt(candidate, proof_id, complete=False)
        identity = ""
        if candidate and (sent is not None and sent.record is not None or answered):
            # The identity GET went out, yet no verified context: a 401 invalidated it (also
            # one whose body could not be read, item 5), or the answer did not prove this
            # account. A2 must then not claim an authenticated login.
            if not auth.usable_for(candidate, run_id=run_id, origin=origin):
                identity = IDENTITY_INVALIDATED
            elif answered:
                identity = IDENTITY_UNVERIFIED
        return EnsureOutcome(_with_approval(ToolOutput(_refusal(exc), is_error=True), sent),
                             identity)


def _ensure_candidate(
    auth: AuthContextStore, context: ToolContext, run_id: str, origin: str, account_id: str,
) -> ToolOutput | tuple[str, str]:
    """Under the store lock: the fresh context, a refusal, or (candidate, outcome state) for
    an identity GET. Reads only, so the lock is never held across a request."""
    acquired, state = auth.acquire_account_or_state(run_id, origin, account_id)
    if acquired is not None:
        return _ensured(auth, run_id, origin, acquired, "fresh", "")
    found: str | None = None
    outcome = ""
    if state in {"needs_revalidate", "revalidation_pending"}:
        found, state = auth.revalidation_candidate_or_state(run_id, origin, account_id)
        outcome = "revalidated"
    elif state == "unpublished":
        found, state = auth.publication_candidate_or_state(
            run_id, origin, account_id, worker_run_id=context.run_id,
        )
        outcome = "published"
    if found is not None:
        return found, outcome
    if auth.describe_handoff_context_id(run_id, origin, account_id):
        return ToolOutput(CONTEXT_ID_AS_ACCOUNT_MESSAGE, is_error=True)
    if state in {"unpublished", "login_in_progress"}:
        return ToolOutput(AWAITING_PUBLICATION_MESSAGE, is_error=True)
    if state == "lease_fresh":
        # Published between the two locked reads: hand it out like acquire.
        acquired, state = auth.acquire_account_or_state(run_id, origin, account_id)
        if acquired is not None:
            return _ensured(auth, run_id, origin, acquired, "fresh", "")
    return ToolOutput(_no_context(state, auth, run_id, origin), is_error=True)


def _ensured(
    auth: AuthContextStore, run_id: str, origin: str, context_id: str, state: str,
    identity_transaction_id: str,
) -> ToolOutput:
    display = auth.describe_handoff_context_id(run_id, origin, context_id)
    if display is None:
        raise AuthContextError("account binding no longer available")
    payload: dict[str, str] = {
        "auth_context_id": context_id, "account_id": display, "state": state,
    }
    if identity_transaction_id:
        payload["identity_transaction_id"] = identity_transaction_id
    return ToolOutput(json.dumps(payload))


def auth_context_handoff_tool(
    auth: AuthContextStore, traffic: TransactionStore, *, sender: HostGetSender | None = None,
) -> ToolSpec:
    """Publish an identity GET or acquire its short-lived, account-bound context.

    With `sender` (wired by `default_tools` from the run's own http_request bindings) the
    tool also offers `action="ensure"` and asks the guard itself for that GET. Without it the
    tool, its schema and its description are exactly the three-action tool, and a direct
    `ensure` call returns ENSURE_UNAVAILABLE_MESSAGE with nothing sent."""

    def ensure(args: dict[str, Any], context: ToolContext) -> ToolOutput:
        if sender is None:
            return ToolOutput(ENSURE_UNAVAILABLE_MESSAGE, is_error=True)
        try:
            origin = canonical_http_origin(args.get("origin", ""))
        except AuthContextError:
            return ToolOutput("Invalid HTTP origin", is_error=True)
        if args.get("origin") != origin:
            return ToolOutput(
                f"origin must be canonical with no trailing slash or path (use {origin!r})",
                is_error=True,
            )
        account_id = args.get("account_id")
        if account_id is not None and (not isinstance(account_id, str) or not account_id.strip()):
            return ToolOutput("ensure requires a nonblank account_id when given", is_error=True)
        return ensure_account_context(auth, traffic, sender, context, origin, account_id)

    def handler(args: dict[str, Any], context: ToolContext) -> ToolOutput:
        if args.get("action") == "ensure":
            return ensure(args, context)
        if sender is not None and "account_id" not in args:
            # Only reachable when wired: the schema then leaves account_id optional for ensure.
            return ToolOutput(f"{args.get('action')} requires account_id", is_error=True)
        if args.get("action") == "publish":
            for field in (
                "auth_context_id", "origin", "account_id", "transaction_id", "identity_field"
            ):
                value = args.get(field)
                if not isinstance(value, str) or not value.strip():
                    message = (
                        "publish requires auth_context_id from browser_login or revalidate"
                        if field == "auth_context_id"
                        else f"publish requires nonblank {field}"
                    )
                    return ToolOutput(message, is_error=True)
        try:
            origin = canonical_http_origin(args.get("origin", ""))
        except AuthContextError:
            return ToolOutput("Invalid HTTP origin", is_error=True)
        proof_context_id = ""
        proof_id = ""
        try:
            run_id = traffic.cookie_run_id(context.run_id)
            account_id = args["account_id"]
            if args["origin"] != origin:
                return ToolOutput(
                    f"origin must be canonical with no trailing slash or path (use {origin!r})",
                    is_error=True,
                )
            if not account_id:
                raise ValueError("invalid account or origin")
            if args["action"] == "acquire":
                acquired, state = auth.acquire_account_or_state(run_id, origin, account_id)
                if acquired is not None:
                    context_id = acquired
                else:
                    actual_account = auth.describe_handoff_context_id(run_id, origin, account_id)
                    if actual_account:
                        return ToolOutput(CONTEXT_ID_AS_ACCOUNT_MESSAGE, is_error=True)
                    # Name the next step from the state read with the acquire itself:
                    # browser_login refuses an account whose context still exists, so "no
                    # context" here must not read as "not logged in". An exhausted identity
                    # retry budget cannot revalidate, so it gets the plain refusal.
                    if state in {"needs_revalidate", "revalidation_pending"}:
                        return ToolOutput(LEASE_EXPIRED_MESSAGE, is_error=True)
                    if state in {"unpublished", "login_in_progress"}:
                        return ToolOutput(AWAITING_PUBLICATION_MESSAGE, is_error=True)
                    return ToolOutput(
                        _no_context(state, auth, run_id, origin), is_error=True
                    )
            elif args["action"] == "revalidate":
                candidate, state = auth.revalidation_candidate_or_state(
                    run_id, origin, account_id
                )
                if candidate is None:
                    actual_account = auth.describe_handoff_context_id(run_id, origin, account_id)
                    if actual_account:
                        return ToolOutput(CONTEXT_ID_AS_ACCOUNT_MESSAGE, is_error=True)
                    # Same state vocabulary as acquire: a fresh lease is acquired, a login
                    # still awaiting publication is waited for, the rest have no context.
                    if state == "lease_fresh":
                        return ToolOutput(LEASE_FRESH_MESSAGE, is_error=True)
                    if state in {"unpublished", "login_in_progress"}:
                        return ToolOutput(AWAITING_PUBLICATION_MESSAGE, is_error=True)
                    return ToolOutput(
                        _no_context(state, auth, run_id, origin), is_error=True
                    )
                context_id = candidate
            elif args["action"] == "publish":
                context_id = args["auth_context_id"]
                actual_account = auth.describe_handoff_context_id(
                    run_id, origin, context_id, unless_bound_to=account_id,
                )
                if actual_account:
                    return ToolOutput(ACCOUNT_MISMATCH_MESSAGE, is_error=True)
                proof_context_id = context_id
                proof_id = f"{context.run_id}:{args['transaction_id']}"
                record = traffic.get(context.run_id, args["transaction_id"])
                if record is None:
                    raise ValueError("identity transaction is not in this worker")
                principal_id = _verified_principal(
                    record, auth=auth, origin=origin, context_id=context_id,
                    identity_field=args["identity_field"],
                )
                try:
                    auth.verify_account(
                        run_id,
                        origin,
                        account_id,
                        context_id,
                        principal_id=principal_id,
                        proof_id=proof_id,
                    )
                except AuthContextError as exc:
                    # Run 11023254: a worker re-published a context ensure had just
                    # reported fresh. No identity GET is reserved while the lease is fresh,
                    # so a valid answer only fails as "not the scoped check"; name the
                    # actual state. Every other refusal (a replayed proof among them) stays.
                    fresh, _state = auth.acquire_account_or_state(run_id, origin, account_id)
                    if (
                        exc.args == ("identity transaction was not the scoped check",)
                        and fresh is not None and fresh == context_id
                    ):
                        return ToolOutput(PUBLISH_LEASE_FRESH_MESSAGE, is_error=True)
                    raise
            else:
                raise ValueError("unknown handoff action")
            display = auth.describe_handoff_context_id(run_id, origin, context_id)
            if display is None:
                raise AuthContextError("account binding no longer available")
            return ToolOutput(json.dumps({"auth_context_id": context_id, "account_id": display}))
        except (AuthContextError, KeyError, TypeError, ValueError, json.JSONDecodeError) as exc:
            if proof_context_id and proof_id:
                with suppress(AuthContextError):
                    auth.finish_identity_attempt(proof_context_id, proof_id, complete=False)
            return ToolOutput(_refusal(exc), is_error=True)

    description = (
        "Share an account's run-local auth context across workers without repeating a login. "
        "After browser_login, GET the observed exact /api/users/me endpoint using "
        "the returned auth_context_id, then publish its complete response transaction_id with "
        "that same auth_context_id, identity_field=id, origin, "
        "and the submitted account_id. The top-level UUID id may differ from the login "
        "alias. Publication records the token's observed principal for reuse; it does "
        "not prove the alias-to-UUID mapping or trusted BOLA ownership. The UUID must "
        "remain stable and distinct accounts cannot share one UUID. "
        "Later workers acquire by origin and that account_id, or the account label this "
        "tool returned or the planner listed for the account. "
        "When acquire reports the lease expired (after five minutes), "
        "use revalidate to obtain the old context for another identity GET and publish its "
        "new transaction; do not log in again while revalidate can still succeed. When "
        "acquire reports the context is awaiting publication, another worker just logged "
        "in: retry acquire shortly instead of logging in. A 401 on "
        "the identity GET invalidates the context. Only when the context is invalidated, "
        "or acquire reports no verified account context, "
        "browser_login may log the account in again within the run's bounded refresh "
        "budget. No token, cookie, or password is returned."
    )
    parameters: dict[str, Any] = {
        "type": "object",
        "properties": {
            "action": {"enum": ["publish", "acquire", "revalidate"]},
            "origin": {"type": "string", "pattern": "\\S"},
            "account_id": {"type": "string", "pattern": "\\S"},
            "auth_context_id": {"type": "string", "pattern": "\\S"},
            "transaction_id": {"type": "string", "pattern": "\\S"},
            "identity_field": {"type": "string", "pattern": "\\S"},
        },
        "required": ["action", "origin", "account_id"],
        "if": {"properties": {"action": {"const": "publish"}}},
        "then": {
            "required": ["auth_context_id", "transaction_id", "identity_field"],
        },
        "additionalProperties": False,
    }
    if sender is not None:
        description += ENSURE_DESCRIPTION
        parameters["properties"]["action"] = {
            "enum": ["publish", "acquire", "revalidate", "ensure"]
        }
        # account_id stays required for the three original actions (the handler refuses
        # them without it) and may be omitted for ensure under the exactly-one rule.
        parameters["required"] = ["action", "origin"]
    return ToolSpec(
        name="auth_context_handoff",
        description=description,
        parameters=parameters,
        handler=handler,
        compaction=CompactionPolicy(mode="pinned"),
        # Only the ensure action asks the guard itself, for the identity URL it resolves.
        self_authorizing=sender is not None,
    )
