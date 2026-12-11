"""Read-only baseline helper: one recorded GET and ready checker arguments (Iter42 slice 2).

`verifier_baseline` records the normal request a checker tool (`sqlmap_sqli_scan`,
`pentest_oracle`) is later pointed at, so a worker spends one call instead of an
`auth_context_handoff` / `http_request` / copy-the-call-ID sequence. It adds no request
generation: the URL is sent exactly as given, GET only, and nothing is ever written.

Bounds (RFC section 2.4): at most two requests per call (an optional identity GET through
`ensure_account_context`, then the baseline GET), no retry, no login, no POST. Both requests go
through `HostGetSender`, the parity binding with the worker's own `http_request` GET (scope,
interactive grant, XSS exact-GET scope, BOLA read claim, proxy binding, redirect policy, body
cap, network budget). The baseline is stored in this worker under the call's own ID, so
evidence ownership works as for `http_request`.
"""

from __future__ import annotations

import json
from collections.abc import Callable, Mapping
from contextlib import suppress
from copy import deepcopy
from typing import Any
from urllib.parse import parse_qsl, urlsplit

from jsonschema import Draft202012Validator

from base_harness.call_scope import CallScope, current_scope
from base_harness.redaction import is_sensitive_name, mask_known_secrets
from base_harness.tools.auth import AuthContextError, AuthContextStore, canonical_http_origin
from base_harness.tools.transactions import TransactionStore
from base_harness.types import ToolContext, ToolOutput, ToolSpec

from ..oracle.adapter import accepts_baseline
from .auth_handoff import HostGetSender, ensure_account_context
from .http import display_secrets

VERIFIER_BASELINE_TOOL = "verifier_baseline"

# A baseline answered with this status or higher is unusable: the checkers compare probes with
# a normal response (sqlmap stops on a not-found original response). Same value and checks as
# `sqli/sqlmap.py` `_resolve_request`; pointing that module at `baseline_unusable_reason` is the
# post-merge follow-up of RFC section 4 (slice 2 may not edit sqlmap.py).
UNUSABLE_BASELINE_FROM = 400

# Fixed reason tokens of an unusable baseline (tool output; a compatibility contract).
NO_HTTP_RESPONSE = "no_http_response"
UNUSABLE_STATUS = "unusable_status"

# Checker tools a ready argument object is offered for, in this order. `next` lists only the
# entries whose tool is in the calling worker's own tool list and whose arguments that tool's
# contract accepts for this baseline (`checker_offers`).
CHECKER_TOOLS = ("sqlmap_sqli_scan", "pentest_oracle")

UNAVAILABLE_MESSAGE = (
    "verifier_baseline is unavailable in this run; record the GET with http_request"
)
INVALID_URL_MESSAGE = (
    "url must be an absolute http(s) URL with no credentials or fragment; nothing was sent"
)
NO_AUTH_MESSAGE = (
    "account_id needs account contexts, which this run does not have; nothing was sent"
)


def baseline_unusable_reason(record: Mapping[str, Any] | None) -> str:
    """"" when a recorded request is a usable checker baseline, else a fixed reason token.

    The predicate the checkers already apply to `baseline_call_id`: a non-synthetic record
    with a request, a real HTTP status (100-599), no transport error, no timeout, and a status
    below UNUSABLE_BASELINE_FROM."""
    if not isinstance(record, Mapping):
        return NO_HTTP_RESPONSE
    request = record.get("request")
    response = record.get("response")
    execution = record.get("execution")
    status = response.get("status") if isinstance(response, Mapping) else None
    if (
        record.get("synthetic")
        or not isinstance(request, Mapping)
        or type(status) is not int
        or not 100 <= status <= 599
        or not isinstance(execution, Mapping)
        or execution.get("error") is not None
        or execution.get("timeout")
    ):
        return NO_HTTP_RESPONSE
    if status >= UNUSABLE_BASELINE_FROM:
        return UNUSABLE_STATUS
    return ""


def _absolute_url(url: object) -> bool:
    if not isinstance(url, str):
        return False
    try:
        parts = urlsplit(url)
        canonical_http_origin(url)
    except (AuthContextError, ValueError):
        return False
    return parts.scheme in {"http", "https"} and not parts.fragment and "#" not in url


def _query_names(url: str) -> frozenset[str]:
    return frozenset(name for name, _ in parse_qsl(urlsplit(url).query, keep_blank_values=True))


def checker_arguments(
    baseline_call_id: str, parameter: str, auth_context_id: str | None,
) -> list[dict[str, Any]]:
    """Ready argument objects for each checker tool, choices the model still makes left out.

    `sqlmap_sqli_scan` still needs `technique` and `max_requests`; `pentest_oracle` still
    needs `oracle_kind`. Each call then passes its own unchanged gate and approval."""
    context = {"auth_context_id": auth_context_id} if auth_context_id else {}
    by_tool = {
        "sqlmap_sqli_scan": {
            "baseline_call_id": baseline_call_id, "parameter": parameter, **context,
        },
        "pentest_oracle": {
            "baseline_call_id": baseline_call_id, "target_param": parameter,
            "location": "query", **context,
        },
    }
    return [{"tool": tool, "arguments": by_tool[tool]} for tool in CHECKER_TOOLS]


def _record_secrets(*records: object) -> tuple[str, ...]:
    """The credential values the records hold (auth header, cookies), longest first, with
    their JSON-escaped forms: what the helper's own output must never quote."""
    present = [record for record in records if isinstance(record, Mapping)]
    secrets = display_secrets(*present) if present else ()
    escaped = tuple(
        form for secret in secrets
        if (form := json.dumps(secret)[1:-1]) != secret
    )
    return tuple(sorted({*secrets, *escaped}, key=len, reverse=True))


def _credential_query_values(url: str, *records: object) -> frozenset[str]:
    """The values of credential-named query parameters of the URL and the records' requests,
    however short.

    The display masking (`_record_secrets`, http.py `display_secrets`) already takes header
    and cookie values at any length, but query values only from four characters on
    (redaction.py `_harvest_secrets`), so a one to three character token equal to the
    parameter would still be echoed. Compared for equality only."""
    values: set[str] = set()

    def add_from(raw_url: object) -> None:
        if isinstance(raw_url, str):
            with suppress(ValueError):
                for name, value in parse_qsl(urlsplit(raw_url).query, keep_blank_values=True):
                    if is_sensitive_name(name):
                        values.add(value)

    add_from(url)
    for record in records:
        request = record.get("request") if isinstance(record, Mapping) else None
        if not isinstance(request, Mapping):
            continue
        add_from(request.get("url"))
        for item in request.get("query") or ():
            if isinstance(item, Mapping) and is_sensitive_name(str(item.get("name", ""))):
                values.add(str(item.get("value", "")))
    values.discard("")
    return frozenset(values)


def _properties_fit(spec: ToolSpec, arguments: Mapping[str, Any]) -> bool:
    properties = spec.parameters.get("properties") if isinstance(spec.parameters, dict) else None
    if not isinstance(properties, dict):
        return False
    return all(
        isinstance(properties.get(name), dict)
        and Draft202012Validator(properties[name]).is_valid(value)
        for name, value in arguments.items()
    )


def _first_enum(spec: ToolSpec, name: str) -> Any:
    """The first allowed value of an enum property (a choice the model still makes), or None."""
    properties = spec.parameters.get("properties") if isinstance(spec.parameters, dict) else None
    schema = properties.get(name) if isinstance(properties, dict) else None
    values = schema.get("enum") if isinstance(schema, dict) else None
    return values[0] if isinstance(values, list) and values else None


def _sqlmap_accepts(
    spec: ToolSpec, arguments: dict[str, Any], record: Mapping[str, Any], context: ToolContext,
) -> bool:
    """sqlmap_sqli_scan's own contract: its schema (the parameter pattern, sqli/sqlmap.py) and
    its `resolve_arguments` on the recorded baseline, which the executor runs before the
    guard (exactly-one occurrence, credential and header names, auth context binding). The
    choices the model still makes are filled with their first allowed values."""
    properties = spec.parameters.get("properties", {})
    technique = _first_enum(spec, "technique")
    budget = properties.get("max_requests", {}).get("minimum", 1)
    if technique is None or type(budget) is not int:
        return False
    call = {**arguments, "technique": technique, "max_requests": budget}
    validator = Draft202012Validator(spec.parameters)
    if not validator.is_valid(call):
        return False
    if spec.resolve_arguments is not None:
        try:
            resolved = spec.resolve_arguments(deepcopy(call), context)
        except Exception:
            return False
        if not isinstance(resolved, dict) or not validator.is_valid(resolved):
            return False
    return True


def _oracle_accepts(
    spec: ToolSpec, arguments: dict[str, Any], record: Mapping[str, Any], context: ToolContext,
) -> bool:
    """pentest_oracle's own contract: its schema (the run's enabled locations and kinds, the
    target length), then that tool's own `resolve_baseline` on the recorded baseline
    (oracle/adapter.py `accepts_baseline`: the run's approved oracle scope and methods, a
    real exchange with a status from 200, the target exactly once), and a credential-named
    target is never replayed (oracle/adapter.py). The kind is the first allowed one."""
    kind = _first_enum(spec, "oracle_kind")
    call = {**arguments, "oracle_kind": kind}
    if kind is None or not Draft202012Validator(spec.parameters).is_valid(call):
        return False
    return not is_sensitive_name(arguments["target_param"]) and accepts_baseline(
        spec, call, context,
    )


_CHECKER_CONTRACTS: dict[
    str, Callable[[ToolSpec, dict[str, Any], Mapping[str, Any], ToolContext], bool]
] = {
    "sqlmap_sqli_scan": _sqlmap_accepts,
    "pentest_oracle": _oracle_accepts,
}


def checker_offers(
    scope: CallScope | None, record: Mapping[str, Any], context: ToolContext,
    parameter: str, auth_context_id: str | None,
) -> list[dict[str, Any]]:
    """The `checker_arguments` entries this worker can actually call: the tool is in its own
    tool list (the call scope's catalog, private host verifiers included) and that tool's
    contract accepts the arguments for this baseline. No scope: nothing is offered."""
    if scope is None:
        return []
    offers = []
    for entry in checker_arguments(context.call_id, parameter, auth_context_id):
        # Every spec on the way (an outer narrowing included) must accept the arguments.
        specs = scope.tool_specs(entry["tool"])
        accepts = _CHECKER_CONTRACTS[entry["tool"]]
        if specs and all(
            _properties_fit(spec, entry["arguments"])
            and accepts(spec, entry["arguments"], record, context)
            for spec in specs
        ):
            offers.append(entry)
    return offers


def verifier_baseline_tool(
    auth: AuthContextStore | None,
    traffic: TransactionStore,
    sender: HostGetSender | None,
) -> ToolSpec:
    """The helper tool. `sender None` (not wired) refuses every call with nothing sent."""

    def handler(args: dict[str, Any], context: ToolContext) -> ToolOutput:
        if sender is None:
            return ToolOutput(UNAVAILABLE_MESSAGE, is_error=True)
        url = args.get("url")
        parameter = args.get("parameter")
        account_id = args.get("account_id")
        if not _absolute_url(url):
            return ToolOutput(INVALID_URL_MESSAGE, is_error=True)
        assert isinstance(url, str)
        # Gates that spend nothing first, so a refused baseline never spends an identity GET.
        blocked = sender.precheck(url, context)
        if blocked is not None:
            return ToolOutput(blocked.refusal, is_error=True, policy_blocked=True)
        payload: dict[str, Any] = {"baseline_call_id": context.call_id}
        auth_context_id: str | None = None
        if account_id is not None:
            if auth is None:
                return ToolOutput(NO_AUTH_MESSAGE, is_error=True)
            ensured = ensure_account_context(
                auth, traffic, sender, context, canonical_http_origin(url), account_id,
                identity_call_id=f"{context.call_id}.identity",
            )
            if ensured.is_error:
                return ensured
            context_payload = json.loads(ensured.content)
            auth_context_id = context_payload["auth_context_id"]
            payload["auth_context_id"] = auth_context_id
            payload["account_id"] = context_payload["account_id"]
            if "identity_transaction_id" in context_payload:
                payload["identity_transaction_id"] = context_payload["identity_transaction_id"]
        # The second request of this call (after an identity GET) starts only while the call
        # still has time: `HostGetSender.get` refuses once the executor stopped waiting.
        sent = sender.get(
            url, context, transaction_id=context.call_id, auth_context_id=auth_context_id,
        )
        if sent.record is None:
            return ToolOutput(
                sent.refusal, is_error=True, policy_blocked=sent.policy_blocked,
                approval_ref=sent.approval_ref, approval_remaining=sent.approval_remaining,
            )
        record = sent.record
        response = record.get("response")
        status = response.get("status") if isinstance(response, dict) else None
        reason = baseline_unusable_reason(record)
        payload["status"] = status if type(status) is int else None
        payload["usable"] = not reason
        if reason:
            payload["reason"] = reason
        present = isinstance(parameter, str) and parameter in _query_names(url)
        if parameter is not None:
            payload["parameter_present"] = present
        # Record-aware redaction: the parameter is echoed only inside `next`, and never when
        # it holds a credential of the baseline or of its identity exchange.
        identity = (
            traffic.get(context.run_id, payload["identity_transaction_id"])
            if "identity_transaction_id" in payload else None
        )
        secrets = _record_secrets(record, identity)
        echo_safe = (
            isinstance(parameter, str)
            and not is_sensitive_name(parameter)
            and parameter not in _credential_query_values(url, record, identity)
            and mask_known_secrets(parameter, secrets) == parameter
        )
        payload["next"] = (
            checker_offers(current_scope(), record, context, parameter, auth_context_id)
            if not reason and present and echo_safe and isinstance(parameter, str) else []
        )
        failed = response is None or record["execution"].get("error") is not None
        # Every other value is a host identifier this worker already holds (its own call ID,
        # the context ID and label ensure returned); masking the whole JSON with short cookie
        # values would corrupt those identifiers and the tool names.
        return ToolOutput(
            json.dumps(payload), is_error=failed,
            approval_ref=sent.approval_ref, approval_remaining=sent.approval_remaining,
        )

    return ToolSpec(
        name=VERIFIER_BASELINE_TOOL,
        description=(
            "Record one normal GET of an observed URL as the baseline for a checker tool, "
            "and return its baseline_call_id with ready arguments. Sends the URL exactly as "
            "given (no rewriting, no retry, never a write) under the same scope and approval "
            "as your own http_request GET of it; read the response with http_extract. With "
            "account_id the host first ensures that account's context (auth_context_handoff "
            "ensure, never a login) and sends the GET with it. parameter names the query "
            "parameter to check. usable=false (reason no_http_response or unusable_status, "
            "4xx/5xx) means a checker would refuse this baseline: record one with values the "
            "application answers normally. next lists argument objects for sqlmap_sqli_scan "
            "and pentest_oracle; call only a tool in your tool list, adding the choices it "
            "still needs (technique and max_requests, or oracle_kind)."
        ),
        parameters={
            "type": "object",
            "properties": {
                "url": {"type": "string", "pattern": "^https?://"},
                "parameter": {"type": "string", "minLength": 1, "maxLength": 128},
                "account_id": {"type": "string", "pattern": "\\S"},
            },
            "required": ["url"],
            "additionalProperties": False,
        },
        handler=handler,
        mutating=False,
        url_params=("url",),
        # The handler asks the guard with the http_request spec for each GET it sends.
        self_authorizing=True,
    )


__all__ = [
    "CHECKER_TOOLS",
    "NO_HTTP_RESPONSE",
    "UNUSABLE_BASELINE_FROM",
    "UNUSABLE_STATUS",
    "VERIFIER_BASELINE_TOOL",
    "baseline_unusable_reason",
    "checker_arguments",
    "checker_offers",
    "verifier_baseline_tool",
]
