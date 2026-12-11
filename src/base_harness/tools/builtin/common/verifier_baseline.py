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
from collections.abc import Mapping
from typing import Any
from urllib.parse import parse_qsl, urlsplit

from base_harness.tools.auth import AuthContextError, AuthContextStore, canonical_http_origin
from base_harness.tools.transactions import TransactionStore
from base_harness.types import ToolContext, ToolOutput, ToolSpec

from .auth_handoff import HostGetSender, ensure_account_context

VERIFIER_BASELINE_TOOL = "verifier_baseline"

# A baseline answered with this status or higher is unusable: the checkers compare probes with
# a normal response (sqlmap stops on a not-found original response). Same value and checks as
# `sqli/sqlmap.py` `_resolve_request`; pointing that module at `baseline_unusable_reason` is the
# post-merge follow-up of RFC section 4 (slice 2 may not edit sqlmap.py).
UNUSABLE_BASELINE_FROM = 400

# Fixed reason tokens of an unusable baseline (tool output; a compatibility contract).
NO_HTTP_RESPONSE = "no_http_response"
UNUSABLE_STATUS = "unusable_status"

# Checker tools a ready argument object is offered for, in this order. A worker uses only
# the entries whose tool is in its own tool list.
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
        payload["next"] = (
            checker_arguments(context.call_id, parameter, auth_context_id)
            if not reason and present and isinstance(parameter, str) else []
        )
        failed = response is None or record["execution"].get("error") is not None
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
    "verifier_baseline_tool",
]
