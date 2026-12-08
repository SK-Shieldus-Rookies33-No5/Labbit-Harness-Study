"""`param_discover_post`: hidden body-field discovery over a recorded POST (JSON or form).

Same engine as `param_discover`. Each probe repeats the baseline POST with extra top-level
fields, so each one spends one call of the worker's http_send POST grant (the `authorize`
hook checks the real http_send spec, mutating) and the baseline must be one the planner already
judged repeat-safe. A POST whose outcome is unknown (timeout, no response) ends the call.
"""

from __future__ import annotations

import time
from collections.abc import Callable, Sequence
from typing import Any

import httpx

from base_harness.bola_post_gate import BolaPostGate
from base_harness.bola_read_gate import BolaReadGate
from base_harness.config import ToolLimits
from base_harness.prompts import load_prompt
from base_harness.protocols import OracleAuthorize
from base_harness.tools.auth import AuthContextStore
from base_harness.tools.transactions import TransactionStore
from base_harness.types import ToolContext, ToolOutput, ToolSpec

from .http import ProxySource
from .param_discover import (
    COMMON_PROPERTIES,
    NO_CANDIDATES,
    _Session,
    chunks,
    error,
    prepare,
    probe_limits,
    recorded_response,
    response_json,
    run_session,
)
from .param_discovery import body_candidates
from .request_budget import NetworkRequestBudget

PARAM_DISCOVER_POST_TOOL = "param_discover_post"
BASELINE_NOT_REPEAT_SAFE = "BASELINE_NOT_REPEAT_SAFE"


def param_discover_post_tool(
    store: TransactionStore,
    limits: ToolLimits,
    *,
    authorize: OracleAuthorize,
    auth_store: AuthContextStore | None = None,
    transport: httpx.BaseTransport | None = None,
    proxy: ProxySource | None = None,
    network_budget: NetworkRequestBudget | None = None,
    bola_read_gate: BolaReadGate | None = None,
    bola_post_gate: BolaPostGate | None = None,
    extra_secrets: Callable[[], Sequence[str]] | None = None,
) -> ToolSpec:
    """Track B. `authorize` spends one call of the worker's http_send POST grant per POST.

    Every probe repeats the baseline's write, so the call must state `repeat_safe: true` (an
    audited argument) and the recorded baseline must have succeeded (status below 400): a
    rejected write is no evidence that repeating it is harmless."""
    capped = probe_limits(limits)

    def handler(arguments: dict[str, Any], context: ToolContext) -> ToolOutput:
        started = time.monotonic()
        location = str(arguments["location"])
        prepared = prepare(
            store, context, arguments, location=location, auth_store=auth_store,
            bola_read_gate=bola_read_gate, extra_secrets=extra_secrets,
        )
        if isinstance(prepared, ToolOutput):
            return prepared
        baseline = prepared.baseline
        if arguments.get("repeat_safe") is not True or baseline.status >= 400:
            return error(
                BASELINE_NOT_REPEAT_SAFE,
                "probing repeats the baseline POST: it must be a successful (2xx/3xx) recorded "
                "write that the plan judged repeat-safe, stated with repeat_safe: true; "
                "nothing was sent",
            )
        candidates = body_candidates(
            [name for name, _ in baseline.body],
            response_json(prepared.record),
            list(arguments.get("extra_candidates", ())),
            arguments.get("wordlist", "common") == "common",
            bool(arguments.get("include_privilege_keys", False)),
            location,
            prepared.known_secrets,
        )
        if not candidates:
            return error(NO_CANDIDATES, "no candidate name is left to probe; nothing was sent")
        session = _Session(
            tool=PARAM_DISCOVER_POST_TOOL, store=store, limits=capped, authorize=authorize,
            baseline=baseline, context=context, auth_id=prepared.auth_id,
            max_requests=int(arguments.get("max_requests", 8)),
            deadline=started + max(1.0, context.timeout_s - 2.0),
            auth_store=auth_store, transport=transport, proxy=proxy,
            network_budget=network_budget, bola_read_gate=bola_read_gate,
            bola_post_gate=bola_post_gate, write=True, attributing_errors=True,
            known_secrets=prepared.known_secrets,
            recorded_response=recorded_response(prepared),
        )
        return run_session(
            session, candidates, chunks(candidates, 6), replays=1,
            extra={"location": location},
        )

    return ToolSpec(
        name=PARAM_DISCOVER_POST_TOOL,
        description=load_prompt("tools/param_discover_post/description.md"),
        parameters={
            "type": "object",
            "properties": {
                **COMMON_PROPERTIES,
                "location": {"type": "string", "enum": ["json_body", "form_body"]},
                "repeat_safe": {
                    "type": "boolean", "const": True,
                    "description": "Required: the plan judged repeating this POST safe.",
                },
                "include_privilege_keys": {"type": "boolean", "default": False},
                "max_requests": {"type": "integer", "minimum": 3, "maximum": 10, "default": 8},
            },
            "required": ["baseline_transaction_id", "location", "repeat_safe"],
            "additionalProperties": False,
        },
        handler=handler,
        mutating=False,
        url_params=(),
        self_authorizing=True,
        timeout_s=120,
    )


__all__ = ["PARAM_DISCOVER_POST_TOOL", "param_discover_post_tool"]
