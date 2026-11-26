"""Evidence-gated, opt-in synthetic-cookie transfer ToolSpec.

Tool arguments contain only same-run evidence references. The reviewed
script-string payload, its URL, the in-memory authentication header, and the
random canary stay out of tool-call arguments and returned JSON.
"""

from __future__ import annotations

import json
from collections.abc import Callable
from typing import Any

from base_harness.config import PolicyConfig
from base_harness.redaction import mask_url
from base_harness.tools.auth import AuthContextError, AuthContextStore
from base_harness.tools.builtin.common.request_budget import NetworkRequestBudget
from base_harness.tools.transactions import TransactionStore
from base_harness.types import ToolContext, ToolOutput, ToolSpec

from .browser_runtime import normalize_external_static_origin
from .canary_transfer import (
    CanaryTransferRequest,
    CanaryTransferResult,
    canary_transfer_script,
    observe_canary_transfer,
)
from .capability import _context, _portfolio_template, _validated_original, _wrap, _wrap_portfolio
from .probe_plan import _replace_fragment_marker, _replace_marker, _target
from .verdict import XssObservationStore


def _review(reason_code: str) -> ToolOutput:
    return ToolOutput(
        json.dumps(
            {
                "assessment": "synthetic_cookie_transfer",
                "status": "REVIEW",
                "reason_code": reason_code,
                "evidence_call_ids": [],
                "limitations": ["No real cookie value, collector request, or flag is returned."],
            }
        )
    )


def xss_canary_transfer_tool(
    store: TransactionStore,
    observations: XssObservationStore,
    *,
    policy: PolicyConfig,
    auth_store: AuthContextStore | None = None,
    external_static_origins: tuple[str, ...] = (),
    versioned_font_paths: tuple[str, ...] = (),
    network_budget: NetworkRequestBudget | None = None,
    observer: Callable[[CanaryTransferRequest], CanaryTransferResult] = observe_canary_transfer,
) -> ToolSpec:
    """Create a read-only capability tool after a reflected or DOM XSS FAIL.

    The caller chooses static scope in trusted program configuration and must
    register this tool only for the explicit capability/CTF objective.
    """
    if len(external_static_origins) > 4 or any(
        normalize_external_static_origin(origin) != origin for origin in external_static_origins
    ):
        raise ValueError("invalid external browser static origin")
    if len(versioned_font_paths) > 8:
        raise ValueError("too many versioned browser font paths")

    def handler(arguments: dict[str, Any], context: ToolContext) -> ToolOutput:
        if arguments["mode"] not in {"reflected", "dom"}:
            return _review("XSS_CANARY_CONTEXT_UNSUPPORTED")
        safe_targets = frozenset(
            target
            for value in policy.repeat_safe_get_targets
            if (target := _target(value)) is not None
        )
        denied_before = network_budget.denied if network_budget is not None else 0
        try:
            kind, mode, location, original_url, baseline_id, original_value, prefix = (
                _validated_original(store, observations, context, arguments, safe_targets)
            )
            baseline = store.get(context.run_id, baseline_id)
            probe = store.get(context.run_id, arguments["probe_call_id"])
            if baseline is None or probe is None:
                return _review("XSS_CANARY_PROOF_INCOMPLETE")
            baseline_url = baseline["request"]["url"]
            baseline_auth_id = baseline["request"].get("auth_context_id", "")
            auth_id = probe["request"].get("auth_context_id", "")
            if (
                not isinstance(auth_id, str)
                or auth_id != baseline_auth_id
                or not isinstance(baseline_url, str)
            ):
                return _review("XSS_CANARY_AUTH_CONTEXT_MISMATCH")
            probe_id = arguments["probe_id"]
            script = canary_transfer_script()
            if kind == "script_text":
                # Preserve the verified string/function breakout and resume.
                payload = (
                    prefix
                    + "';}"
                    + script
                    + ";function __harness_resume_"
                    + probe_id
                    + "(){var _='"
                )
            else:
                _, delivery, quote = _context(
                    arguments["template_id"], mode, location, original_value
                )
                if _portfolio_template(arguments["template_id"], kind):
                    payload = _wrap_portfolio(
                        arguments["template_id"], kind, quote, script
                    )
                else:
                    payload = _wrap(delivery, quote, script)
            replace = _replace_fragment_marker if location == "fragment_query" else _replace_marker
            canary_url = replace(original_url, arguments["parameter"], original_value, payload)
            if (
                canary_url is None
                or _target(canary_url) != _target(original_url)
                or mask_url(canary_url) != canary_url
                or len(canary_url) > 4096
                or policy.url_scope_error("url", canary_url) is not None
            ):
                return _review("XSS_CANARY_TARGET_OUT_OF_SCOPE")
            auth_headers: dict[str, str] = {}
            browser_cookies = ()
            if auth_id:
                if auth_store is None:
                    return _review("XSS_CANARY_AUTH_CONTEXT_MISSING")
                auth_headers = auth_store.inject(auth_id, canary_url, {})
                browser_cookies = auth_store.browser_cookies(auth_id, canary_url)
            request = CanaryTransferRequest(
                baseline_url=baseline_url,
                probe_url=canary_url,
                policy=policy,
                input_location=location,
                auth_headers={
                    name: value for name, value in auth_headers.items()
                    if not browser_cookies or name.lower() != "cookie"
                },
                browser_cookies=browser_cookies,
                timeout_s=min(45.0, max(5.0, context.timeout_s - 2.0)),
                external_static_origins=external_static_origins,
                versioned_font_paths=versioned_font_paths,
                network_budget=network_budget,
            )
            result = observer(request)
        except (ValueError, TypeError, KeyError, AttributeError, AuthContextError):
            return _review("XSS_CANARY_PROOF_INCOMPLETE")
        except Exception:
            # Browser/runtime error details may contain a URL with a payload or
            # credential. Keep both the tool output and audit trail generic.
            if network_budget is not None and network_budget.denied > denied_before:
                return _review("XSS_NETWORK_REQUEST_BUDGET_EXHAUSTED")
            return _review("XSS_CANARY_BROWSER_INCOMPLETE")
        if network_budget is not None and network_budget.denied > denied_before:
            return _review("XSS_NETWORK_REQUEST_BUDGET_EXHAUSTED")
        if (
            result.status not in {"OBSERVED", "NOT_OBSERVED", "INCONCLUSIVE"}
            or type(result.observation_complete) is not bool
            or type(result.requests_seen) is not int
            or not 3 <= result.requests_seen <= 128
            or type(result.blocked_requests) is not int
            or not 0 <= result.blocked_requests <= result.requests_seen
            or any(
                type(value) is not bool
                for value in (
                    result.baseline_attempted,
                    result.probe_attempted,
                    result.reload_attempted,
                )
            )
            or (
                result.status == "OBSERVED"
                and not (
                    result.observation_complete
                    and result.blocked_requests == 0
                    and not result.baseline_attempted
                    and result.probe_attempted
                    and result.reload_attempted
                )
            )
            or (
                result.status == "NOT_OBSERVED"
                and (
                    not result.observation_complete
                    or result.blocked_requests != 0
                    or result.baseline_attempted
                    or result.probe_attempted
                    or result.reload_attempted
                )
            )
        ):
            return _review("XSS_CANARY_BROWSER_INCOMPLETE")
        return ToolOutput(
            json.dumps(
                {
                    "assessment": "synthetic_cookie_transfer",
                    "status": result.status,
                    "reason_code": "XSS_CANARY_" + result.status,
                    "observation_complete": result.observation_complete,
                    "baseline_attempted": result.baseline_attempted,
                    "probe_attempted": result.probe_attempted,
                    "reload_attempted": result.reload_attempted,
                    "collector_network_sent": False,
                    "evidence_call_ids": [
                        arguments["baseline_call_id"],
                        arguments["probe_call_id"],
                        arguments["observation_call_id"],
                    ],
                    "limitations": [
                        "Only a synthetic, script-readable cookie transfer attempt "
                        "was intercepted. No collector request was sent; real or "
                        "HttpOnly session-cookie theft is not established."
                    ],
                },
                ensure_ascii=False,
            )
        )

    return ToolSpec(
        name="xss_canary_transfer",
        description=(
            "After same-run confirmed reflected or DOM XSS execution, "
            "observe whether a synthetic readable browser cookie triggers "
            "a locally intercepted transfer request. Never sends the collector "
            "request or returns cookie values."
        ),
        parameters={
            "type": "object",
            "properties": {
                "baseline_call_id": {"type": "string", "minLength": 1},
                "probe_call_id": {"type": "string", "minLength": 1},
                "observation_call_id": {"type": "string", "minLength": 1},
                "mode": {"type": "string", "enum": ["reflected", "dom"]},
                "input_location": {"type": "string", "enum": ["query", "fragment_query"]},
                "parameter": {"type": "string", "minLength": 1},
                "template_id": {"type": "string", "minLength": 1},
                "probe_id": {"type": "string", "minLength": 8, "maxLength": 80},
            },
            "required": [
                "baseline_call_id",
                "probe_call_id",
                "observation_call_id",
                "mode",
                "parameter",
                "template_id",
                "probe_id",
            ],
            "additionalProperties": False,
        },
        handler=handler,
        mutating=False,
        timeout_s=50,
    )
