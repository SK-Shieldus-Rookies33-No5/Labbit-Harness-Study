"""Preflight the minimum same-worker reflected/DOM XSS verification chain.

This checks plans and aggregate fitting; it never enlarges a permission or a budget.
Discovery-only workers remain valid with a single approved GET.
"""

from __future__ import annotations

from collections.abc import Sequence
from urllib.parse import urlsplit

from base_harness.types import IntentTask, ObjectiveSpec, PlannerDecision

_VERIFICATION_TOOLS = frozenset({
    "xss_browser_probe", "xss_verify_reflected", "xss_verify_dom",
})
_REQUIRED_TOOLS = frozenset({"http_request", "xss_probe_plan", "xss_browser_probe"})
_VERIFIERS = frozenset({"xss_verify_reflected", "xss_verify_dom"})
MIN_XSS_STEPS = 6  # marker, plan, probe, browser, verifier, final response
MIN_XSS_TOOL_CALLS = 5


def _same_get_path(request_url: str, target: str) -> bool:
    request = urlsplit(request_url)
    selected = urlsplit(target)
    return bool(
        request.scheme in {"http", "https"}
        and request.netloc
        and not request.query
        and not request.fragment
        and request.scheme == selected.scheme
        and request.netloc == selected.netloc
        and request.path == selected.path
    )


def xss_workflow_issue(
    spec: ObjectiveSpec,
    decision: PlannerDecision,
    *,
    fitted_intents: Sequence[IntentTask] | None = None,
) -> tuple[str, str, str] | None:
    """Return (intent ID, reason, detail) when an XSS verifier cannot run honestly."""
    if spec.metadata.get("goal_kind") != "xss_execution":
        return None
    fitted = {item.id: item for item in fitted_intents} if fitted_intents is not None else None
    for original in decision.intents:
        selected = set(original.tools)
        if not selected.intersection(_VERIFICATION_TOOLS):
            continue
        if not _REQUIRED_TOOLS.issubset(selected) or not selected.intersection(_VERIFIERS):
            return (
                original.id,
                "xss_workflow_plan",
                "Reflected/DOM XSS verification needs HTTP marker, probe plan, browser probe, "
                "and a matching verifier in one worker",
            )
        item = original if fitted is None else fitted.get(original.id)
        if item is None:
            return (
                original.id,
                "xss_workflow_budget",
                "XSS verification intent was dropped by budget fitting",
            )
        if item.max_steps < MIN_XSS_STEPS or item.max_tool_calls < MIN_XSS_TOOL_CALLS:
            return (
                original.id,
                "xss_workflow_budget",
                f"XSS verification needs at least {MIN_XSS_STEPS} worker steps and "
                f"{MIN_XSS_TOOL_CALLS} tool calls; fitted {item.max_steps} steps and "
                f"{item.max_tool_calls} calls",
            )
        approved = any(
            request.get("tool") == "http_request"
            and request.get("method") == "GET"
            and type(request.get("max_calls")) is int
            and request["max_calls"] >= 2
            and original.id in decision.permission_intents.get(index, ())
            and _same_get_path(request.get("url", ""), original.target)
            for index, request in enumerate(decision.permission_requests)
        )
        if not approved:
            return (
                original.id,
                "xss_workflow_plan",
                "XSS verification needs a mapped, queryless GET permission for the exact "
                "target path with max_calls >= 2 (marker and probe)",
            )
    return None
