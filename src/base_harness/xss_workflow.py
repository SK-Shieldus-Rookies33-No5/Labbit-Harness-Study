"""Preflight the minimum same-worker reflected/DOM XSS verification chain.

This checks plans and aggregate fitting; it never enlarges a permission or a budget.
Discovery-only workers remain valid with a single approved GET.
"""

from __future__ import annotations

from collections.abc import Sequence
from urllib.parse import urlsplit

from base_harness.types import ExplorationState, IntentTask, ObjectiveSpec, PlannerDecision

_VERIFICATION_TOOLS = frozenset({
    "xss_browser_probe", "xss_browser_probe_post", "xss_verify_reflected",
    "xss_verify_dom", "xss_browser_observe_stored_generic",
    "xss_verify_stored_generic",
})
_REQUIRED_TOOLS = frozenset({"http_request", "xss_probe_plan", "xss_browser_probe"})
_VERIFIERS = frozenset({"xss_verify_reflected", "xss_verify_dom"})
MIN_XSS_STEPS = 6  # marker, plan, probe, browser, verifier, final response
MIN_XSS_TOOL_CALLS = 5
MIN_POST_XSS_STEPS = 7
MIN_POST_XSS_TOOL_CALLS = 6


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
    state: ExplorationState | None = None,
) -> tuple[str, str, str] | None:
    """Return (intent ID, reason, detail) when an XSS verifier cannot run honestly."""
    if spec.metadata.get("goal_kind") != "xss_execution":
        return None
    fitted = {item.id: item for item in fitted_intents} if fitted_intents is not None else None
    for original in decision.intents:
        selected = set(original.tools)
        if not selected.intersection(_VERIFICATION_TOOLS):
            continue
        if original.profile_id != "xss_proof":
            return original.id, "xss_profile_required", (
                "XSS proof intent requires the xss_proof worker profile."
            )
        candidate = next(
            (
                value for value in state.input_candidates
                if value.candidate_id == original.candidate_id
            ), None,
        ) if state is not None and original.candidate_id else None
        post_intent = (
            candidate is not None and candidate.method == "POST"
            or bool(selected.intersection({
                "xss_send_marker_post", "xss_send_planned_post", "xss_browser_probe_post",
            }))
        )
        if post_intent:
            if candidate is not None and candidate.location not in {"form_body", "json_body"}:
                return original.id, "xss_post_surface_unsupported", (
                    "POST XSS verification requires an observed form or JSON body input."
                )
            if "xss_verify_dom" in selected:
                return original.id, "xss_post_dom_unlinked", (
                    "A POST response alone does not prove a DOM source-to-sink path."
                )
            stored = "xss_verify_stored_generic" in selected
            form_marker = "xss_send_marker_post" in selected
            if stored:
                required = {
                    "http_request", "http_send", "xss_probe_plan",
                    "xss_browser_observe_stored_generic", "xss_verify_stored_generic",
                }
            else:
                required = {
                    "xss_probe_plan", "xss_send_planned_post",
                    "xss_browser_probe_post", "xss_verify_reflected",
                }
                required.update(
                    {"http_request", "xss_send_marker_post"}
                    if form_marker else {"http_send"}
                )
                if candidate is not None and candidate.location != "form_body":
                    return original.id, "xss_post_browser_unsupported", (
                        "JSON POST cannot be replayed as an original browser document."
                    )
            if not required.issubset(selected):
                return original.id, "xss_workflow_plan", (
                    "POST XSS verification needs a complete same-worker HTTP, browser, "
                    "and verifier chain."
                )
            item = original if fitted is None else fitted.get(original.id)
            min_steps = MIN_POST_XSS_STEPS + int(form_marker and not stored)
            min_calls = MIN_POST_XSS_TOOL_CALLS + int(form_marker and not stored)
            if item is None or item.max_steps < min_steps or item.max_tool_calls < min_calls:
                return original.id, "xss_workflow_budget", (
                    f"POST XSS verification needs {min_steps} steps and {min_calls} "
                    "tool calls in one worker."
                )
            permissions = [
                request for index, request in enumerate(decision.permission_requests)
                if original.id in decision.permission_intents.get(index, ())
                and request.get("method") == "POST"
                and request.get("max_calls") == 1
                and _same_get_path(request.get("url", ""), original.target)
            ]
            required_post = (
                {"http_send": 1} if stored
                else {
                    "xss_send_marker_post" if form_marker else "http_send": 1,
                    "xss_send_planned_post": 1,
                    "xss_browser_probe_post": 2,
                }
            )
            if any(
                sum(request.get("tool") == tool for request in permissions) < count
                for tool, count in required_post.items()
            ):
                return original.id, "xss_post_approval_missing", (
                    "Each POST send and browser navigation needs its own mapped one-call "
                    "approval for the exact path."
                )
            if form_marker and not stored and not any(
                request.get("tool") == "http_request"
                and request.get("method") == "GET"
                and type(request.get("max_calls")) is int
                and request["max_calls"] >= 1
                and original.id in decision.permission_intents.get(index, ())
                for index, request in enumerate(decision.permission_requests)
            ):
                return original.id, "xss_post_form_source_missing", (
                    "An observed HTML form needs one approved source GET in the same worker."
                )
            if stored and not any(
                request.get("tool") == "http_request"
                and request.get("method") == "GET"
                and type(request.get("max_calls")) is int
                and request["max_calls"] >= 2
                and original.id in decision.permission_intents.get(index, ())
                for index, request in enumerate(decision.permission_requests)
            ):
                return original.id, "xss_stored_read_unapproved", (
                    "Stored POST verification needs approved baseline and follow-up "
                    "GET reads of the display path."
                )
            continue
        if selected.intersection({
            "xss_browser_observe_stored_generic", "xss_verify_stored_generic",
        }):
            # The existing stored GET path has its own exact write/read guard.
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
