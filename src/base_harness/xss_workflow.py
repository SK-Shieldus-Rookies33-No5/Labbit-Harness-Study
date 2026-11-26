"""Preflight the minimum same-worker reflected/DOM XSS verification chain.

This checks plans and aggregate fitting; it never enlarges a permission or a budget.
Discovery-only workers remain valid with a single approved GET.
"""

from __future__ import annotations

from collections.abc import Sequence
from dataclasses import replace
from urllib.parse import parse_qsl, urlsplit

from base_harness.types import (
    ExplorationState,
    IntentTask,
    ObjectiveSpec,
    PlannerAction,
    PlannerDecision,
)

_VERIFICATION_TOOLS = frozenset({
    "xss_browser_probe", "xss_verify_reflected", "xss_verify_dom",
})
_REQUIRED_TOOLS = frozenset({"http_request", "xss_probe_plan", "xss_browser_probe"})
_VERIFIERS = frozenset({"xss_verify_reflected", "xss_verify_dom"})
MIN_XSS_STEPS = 6  # marker, plan, probe, browser, verifier, final response
MIN_XSS_TOOL_CALLS = 5


def xss_completion_issue(
    spec: ObjectiveSpec,
    state: ExplorationState,
    decision: PlannerDecision,
    *,
    remaining_intents: int | None,
    remaining_steps: int | None,
    remaining_tool_calls: int | None,
) -> str | None:
    """Keep a bounded XSS run exploring eligible seed-page inputs before completion."""
    if (
        spec.metadata.get("goal_kind") != "xss_execution"
        or spec.metadata.get("xss_repeat_safe_get") != "confirmed"
        or decision.action is not PlannerAction.COMPLETE
        or remaining_intents is not None and remaining_intents < 1
        or remaining_steps is not None and remaining_steps < MIN_XSS_STEPS
        or remaining_tool_calls is not None and remaining_tool_calls < MIN_XSS_TOOL_CALLS
    ):
        return None
    seed_paths = {
        (urlsplit(url).scheme, urlsplit(url).netloc, urlsplit(url).path)
        for url in spec.scope.target_urls
    }
    assessed = {item.candidate_id for item in state.candidate_assessments}
    pending = sorted(
        (
            candidate for candidate in state.input_candidates
            if candidate.candidate_id not in assessed
            and candidate.method == "GET"
            and candidate.location == "query"
            and not candidate.requires_approval
            and (
                urlsplit(candidate.url).scheme,
                urlsplit(candidate.url).netloc,
                urlsplit(candidate.url).path,
            ) in seed_paths
        ),
        key=lambda candidate: (-candidate.priority_score, candidate.candidate_id),
    )
    if not pending:
        return None
    selected = pending[0]
    return (
        "Untested repeat-safe XSS input candidates remain on the operator's seed page. "
        f"Continue with candidate_id={selected.candidate_id}, parameter={selected.parameter}; "
        "reserve the full HTTP marker, probe plan, browser and verifier chain. "
        "Do not claim completion from earlier REVIEW results."
    )


def preserve_xss_seed_query(spec: ObjectiveSpec, decision: PlannerDecision) -> PlannerDecision:
    """Restore an omitted query only when one exact operator seed identifies the page.

    The planner sometimes proposes a queryless target for a verifier even though
    the operator supplied a multi-field URL. Restoring that exact URL keeps the
    response context stable without widening the request permission or scope.
    Ambiguous seeds and partly changed queries still require planner review.
    """
    if spec.metadata.get("goal_kind") != "xss_execution":
        return decision
    changed = False
    restored: list[IntentTask] = []
    for intent in decision.intents:
        target = urlsplit(intent.target)
        if (
            not set(intent.tools).intersection(_VERIFICATION_TOOLS)
            or target.query
            or target.fragment
            or target.scheme not in {"http", "https"}
        ):
            restored.append(intent)
            continue
        seeds = tuple(
            url for url in spec.scope.target_urls
            if urlsplit(url).scheme == target.scheme
            and urlsplit(url).netloc == target.netloc
            and urlsplit(url).path == target.path
            and len(parse_qsl(urlsplit(url).query, keep_blank_values=True)) > 1
        )
        if len(seeds) != 1:
            restored.append(intent)
            continue
        restored.append(replace(
            intent,
            target=seeds[0],
            instructions=(
                intent.instructions.rstrip()
                + " Preserve every unchanged query field from the assigned target URL in "
                "marker and probe requests; change only the selected input value."
            ).strip(),
        ))
        changed = True
    return replace(decision, intents=tuple(restored)) if changed else decision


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
        # A supplied multi-field URL is the baseline state for that page. Dropping
        # its other fields can change the response and its reflection contexts.
        seed_urls = tuple(
            url for url in spec.scope.target_urls
            if urlsplit(url).scheme == urlsplit(original.target).scheme
            and urlsplit(url).netloc == urlsplit(original.target).netloc
            and urlsplit(url).path == urlsplit(original.target).path
            and len(parse_qsl(urlsplit(url).query, keep_blank_values=True)) > 1
        )
        if seed_urls and original.target not in seed_urls:
            return (
                original.id,
                "xss_workflow_plan",
                "Keep the full operator-supplied seed URL, including unchanged query fields, "
                "as the XSS intent target. Only the selected input value changes in the "
                "worker's marker and probe GETs; HTTP permission URLs stay queryless.",
            )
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
