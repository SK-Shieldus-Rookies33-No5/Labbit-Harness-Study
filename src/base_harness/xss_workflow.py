"""Preflight the minimum same-worker reflected/DOM XSS verification chain.

This checks plans and aggregate fitting; it never enlarges a permission or a budget.
Discovery-only workers remain valid with a single approved GET.
"""

from __future__ import annotations

import re
from collections.abc import Sequence
from dataclasses import replace
from urllib.parse import parse_qsl, urlsplit

from base_harness.types import (
    ExplorationState,
    IntentTask,
    ObjectiveSpec,
    PlannerAction,
    PlannerDecision,
    Verdict,
    XssInputCandidate,
)

_VERIFICATION_TOOLS = frozenset(
    {
        "xss_browser_probe",
        "xss_verify_reflected",
        "xss_verify_dom",
    }
)
_REQUIRED_TOOLS = frozenset({"http_request", "xss_probe_plan", "xss_browser_probe"})
_VERIFIERS = frozenset({"xss_verify_reflected", "xss_verify_dom"})
MIN_XSS_STEPS = 6  # marker, plan, probe, browser, verifier, final response
MIN_XSS_TOOL_CALLS = 5
_MAX_REVIEW_ATTEMPTS_PER_CANDIDATE = 2
_REVIEW_FOLLOWUP = {
    "XSS_BROWSER_CONFLICT": (
        "Compare the conflicting browser observations with a fresh baseline and "
        "a different valid probe; retain both observations and do not infer safety."
    ),
    "XSS_EVIDENCE_INCOMPLETE": (
        "Identify the missing HTTP/browser evidence, correct the permitted browser "
        "setup if needed, then collect a fresh browser observation and verifier result."
    ),
    "XSS_BROWSER_INCOMPLETE": (
        "Identify why the browser observation is incomplete, then repeat the full "
        "HTTP/browser/verifier chain only if the request remains permitted."
    ),
    "XSS_CANDIDATE_UNVERIFIED": (
        "Bind a fresh HTTP probe, browser observation, and verifier result to this "
        "exact candidate and the same worker run."
    ),
}
_MIN_DISCOVERY_STEPS = 3  # HTTP GET, surface map, worker response
_MIN_DISCOVERY_TOOL_CALLS = 2
_OBSERVED_RECORD_VALUE = re.compile(r"[A-Za-z0-9_-]{1,32}\Z")
XSS_CANDIDATE_WINDOW_SIZE = 50


def _candidate_path_kind(
    spec: ObjectiveSpec,
    candidate: XssInputCandidate,
) -> str:
    """Classify a seed input or an evidence-backed same-origin HTML link."""
    seed_paths = {
        (urlsplit(url).scheme, urlsplit(url).netloc, urlsplit(url).path)
        for url in spec.scope.target_urls
    }
    try:
        target = urlsplit(candidate.url)
        if (target.scheme, target.netloc, target.path) in seed_paths:
            return "seed"
        seed_origins = {(scheme, authority) for scheme, authority, _ in seed_paths}
        if (
            (target.scheme, target.netloc) in seed_origins
            and "html_link" in candidate.observed_in
            and bool(candidate.evidence_call_ids)
            and bool(candidate.source_worker_run_id)
            and bool(urlsplit(candidate.observed_url).query)
            and _same_get_path(candidate.url, candidate.observed_url)
        ):
            return "linked"
    except ValueError:
        return ""
    return ""


def xss_candidate_window(
    spec: ObjectiveSpec,
    state: ExplorationState,
    *,
    limit: int = XSS_CANDIDATE_WINDOW_SIZE,
) -> tuple[XssInputCandidate, ...]:
    """Expose one sliding candidate window to both Planner and completion guard.

    Automatically assessable unchecked inputs lead, then one actionable REVIEW
    follow-up. Other unchecked leads remain visible after those; terminal
    assessments or denied scheduled inputs are shown last. As candidates are
    assessed, later inputs enter the same bounded prompt window.
    """
    histories: dict[str, list] = {}
    for assessment in state.candidate_assessments:
        histories.setdefault(assessment.candidate_id, []).append(assessment)
    scheduled_ids = {
        intent.candidate_id
        for prior in state.decisions
        for intent in prior.intents
        if intent.candidate_id and "http_request" in intent.tools
    }

    def rank(candidate: XssInputCandidate) -> tuple[int, int, int, str]:
        history = histories.get(candidate.candidate_id, ())
        retryable = bool(
            history
            and len(history) < _MAX_REVIEW_ATTEMPTS_PER_CANDIDATE
            and history[-1].verdict is Verdict.REVIEW
            and history[-1].reason_code in _REVIEW_FOLLOWUP
        )
        kind = _candidate_path_kind(spec, candidate)
        actionable = bool(
            kind
            and candidate.method == "GET"
            and candidate.location == "query"
            and not candidate.requires_approval
        )
        unchecked = not history and candidate.candidate_id not in scheduled_ids
        if actionable and unchecked:
            status_rank = 0
        elif actionable and retryable:
            status_rank = 1
        elif unchecked:
            status_rank = 2
        elif retryable:
            status_rank = 3
        else:
            status_rank = 4
        path_rank = 0 if kind == "linked" else 1 if kind == "seed" else 2
        return (status_rank, path_rank, -candidate.priority_score, candidate.candidate_id)

    return tuple(sorted(state.input_candidates, key=rank)[:limit])


def _discovery_followup_issue(
    spec: ObjectiveSpec,
    state: ExplorationState,
) -> str | None:
    """Require at most one evidence-backed neutral GET per operator seed path."""
    seed_paths = {
        (urlsplit(url).scheme, urlsplit(url).netloc, urlsplit(url).path)
        for url in spec.scope.target_urls
    }
    attempted_urls = {
        activity.target
        for summary in state.summaries
        for activity in summary.tool_activities
        if activity.tool_name == "http_request" and activity.target
    }
    attempted_urls.update(
        intent.target
        for decision in state.decisions
        for intent in decision.intents
        if "http_request" in intent.tools and intent.target
    )
    followups_by_path = {}
    for summary in state.summaries:
        for followup in summary.discovery_followups:
            path = urlsplit(followup.url)
            key = (path.scheme, path.netloc, path.path)
            if key not in seed_paths or not path.query or path.fragment:
                continue
            followups_by_path.setdefault(key, []).append(followup)
    for followups in followups_by_path.values():
        if any(item.url in attempted_urls for item in followups):
            continue
        selected = followups[0]
        return (
            "A filtered seed page has an evidence-backed discovery_followup. "
            "Before completion, make one repeat-safe GET using its exact URL in planner "
            f"state (parameter={selected.parameter}, source_call_id={selected.source_call_id}); "
            "request a mapped permission for that exact path with max_calls=1 and run "
            "xss_surface_map on the new saved response. This is discovery only, not an "
            "XSS verdict. Do not retry this recovery URL if it was already scheduled."
        )
    return None


def xss_completion_issue(
    spec: ObjectiveSpec,
    state: ExplorationState,
    decision: PlannerDecision,
    *,
    remaining_intents: int | None,
    remaining_steps: int | None,
    remaining_tool_calls: int | None,
) -> str | None:
    """Keep a bounded discovery and useful REVIEW follow-up before completion."""
    if (
        spec.metadata.get("goal_kind") != "xss_execution"
        or spec.metadata.get("xss_repeat_safe_get") != "confirmed"
        or decision.action is not PlannerAction.COMPLETE
        or remaining_intents is not None
        and remaining_intents < 1
    ):
        return None
    if any(item.verdict is Verdict.FAIL for item in state.candidate_assessments):
        return None
    if (remaining_steps is None or remaining_steps >= _MIN_DISCOVERY_STEPS) and (
        remaining_tool_calls is None or remaining_tool_calls >= _MIN_DISCOVERY_TOOL_CALLS
    ):
        discovery_issue = _discovery_followup_issue(spec, state)
        if discovery_issue is not None:
            return discovery_issue
    if (
        remaining_steps is not None
        and remaining_steps < MIN_XSS_STEPS
        or remaining_tool_calls is not None
        and remaining_tool_calls < MIN_XSS_TOOL_CALLS
    ):
        return None
    attempts: dict[str, list] = {}
    for assessment in state.candidate_assessments:
        attempts.setdefault(assessment.candidate_id, []).append(assessment)
    scheduled_ids = {
        intent.candidate_id
        for prior_decision in state.decisions
        for intent in prior_decision.intents
        if intent.candidate_id and "http_request" in intent.tools
    }
    selected: XssInputCandidate | None = None
    review_reason: str | None = None
    selected_kind = ""
    for candidate in xss_candidate_window(spec, state):
        kind = _candidate_path_kind(spec, candidate)
        if (
            candidate.method != "GET"
            or candidate.location != "query"
            or candidate.requires_approval
            or not kind
        ):
            continue
        history = attempts.get(candidate.candidate_id, [])
        if not history:
            if candidate.candidate_id in scheduled_ids:
                # A denied or dropped candidate attempt must not trap the
                # Planner in repeated completion/permission cycles.
                continue
            selected = candidate
            selected_kind = kind
            break
        elif (
            len(history) < _MAX_REVIEW_ATTEMPTS_PER_CANDIDATE
            and history[-1].verdict is Verdict.REVIEW
            and history[-1].reason_code in _REVIEW_FOLLOWUP
        ):
            selected = candidate
            selected_kind = kind
            review_reason = history[-1].reason_code
            break
    if selected is None:
        return None
    if review_reason is None:
        if selected_kind == "linked":
            return (
                "An evidence-backed same-origin HTML link exposed an untested XSS query input. "
                f"Continue with candidate_id={selected.candidate_id}, "
                f"parameter={selected.parameter}; "
                "assess GET repeat safety and request permission for the exact linked path. "
                "Only if authorized, run a fresh HTTP marker, probe plan, browser and verifier "
                "chain. Discovery alone grants no probe or browser permission."
            )
        return (
            "Untested repeat-safe XSS input candidates remain on the operator's seed page. "
            f"Continue with candidate_id={selected.candidate_id}, parameter={selected.parameter}; "
            "reserve the full HTTP marker, probe plan, browser and verifier chain. "
            "Do not claim completion from earlier REVIEW results."
        )
    return (
        f"Candidate candidate_id={selected.candidate_id}, parameter={selected.parameter} "
        f"remains REVIEW ({review_reason}). {_REVIEW_FOLLOWUP[review_reason]} "
        "This is the final automatic follow-up for this candidate; preserve REVIEW "
        "if evidence remains incomplete."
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
            url
            for url in spec.scope.target_urls
            if urlsplit(url).scheme == target.scheme
            and urlsplit(url).netloc == target.netloc
            and urlsplit(url).path == target.path
            and len(parse_qsl(urlsplit(url).query, keep_blank_values=True)) > 1
        )
        if len(seeds) != 1:
            restored.append(intent)
            continue
        restored.append(
            replace(
                intent,
                target=seeds[0],
                instructions=(
                    intent.instructions.rstrip()
                    + " Preserve every unchanged query field from the assigned target URL in "
                    "marker and probe requests; change only the selected input value."
                ).strip(),
            )
        )
        changed = True
    return replace(decision, intents=tuple(restored)) if changed else decision


def preserve_xss_observed_link_query(
    spec: ObjectiveSpec,
    state: ExplorationState,
    decision: PlannerDecision,
) -> PlannerDecision:
    """Keep the exact observed record URL when a linked XSS candidate is selected."""
    if spec.metadata.get("goal_kind") != "xss_execution":
        return decision
    candidates = {item.candidate_id: item for item in state.input_candidates}
    changed = False
    normalized: list[IntentTask] = []
    for intent in decision.intents:
        candidate = candidates.get(intent.candidate_id)
        if (
            candidate is None
            or not set(intent.tools).intersection(_VERIFICATION_TOOLS)
            or candidate.method != "GET"
            or candidate.location != "query"
            or "html_link" not in candidate.observed_in
            or not candidate.evidence_call_ids
            or not candidate.source_worker_run_id
            or not _same_get_path(candidate.url, candidate.observed_url)
            or not _same_get_path(candidate.url, intent.target)
        ):
            normalized.append(intent)
            continue
        pairs = parse_qsl(urlsplit(candidate.observed_url).query, keep_blank_values=True)
        values = [value for name, value in pairs if name == candidate.parameter]
        if len(values) != 1 or _OBSERVED_RECORD_VALUE.fullmatch(values[0]) is None:
            normalized.append(intent)
            continue
        addendum = (
            "Use the exact observed linked URL as the source for the marker GET; do not "
            "spend a separate GET on the original value. Preserve all other query fields "
            "and their order in marker and probe requests. Append the benign marker "
            f"to the existing {candidate.parameter} value and pass marker_prefix={values[0]} "
            "to xss_probe_plan so this record continues to render."
        )
        instructions = intent.instructions
        if addendum not in instructions:
            instructions = (instructions.rstrip() + " " + addendum).strip()
        if intent.target == candidate.observed_url and instructions == intent.instructions:
            normalized.append(intent)
            continue
        normalized.append(
            replace(intent, target=candidate.observed_url, instructions=instructions)
        )
        changed = True
    return replace(decision, intents=tuple(normalized)) if changed else decision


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
            url
            for url in spec.scope.target_urls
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
