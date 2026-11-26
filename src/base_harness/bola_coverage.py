"""Account for BOLA route leads without treating a plan as an executed probe."""

from __future__ import annotations

import re
from urllib.parse import urlsplit, urlunsplit

from base_harness.types import (
    BolaApiCandidate,
    ExplorationState,
    IntentExecutionSummary,
    ToolStatus,
)


def _javascript_target(url: str) -> str | None:
    try:
        parts = urlsplit(url)
        if (
            parts.scheme not in {"http", "https"}
            or not parts.netloc
            or parts.username is not None
            or parts.password is not None
            or not parts.path.lower().endswith(".js")
        ):
            return None
        return urlunsplit((parts.scheme, parts.netloc, parts.path, "", ""))
    except ValueError:
        return None


def candidate_attempted(candidate: BolaApiCandidate, summary: IntentExecutionSummary) -> bool:
    """Require same-worker route traffic and a verifier attempt, including tool errors."""
    template = urlsplit(candidate.url)
    route = re.escape(template.path).replace(r"\{object\}", r"[^/]+")
    matched = 0
    for activity in summary.tool_activities:
        if activity.tool_name not in {"http_request", "http_send"}:
            continue
        try:
            target = urlsplit(activity.target)
        except ValueError:
            continue
        if (
            target.scheme == template.scheme
            and target.netloc == template.netloc
            and re.fullmatch(route, target.path) is not None
            and activity.status is ToolStatus.OK
        ):
            matched += 1
    return (
        matched >= 3
        and len(summary.transaction_ids) >= 3
        and any(activity.tool_name == "bola_verify_case" for activity in summary.tool_activities)
    )


def candidate_attempts(state: ExplorationState) -> dict[str, IntentExecutionSummary]:
    summaries = {summary.intent_id: summary for summary in state.summaries}
    candidates = {candidate.candidate_id: candidate for candidate in state.bola_candidates}
    attempts: dict[str, IntentExecutionSummary] = {}
    for decision in state.decisions:
        for intent in decision.intents:
            candidate = candidates.get(intent.bola_candidate_id)
            summary = summaries.get(intent.id)
            if (
                candidate is not None
                and summary is not None
                and candidate_attempted(candidate, summary)
            ):
                attempts[candidate.candidate_id] = summary
    return attempts


def inventory_gaps(state: ExplorationState, objective: str) -> tuple[tuple[str, str], ...]:
    """A successful JavaScript fetch is a discovery lead until inventoried in that worker."""
    requested = "bola" in objective.lower() or "idor" in objective.lower() or any(
        intent.profile_id == "bola_idor"
        for decision in state.decisions
        for intent in decision.intents
    )
    if not requested:
        return ()
    gaps: list[tuple[str, str]] = []
    inventoried_urls = {
        normalized
        for summary in state.summaries
        if any(
            item.tool_name == "api_inventory" and item.status is ToolStatus.OK
            for item in summary.tool_activities
        )
        for activity in summary.tool_activities
        if activity.tool_name in {"http_request", "http_send"}
        and activity.status is ToolStatus.OK
        if (normalized := _javascript_target(activity.target)) is not None
    }
    for summary in state.summaries:
        inventoried = any(
            activity.tool_name == "api_inventory" and activity.status is ToolStatus.OK
            for activity in summary.tool_activities
        )
        if inventoried or not summary.transaction_ids:
            continue
        for activity in summary.tool_activities:
            normalized = _javascript_target(activity.target)
            if (
                activity.tool_name in {"http_request", "http_send"}
                and activity.status is ToolStatus.OK
                and normalized is not None
                and normalized not in inventoried_urls
            ):
                gaps.append((summary.intent_id, normalized))
                if len(gaps) >= 10:
                    return tuple(gaps)
    return tuple(gaps)
