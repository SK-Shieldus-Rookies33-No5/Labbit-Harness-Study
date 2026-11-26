"""Account for BOLA route leads without treating a plan as an executed probe."""

from __future__ import annotations

import re
from urllib.parse import urlsplit

from base_harness.types import (
    BolaApiCandidate,
    ExplorationState,
    IntentExecutionSummary,
)


def candidate_attempted(candidate: BolaApiCandidate, summary: IntentExecutionSummary) -> bool:
    """Require a successful verifier result bound to the exact saved route traffic."""
    template = urlsplit(candidate.url)
    route = re.escape(template.path).replace(r"\{object\}", r"[^/]+")
    for verification in summary.bola_read_verifications:
        if not 3 <= len(verification.transaction_ids) <= 4:
            continue
        if len(verification.request_urls) != len(verification.transaction_ids):
            continue
        if any(item not in summary.transaction_ids for item in verification.transaction_ids):
            continue
        try:
            urls = [urlsplit(url) for url in verification.request_urls]
        except ValueError:
            continue
        if all(
            url.scheme == template.scheme
            and url.netloc == template.netloc
            and re.fullmatch(route, url.path) is not None
            for url in urls
        ):
            return True
    return False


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


def candidate_route_mismatches(state: ExplorationState) -> dict[str, int]:
    """Count selected leads whose successful verifier captured a different route.

    The mismatch is a coverage blocker, never a BOLA verdict. Count workers rather
    than verifier calls so one worker cannot consume the retry allowance alone.
    """
    summaries = {summary.intent_id: summary for summary in state.summaries}
    candidates = {candidate.candidate_id: candidate for candidate in state.bola_candidates}
    counts: dict[str, int] = {}
    for decision in state.decisions:
        for intent in decision.intents:
            candidate = candidates.get(intent.bola_candidate_id)
            summary = summaries.get(intent.id)
            if candidate is None or summary is None or candidate_attempted(candidate, summary):
                continue
            if any(
                3 <= len(verification.transaction_ids) <= 4
                and len(verification.request_urls) == len(verification.transaction_ids)
                and all(item in summary.transaction_ids for item in verification.transaction_ids)
                for verification in summary.bola_read_verifications
            ):
                counts[candidate.candidate_id] = counts.get(candidate.candidate_id, 0) + 1
    attempted = candidate_attempts(state)
    return {
        candidate_id: count for candidate_id, count in counts.items()
        if candidate_id not in attempted
    }


def bola_assessment_active(state: ExplorationState, objective: str) -> bool:
    """Activate BOLA coverage only when the run explicitly schedules or requests it."""
    return bool(
        re.search(r"(?<![A-Za-z0-9])(?:BOLA|IDOR)(?![A-Za-z0-9])", objective, re.I)
        or any(
            intent.profile_id == "bola_idor"
            for decision in state.decisions
            for intent in decision.intents
        )
        or any(
            activity.tool_name.startswith("bola_")
            for summary in state.summaries
            for activity in summary.tool_activities
        )
    )


def inventory_gaps(
    state: ExplorationState, objective: str
) -> tuple[tuple[str, str, str, str], ...]:
    """A successful JavaScript fetch is a discovery lead until inventoried in that worker."""
    if not bola_assessment_active(state, objective):
        return ()
    gaps: list[tuple[str, str, str, str]] = []
    for summary in state.summaries:
        completed = set(summary.completed_js_inventories)
        for capture in summary.observed_js_captures:
            if capture.transaction_id not in completed:
                gaps.append((
                    summary.intent_id, summary.worker_run_id,
                    capture.transaction_id, capture.url,
                ))
    return tuple(gaps)
