"""Choose distinct BOLA route investigations without promoting leads to proof."""

from __future__ import annotations

import re
from typing import Any
from urllib.parse import urlsplit

from base_harness.bola_coverage import (
    candidate_attempts,
    get_read_investigated,
    post_lead_investigated,
    post_lead_skip_reason,
)
from base_harness.types import BolaApiCandidate, ExplorationState


def functional_route(candidate: BolaApiCandidate) -> tuple[str, str, str, str]:
    """Keep method, origin, route family and query shape separate."""
    parsed = urlsplit(candidate.url)
    path = re.sub(r"\{[A-Za-z_][A-Za-z0-9_]*\}", "{object}", parsed.path)
    query = re.sub(r"\{[A-Za-z_][A-Za-z0-9_]*\}", "{object}", parsed.query)
    return candidate.method, f"{parsed.scheme}://{parsed.netloc}", path, query


def rejected_same_source_ids(state: ExplorationState) -> frozenset[str]:
    """Keep a model-rejected case at REVIEW until a new source creates a new ID."""
    return frozenset(
        candidate.candidate_id
        for candidate in state.bola_candidates
        if any(decision.summary.startswith(
            f"REVIEW {candidate.candidate_id} {candidate.url}: planner_case_rejected"
        ) for decision in state.decisions)
    )


def distinct_bola_candidates(
    state: ExplorationState, *, limit: int = 3, ledger: Any | None = None,
) -> tuple[BolaApiCandidate, ...]:
    """Prefer captured sources and exclude already represented JS route leads.

    This is scheduling only. It does not establish executable HTTP requests,
    object ownership, a safe restoration request, or a verifier result.

    `ledger` is the BOLA coverage ledger of a run that declares coverage. With it a candidate
    leaves the queue only when its route unit is closed; an object GET that was merely sent,
    or a verifier record that does not qualify, keeps the route in the queue.
    """
    if limit < 1:
        return ()
    attempted: Any = (
        candidate_attempts(state) if ledger is None else ledger.closed_candidate_ids()
    )
    rejected = rejected_same_source_ids(state)
    ordered = sorted(
        state.bola_candidates,
        key=lambda item: (
            item.source_kind == "javascript",
            item.method != "GET",
        ),
    )
    represented = {
        functional_route(candidate)
        for candidate in ordered
        if candidate.source_kind != "javascript"
    }
    selected: list[BolaApiCandidate] = []
    seen: set[tuple[str, str, str, str]] = set()
    completed_ids = {summary.intent_id for summary in state.summaries}
    for candidate in ordered:
        route = functional_route(candidate)
        if (route in seen or candidate.candidate_id in attempted
                or candidate.candidate_id in rejected):
            continue
        if candidate.source_kind == "javascript" and route in represented:
            continue
        if (ledger is None and candidate.method == "GET"
                and get_read_investigated(candidate, state)):
            continue
        if candidate.method == "POST" and (
            post_lead_skip_reason(candidate)
            or post_lead_investigated(candidate, state)
        ):
            continue
        if any(
            intent.bola_candidate_id == candidate.candidate_id
            and intent.id.startswith("bola_investigate_")
            and intent.id in completed_ids
            for decision in state.decisions for intent in decision.intents
        ):
            continue
        selected.append(candidate)
        seen.add(route)
        if len(selected) >= limit:
            break
    return tuple(selected)
