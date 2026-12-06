"""M2c: the planner's input-candidate window rotates past assessed candidates.

Contract: `input_candidates` in the planner payload is a 50-entry view of the append-only
`state.input_candidates`. Unassessed candidates are listed first, in the stable
(priority, candidate ID) order, so a candidate ranked 51st or 151st is shown once the
candidates ahead of it carry an assessment. The change is a projection only: the count fields
and the candidate set are unchanged, and no request is added.
"""

from __future__ import annotations

from test_planner_conditional_guidance import _payload

from base_harness.types import (
    ExplorationState,
    ObjectiveSpec,
    Verdict,
    XssCandidateAssessment,
    XssInputCandidate,
)

TOTAL = 200


def _candidates():
    # Distinct priorities fix the rank: index 0 ranks first, index 199 last.
    return tuple(
        XssInputCandidate(
            candidate_id=f"input-{index:03d}",
            method="GET",
            url=f"https://site.test/items/{index}?q=x",
            location="query",
            parameter="q",
            requires_approval=False,
            priority_score=TOTAL - index,
        )
        for index in range(TOTAL)
    )


def _assessed(count):
    return tuple(
        XssCandidateAssessment(
            candidate_id=f"input-{index:03d}",
            intent_id=f"intent-{index:03d}",
            worker_run_id=f"worker-{index:03d}",
            verdict=Verdict.REVIEW,
            reason_code="NOT_REFLECTED",
        )
        for index in range(count)
    )


def _window(assessed):
    state = ExplorationState(
        run_id="run", input_candidates=_candidates(), candidate_assessments=_assessed(assessed)
    )
    payload = _payload(ObjectiveSpec("Check XSS inputs"), state)
    assert (payload["input_candidate_count"], payload["input_candidate_omitted_count"]) == (
        TOTAL,
        TOTAL - 50,
    )
    return [item["candidate_id"] for item in payload["input_candidates"]]


def test_window_without_assessments_keeps_priority_order():
    assert _window(0) == [f"input-{index:03d}" for index in range(50)]


def test_positions_51_and_151_are_reached_after_earlier_candidates_are_assessed():
    window = _window(50)
    # Position 51 (index 50) leads once the first fifty carry an assessment.
    assert window == [f"input-{index:03d}" for index in range(50, 100)]
    window = _window(150)
    assert window == [f"input-{index:03d}" for index in range(150, 200)]
    assert "input-150" in window


def test_assessed_candidates_return_in_stable_order_when_the_backlog_is_short():
    window = _window(180)
    expected = [f"input-{index:03d}" for index in range(180, 200)]
    expected += [f"input-{index:03d}" for index in range(30)]
    assert window == expected
