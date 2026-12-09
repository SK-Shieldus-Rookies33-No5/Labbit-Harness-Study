"""Bounded backoff and retry count of the planner's in-round retries.

Contract owner: `planner/iterative.py` (in_round_retry_delay, wait_before_in_round_retry,
run_planner_conversation's truncated-response retry) and `Planner.decide` in
`planner/planning.py` (decision validation retry). One planner round may ask for a truncated
response again at most three times and send a rejected decision back for correction at most
three times. Each retry waits 2 s, 4 s, then 8 s (capped at 10 s) first; when the round
deadline has no more than that wait left, the round stops with DeadlineExceeded and does not
sleep or call the model again. A decision accepted on the first call never waits.
Offline only: ScriptedClient planner and a recording sleeper; no real provider is exercised.
"""

from dataclasses import replace

import pytest
from test_engine import _text
from test_planner_terminal_boundaries import COMPLETE

from base_harness.audit import MemoryEventLog
from base_harness.deadline import Deadline, DeadlineExceeded, deadline_scope
from base_harness.model import ScriptedClient
from base_harness.planner import Planner, PlannerError, iterative
from base_harness.tools import ToolRegistry
from base_harness.types import (
    EventType,
    FinishReason,
    ObjectiveSpec,
    PlannerAction,
    RunConstraints,
)

INVALID = _text('{"action":"bogus"}')
NOT_JSON = _text("not a json decision")
CUT = replace(_text('{"action":"continue","summary":"a very long rationale that never'),
              finish_reason=FinishReason.LENGTH)
LENGTH_ERROR = "planner decision did not finish normally: length"


@pytest.fixture
def slept(monkeypatch):
    calls: list[float] = []
    monkeypatch.setattr(iterative, "_in_round_retry_sleep", calls.append)
    return calls


def _spec(steps=8):
    return ObjectiveSpec("offline", constraints=RunConstraints(max_planner_steps_per_round=steps))


def _errors(log, phase):
    return [
        event["data"] for event in log.of_type(EventType.MODEL_ERROR)
        if event["data"].get("phase") == phase
    ]


def _fixed_deadline(remaining):
    return Deadline.after(remaining, clock=lambda: 0.0, label="planner")


def test_delay_schedule_doubles_from_two_seconds_and_is_capped_at_ten():
    assert [iterative.in_round_retry_delay(n) for n in range(1, 6)] == [2.0, 4.0, 8.0, 10.0, 10.0]
    assert iterative._MAX_LENGTH_RETRIES == 3


def test_first_valid_decision_never_waits(slept):
    model = ScriptedClient([COMPLETE])
    decision = Planner(model, ToolRegistry()).decide(_spec())
    assert decision.action is PlannerAction.COMPLETE and len(model.calls) == 1
    assert slept == []


def test_invalid_decision_three_times_then_valid_succeeds_after_backoff(slept):
    model, log = ScriptedClient([INVALID, NOT_JSON, INVALID, COMPLETE]), MemoryEventLog("r1")
    decision = Planner(model, ToolRegistry()).decide(_spec(), event_sink=log)

    assert decision.action is PlannerAction.COMPLETE and decision.planner_steps == 4
    assert slept == [2.0, 4.0, 8.0]
    assert [
        (data["attempt"], data["retrying"], data["retry_delay_s"])
        for data in _errors(log, "planner_decision_validation")
    ] == [(1, True, 2.0), (2, True, 4.0), (3, True, 8.0)]


def test_invalid_decision_four_times_fails_after_three_retries(slept):
    model, log = ScriptedClient([INVALID] * 6), MemoryEventLog("r1")
    with pytest.raises(PlannerError):
        Planner(model, ToolRegistry()).decide(_spec(), event_sink=log)

    assert len(model.calls) == 4  # one decision and three retries, never more
    assert slept == [2.0, 4.0, 8.0]
    events = _errors(log, "planner_decision_validation")
    assert [(data["attempt"], data["retrying"]) for data in events] == [
        (1, True), (2, True), (3, True), (4, False),
    ]
    assert "retry_delay_s" not in events[-1]  # no wait is announced for a retry not taken


def test_truncated_three_times_then_stop_succeeds_after_backoff(slept):
    model, log = ScriptedClient([CUT, CUT, CUT, COMPLETE]), MemoryEventLog("r1")
    decision = Planner(model, ToolRegistry()).decide(_spec(), event_sink=log)

    assert decision.action is PlannerAction.COMPLETE and decision.planner_steps == 4
    assert slept == [2.0, 4.0, 8.0]
    assert [
        (data["attempt"], data["retrying"], data["retry_delay_s"])
        for data in _errors(log, "planner_decision_truncated")
    ] == [(1, True, 2.0), (2, True, 4.0), (3, True, 8.0)]
    assert sum(m.content == iterative._LENGTH_RECOVERY_NUDGE for m in model.calls[-1][0]) == 3


def test_truncated_four_times_fails_with_the_length_error_after_three_retries(slept):
    model = ScriptedClient([CUT] * 6)
    with pytest.raises(PlannerError, match=f"^{LENGTH_ERROR}$"):
        Planner(model, ToolRegistry()).decide(_spec())
    assert len(model.calls) == 4
    assert slept == [2.0, 4.0, 8.0]


@pytest.mark.parametrize(
    ("first", "phase"),
    [(INVALID, "planner_decision_validation"), (CUT, "planner_decision_truncated")],
    ids=["validation", "truncated"],
)
def test_deadline_no_longer_than_the_wait_stops_the_round_without_sleeping(slept, first, phase):
    model = ScriptedClient([first, COMPLETE])
    log = MemoryEventLog()
    # The deadline has exactly the first wait (2 s) left.
    with (
        deadline_scope(_fixed_deadline(2.0)),
        pytest.raises(DeadlineExceeded, match="retry backoff"),
    ):
        Planner(model, ToolRegistry()).decide(_spec(), event_sink=log)
    assert slept == []
    assert len(model.calls) == 1  # the retry request is never sent
    events = _errors(log, phase)
    assert len(events) == 1
    assert events[0]["retrying"] is False
    assert "retry_delay_s" not in events[0]


@pytest.mark.parametrize("first", [INVALID, CUT], ids=["validation", "truncated"])
def test_deadline_longer_than_the_wait_still_retries(slept, first):
    model = ScriptedClient([first, COMPLETE])
    with deadline_scope(_fixed_deadline(2.5)):
        decision = Planner(model, ToolRegistry()).decide(_spec())
    assert decision.action is PlannerAction.COMPLETE and len(model.calls) == 2
    assert slept == [2.0]
