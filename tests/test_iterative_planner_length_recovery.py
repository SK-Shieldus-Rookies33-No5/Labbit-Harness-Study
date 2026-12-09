"""Planner recovery from a response cut off at the output-token limit (finish_reason length).

Contract owner: `planner/iterative.py` (run_planner_conversation, run_finalize_call) and
`Planner.finalize`. A truncated planner decision is discarded and asked for again with a concise
nudge, at most three times per round and only while the round has a planner step left; each retry
is an ordinary charged step, taken after the in-round backoff (test_planner_in_round_retry.py).
When the retries run out the round fails as before with
"planner decision did not finish normally: length". A truncated final synthesis is asked for once
more, metered as one more planner step. Observed in the live run
bank-full-checklist-basalt-qwen4-oracle-2f9eac8e, where one truncated round-6 decision ended the
run as planner_error. Offline only: ScriptedClient planner; no real provider is exercised.
"""

from dataclasses import replace

import pytest
from test_engine import _text
from test_planner import _EMPTY_PAGE, _graph_registry, _graph_spec, _GraphExecutor
from test_planner_terminal_boundaries import COMPLETE, CONTINUE, FINAL
from test_time_budgets import FakeWorker

from base_harness.audit import MemoryEventLog
from base_harness.engine import ExplorationEngine
from base_harness.model import ScriptedClient
from base_harness.planner import Planner, PlannerError, iterative
from base_harness.tools import ToolRegistry
from base_harness.types import (
    EngineStopReason,
    EventType,
    ExplorationState,
    FinishReason,
    ObjectiveOutcome,
    ObjectiveSpec,
    PlannerAction,
    RunConstraints,
)

CUT = replace(_text('{"action":"continue","summary":"a very long rationale that never'),
              finish_reason=FinishReason.LENGTH)
LENGTH_ERROR = "planner decision did not finish normally: length"


def _spec(steps=8):
    return ObjectiveSpec("offline", constraints=RunConstraints(max_planner_steps_per_round=steps))


@pytest.fixture
def outcomes(monkeypatch):
    """Audit dispositions recorded by the conversation layer (not the final acceptance)."""
    seen = []
    monkeypatch.setattr(
        iterative, "decision_outcome",
        lambda model, validation, disposition, **kwargs: seen.append((validation, disposition)),
    )
    return seen


def _truncation_events(log):
    return [
        (event["data"]["phase"], event["data"]["attempt"], event["data"]["retrying"])
        for event in log.of_type(EventType.MODEL_ERROR)
        if event["data"].get("phase", "").endswith("_truncated")
    ]


def test_truncated_decision_is_retried_with_a_compact_nudge_and_then_accepted(outcomes):
    model, log = ScriptedClient([CUT, COMPLETE]), MemoryEventLog("r1")
    decision = Planner(model, ToolRegistry()).decide(_spec(), event_sink=log)

    assert decision.action is PlannerAction.COMPLETE
    assert decision.planner_steps == 2 and decision.planner_tool_calls == 0
    (first, _), (second, _) = model.calls
    # History: the first request is a prefix of the retry, the truncated text is not resent,
    # and exactly one user nudge was added.
    assert second[: len(first)] == first and len(second) == len(first) + 1
    nudge = second[-1]
    assert nudge.role == "user" and nudge.content == iterative._LENGTH_RECOVERY_NUDGE
    assert "compact" in nudge.content and "fewer intents" in nudge.content
    assert all(CUT.message.content not in (m.content or "") for m in second)
    assert outcomes == [("not_checked", "rejected")]
    assert _truncation_events(log) == [("planner_decision_truncated", 1, True)]


@pytest.mark.parametrize("supplied", [4, 6])
def test_truncated_decision_fails_with_the_length_error_after_three_retries(outcomes, supplied):
    model, log = ScriptedClient([CUT] * supplied), MemoryEventLog("r1")
    with pytest.raises(PlannerError, match=f"^{LENGTH_ERROR}$"):
        Planner(model, ToolRegistry()).decide(_spec(), event_sink=log)
    assert len(model.calls) == 4  # one call and three retries, never more
    assert outcomes == [("not_checked", "rejected")] * 4
    assert _truncation_events(log) == [
        ("planner_decision_truncated", 1, True), ("planner_decision_truncated", 2, True),
        ("planner_decision_truncated", 3, True),
    ]
    assert sum(m.content == iterative._LENGTH_RECOVERY_NUDGE for m in model.calls[-1][0]) == 3


@pytest.mark.parametrize("steps,calls", [(1, 1), (2, 2), (3, 3), (4, 4), (8, 4)])
def test_length_retries_never_exceed_the_round_step_limit(steps, calls):
    model = ScriptedClient([CUT] * 6)
    with pytest.raises(PlannerError, match=f"^{LENGTH_ERROR}$"):
        Planner(model, ToolRegistry()).decide(_spec(steps))
    assert len(model.calls) == calls


def test_length_retries_are_counted_per_round_across_validation_attempts():
    invalid = _text('{"action":"bogus"}')
    recovered = ScriptedClient([CUT, invalid, CUT, COMPLETE])
    decision = Planner(recovered, ToolRegistry()).decide(_spec())
    assert decision.action is PlannerAction.COMPLETE and decision.planner_steps == 4

    exhausted = ScriptedClient([CUT, invalid, CUT, CUT, CUT, COMPLETE])
    with pytest.raises(PlannerError, match=f"retry failed: {LENGTH_ERROR}$"):
        Planner(exhausted, ToolRegistry()).decide(_spec())
    assert len(exhausted.calls) == 5  # the fourth truncation is not retried


def test_truncated_response_with_planner_tools_is_retried_then_decides(outcomes):
    model, log = ScriptedClient([CUT, COMPLETE]), MemoryEventLog("r1")
    executor = _GraphExecutor({0: _EMPTY_PAGE})
    decision = Planner(model, _graph_registry()).decide(
        _graph_spec(8, 8), executor=executor, event_sink=log
    )
    assert decision.action is PlannerAction.COMPLETE and decision.planner_steps == 2
    assert executor.executed == [] and outcomes == [("not_checked", "rejected")]
    assert model.calls[1][0][-1].content == iterative._LENGTH_RECOVERY_NUDGE
    assert _truncation_events(log) == [("planner_decision_truncated", 1, True)]


def test_truncated_response_with_planner_tools_fails_after_three_retries():
    model = ScriptedClient([CUT] * 6)
    with pytest.raises(PlannerError, match="^planner decision truncated: length$"):
        Planner(model, _graph_registry()).decide(
            _graph_spec(8, 8), executor=_GraphExecutor({0: _EMPTY_PAGE})
        )
    assert len(model.calls) == 4


# ------------------------------------------------------------------------- final synthesis

FINAL_CUT = replace(_text('{"summary":"a very long summary that never'),
                    finish_reason=FinishReason.LENGTH)


def test_truncated_final_synthesis_is_retried_once_and_then_accepted(outcomes):
    model, log = ScriptedClient([FINAL_CUT, FINAL]), MemoryEventLog("r1")
    out = Planner(model, ToolRegistry()).finalize(
        ObjectiveSpec("Goal"), ExplorationState(run_id="r"), event_sink=log
    )
    assert out.text == "done" and out.objective_outcome is ObjectiveOutcome.INCOMPLETE
    assert out.planner_steps == 2 and out.planner_tool_calls == 0
    (first, first_tools), (second, second_tools) = model.calls
    assert first_tools == second_tools == []
    assert second[: len(first)] == first and len(second) == len(first) + 1
    assert second[-1].role == "user"
    assert second[-1].content == iterative._FINALIZE_LENGTH_RECOVERY_NUDGE
    assert outcomes == [("not_checked", "rejected")]
    assert _truncation_events(log) == [("planner_finalize_truncated", 1, True)]


def test_final_synthesis_truncated_twice_fails_with_the_length_error(outcomes):
    model = ScriptedClient([FINAL_CUT, FINAL_CUT, FINAL])
    with pytest.raises(PlannerError, match="^final synthesis did not finish normally: length$"):
        Planner(model, ToolRegistry()).finalize(ObjectiveSpec("Goal"), ExplorationState(run_id="r"))
    assert len(model.calls) == 2
    assert outcomes == [("not_checked", "rejected")] * 2


def test_final_synthesis_is_not_retried_without_a_remaining_step():
    model = ScriptedClient([FINAL_CUT, FINAL])
    with pytest.raises(PlannerError, match="^final synthesis did not finish normally: length$"):
        Planner(model, ToolRegistry()).finalize(
            ObjectiveSpec("Goal"), ExplorationState(run_id="r"), remaining_steps=0
        )
    assert len(model.calls) == 1


# ------------------------------------------------------------------------------ engine cost


def _run(responses, **constraints):
    model = ScriptedClient(responses)
    result = ExplorationEngine(Planner(model, ToolRegistry()), FakeWorker()).run(
        ObjectiveSpec("offline", constraints=RunConstraints(**constraints))
    )
    return result, model


def test_engine_meters_decision_and_synthesis_length_retries_as_planner_steps():
    # One round ends on max_rounds, which asks for the final synthesis.
    result, model = _run([CUT, CONTINUE, FINAL_CUT, FINAL], max_rounds=1)
    assert result.stop_reason is EngineStopReason.MAX_ROUNDS
    assert len(model.calls) == 4
    assert result.state.planner_steps_used == 4  # two decision steps and two synthesis steps
    assert result.final_synthesis == "done"


def test_engine_run_still_fails_as_planner_error_when_every_retry_is_truncated():
    result, model = _run([CUT, CUT, CUT, CUT, FINAL])
    assert result.stop_reason is EngineStopReason.PLANNER_ERROR
    assert len(model.calls) == 4 and result.state.planner_steps_used == 4
