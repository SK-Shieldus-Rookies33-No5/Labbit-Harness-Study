"""Offline scripted regressions for PLAN-001 (budget overflow) and PLAN-003 (false completion)."""

from __future__ import annotations

import json
import time
from collections.abc import Sequence
from dataclasses import replace
from pathlib import Path
from threading import Lock
from typing import Any

import httpx
import pytest

from base_harness.app import Harness
from base_harness.config import HarnessConfig
from base_harness.engine import CancellationToken, ExplorationEngine
from base_harness.model import ScriptedClient
from base_harness.report.exporter import (
    DefaultRunExporter,
    render_report_json,
    render_report_markdown,
)
from base_harness.server import LocalRunServer, ServerConfig
from base_harness.types import (
    BolaApiCandidate,
    BolaJsCapture,
    BolaPostVerification,
    BolaReadVerification,
    EngineEvent,
    EngineEventType,
    EngineStopReason,
    ExplorationState,
    ExportFormat,
    FinishReason,
    IntentTask,
    Message,
    ModelResponse,
    ObjectiveOutcome,
    ObjectiveSpec,
    PlannerAction,
    PlannerDecision,
    PlannerFinalization,
    RunConstraints,
    RunLifecycleStatus,
    RunResult,
    StopReason,
    SynthesisStatus,
    ToolActivitySummary,
    ToolCall,
    ToolSpec,
    ToolStatus,
    Verdict,
    WorkerExecutionArtifact,
    derive_objective_outcome,
    fit_intents_to_budget,
    objective_exit_code,
)
from base_harness.worker_profiles import load_snapshot, restrict_snapshot

# ----------------------------------------------------------------------------- fakes


def _task(intent_id: str, steps: int = 3, tools: int = 1) -> IntentTask:
    return IntentTask(intent_id, f"i-{intent_id}", "task", "inst", (), steps, tools)


class _FakePlanner:
    """Scripted IntentPlanner (+ optional finalize) that consumes configurable planner steps."""

    def __init__(
        self,
        decisions: list[PlannerDecision],
        *,
        planner_steps: int = 1,
        planner_tool_calls: int = 0,
        finalize: Any = "synthesis text",
    ) -> None:
        self._decisions = list(decisions)
        self._planner_steps = planner_steps
        self._planner_tool_calls = planner_tool_calls
        self._finalize = finalize
        self.decide_kwargs: list[dict[str, Any]] = []
        self.finalize_calls = 0
        self.finalize_states: list[ExplorationState] = []

    def decide(self, spec, state, **kwargs):
        self.decide_kwargs.append(kwargs)
        decision = self._decisions.pop(0)
        return replace(
            decision,
            planner_steps=self._planner_steps,
            planner_tool_calls=self._planner_tool_calls,
        )

    def finalize(self, spec, state, *, remaining_steps=None, event_sink=None, run_id=""):
        self.finalize_calls += 1
        self.finalize_states.append(state)
        if isinstance(self._finalize, Exception):
            raise self._finalize
        return PlannerFinalization(text=self._finalize)


class _NoFinalizePlanner:
    def __init__(self, decisions: list[PlannerDecision]) -> None:
        self._decisions = list(decisions)

    def decide(self, spec, state, **kwargs):
        return self._decisions.pop(0)


class _FakeWorker:
    def __init__(
        self,
        *,
        text: str = "ok",
        steps: int = 1,
        tool_calls: int = 0,
        activities: tuple[ToolActivitySummary, ...] = (),
    ) -> None:
        self.executed: list[IntentTask] = []
        self._lock = Lock()
        self._text = text
        self._steps = steps
        self._tool_calls = tool_calls
        self._activities = activities

    def execute_intent(self, intent: IntentTask, *, run_id: str, round_index: int, **kwargs):
        from base_harness.types import IntentExecutionSummary

        with self._lock:
            self.executed.append(intent)
        text = f"{self._text}:{intent.id}"
        result = RunResult(
            "w", intent.task, StopReason.COMPLETED, text, (), self._steps, self._tool_calls, "", ""
        )
        summary = IntentExecutionSummary(
            intent_id=intent.id,
            worker_run_id=f"w-{intent.id}",
            round_index=round_index,
            intent=intent.intent,
            target=intent.target,
            stop_reason=StopReason.COMPLETED,
            final_text=text,
            steps=self._steps,
            tool_calls=self._tool_calls,
            tool_activities=self._activities,
            progressed=True,
        )
        return WorkerExecutionArtifact(intent.id, f"w-{intent.id}", result, "", "", summary=summary)


def _continue(round_index: int, *intents: IntentTask) -> PlannerDecision:
    return PlannerDecision(round_index, PlannerAction.CONTINUE, "go", tuple(intents))


def _complete() -> PlannerDecision:
    return PlannerDecision(0, PlannerAction.COMPLETE, "done")


# A run that declares BOLA and whose planner exposes a snapshot that can dispatch bola_idor.
# The objective text never activates BOLA work; declaration and capability are both explicit.
BOLA_DECLARED = {"planner_guidance": "bola"}
BOLA_SNAPSHOT = restrict_snapshot(load_snapshot(), ("general", "bola_idor"))
BOLA_RUN: dict[str, Any] = {"metadata": BOLA_DECLARED, "snapshot": BOLA_SNAPSHOT}


def _run(
    planner,
    worker,
    constraints: RunConstraints,
    *,
    objective: str = "Goal",
    metadata: dict[str, str] | None = None,
    snapshot: Any = None,
):
    """Run the engine; `snapshot` is exposed as the fake planner's capability snapshot."""
    if snapshot is not None:
        planner.snapshot = snapshot
    events: list[EngineEvent] = []
    engine = ExplorationEngine(planner, worker)
    result = engine.run(
        ObjectiveSpec(objective, constraints=constraints, metadata=metadata or {}),
        on_event=events.append,
    )
    return result, events


def _events(events: list[EngineEvent], name: EngineEventType) -> list[EngineEvent]:
    return [e for e in events if e.event == name.value]


# ----------------------------------------------------------------------------- PLAN-001


def test_fit_function_clamps_boundary_drops_rest_and_keeps_order():
    fit = fit_intents_to_budget(
        (_task("a", 3, 2), _task("b", 3, 2), _task("c", 3, 2)),
        remaining_intents=5,
        remaining_steps=5,
        remaining_tool_calls=3,
    )
    assert [i.id for i in fit.kept] == ["a", "b"]
    assert [(i.max_steps, i.max_tool_calls) for i in fit.kept] == [(3, 2), (2, 1)]
    assert [i.id for i in fit.dropped] == ["c"]
    assert [c.intent_id for c in fit.clamped] == ["b"]
    assert fit.clamped[0].original_max_steps == 3 and fit.clamped[0].max_steps == 2
    assert fit.adjusted
    # Nothing to adjust when everything fits.
    same = fit_intents_to_budget(
        (_task("a", 2, 1),), remaining_intents=1, remaining_steps=2, remaining_tool_calls=1
    )
    assert not same.adjusted and same.kept == (_task("a", 2, 1),)


def test_zero_tool_intent_stays_valid_and_never_needs_a_tool_call():
    zero = _task("synth", 1, 0)
    fit = fit_intents_to_budget(
        (zero,), remaining_intents=1, remaining_steps=1, remaining_tool_calls=0
    )
    assert fit.kept == (zero,) and not fit.adjusted
    # A tool-wanting intent cannot be clamped to zero tools: it is dropped instead.
    fit = fit_intents_to_budget(
        (_task("t", 2, 2),), remaining_intents=1, remaining_steps=5, remaining_tool_calls=0
    )
    assert fit.kept == () and [i.id for i in fit.dropped] == ["t"]
    # An intent always needs >= 1 step.
    fit = fit_intents_to_budget(
        (zero,), remaining_intents=1, remaining_steps=0, remaining_tool_calls=9
    )
    assert fit.kept == ()


def test_engine_keeps_zero_tool_intent_when_tool_budget_is_exhausted():
    planner = _FakePlanner([_continue(1, _task("synth", 1, 0)), _complete()])
    worker = _FakeWorker()
    result, events = _run(planner, worker, RunConstraints(max_total_tool_calls=1, max_rounds=3))
    assert [i.id for i in worker.executed] == ["synth"]
    assert not _events(events, EngineEventType.PLANNER_DECISION_ADJUSTED)
    assert result.settlement["reason"] == "criteria_unspecified"


def test_plan001_planner_overspend_clamps_boundary_intent_and_run_continues():
    # Planner consumed 2 steps although the engine only assumed 1 -> post-planning remaining is
    # 10 - 1 finalizer reserve - 2 = 7 while the decision asks 9.
    planner = _FakePlanner(
        [_continue(1, _task("a"), _task("b"), _task("c")), _complete()], planner_steps=2
    )
    worker = _FakeWorker()
    result, events = _run(
        planner,
        worker,
        RunConstraints(max_total_steps=10, max_intents_per_round=3, max_rounds=3),
    )
    assert result.status is RunLifecycleStatus.COMPLETED
    assert sorted((i.id, i.max_steps) for i in worker.executed) == [("a", 3), ("b", 3), ("c", 1)]
    adjusted = _events(events, EngineEventType.PLANNER_DECISION_ADJUSTED)
    assert len(adjusted) == 1
    data = adjusted[0].data
    assert list(data["clamped_ids"]) == ["c"] and list(data["dropped_ids"]) == []
    assert list(data["kept_ids"]) == ["a", "b", "c"]
    assert [i["max_steps"] for i in data["original_intents"]] == [3, 3, 3]
    assert [i["max_steps"] for i in data["effective_intents"]] == [3, 3, 1]
    assert data["remaining"]["steps"] == 7
    assert result.state.steps_used <= 10
    # The state records the EFFECTIVE decision (post-clamp), not the planner's original.
    assert [i.max_steps for i in result.state.decisions[0].intents] == [3, 3, 1]


def test_plan001_dropped_intents_are_skipped_budget_and_make_outcome_incomplete():
    planner = _FakePlanner(
        [_continue(1, _task("a"), _task("b"), _task("c"), _task("d"))], planner_steps=2
    )
    worker = _FakeWorker()
    result, events = _run(
        planner,
        worker,
        RunConstraints(
            max_total_steps=9, max_intents_per_round=4, max_total_intents=8, max_rounds=1
        ),
    )
    # post-planning work budget = 9 - 1 reserve - 2 = 6 -> a(3), b(3).
    assert sorted((i.id, i.max_steps) for i in worker.executed) == [("a", 3), ("b", 3)]
    skipped = _events(events, EngineEventType.INTENT_SKIPPED)
    assert [(e.intent_id, e.data["reason"]) for e in skipped] == [("c", "budget"), ("d", "budget")]
    assert "d" in result.skipped_intent_ids
    assert [(w.intent_id, w.reason) for w in result.state.incomplete_work] == [
        ("c", "budget"),
        ("d", "budget"),
    ]
    assert result.stop_reason is EngineStopReason.MAX_ROUNDS
    assert result.objective_outcome is ObjectiveOutcome.INCOMPLETE
    assert result.exit_code == 2
    assert result.state.steps_used <= 9
    finish = _events(events, EngineEventType.ENGINE_RUN_FINISHED)[0]
    assert finish.data["objective_outcome"] == "incomplete"


def test_plan001_zero_feasible_intents_stop_on_budget_not_planner_error():
    planner = _FakePlanner([_continue(1, _task("a"))], planner_steps=1)
    worker = _FakeWorker()
    result, events = _run(planner, worker, RunConstraints(max_total_steps=1))
    assert result.status is RunLifecycleStatus.COMPLETED
    assert result.stop_reason is EngineStopReason.MAX_TOTAL_STEPS
    assert worker.executed == []
    assert result.objective_outcome is ObjectiveOutcome.INCOMPLETE
    assert [(w.intent_id, w.reason) for w in result.state.incomplete_work] == [("a", "budget")]
    assert _events(events, EngineEventType.PLANNER_DECISION_ADJUSTED)
    # No budget left -> no extra unmetered model call.
    assert planner.finalize_calls == 0
    assert result.synthesis_status is SynthesisStatus.UNAVAILABLE


def test_plan001_zero_feasible_tool_budget_uses_tool_call_stop_reason():
    planner = _FakePlanner([_continue(1, _task("a", 2, 2))], planner_tool_calls=1)
    result, _ = _run(
        planner,
        _FakeWorker(),
        RunConstraints(
            max_total_tool_calls=1, planner_tools=("x",), max_planner_tool_calls_per_round=1
        ),
    )
    assert result.stop_reason is EngineStopReason.MAX_TOTAL_TOOL_CALLS
    assert result.status is RunLifecycleStatus.COMPLETED
    assert result.state.steps_used <= result.objective.constraints.max_total_steps
    assert result.synthesis_status is SynthesisStatus.COMPLETED


def test_plan001_planner_sees_remaining_budget_net_of_its_own_max_cost():
    planner = _FakePlanner([_complete()])
    _run(planner, _FakeWorker(), RunConstraints(max_total_steps=20, max_total_tool_calls=60))
    assert planner.decide_kwargs[0]["remaining_steps"] == 18  # planner + finalizer reserved
    assert planner.decide_kwargs[0]["remaining_tool_calls"] == 60

    planner = _FakePlanner([_complete()])
    _run(
        planner,
        _FakeWorker(),
        RunConstraints(
            max_total_steps=20,
            max_total_tool_calls=60,
            planner_tools=("x",),
            max_planner_steps_per_round=3,
            max_planner_tool_calls_per_round=2,
        ),
    )
    assert planner.decide_kwargs[0]["remaining_steps"] == 16
    assert planner.decide_kwargs[0]["remaining_tool_calls"] == 58


def test_plan001_intent_count_over_per_round_cap_is_fitted_not_fatal():
    planner = _FakePlanner([_continue(1, _task("a", 1, 0), _task("b", 1, 0), _task("c", 1, 0))])
    worker = _FakeWorker()
    result, events = _run(planner, worker, RunConstraints(max_intents_per_round=2, max_rounds=1))
    assert [i.id for i in worker.executed] == ["a", "b"]
    adjusted = _events(events, EngineEventType.PLANNER_DECISION_ADJUSTED)
    assert list(adjusted[0].data["dropped_ids"]) == ["c"]
    skipped = _events(events, EngineEventType.INTENT_SKIPPED)
    assert [(e.intent_id, e.data["reason"]) for e in skipped] == [("c", "budget")]
    assert [(w.intent_id, w.reason) for w in result.state.incomplete_work] == [("c", "budget")]
    assert result.objective_outcome is ObjectiveOutcome.INCOMPLETE


def test_plan001_intent_count_over_remaining_intents_is_fitted():
    planner = _FakePlanner([_continue(1, _task("a", 1, 0), _task("b", 1, 0))])
    worker = _FakeWorker()
    result, _ = _run(
        planner, worker, RunConstraints(max_total_intents=1, max_intents_per_round=2, max_rounds=1)
    )
    assert [i.id for i in worker.executed] == ["a"]
    assert [w.intent_id for w in result.state.incomplete_work] == ["b"]


def test_planner_validator_accepts_more_intents_than_per_round_cap():
    from base_harness.planner import Planner
    from base_harness.tools import ToolRegistry

    def item(i):
        return {
            "id": i,
            "intent": "x",
            "task": "t",
            "instructions": "i",
            "profile_id": "general",
            "max_steps": 1,
            "max_tool_calls": 0,
        }

    content = json.dumps(
        {"action": "continue", "summary": "s", "intents": [item("a"), item("b"), item("c")]}
    )
    spec = ObjectiveSpec("Goal", constraints=RunConstraints(max_intents_per_round=1))
    decision = Planner(ScriptedClient([]), ToolRegistry()).parse_decision(spec, content)
    assert [i.id for i in decision.intents] == ["a", "b", "c"]


# ----------------------------------------------------------------------------- PLAN-003 (engine)


def test_objective_outcome_mapping_and_exit_codes_are_centralised():
    S, R = RunLifecycleStatus, EngineStopReason
    table = [
        (S.COMPLETED, R.PLANNER_COMPLETED, ObjectiveOutcome.INCOMPLETE, 2),
        (S.COMPLETED, R.NO_PROGRESS, ObjectiveOutcome.INCOMPLETE, 2),
        (S.COMPLETED, R.MAX_ROUNDS, ObjectiveOutcome.INCOMPLETE, 2),
        (S.COMPLETED, R.MAX_TOTAL_STEPS, ObjectiveOutcome.INCOMPLETE, 2),
        (S.COMPLETED, R.MAX_TOTAL_TOOL_CALLS, ObjectiveOutcome.INCOMPLETE, 2),
        (S.COMPLETED, R.MAX_TOTAL_INTENTS, ObjectiveOutcome.INCOMPLETE, 2),
        (S.FAILED, R.PLANNER_ERROR, ObjectiveOutcome.FAILED, 1),
        (S.FAILED, R.PLANNER_ABORTED, ObjectiveOutcome.FAILED, 1),
        (S.FAILED, R.WORKER_FAILED, ObjectiveOutcome.FAILED, 1),
        (S.CANCELLED, R.CANCELLED, ObjectiveOutcome.CANCELLED, 130),
    ]
    for status, reason, outcome, code in table:
        assert derive_objective_outcome(status, reason) is outcome
        assert objective_exit_code(outcome) == code
        assert derive_objective_outcome(status, reason, ObjectiveOutcome.ACHIEVED) is outcome
    assert (
        derive_objective_outcome(S.COMPLETED, R.PLANNER_COMPLETED, ObjectiveOutcome.INCOMPLETE)
        is ObjectiveOutcome.INCOMPLETE
    )
    assert derive_objective_outcome(S.RUNNING, None) is None
    assert objective_exit_code(None) == 1


def test_planner_complete_without_criteria_is_incomplete_without_finalize_call():
    planner = _FakePlanner([_continue(1, _task("a", 1, 0)), _complete()])
    result, events = _run(planner, _FakeWorker(), RunConstraints())
    assert not result.completed
    assert result.objective_outcome is ObjectiveOutcome.INCOMPLETE and result.exit_code == 2
    assert planner.finalize_calls == 0
    assert result.synthesis_status is SynthesisStatus.NOT_ATTEMPTED
    finish = _events(events, EngineEventType.ENGINE_RUN_FINISHED)[0]
    assert finish.data["objective_outcome"] == "incomplete"


@pytest.mark.parametrize("attempt,missing_ids", [("other", ["delivery"]), ("a2", [])])
def test_declared_completed_attempt_accounts_for_work_but_not_artifact(attempt, missing_ids):
    spec = ObjectiveSpec("Goal", required_work={"delivery": ("a1", "a2")})
    planner = _FakePlanner([_continue(1, _task(attempt, 1, 0)), _complete()])
    result = ExplorationEngine(planner, _FakeWorker()).run(spec)
    assert result.objective_outcome.value == "incomplete"
    missing = [
        w.intent_id for w in result.incomplete_work if w.reason == "required_work_unfinished"
    ]
    assert missing == missing_ids
    assert planner.finalize_calls == 0


@pytest.mark.parametrize("assessment", [ObjectiveOutcome.INCOMPLETE, ObjectiveOutcome.ACHIEVED])
def test_auth_failure_requires_final_assessment_on_complete(assessment):
    class Assess(_FakePlanner):
        def finalize(self, spec, state, **kwargs):
            assert any(w.reason == "authentication_failed" for w in state.incomplete_work)
            return PlannerFinalization(
                "Reviewed objective against worker evidence", objective_outcome=assessment
            )

    worker = _FakeWorker(
        tool_calls=1, activities=(ToolActivitySummary("login", "browser_login", ToolStatus.ERROR),)
    )
    result, events = _run(
        Assess([_continue(1, _task("check")), _complete()]), worker, RunConstraints()
    )
    assert result.stop_reason is EngineStopReason.PLANNER_COMPLETED
    assert result.state.assessed_outcome is assessment
    assert result.objective_outcome is ObjectiveOutcome.INCOMPLETE
    finish = _events(events, EngineEventType.ENGINE_RUN_FINISHED)[0]
    assert finish.data["objective_outcome"] == "incomplete"


def test_planner_complete_without_criteria_keeps_earlier_budget_dropped_work():
    planner = _FakePlanner(
        [_continue(1, _task("a"), _task("b"), _task("c")), _complete()], planner_steps=2
    )
    result, _ = _run(
        planner,
        _FakeWorker(),
        RunConstraints(max_total_steps=7, max_intents_per_round=3, max_rounds=3),
    )
    assert [w.intent_id for w in result.state.incomplete_work] == ["c"]  # dropped work recorded
    assert result.settlement["reason"] == "criteria_unspecified"


def test_failure_and_cancel_outcomes_and_exit_codes():
    abort = PlannerDecision(0, PlannerAction.ABORT, "blocked", stop_reason="blocked")
    result, _ = _run(_FakePlanner([abort]), _FakeWorker(), RunConstraints())
    assert result.objective_outcome is ObjectiveOutcome.FAILED and result.exit_code == 1

    token = CancellationToken()
    token.cancel("stop")
    engine = ExplorationEngine(_FakePlanner([_complete()]), _FakeWorker())
    cancelled = engine.run(ObjectiveSpec("Goal"), cancel_token=token)
    assert cancelled.objective_outcome is ObjectiveOutcome.CANCELLED
    assert cancelled.exit_code == 130


def test_finalize_called_once_on_no_progress_and_stored_without_changing_outcome():
    same = _task("x", 1, 0)
    planner = _FakePlanner(
        [
            _continue(1, same),
            _continue(2, replace(same, id="y")),
            _continue(3, replace(same, id="z")),
        ],
        finalize="final: SQLi verification was NOT performed",
    )
    worker = _FakeWorker(text="same")  # text differs by intent id => novel; force sameness below
    worker._text = "same"

    class _Same(_FakeWorker):
        def execute_intent(self, intent, **kwargs):
            art = super().execute_intent(intent, **kwargs)
            summary = replace(art.summary, final_text="identical", progressed=True)
            return replace(art, summary=summary)

    result, events = _run(planner, _Same(), RunConstraints(max_rounds=6, max_no_progress_rounds=2))
    assert result.stop_reason is EngineStopReason.NO_PROGRESS
    assert result.status is RunLifecycleStatus.COMPLETED  # historical lifecycle meaning kept
    assert result.objective_outcome is ObjectiveOutcome.INCOMPLETE and result.exit_code == 2
    assert planner.finalize_calls == 1
    assert result.final_synthesis == "final: SQLi verification was NOT performed"
    assert result.synthesis_status is SynthesisStatus.COMPLETED
    synth = _events(events, EngineEventType.FINAL_SYNTHESIS)
    assert len(synth) == 1 and synth[0].data["status"] == "completed"
    # Finalize cost is metered into the shared planner budget (3 rounds + 1 finalize).
    assert result.state.planner_steps_used == 4
    assert result.state.steps_used == result.state.planner_steps_used + 3
    # Finalize runs before the finished event.
    order = [e.event for e in events]
    assert order.index("final_synthesis") < order.index("engine_run_finished")


def test_xss_rephrased_zero_tool_intents_stop_after_two_no_progress_rounds():
    intents = tuple(
        replace(
            _task(f"keyword-{round_index}", 1, 0),
            intent=f"Verify the notices keyword, attempt {round_index}",
            task=f"Check reflected XSS for keyword, pass {round_index}",
            instructions=f"Review the search response in pass {round_index}",
            target="https://bank.example.test/notices?keyword=marker",
            profile_id="xss_proof",
        )
        for round_index in range(1, 4)
    )
    planner = _FakePlanner([
        _continue(round_index, intent)
        for round_index, intent in enumerate(intents, 1)
    ])

    class _NarratingWorker(_FakeWorker):
        def execute_intent(self, intent, **kwargs):
            artifact = super().execute_intent(intent, **kwargs)
            # A worker claim without any request or observation is not new evidence.
            summary = replace(
                artifact.summary,
                discovered_assets=(f"https://bank.example.test/claimed-{intent.id}",),
            )
            return replace(artifact, summary=summary)

    worker = _NarratingWorker()
    events: list[EngineEvent] = []
    spec = ObjectiveSpec(
        "Assess reflected XSS",
        constraints=RunConstraints(max_rounds=6, max_no_progress_rounds=2),
        metadata={"scan_profiles": "xss_proof"},
    )
    result = ExplorationEngine(planner, worker).run(spec, on_event=events.append)

    assert result.stop_reason is EngineStopReason.NO_PROGRESS
    assert result.objective_outcome is ObjectiveOutcome.INCOMPLETE
    assert result.exit_code == 2
    assert result.state.round_index == 2
    assert [intent.id for intent in worker.executed] == ["keyword-1", "keyword-2"]
    assert [e.data["progressed"] for e in _events(events, EngineEventType.INTENT_COMPLETED)] == [
        False, False,
    ]
    assert [work.reason for work in result.state.incomplete_work] == [
        "no_progress", "no_progress",
    ]


def test_xss_new_tool_observation_still_counts_as_progress():
    target = "https://bank.example.test/notices?keyword=marker"
    intent = replace(_task("keyword", 1, 1), target=target, profile_id="xss_proof")
    worker = _FakeWorker(
        tool_calls=1,
        activities=(ToolActivitySummary("req-1", "http_request", ToolStatus.OK, target, "200"),),
    )
    events: list[EngineEvent] = []
    spec = ObjectiveSpec(
        "Assess reflected XSS",
        constraints=RunConstraints(max_rounds=2),
        metadata={"scan_profiles": "xss_proof"},
    )
    result = ExplorationEngine(
        _FakePlanner([_continue(1, intent), _complete()]), worker,
    ).run(spec, on_event=events.append)

    assert result.stop_reason is EngineStopReason.PLANNER_COMPLETED
    assert _events(events, EngineEventType.INTENT_COMPLETED)[0].data["progressed"] is True


def test_budget_stopped_worker_with_new_evidence_is_progress_and_remains_incomplete():
    from base_harness.types import IntentExecutionSummary

    planner = _FakePlanner([_continue(1, _task("budgeted", 2, 1)), _complete()])

    class _BudgetWorker:
        def execute_intent(self, intent, *, run_id, round_index, **kwargs):
            result = RunResult(
                "worker-budget",
                intent.task,
                StopReason.MAX_STEPS,
                "",
                (),
                2,
                1,
                "",
                "step budget reached",
            )
            summary = IntentExecutionSummary(
                intent_id=intent.id,
                worker_run_id="worker-budget",
                round_index=round_index,
                intent=intent.intent,
                target=intent.target,
                stop_reason=StopReason.MAX_STEPS,
                final_text="",
                steps=2,
                tool_calls=1,
                tool_activities=(
                    ToolActivitySummary("http-1", "http_request", ToolStatus.OK, "/api/new", "200"),
                ),
                transaction_ids=("http-1",),
                discovered_assets=("https://example.test/api/new",),
                error="step budget reached",
                progressed=False,  # engine novelty, not this legacy hint, is authoritative
            )
            return WorkerExecutionArtifact(
                intent.id, "worker-budget", result, "", "", summary=summary
            )

    result, events = _run(planner, _BudgetWorker(), RunConstraints(max_no_progress_rounds=1))

    assert result.status is RunLifecycleStatus.COMPLETED and not result.completed
    assert result.state.no_progress_rounds == 0
    assert result.state.assets[-1].value == "https://example.test/api/new"
    assert [(w.intent_id, w.reason) for w in result.state.incomplete_work] == [
        ("budgeted", "worker_stopped")
    ]
    completed = _events(events, EngineEventType.INTENT_COMPLETED)[0]
    assert completed.data["progressed"] is True


def test_distinct_failed_candidate_gets_next_planner_round_before_no_progress_stop():
    from base_harness.types import IntentExecutionSummary

    first = replace(_task("first", 1, 0), target="/api/first")
    second = replace(_task("second", 1, 0), target="/api/second")
    planner = _FakePlanner([_continue(1, first), _continue(2, second), _complete()])

    class _EmptyWorker:
        def execute_intent(self, intent, *, run_id, round_index, **kwargs):
            result = RunResult(
                f"w-{intent.id}", intent.task, StopReason.COMPLETED, "", (), 1, 0, "", ""
            )
            summary = IntentExecutionSummary(
                intent.id,
                f"w-{intent.id}",
                round_index,
                intent.intent,
                intent.target,
                StopReason.COMPLETED,
                "",
                1,
                0,
            )
            return WorkerExecutionArtifact(
                intent.id, f"w-{intent.id}", result, "", "", summary=summary
            )

    result, _ = _run(planner, _EmptyWorker(), RunConstraints(max_no_progress_rounds=2))

    assert result.status is RunLifecycleStatus.COMPLETED and not result.completed
    assert [w.reason for w in result.state.incomplete_work] == ["no_progress", "no_progress"]
    assert result.state.round_index == 3


def test_finalize_failure_and_missing_capability_keep_outcome_incomplete():
    failing = _FakePlanner([_continue(1, _task("a", 1, 0))], finalize=RuntimeError("model down"))
    result, events = _run(failing, _FakeWorker(), RunConstraints(max_rounds=1))
    assert result.synthesis_status is SynthesisStatus.FAILED and result.final_synthesis == ""
    assert result.objective_outcome is ObjectiveOutcome.INCOMPLETE
    assert failing.finalize_calls == 1  # exactly one attempt, never retried
    # the failed attempt still consumed its metered planner step
    assert result.state.planner_steps_used == 2
    assert _events(events, EngineEventType.FINAL_SYNTHESIS)[0].data["detail"] == "model down"

    none = _NoFinalizePlanner([_continue(1, _task("a", 1, 0))])
    result, _ = _run(none, _FakeWorker(), RunConstraints(max_total_steps=3))
    assert result.stop_reason is EngineStopReason.MAX_TOTAL_STEPS
    assert result.state.steps_used == 2
    assert result.synthesis_status is SynthesisStatus.UNAVAILABLE
    assert result.objective_outcome is ObjectiveOutcome.INCOMPLETE


def test_terminal_claim_without_evidence_preserves_step_limit():
    class _AssessedPlanner(_FakePlanner):
        def finalize(self, *args, **kwargs):
            self.finalize_calls += 1
            return PlannerFinalization(
                "verified from existing results", objective_outcome=ObjectiveOutcome.ACHIEVED
            )

    assessed = _AssessedPlanner([_continue(1, _task("a", 1, 0))])
    result, events = _run(assessed, _FakeWorker(), RunConstraints(max_total_steps=3))
    assert result.stop_reason is EngineStopReason.MAX_TOTAL_STEPS
    assert result.objective_outcome is ObjectiveOutcome.INCOMPLETE
    assert result.exit_code == 2 and not result.completed
    assert result.state.assessed_outcome is ObjectiveOutcome.ACHIEVED
    assert result.state.steps_used == 3
    assert (
        _events(events, EngineEventType.ENGINE_RUN_FINISHED)[0].data["objective_outcome"]
        == "incomplete"
    )


@pytest.mark.parametrize("unsupported", ["achieved", ObjectiveOutcome.FAILED, None])
def test_unsupported_custom_assessment_defaults_to_incomplete(unsupported):
    class _AssessedPlanner(_FakePlanner):
        def finalize(self, *args, **kwargs):
            self.finalize_calls += 1
            return PlannerFinalization("legacy summary", objective_outcome=unsupported)

    result, _ = _run(
        _AssessedPlanner([_continue(1, _task("a", 1, 0))]),
        _FakeWorker(),
        RunConstraints(max_rounds=1),
    )
    assert result.synthesis_status is SynthesisStatus.COMPLETED
    assert result.objective_outcome is ObjectiveOutcome.INCOMPLETE
    assert result.state.assessed_outcome is None


def test_text_only_custom_finalizer_is_preserved_and_metered_once():
    class _LegacyPlanner(_FakePlanner):
        def finalize(self, *args, **kwargs):
            return "Legacy synthesis"

    result, _ = _run(
        _LegacyPlanner([_continue(1, _task("a", 1, 0))]),
        _FakeWorker(),
        RunConstraints(max_total_steps=3),
    )
    assert result.final_synthesis == "Legacy synthesis"
    assert result.objective_outcome is ObjectiveOutcome.INCOMPLETE
    assert result.state.planner_steps_used == 2


def test_cancellation_during_finalize_discards_achieved_assessment():
    token = CancellationToken()

    class _CancellingPlanner(_FakePlanner):
        def finalize(self, *args, **kwargs):
            token.cancel("stop")
            return PlannerFinalization("verified", objective_outcome=ObjectiveOutcome.ACHIEVED)

    planner = _CancellingPlanner([_continue(1, _task("a", 1, 0))])
    result = ExplorationEngine(planner, _FakeWorker()).run(
        ObjectiveSpec("Goal", constraints=RunConstraints(max_total_steps=3)),
        cancel_token=token,
    )
    assert result.stop_reason is EngineStopReason.CANCELLED
    assert result.objective_outcome is ObjectiveOutcome.CANCELLED and result.exit_code == 130
    assert result.final_synthesis == "" and result.state.assessed_outcome is None
    assert result.state.steps_used == 3


def test_finalize_uses_last_reserved_step():
    planner = _FakePlanner([_continue(1, _task("a", 1, 0))])
    # One planner step and one reserved finalizer step; the worker is dropped.
    result, _ = _run(planner, _FakeWorker(), RunConstraints(max_total_steps=2, max_rounds=1))
    assert result.state.steps_used == 2
    assert planner.finalize_calls == 1
    assert result.synthesis_status is SynthesisStatus.COMPLETED
    assert result.objective_outcome is ObjectiveOutcome.INCOMPLETE


def test_repeated_tool_errors_are_incomplete_work_not_progress():
    err = (ToolActivitySummary("c1", "http_request", ToolStatus.ERROR, "t", "boom"),)
    planner = _FakePlanner(
        [_continue(1, _task("e1", 2, 1)), _continue(2, _task("e2", 2, 1))], finalize="partial"
    )
    worker = _FakeWorker(text="tool failed", steps=2, tool_calls=1, activities=err)
    result, events = _run(planner, worker, RunConstraints(max_rounds=6, max_no_progress_rounds=2))
    assert result.stop_reason is EngineStopReason.NO_PROGRESS
    assert result.objective_outcome is ObjectiveOutcome.INCOMPLETE
    assert [(w.intent_id, w.reason, w.tool_error_count) for w in result.state.incomplete_work] == [
        ("e1", "tool_errors", 1),
        ("e2", "tool_errors", 1),
    ]
    assert [s.tool_error_count for s in result.state.summaries] == [1, 1]
    assert all(
        e.data["progressed"] is False and e.data["tool_errors"] == 1
        for e in _events(events, EngineEventType.INTENT_COMPLETED)
    )
    # ... and the finalize call saw the errors in its state.
    assert len(planner.finalize_states[0].incomplete_work) == 2


# ------------------------------------------------------------------- PLAN-003 (end to end)


class _Model:
    """Planner/worker/finalize fake model; counts calls per role."""

    def __init__(self, planner_fn, worker_fn=None, *, assessment="incomplete") -> None:
        self._planner_fn = planner_fn
        self._worker_fn = worker_fn or (lambda messages: _text("same observation"))
        self._assessment = assessment
        self._lock = Lock()
        self.planner_calls = 0
        self.finalize_calls = 0
        self.worker_calls = 0
        self.planner_states: list[dict[str, Any]] = []

    def complete(self, messages: Sequence[Message], tools: Sequence[dict[str, Any]]):
        with self._lock:
            if "iterative exploration planner" in messages[0].content:
                payload = json.loads(messages[-1].content)
                if payload.get("mode") == "finalize":
                    self.finalize_calls += 1
                    assert list(tools) == []
                    return _text(
                        json.dumps(
                            {
                                "summary": (
                                    "Final: round summary. SQLi validation was not performed."
                                ),
                                "objective_outcome": self._assessment,
                            }
                        )
                    )
                self.planner_calls += 1
                self.planner_states.append(payload)
                return self._planner_fn(payload)
            self.worker_calls += 1
        return self._worker_fn(messages)

    @property
    def total_calls(self) -> int:
        return self.planner_calls + self.finalize_calls + self.worker_calls


def _text(value: str) -> ModelResponse:
    return ModelResponse(Message("assistant", value), FinishReason.STOP)


def _tool_calls(call_id: str, name: str, args: dict[str, Any]) -> ModelResponse:
    return ModelResponse(
        Message("assistant", tool_calls=(ToolCall(call_id, name, args),)),
        FinishReason.TOOL_CALLS,
    )


def _intent_json(
    intent_id: str, *, profile_id: str = "general", steps: int = 3, calls: int = 0
) -> dict:
    return {
        "id": intent_id,
        "intent": f"Explore {intent_id}",
        "task": f"Do {intent_id}",
        "instructions": "inspect",
        "profile_id": profile_id,
        "max_steps": steps,
        "max_tool_calls": calls,
    }


def _stalled_planner(payload: dict[str, Any]) -> ModelResponse:
    r = payload["round_index"]
    return _text(
        json.dumps(
            {
                "action": "continue",
                "summary": f"round {r}",
                "intents": [_intent_json(f"try_{r}", steps=1, calls=0)],
            }
        )
    )


def _basic_harness(tmp_path: Path, model: Any, tools: list[ToolSpec] | None = None) -> Harness:
    return Harness(
        HarnessConfig(capture_model_exchanges=False, log_dir=tmp_path),
        model=model,
        tools=tools or [],
    )


def test_plan003_basalt_shape_no_progress_with_budget_left_is_incomplete_end_to_end(
    tmp_path: Path,
):
    model = _Model(_stalled_planner)
    harness = _basic_harness(tmp_path, model)
    manager = harness.create_manager(exporter=DefaultRunExporter())
    spec = ObjectiveSpec(
        "Discover, validate SQLi, then give a final JSON assessment",
        constraints=RunConstraints(max_rounds=6, max_no_progress_rounds=2),
    )
    try:
        snap = manager.start_run(spec, background=True)
        final = manager.wait(snap.run_id, timeout_s=20.0)
        result = manager.get_result(snap.run_id)
        assert result is not None
        # lifecycle keeps historical meaning; the objective does not claim success
        assert final.status is RunLifecycleStatus.COMPLETED
        assert final.stop_reason is EngineStopReason.NO_PROGRESS
        assert final.objective_outcome is ObjectiveOutcome.INCOMPLETE
        assert result.objective_outcome is ObjectiveOutcome.INCOMPLETE
        assert result.exit_code == 2 and not result.completed
        # budget remained, so exactly ONE finalize call was made and stored
        assert model.finalize_calls == 1
        assert "SQLi validation was not performed" in result.final_synthesis
        assert result.synthesis_status is SynthesisStatus.COMPLETED
        assert result.state.steps_used < spec.constraints.max_total_steps
        # events
        page = manager.get_events(snap.run_id)
        finished = [e for e in page.events if e.event == "engine_run_finished"][-1]
        assert finished.data["objective_outcome"] == "incomplete"
        assert finished.data["synthesis_status"] == "completed"
        # artifacts + exports
        assert manager.get_artifacts(snap.run_id)["objective_outcome"] == "incomplete"
        assert manager.get_snapshot(snap.run_id).objective_outcome is ObjectiveOutcome.INCOMPLETE
        payload = json.loads(render_report_json(result))
        assert payload["objective_outcome"] == "incomplete"
        assert payload["exit_code"] == 2
        assert payload["synthesis_status"] == "completed"
        assert "SQLi validation was not performed" in payload["final_synthesis"]
        markdown = render_report_markdown(result)
        assert "목표 결과:** `incomplete`" in markdown
        assert "## 최종 요약 (completed)" in markdown
        exported = manager.export_run(snap.run_id, ExportFormat.JSON)
        assert exported.path
    finally:
        manager.shutdown()


@pytest.mark.parametrize(("assessment", "exit_code"), [("incomplete", 2), ("achieved", 2)])
def test_plan003_http_result_and_snapshot_expose_objective_outcome(
    tmp_path: Path, assessment: str, exit_code: int
):
    model = _Model(_stalled_planner, assessment=assessment)
    harness = _basic_harness(tmp_path, model)
    manager = harness.create_manager()
    try:
        with (
            LocalRunServer(manager, ServerConfig()) as server,
            httpx.Client(base_url=server.url, trust_env=False, timeout=10.0) as client,
        ):
            resp = client.post(
                "/runs",
                json={
                    "run_id": "plan003",
                    "objective": "Check things",
                    "constraints": {"max_rounds": 6, "max_no_progress_rounds": 2},
                    "background": True,
                },
            )
            assert resp.status_code == 201
            deadline = time.monotonic() + 15.0
            snap = resp.json()
            while not snap["is_terminal"]:
                assert time.monotonic() < deadline
                time.sleep(0.02)
                snap = client.get("/runs/plan003").json()
            assert snap["status"] == "completed"
            assert snap["stop_reason"] == "no_progress"
            assert snap["objective_outcome"] == "incomplete"
            result = client.get("/runs/plan003/result").json()
            assert result["stop_reason"] == "no_progress"
            assert result["objective_outcome"] == "incomplete"
            assert result["state"]["assessed_outcome"] == assessment
            assert result["completed"] is (exit_code == 0)
            assert result["exit_code"] == exit_code
            assert result["synthesis_status"] == "completed"
            assert "SQLi validation was not performed" in result["final_synthesis"]
            assert client.get("/runs/plan003/artifacts").json()["objective_outcome"] == "incomplete"
            saved = manager.get_result("plan003")
            assert saved is not None
            report = json.loads(render_report_json(saved))
            assert report["objective_outcome"] == "incomplete"
            assert report["exit_code"] == exit_code
    finally:
        manager.shutdown()


def test_plan003_budget_exhausted_uses_reserved_finalizer_call(tmp_path: Path):
    model = _Model(_stalled_planner)
    harness = _basic_harness(tmp_path, model)
    # The last of four model steps is reserved for the finalizer.
    result = harness.run_iterative(
        ObjectiveSpec(
            "Goal",
            constraints=RunConstraints(max_rounds=6, max_total_steps=4, max_no_progress_rounds=5),
        )
    )
    assert result.stop_reason is EngineStopReason.MAX_TOTAL_STEPS
    assert result.state.steps_used == 4
    assert model.finalize_calls == 1
    assert model.total_calls == 4
    assert result.synthesis_status is SynthesisStatus.COMPLETED
    assert result.objective_outcome is ObjectiveOutcome.INCOMPLETE


@pytest.mark.parametrize("complete", [False, True])
def test_one_step_budget_runs_only_the_planner(tmp_path: Path, complete: bool):
    model = _Model(
        (lambda _: _text('{"action":"complete","proposed_outcome":"achieved",'
            '"summary":"done","intents":[]}'))
        if complete
        else _stalled_planner
    )
    result = _basic_harness(tmp_path, model).run_iterative(
        ObjectiveSpec("Goal", constraints=RunConstraints(max_total_steps=1))
    )
    assert model.total_calls == model.planner_calls == result.state.steps_used == 1
    if complete:
        assert result.stop_reason is EngineStopReason.PLANNER_COMPLETED
        assert result.synthesis_status is SynthesisStatus.NOT_ATTEMPTED
        assert result.exit_code == 2
    else:
        assert result.stop_reason is EngineStopReason.MAX_TOTAL_STEPS
        assert result.synthesis_status is SynthesisStatus.UNAVAILABLE
        assert result.exit_code == 2


def test_terminal_assessment_is_tool_free_after_tool_budget_exhaustion(tmp_path: Path):
    calls: list[str] = []
    record = ToolSpec(
        "record",
        "Record fixture observation",
        {"type": "object"},
        lambda _args, ctx: calls.append(ctx.call_id) or "fixture observation",
    )
    decision = {
        "action": "continue",
        "summary": "Read the fixture",
        "intents": [_intent_json("fixture", steps=2, calls=1)],
    }
    model = _Model(
        lambda _: _text(json.dumps(decision)),
        lambda _: _tool_calls("fixture-observation", "record", {}),
    )
    result = _basic_harness(tmp_path, model, [record]).run_iterative(
        ObjectiveSpec("Read the fixture", constraints=RunConstraints(max_total_tool_calls=1))
    )
    assert result.stop_reason is EngineStopReason.MAX_TOTAL_TOOL_CALLS
    assert calls == ["fixture-observation"]
    assert result.state.tool_calls_used == 1 and result.state.planner_tool_calls_used == 0
    assert model.planner_calls == model.finalize_calls == 1
    assert result.synthesis_status is SynthesisStatus.COMPLETED and result.exit_code == 2


def test_plan003_tool_errors_are_visible_to_planner_and_not_counted_as_progress(tmp_path: Path):
    def boom(_args, _ctx):
        raise RuntimeError("upstream exploded")

    tools = [ToolSpec("probe", "failing probe", {"type": "object"}, boom)]

    def planner_fn(payload: dict[str, Any]) -> ModelResponse:
        r = payload["round_index"]
        return _text(
            json.dumps(
                {
                    "action": "continue",
                    "summary": f"retry {r}",
                    "intents": [_intent_json(f"probe_{r}", steps=3, calls=2)],
                }
            )
        )

    def worker_fn(messages: Sequence[Message]) -> ModelResponse:
        if messages[-1].role == "user":
            return _tool_calls(f"c_{len(messages)}", "probe", {})
        return _text("probe failed")

    model = _Model(planner_fn, worker_fn)
    harness = _basic_harness(tmp_path, model, tools)
    result = harness.run_iterative(
        ObjectiveSpec("Probe", constraints=RunConstraints(max_rounds=6, max_no_progress_rounds=2))
    )
    assert result.stop_reason is EngineStopReason.NO_PROGRESS
    assert result.objective_outcome is ObjectiveOutcome.INCOMPLETE
    reasons = [(w.intent_id, w.reason) for w in result.state.incomplete_work]
    assert reasons == [("probe_1", "tool_errors"), ("probe_2", "tool_errors")]
    assert all(s.tool_error_count >= 1 for s in result.state.summaries)
    # round 2's planner state already showed round 1's failure
    round2 = model.planner_states[1]
    assert round2["incomplete_work"][0]["intent_id"] == "probe_1"
    assert round2["failed_candidates"][0]["intent_id"] == "probe_1"
    assert round2["failed_candidates"][0]["reason"] == "tool_errors"
    assert "Do not retry" in round2["candidate_guidance"]
    assert round2["prior_summaries"][0]["tool_error_count"] >= 1
    assert model.finalize_calls == 1


def test_plan003_planner_complete_without_evidence_exit_two_end_to_end(tmp_path: Path):
    def planner_fn(payload: dict[str, Any]) -> ModelResponse:
        if payload["round_index"] == 1:
            return _stalled_planner(payload)
        return _text(json.dumps({"action": "complete", "proposed_outcome": "achieved",
            "summary": "done", "intents": []}))

    model = _Model(planner_fn)
    result = _basic_harness(tmp_path, model).run_iterative(ObjectiveSpec("Goal"))
    assert not result.completed
    assert result.objective_outcome is ObjectiveOutcome.INCOMPLETE and result.exit_code == 2
    assert model.finalize_calls == 0


def test_bola_completion_waits_for_other_observed_read_leads_after_case_error():
    routes = (
        BolaApiCandidate(
            "bola_1111111111111111", "GET",
            "https://bank.example/api/accounts/{object}/transactions",
            "javascript", "discover", "w-discover", "inventory", "bundle",
        ),
        BolaApiCandidate(
            "bola_2222222222222222", "GET",
            "https://bank.example/api/accounts/{object}/limit",
            "javascript", "discover", "w-discover", "inventory", "bundle",
        ),
    )

    class Worker(_FakeWorker):
        def execute_intent(self, intent, **kwargs):
            artifact = super().execute_intent(intent, **kwargs)
            summary = artifact.summary
            if intent.id == "discover":
                summary = replace(summary, discovered_bola_candidates=routes)
            if intent.bola_candidate_id:
                route = next(
                    item for item in routes if item.candidate_id == intent.bola_candidate_id
                )
                traffic = tuple(
                    ToolActivitySummary(
                        f"request_{index}", "http_request", ToolStatus.OK,
                        route.url.replace("{object}", str((1, 2, 1)[index])),
                    )
                    for index in range(3)
                )
                summary = replace(
                    summary,
                    transaction_ids=("owner", "own", "cross"),
                    tool_activities=traffic + (
                        ToolActivitySummary(
                            "verify", "bola_verify_case",
                            (
                                ToolStatus.ERROR
                                if intent.id == "check_transactions" else ToolStatus.OK
                            ),
                        ),
                    ),
                    tool_error_count=1 if intent.id == "check_transactions" else 0,
                    bola_read_verifications=(
                        BolaReadVerification(
                            "verify", ("owner", "own", "cross"),
                            tuple(
                                route.url.replace("{object}", str(number))
                                for number in (1, 2, 1)
                            ),
                            case_id=route.candidate_id,
                        ),
                    ) if intent.id == "check_limit" else (),
                )
            return replace(artifact, summary=summary)

    first = replace(_task("check_transactions"), bola_candidate_id=routes[0].candidate_id)
    second = replace(_task("check_limit"), bola_candidate_id=routes[1].candidate_id)
    planner = _FakePlanner([
        _continue(1, _task("discover")), _complete(),
        _continue(3, first), _complete(),
        _continue(5, second), _complete(), _complete(),
    ])
    worker = Worker()
    result, _ = _run(planner, worker, RunConstraints(max_rounds=7),
                     objective="Check BOLA", **BOLA_RUN)
    assert [item.id for item in worker.executed] == [
        "discover", "check_transactions", "check_limit"
    ]
    assert [item.candidate_id for item in result.state.bola_candidates] == [
        route.candidate_id for route in routes
    ]
    assert result.stop_reason is EngineStopReason.PLANNER_COMPLETED
    omissions = {
        item.intent_id for item in result.state.incomplete_work
        if item.reason == "bola_candidate_unassessed"
    }
    assert omissions == {routes[0].candidate_id}


def test_get_finishes_before_script_post_lead_receives_terminal_review():
    get = BolaApiCandidate(
        "bola_get", "GET", "https://bank.example/api/accounts/{object}",
        "javascript", "discover", "w-discover", "inventory", "bundle",
    )
    post = BolaApiCandidate(
        "bola_post", "POST", "https://bank.example/api/transfers",
        "javascript", "discover", "w-discover", "inventory", "bundle",
    )

    class Worker(_FakeWorker):
        def execute_intent(self, intent, **kwargs):
            artifact = super().execute_intent(intent, **kwargs)
            summary = artifact.summary
            if intent.id == "discover":
                summary = replace(summary, discovered_bola_candidates=(get, post))
            elif intent.id == "check_get":
                summary = replace(summary, transaction_ids=("a", "b", "c"),
                    bola_read_verifications=(BolaReadVerification(
                        "verify", ("a", "b", "c"), tuple(
                            f"https://bank.example/api/accounts/{n}" for n in (1, 2, 1)
                        ),
                        case_id=get.candidate_id,
                    ),))
            return replace(artifact, summary=summary)

    worker = Worker()
    planner = _FakePlanner([
        _continue(1, _task("discover")),
        _continue(2, replace(_task("check_get"), bola_candidate_id=get.candidate_id)),
        _complete(),
        _continue(4, replace(_task("investigate_post"), bola_candidate_id=post.candidate_id)),
        _complete(),
    ])
    result, _ = _run(planner, worker, RunConstraints(max_rounds=5),
                     objective="Check BOLA", **BOLA_RUN)
    assert [item.id for item in worker.executed] == [
        "discover", "check_get", "investigate_post",
    ]
    assert not any(item.intent_id == get.candidate_id for item in result.state.incomplete_work)
    review = next(item for item in result.state.incomplete_work
                  if item.intent_id == post.candidate_id)
    assert review.reason == "bola_post_lead_review"
    assert "no trustworthy" in review.detail
    assert result.settlement["assessment"] == "incomplete"
    assert result.stop_reason is EngineStopReason.PLANNER_COMPLETED


def test_script_post_lead_closes_only_after_observed_post_verification():
    script = BolaApiCandidate(
        "bola_script", "POST", "https://bank.example/api/accounts/{object}/limits",
        "javascript", "discover", "w-discover", "inventory", "bundle",
    )
    observed = BolaApiCandidate(
        "observed", "POST", "https://bank.example/api/accounts/41/limits",
        "observed_post", "investigate",
        "w-investigate", "source", "source", "json", '{"pointer": "/account_id"}',
        "41", "a" * 64,
    )
    txs = ("owner", "requester", "cross", "after", "restore", "final", "audit")

    class Worker(_FakeWorker):
        def execute_intent(self, intent, **kwargs):
            artifact = super().execute_intent(intent, **kwargs)
            summary = artifact.summary
            if intent.id == "discover":
                summary = replace(summary, discovered_bola_candidates=(script,))
            elif intent.id == "investigate":
                summary = replace(summary, discovered_bola_candidates=(observed,))
            elif intent.id == "verify":
                summary = replace(summary, transaction_ids=txs,
                    bola_post_verifications=(BolaPostVerification(
                        "verify-call", observed.candidate_id, "source", "cross", txs,
                        Verdict.REVIEW, "w-investigate", "a" * 64, observed.url,
                    ),))
            return replace(artifact, summary=summary)

    worker = Worker()
    planner = _FakePlanner([
        _continue(1, _task("discover")), _complete(),
        _continue(3, replace(_task("investigate"), bola_candidate_id=script.candidate_id)),
        _complete(),
        _continue(5, replace(_task("verify"), bola_candidate_id=observed.candidate_id)),
        _complete(),
    ])
    result, _ = _run(planner, worker, RunConstraints(max_rounds=6),
                     objective="Check BOLA", **BOLA_RUN)
    assert [item.id for item in worker.executed] == ["discover", "investigate", "verify"]
    assert not any(item.intent_id in {script.candidate_id, observed.candidate_id}
                   for item in result.state.incomplete_work)
    assert result.stop_reason is EngineStopReason.PLANNER_COMPLETED


def test_template_post_review_recognizes_concrete_observed_source_without_verdict():
    script = BolaApiCandidate(
        "bola_script", "POST", "https://bank.example/api/accounts/{object}/limits",
        "javascript", "discover", "w-discover", "inventory", "bundle",
    )
    observed = BolaApiCandidate(
        "observed", "POST", "https://bank.example/api/accounts/41/limits",
        "observed_post", "investigate", "w-investigate", "source", "source",
        "json", '{"pointer": "/account_id"}', "41", "a" * 64,
    )

    class Worker(_FakeWorker):
        def execute_intent(self, intent, **kwargs):
            artifact = super().execute_intent(intent, **kwargs)
            leads = (script,) if intent.id == "discover" else (observed,)
            return replace(artifact, summary=replace(
                artifact.summary, discovered_bola_candidates=leads,
            ))

    worker = Worker()
    planner = _FakePlanner([
        _continue(1, _task("discover")), _complete(),
        _continue(3, replace(_task("investigate"), bola_candidate_id=script.candidate_id)),
        _complete(), _complete(),
    ])
    result, _ = _run(planner, worker, RunConstraints(max_rounds=5),
                     objective="Check BOLA", **BOLA_RUN)
    review = next(item for item in result.state.incomplete_work
                  if item.intent_id == script.candidate_id)
    assert "observed normal POST exists" in review.detail
    assert "no trustworthy observed normal POST source body" not in review.detail


@pytest.mark.parametrize(("route", "reason"), [
    ("/api/users/change-password", "password mutation"),
    ("/api/users/{object}/credentials", "credential, secret, or key mutation"),
    ("/api/users/{object}/secrets", "credential, secret, or key mutation"),
    ("/api/users/{object}/keys", "credential, secret, or key mutation"),
])
def test_sensitive_post_lead_is_skipped_without_worker_or_write(route, reason):
    post = BolaApiCandidate(
        "bola_sensitive", "POST", f"https://bank.example{route}",
        "javascript", "discover", "w-discover", "inventory", "bundle",
    )

    class Worker(_FakeWorker):
        def execute_intent(self, intent, **kwargs):
            artifact = super().execute_intent(intent, **kwargs)
            return replace(artifact, summary=replace(
                artifact.summary, discovered_bola_candidates=(post,),
            ))

    worker = Worker()
    result, _ = _run(
        _FakePlanner([_continue(1, _task("discover")), _complete()]), worker,
        RunConstraints(max_rounds=3), objective="Check BOLA", **BOLA_RUN,
    )
    assert [item.id for item in worker.executed] == ["discover"]
    review = next(item for item in result.state.incomplete_work
                  if item.intent_id == post.candidate_id)
    assert review.reason == "bola_post_lead_review"
    assert reason in review.detail
    assert result.settlement["assessment"] == "incomplete"


def test_generic_object_post_lead_remains_investigable():
    from base_harness.bola_coverage import post_lead_skip_reason

    lead = BolaApiCandidate(
        "bola_profile", "POST", "https://bank.example/api/users/{object}/profile",
        "javascript", "discover", "w-discover", "inventory", "bundle",
    )
    assert post_lead_skip_reason(lead) == ""


def test_completion_replans_for_more_than_ten_distinct_post_leads_within_budget():
    leads = tuple(BolaApiCandidate(
        f"bola_post_{n}", "POST", f"https://bank.example/api/profiles/{n}",
        "javascript", "discover", "w-discover", "inventory", "bundle",
    ) for n in range(12))

    class Worker(_FakeWorker):
        def execute_intent(self, intent, **kwargs):
            artifact = super().execute_intent(intent, **kwargs)
            if intent.id == "discover":
                return replace(artifact, summary=replace(
                    artifact.summary, discovered_bola_candidates=leads,
                ))
            return artifact

    decisions = [_continue(1, _task("discover"))]
    for index, lead in enumerate(leads, 1):
        decisions.extend((
            _complete(),
            _continue(index * 2 + 1, replace(
                _task(f"investigate_{index}"), bola_candidate_id=lead.candidate_id,
            )),
        ))
    decisions.append(_complete())
    worker = Worker()
    result, _ = _run(
        _FakePlanner(decisions), worker,
        RunConstraints(max_rounds=26, max_total_intents=15, max_total_steps=100),
        objective="Check BOLA", **BOLA_RUN,
    )
    assert len(worker.executed) == 13
    assert result.stop_reason is EngineStopReason.PLANNER_COMPLETED
    assert {item.intent_id for item in result.state.incomplete_work
            if item.reason == "bola_post_lead_review"} == {lead.candidate_id for lead in leads}


def test_bola_terminal_records_unassessed_route_when_planner_will_not_continue():
    route = BolaApiCandidate(
        "bola_1111111111111111", "GET", "https://bank.example/api/accounts/{object}/limit",
        "javascript", "discover", "w-discover", "inventory", "bundle",
    )

    class Worker(_FakeWorker):
        def execute_intent(self, intent, **kwargs):
            artifact = super().execute_intent(intent, **kwargs)
            return replace(
                artifact,
                summary=replace(artifact.summary, discovered_bola_candidates=(route,)),
            )

    planner = _FakePlanner([_continue(1, _task("discover")), _complete(), _complete()])
    result, _ = _run(
        planner, Worker(), RunConstraints(max_rounds=3), objective="Check BOLA", **BOLA_RUN
    )
    assert result.stop_reason is EngineStopReason.PLANNER_COMPLETED
    assert any(
        item.intent_id == route.candidate_id and item.reason == "bola_candidate_unassessed"
        for item in result.state.incomplete_work
    )


def test_bola_two_mismatched_review_verifications_block_repeated_route():
    route = BolaApiCandidate(
        "bola_1111111111111111", "GET", "https://bank.example/accounts/{object}",
        "javascript", "discover", "w-discover", "inventory", "bundle",
    )
    other_route = BolaApiCandidate(
        "bola_2222222222222222", "GET", "https://bank.example/api/inquiries/{object}",
        "javascript", "discover", "w-discover", "inventory", "bundle",
    )

    class Worker(_FakeWorker):
        def execute_intent(self, intent, **kwargs):
            artifact = super().execute_intent(intent, **kwargs)
            summary = artifact.summary
            if intent.id == "discover":
                summary = replace(
                    summary, discovered_bola_candidates=(route, other_route)
                )
            elif intent.bola_candidate_id:
                summary = replace(
                    summary,
                    transaction_ids=("owner", "own", "cross"),
                    bola_read_verifications=(BolaReadVerification(
                        "verify", ("owner", "own", "cross"),
                        tuple(
                            f"https://bank.example/api/accounts/{number}"
                            for number in (1, 2, 1)
                        ),
                        case_id=route.candidate_id,
                    ),),
                )
            return replace(artifact, summary=summary)

    first = replace(_task("check_first"), bola_candidate_id=route.candidate_id)
    second = replace(_task("check_second"), bola_candidate_id=route.candidate_id)
    third = replace(_task("check_third"), bola_candidate_id=route.candidate_id)
    fourth = replace(_task("check_fourth"), bola_candidate_id=route.candidate_id)
    fifth = replace(_task("check_fifth"), bola_candidate_id=route.candidate_id)
    independent = replace(_task("check_inquiries"), bola_candidate_id=other_route.candidate_id)
    worker = Worker()
    planner = _FakePlanner([
        _continue(1, _task("discover")), _continue(2, first),
        _continue(3, second), _continue(4, third, independent),
        _continue(5, fourth), _continue(6, fifth),
        _complete(),
    ])
    result, _ = _run(
        planner, worker, RunConstraints(max_rounds=7), objective="Check BOLA", **BOLA_RUN
    )
    assert [intent.id for intent in worker.executed] == [
        "discover", "check_first", "check_second", "check_inquiries"
    ]
    assert {"check_third", "check_fourth", "check_fifth"}.issubset(
        set(result.skipped_intent_ids)
    )
    assert result.stop_reason is EngineStopReason.PLANNER_COMPLETED
    omission = next(
        item for item in result.state.incomplete_work
        if item.intent_id == route.candidate_id
        and item.reason == "bola_candidate_unassessed"
    )
    assert "different route twice" in omission.detail
    assert result.settlement["assessment"] == "incomplete"


def test_bola_planner_revisits_but_new_worker_does_not_close_old_javascript_capture():
    bundle = "https://bank.example/app.js"

    class Worker(_FakeWorker):
        def execute_intent(self, intent, **kwargs):
            artifact = super().execute_intent(intent, **kwargs)
            activities = [ToolActivitySummary("bundle", "http_request", ToolStatus.OK, bundle)]
            if intent.id == "inventory":
                activities.append(ToolActivitySummary("routes", "api_inventory", ToolStatus.OK))
            return replace(
                artifact,
                summary=replace(
                    artifact.summary,
                    transaction_ids=("bundle",),
                    tool_activities=tuple(activities),
                    observed_js_captures=(BolaJsCapture("bundle", bundle),),
                    completed_js_inventories=("bundle",) if intent.id == "inventory" else (),
                ),
            )

    planner = _FakePlanner([
        _continue(1, _task("fetch")), _complete(),
        _continue(3, _task("inventory")), _complete(),
    ])
    worker = Worker()
    planner.snapshot = BOLA_SNAPSHOT
    engine = ExplorationEngine(planner, worker)
    result = engine.run(ObjectiveSpec(
        "Check BOLA", constraints=RunConstraints(max_rounds=4), metadata=BOLA_DECLARED,
    ))
    assert [intent.id for intent in worker.executed] == ["fetch", "inventory"]
    assert result.stop_reason is EngineStopReason.PLANNER_COMPLETED
    assert any(
        item.reason == "bola_inventory_unfinished" for item in result.state.incomplete_work
    )


def test_bola_budget_stop_records_unassessed_route():
    route = BolaApiCandidate(
        "bola_1111111111111111", "GET", "https://bank.example/api/accounts/{object}/limit",
        "javascript", "discover", "w-discover", "inventory", "bundle",
    )

    class Worker(_FakeWorker):
        def execute_intent(self, intent, **kwargs):
            artifact = super().execute_intent(intent, **kwargs)
            return replace(
                artifact,
                summary=replace(artifact.summary, discovered_bola_candidates=(route,)),
            )

    result, _ = _run(
        _FakePlanner([_continue(1, _task("discover"))]), Worker(),
        RunConstraints(max_rounds=1), objective="Check BOLA", **BOLA_RUN,
    )
    omission = next(
        item for item in result.state.incomplete_work
        if item.reason == "bola_candidate_unassessed"
    )
    assert omission.intent_id == route.candidate_id
    assert "max_rounds" in omission.detail


def test_bola_candidate_cap_keeps_terminal_coverage_incomplete():
    class Worker(_FakeWorker):
        def execute_intent(self, intent, **kwargs):
            artifact = super().execute_intent(intent, **kwargs)
            return replace(
                artifact,
                summary=replace(artifact.summary, bola_candidate_omitted_count=1),
            )

    result, _ = _run(
        _FakePlanner([_continue(1, _task("discover"))]), Worker(),
        RunConstraints(max_rounds=1), objective="Check BOLA", **BOLA_RUN,
    )
    omissions = [
        item for item in result.state.incomplete_work
        if item.reason == "bola_candidate_limit"
    ]
    assert len(omissions) == 1
    assert "1 distinct" in omissions[0].detail
    assert result.settlement["assessment"] == "incomplete"
    assert result.settlement["reason"] == "coverage_unfinished"
    assert result.settlement["objective_outcome"] == "incomplete"


def test_general_api_inventory_does_not_activate_bola_coverage():
    route = BolaApiCandidate(
        "bola_1111111111111111", "GET", "https://bank.example/api/accounts/{object}",
        "javascript", "discover", "w-discover", "inventory", "bundle",
    )

    class Worker(_FakeWorker):
        def execute_intent(self, intent, **kwargs):
            artifact = super().execute_intent(intent, **kwargs)
            return replace(
                artifact,
                summary=replace(
                    artifact.summary,
                    discovered_bola_candidates=(route,),
                    observed_js_captures=(
                        BolaJsCapture("bundle", "https://bank.example/app.js"),
                    ),
                    bola_candidate_omitted_count=1,
                ),
            )

    worker = Worker()
    planner = _FakePlanner([_continue(1, _task("discover")), _complete()])
    result, _ = _run(planner, worker, RunConstraints(max_rounds=3))
    assert [item.id for item in worker.executed] == ["discover"]
    assert result.stop_reason is EngineStopReason.PLANNER_COMPLETED
    assert not any(item.reason.startswith("bola_") for item in result.state.incomplete_work)
    assert result.settlement["reason"] != "coverage_unfinished"


def test_repeated_unindexed_bola_inventories_stop_incomplete():
    class Worker(_FakeWorker):
        def execute_intent(self, intent, **kwargs):
            artifact = super().execute_intent(intent, **kwargs)
            return replace(
                artifact,
                summary=replace(
                    artifact.summary,
                    final_text="",
                    bola_inventory_secret_blocked=True,
                    observed_js_captures=(
                        BolaJsCapture("bundle", "https://bank.example/app.js"),
                    ),
                ),
            )

    planner = _FakePlanner([
        _continue(index, _task(f"inventory_{index}")) for index in range(1, 8)
    ])
    worker = Worker()
    result, _ = _run(
        planner, worker, RunConstraints(max_rounds=7), objective="Check BOLA", **BOLA_RUN
    )
    assert [item.id for item in worker.executed] == ["inventory_1", "inventory_2"]
    assert result.stop_reason is EngineStopReason.NO_PROGRESS
    assert any(
        item.reason == "bola_inventory_secret_blocked" for item in result.state.incomplete_work
    )
    assert result.settlement["assessment"] == "incomplete"


def test_blocked_bola_inventories_do_not_hide_independent_round_progress():
    class Worker(_FakeWorker):
        def execute_intent(self, intent, **kwargs):
            artifact = super().execute_intent(intent, **kwargs)
            if intent.id == "independent":
                return artifact
            return replace(
                artifact,
                summary=replace(
                    artifact.summary,
                    final_text="",
                    bola_inventory_secret_blocked=True,
                ),
            )

    worker = Worker()
    planner = _FakePlanner([
        _continue(1, _task("inventory_1")),
        _continue(2, _task("independent"), _task("inventory_2"), _task("inventory_3")),
        _complete(),
    ])
    result, _ = _run(
        planner, worker, RunConstraints(max_rounds=4, max_concurrency=1),
        objective="Check BOLA", **BOLA_RUN,
    )
    assert [item.id for item in worker.executed] == [
        "inventory_1", "independent", "inventory_2", "inventory_3",
    ]
    assert result.stop_reason is EngineStopReason.PLANNER_COMPLETED
    assert not any(
        item.reason == "bola_inventory_secret_blocked" for item in result.state.incomplete_work
    )


def test_blocked_inventory_leaves_other_observed_bola_candidate_attemptable():
    route = BolaApiCandidate(
        "bola_1111111111111111", "GET", "https://bank.example/api/accounts/{object}",
        "javascript", "discover", "w-discover", "inventory", "bundle",
    )

    class Worker(_FakeWorker):
        def execute_intent(self, intent, **kwargs):
            artifact = super().execute_intent(intent, **kwargs)
            if intent.id == "discover":
                return replace(
                    artifact,
                    summary=replace(artifact.summary, discovered_bola_candidates=(route,)),
                )
            return replace(
                artifact,
                summary=replace(
                    artifact.summary, final_text="", bola_inventory_secret_blocked=True,
                ),
            )

    worker = Worker()
    planner = _FakePlanner([
        _continue(1, _task("discover")),
        _continue(2, _task("inventory_1")),
        _continue(3, _task("inventory_2")),
        _continue(4, _task("try_other_candidate")),
    ])
    result, _ = _run(
        planner, worker, RunConstraints(max_rounds=4, max_no_progress_rounds=4),
        objective="Check BOLA", **BOLA_RUN,
    )
    assert [item.id for item in worker.executed] == [
        "discover", "inventory_1", "inventory_2", "try_other_candidate",
    ]
    assert result.stop_reason is EngineStopReason.MAX_ROUNDS


def test_plan001_end_to_end_decision_exceeding_remaining_total_steps_no_longer_fatal(
    tmp_path: Path,
):
    """Regression for the Spark discovery run: planner asks for more than remains."""

    def planner_fn(payload: dict[str, Any]) -> ModelResponse:
        r = payload["round_index"]
        if r == 1:
            intents = [
                _intent_json("probe_a", steps=4, calls=0),
                _intent_json("probe_b", steps=4, calls=0),
                _intent_json("probe_c", steps=4, calls=0),
            ]
            return _text(json.dumps({"action": "continue", "summary": "wide", "intents": intents}))
        return _text(json.dumps({"action": "complete", "proposed_outcome": "achieved",
            "summary": "done", "intents": []}))

    model = _Model(planner_fn)
    result = _basic_harness(tmp_path, model).run_iterative(
        ObjectiveSpec(
            "Goal",
            constraints=RunConstraints(
                max_rounds=3, max_intents_per_round=3, max_total_steps=7, max_concurrency=1
            ),
        )
    )
    assert result.status is RunLifecycleStatus.COMPLETED
    assert result.stop_reason is EngineStopReason.PLANNER_COMPLETED  # run kept going, not FAILED
    assert result.state.steps_used <= 7
    assert result.state.incomplete_work or len(result.state.summaries) == 3
    assert any(i.max_steps < 4 for i in result.state.decisions[0].intents) or (
        len(result.state.decisions[0].intents) < 3
    )


# ----------------------------------------------------------------------------- finalize (Planner)


def test_planner_finalize_is_tool_free_json_assessment_and_rejects_tool_calls():
    from base_harness.planner import Planner, PlannerError
    from base_harness.tools import ToolRegistry

    ok = ScriptedClient([_text('{"summary":"all good","objective_outcome":"achieved"}')])
    planner = Planner(ok, ToolRegistry())
    out = planner.finalize(ObjectiveSpec("Goal"), ExplorationState(run_id="r"))
    assert out.text == "all good" and out.planner_steps == 1 and out.planner_tool_calls == 0
    assert out.objective_outcome is ObjectiveOutcome.ACHIEVED
    messages, tools = ok.calls[0]
    assert tools == []
    assert json.loads(messages[-1].content)["mode"] == "finalize"
    assert "NOT performed" in messages[0].content  # never claim unperformed verification

    bad = ScriptedClient([_tool_calls("c", "x", {})])
    with pytest.raises(PlannerError):
        Planner(bad, ToolRegistry()).finalize(ObjectiveSpec("Goal"), ExplorationState(run_id="r"))
    blank = ScriptedClient([_text("   ")])
    with pytest.raises(PlannerError):
        Planner(blank, ToolRegistry()).finalize(ObjectiveSpec("Goal"), ExplorationState(run_id="r"))


@pytest.mark.parametrize(
    "content",
    [
        "free-form text",
        '{"summary":"ok","objective_outcome":"failed"}',
        '{"summary":" ","objective_outcome":"achieved"}',
        '{"summary":"ok","objective_outcome":"achieved","intents":[]}',
        '{"summary":"ok","objective_outcome":"incomplete","objective_outcome":"achieved"}',
    ],
)
def test_planner_finalize_rejects_malformed_assessment(content):
    from base_harness.planner import Planner, PlannerError
    from base_harness.tools import ToolRegistry

    malformed = ScriptedClient([_text(content)])
    with pytest.raises(PlannerError):
        Planner(malformed, ToolRegistry()).finalize(
            ObjectiveSpec("Goal"), ExplorationState(run_id="r")
        )


def _rw_summary(intent_id: str, *statuses: ToolStatus, stop=StopReason.COMPLETED):
    from base_harness.types import IntentExecutionSummary

    return IntentExecutionSummary(
        intent_id, f"w-{intent_id}", 1, "inspect", "target", stop, "done", 1, len(statuses),
        tool_activities=tuple(
            ToolActivitySummary(f"{intent_id}-c{n}", "http_request", status)
            for n, status in enumerate(statuses)
        ),
        progressed=True,
    )


def test_planner_summary_marks_required_work_clean():
    from base_harness.planner.iterative import _planner_summary

    clean = _planner_summary(_rw_summary("a1", ToolStatus.OK, ToolStatus.OK))
    assert clean["required_work_clean"] is True and clean["non_ok_call_ids"] == []
    statuses = (ToolStatus.OK, ToolStatus.BLOCKED) + (ToolStatus.TIMEOUT,) * 11
    dirty = _planner_summary(_rw_summary("a2", *statuses))
    assert dirty["required_work_clean"] is False
    assert dirty["non_ok_call_ids"] == [f"a2-c{n}" for n in range(1, 11)]
    assert _planner_summary(_rw_summary("a3"), frozenset({"a3"}))["required_work_clean"] is False
    stopped = _planner_summary(_rw_summary("a4", stop=StopReason.MAX_STEPS))
    assert stopped["required_work_clean"] is False


def test_finalize_payload_includes_required_work_status():
    from base_harness.planner.iterative import build_finalize_messages
    from base_harness.types import IncompleteWork

    spec = ObjectiveSpec(
        "Goal",
        required_work={"delivery": ("a1", "a2"), "report": ("r1",), "extra": ("x1",)},
    )
    state = ExplorationState(
        run_id="r",
        summaries=(
            _rw_summary("a1", ToolStatus.OK, ToolStatus.BLOCKED),
            _rw_summary("r1", ToolStatus.OK),
        ),
        incomplete_work=(
            IncompleteWork("x1", 1, "timeout"),
            IncompleteWork("delivery", 1, "required_work_unfinished", "No clean completion"),
        ),
    )
    payload = json.loads(build_finalize_messages(spec, state, remaining_steps=0)[1].content)
    assert payload["required_work"] == {
        "delivery": ["a1", "a2"], "report": ["r1"], "extra": ["x1"],
    }
    status = payload["required_work_status"]
    assert status["report"] == {"confirmed": True, "intent_ids_attempted": ["r1"], "blocking": []}
    assert status["delivery"] == {
        "confirmed": False,
        "intent_ids_attempted": ["a1"],
        "blocking": [{
            "intent_id": "a1",
            "reason": "non_ok_tool_status",
            "non_ok_tools": [{"tool": "http_request", "status": "blocked"}],
        }],
    }
    assert status["extra"]["confirmed"] is False
    assert status["extra"]["blocking"] == [
        {"intent_id": "x1", "reason": "timeout", "non_ok_tools": []}
    ]
    summaries = {item["intent_id"]: item for item in payload["prior_summaries"]}
    assert summaries["a1"]["required_work_clean"] is False
    assert summaries["a1"]["non_ok_call_ids"] == ["a1-c1"]
    assert summaries["r1"]["required_work_clean"] is True
    # Without declared required work the payload stays unchanged.
    plain = json.loads(build_finalize_messages(
        ObjectiveSpec("Goal"), state, remaining_steps=0,
    )[1].content)
    assert "required_work" not in plain and "required_work_status" not in plain
    from base_harness.context_compaction import _HISTORY_METADATA

    assert {"required_work_status", "required_work_clean", "non_ok_call_ids"} <= _HISTORY_METADATA


# ----------------------------------------------------------------------------- R6 (W5)


def _intent_item(intent_id: str, **overrides: Any) -> dict[str, Any]:
    return {
        "id": intent_id, "intent": "x", "task": "t", "instructions": "i",
        "profile_id": "general", "max_steps": 1, "max_tool_calls": 0, **overrides,
    }


def test_decision_schema_is_stable_across_remaining_intent_budgets():
    from base_harness.config import LoopLimits
    from base_harness.planner import Planner
    from base_harness.planner.iterative import (
        build_decision_messages,
        compute_budgets,
        decision_schema,
    )
    from base_harness.tools import ToolRegistry

    registry = ToolRegistry()
    spec = ObjectiveSpec(
        "Goal", constraints=RunConstraints(max_intents_per_round=3, max_total_intents=10)
    )
    state = ExplorationState(run_id="r")
    early_budgets = compute_budgets(spec, state, 10, None, None)
    late_budgets = compute_budgets(spec, state, 1, None, None)
    assert (early_budgets[3], late_budgets[3]) == (3, 1)
    early = build_decision_messages(spec, state, registry, LoopLimits(), 1, early_budgets)
    late = build_decision_messages(spec, state, registry, LoopLimits(), 5, late_budgets)
    # The system prompt (schema included) is byte-identical, so its prefix cache survives.
    assert early[0].content == late[0].content
    assert "maxItems" not in decision_schema(registry, LoopLimits(), 1)["properties"]["intents"]
    assert decision_schema(registry, LoopLimits(), 1) == decision_schema(
        registry, LoopLimits(), None
    )
    # The per-round cap moves to the user payload ...
    assert json.loads(early[1].content)["remaining_budgets"]["max_intents_this_round"] == 3
    assert json.loads(late[1].content)["remaining_budgets"]["max_intents_this_round"] == 1
    # ... the validator still parses an over-cap decision (no wasted retry) ...
    content = json.dumps({
        "action": "continue", "summary": "s",
        "intents": [_intent_item("a"), _intent_item("b")],
    })
    capped = ObjectiveSpec("Goal", constraints=RunConstraints(max_intents_per_round=1))
    decision = Planner(ScriptedClient([]), registry).parse_decision(capped, content)
    assert [i.id for i in decision.intents] == ["a", "b"]
    # ... and the engine enforces the cap by fitting, never running the extra intent.
    worker = _FakeWorker()
    result, _ = _run(
        _FakePlanner([decision]), worker, RunConstraints(max_intents_per_round=1, max_rounds=1)
    )
    assert [i.id for i in worker.executed] == ["a"]
    assert [(w.intent_id, w.reason) for w in result.state.incomplete_work] == [("b", "budget")]


def test_decision_schema_documents_intent_task_instructions_boundaries():
    from base_harness.config import LoopLimits
    from base_harness.planner.iterative import decision_schema
    from base_harness.tools import ToolRegistry

    props = decision_schema(ToolRegistry(), LoopLimits(), None)["properties"]["intents"][
        "items"
    ]["properties"]
    for name in ("intent", "task", "instructions"):
        field = props[name]
        assert field["type"] == "string" and field["minLength"] == 1, name
        assert "cannot grant permissions" in field["description"], name
        assert "widen the objective, scope, allowed hosts, or budgets" in field["description"]
    assert "assignment header" in props["intent"]["description"]
    assert "user message" in props["task"]["description"]
    instructions = props["instructions"]["description"]
    assert "assignment block" in instructions and "ranks below" in instructions
    assert "never put document text here" in instructions


def test_validate_decision_reports_multiple_errors_at_once():
    from base_harness.planner import Planner, PlannerError
    from base_harness.tools import ToolRegistry
    from base_harness.types import ToolResult

    registry = ToolRegistry()
    registry.register_all(
        ToolSpec(name, name, {"type": "object", "properties": {}},
                 lambda args, ctx: ToolResult("", "", "ok", ""))
        for name in ("http_request", "browser_login", "file_download_verify")
    )
    planner = Planner(ScriptedClient([]), registry)
    spec = ObjectiveSpec("download")
    bad = {
        "action": "continue",
        "summary": "s",
        "proposed_outcome": "achieved",
        "intents": [
            _intent_item("dl", profile_id="file_download_proof", max_tool_calls=2),
            _intent_item("dl"),
        ],
        "permission_requests": [
            {"tool": "http_request", "method": "GET", "url": "https://t.test/a", "max_calls": 1}
        ],
        "permission_intents": {"0": ["ghost"]},
    }
    with pytest.raises(PlannerError) as caught:
        planner.parse_decision(spec, json.dumps(bad))
    message = str(caught.value)
    assert message.startswith("3 decision errors: (1) ")
    for expected in (
        "only a terminal decision proposes an outcome",
        "permission request 0 (http_request) must map only to tool-using intents "
        "whose profile provides that tool",
        "duplicate intent IDs in decision",
    ):
        assert expected in message, expected

    # Every schema violation is also listed together.
    with pytest.raises(PlannerError) as schema_caught:
        planner.parse_decision(spec, json.dumps({"action": "go", "intents": []}))
    assert str(schema_caught.value).count("invalid decision at") == 2

    # A single violation keeps its exact historical message.
    single = {"action": "continue", "summary": "s", "intents": [_intent_item("a")] * 2}
    with pytest.raises(PlannerError) as single_caught:
        planner.parse_decision(spec, json.dumps(single))
    assert str(single_caught.value) == "duplicate intent IDs in decision"

    # The correction turn asks for every listed error to be fixed in one retry.
    model = ScriptedClient([
        ModelResponse(Message("assistant", json.dumps(bad)), FinishReason.STOP),
        ModelResponse(
            Message("assistant", '{"action":"complete","proposed_outcome":"achieved",'
                '"summary":"done","intents":[]}'),
            FinishReason.STOP,
        ),
    ])
    decision = Planner(model, registry).decide(spec, ExplorationState(run_id="r"))
    assert decision.action is PlannerAction.COMPLETE
    correction = model.calls[1][0][-1]
    assert correction.role == "user"
    assert "3 decision errors" in correction.content
    assert "Fix every listed error; keep valid fields unchanged." in correction.content
    assert "preserve the objective and scope" not in correction.content


def test_empty_capture_graph_notice_is_domain_neutral():
    from base_harness.planner import Planner
    from base_harness.tools import ToolRegistry
    from base_harness.types import ToolResult

    registry = ToolRegistry(allow_run_archive=True)
    registry.register(
        ToolSpec("capture_graph", "graph", {"type": "object"}, lambda *_: "")
    )
    empty_page = json.dumps({
        "status": "ok", "is_error": False, "edges": [], "next_after": 0,
        "script_elements_omitted": 0,
    })

    class Executor:
        def execute(self, call, context):
            return ToolResult(call.id, call.name, ToolStatus.OK, empty_page)

    model = ScriptedClient([
        ModelResponse(
            Message("assistant", tool_calls=(ToolCall("g1", "capture_graph", {}),)),
            FinishReason.TOOL_CALLS,
        ),
        ModelResponse(
            Message("assistant", '{"action":"complete","proposed_outcome":"achieved",'
                '"summary":"done","intents":[]}'),
            FinishReason.STOP,
        ),
    ])
    spec = ObjectiveSpec(
        "Goal", constraints=RunConstraints(planner_tools=("capture_graph",))
    )
    decision = Planner(model, registry).decide(
        spec, ExplorationState(run_id="r"), executor=Executor()
    )
    assert decision.action is PlannerAction.COMPLETE
    notice = model.calls[1][0][-1]
    assert notice.role == "user"
    assert notice.content.startswith("capture_graph returned a valid empty page")
    assert "gathers baseline evidence for the objective" in notice.content
    assert "SQLi" not in notice.content and "sqli" not in notice.content.lower()
    assert model.calls[1][1] == []  # no planner tools remain for the decision step


def test_planner_summary_exempts_recovered_pre_dispatch_rejections_only():
    from base_harness.planner.iterative import _planner_summary
    from base_harness.types import IntentExecutionSummary

    def summary(intent_id, *calls):
        return IntentExecutionSummary(
            intent_id, f"w-{intent_id}", 1, "inspect", "target", StopReason.COMPLETED,
            "done", 1, len(calls),
            tool_activities=tuple(
                ToolActivitySummary(f"{intent_id}-c{n}", tool, status)
                for n, (tool, status) in enumerate(calls)
            ),
            progressed=True,
        )

    recovered = _planner_summary(summary(
        "a1",
        ("http_request", ToolStatus.INVALID_ARGS),
        ("ghost_tool", ToolStatus.UNKNOWN_TOOL),
        ("ghost_tool", ToolStatus.OK),
        ("http_request", ToolStatus.OK),
    ))
    assert recovered["required_work_clean"] is True and recovered["non_ok_call_ids"] == []
    # No later ok call of the SAME tool: the rejection still breaks the rule.
    unrecovered = _planner_summary(summary(
        "a2",
        ("http_request", ToolStatus.OK),
        ("http_send", ToolStatus.INVALID_ARGS),
    ))
    assert unrecovered["required_work_clean"] is False
    assert unrecovered["non_ok_call_ids"] == ["a2-c1"]
    for status in (ToolStatus.BLOCKED, ToolStatus.TIMEOUT, ToolStatus.SKIPPED, ToolStatus.ERROR):
        strict = _planner_summary(summary(
            "a3", ("http_request", status), ("http_request", ToolStatus.OK),
        ))
        assert strict["required_work_clean"] is False, status
        assert strict["non_ok_call_ids"] == ["a3-c0"], status
