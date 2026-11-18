"""Time-based execution budgets: deadlines, clipping, abandonment, outcome mapping.

Deterministic: an injectable fake monotonic clock, fake planner/worker/model, no network, and
only short real waits (the engine polls every 20 ms; abandoned threads are released at the end).
"""

from __future__ import annotations

import copy
import json
import time
from dataclasses import replace
from threading import Event, Lock, Thread, Timer
from typing import Any

import pytest

from base_harness.config import LoopLimits, ModelConfig, PolicyConfig, ToolLimits
from base_harness.deadline import (
    Deadline,
    DeadlineExceeded,
    current_deadline,
    deadline_scope,
    effective_timeout,
)
from base_harness.engine import CancellationToken, ExplorationEngine
from base_harness.errors import ModelError
from base_harness.experiment import ExperimentError, load_experiment
from base_harness.loop import AgentLoop
from base_harness.model import OpenAICompatClient, ScriptedClient
from base_harness.planner import Planner
from base_harness.policy import DefaultPolicyGuard
from base_harness.tools import ToolRegistry
from base_harness.tools.executor import DefaultToolExecutor
from base_harness.types import (
    EngineEvent,
    EngineEventType,
    EngineStopReason,
    EventType,
    FinishReason,
    IntentExecutionSummary,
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
    ToolCall,
    ToolContext,
    ToolSpec,
    ToolStatus,
    WorkerExecutionArtifact,
    derive_objective_outcome,
    objective_exit_code,
)


# ------------------------------------------------------------------------------ fakes
class FakeClock:
    def __init__(self) -> None:
        self.t = 1000.0
        self._lock = Lock()

    def __call__(self) -> float:
        with self._lock:
            return self.t

    def advance(self, seconds: float) -> None:
        with self._lock:
            self.t += seconds


def _task(intent_id: str) -> IntentTask:
    return IntentTask(intent_id, f"i-{intent_id}", "task", "inst", (), 2, 1)


def _continue(*intents: IntentTask) -> PlannerDecision:
    return PlannerDecision(0, PlannerAction.CONTINUE, "go", tuple(intents))


class FakePlanner:
    def __init__(
        self,
        decisions: list[PlannerDecision],
        *,
        on_decide: Any = None,
        on_finalize: Any = None,
    ) -> None:
        self._decisions = list(decisions)
        self._on_decide = on_decide
        self._on_finalize = on_finalize
        self.finalize_remaining: list[float | None] = []
        self.decide_remaining: list[float | None] = []

    def decide(self, spec, state, **kwargs):
        deadline = current_deadline()
        self.decide_remaining.append(deadline.remaining() if deadline else None)
        if self._on_decide is not None:
            self._on_decide()
        return self._decisions.pop(0)

    def finalize(self, spec, state, *, remaining_steps=None, event_sink=None, run_id=""):
        deadline = current_deadline()
        self.finalize_remaining.append(deadline.remaining() if deadline else None)
        if self._on_finalize is not None:
            self._on_finalize()
        return PlannerFinalization(text="synthesis")


class FakeWorker:
    def __init__(self, on_execute: Any = None) -> None:
        self._on_execute = on_execute
        self.executed: list[str] = []
        self.deadlines: list[float | None] = []

    def execute_intent(self, intent, *, run_id, round_index, **kwargs):
        deadline = current_deadline()
        self.deadlines.append(deadline.remaining() if deadline else None)
        if self._on_execute is not None:
            self._on_execute(intent)
        self.executed.append(intent.id)
        text = f"done:{intent.id}"
        result = RunResult("w", intent.task, StopReason.COMPLETED, text, (), 1, 0, "", "")
        summary = IntentExecutionSummary(
            intent_id=intent.id,
            worker_run_id=f"w-{intent.id}",
            round_index=round_index,
            intent=intent.intent,
            target=intent.target,
            stop_reason=StopReason.COMPLETED,
            final_text=text,
            steps=1,
            tool_calls=0,
            progressed=True,
        )
        return WorkerExecutionArtifact(intent.id, f"w-{intent.id}", result, "", "", summary=summary)


TIMED = RunConstraints(
    max_run_seconds=600.0, planner_round_timeout_s=100.0, finalize_reserve_s=100.0
)  # work deadline = start + 500


def _run(planner, worker, clock, constraints=TIMED):
    events: list[EngineEvent] = []
    engine = ExplorationEngine(planner, worker, monotonic=clock)
    result = engine.run(ObjectiveSpec("Goal", constraints=constraints), on_event=events.append)
    return result, events


# ------------------------------------------------------------------------------ constraints
def test_defaults_and_planner_caps_are_no_longer_two():
    c = RunConstraints()
    assert (c.max_planner_steps_per_round, c.max_planner_tool_calls_per_round) == (8, 8)
    assert (c.max_run_seconds, c.planner_round_timeout_s) == (1800.0, 300.0)
    assert (c.request_timeout_s, c.finalize_reserve_s) == (None, 120.0)
    assert RunConstraints(max_run_seconds=None).max_run_seconds is None  # disabled


@pytest.mark.parametrize(
    "kwargs",
    [
        {"max_run_seconds": 0},
        {"max_run_seconds": -5},
        {"max_run_seconds": True},
        {"max_run_seconds": "10"},
        {"max_run_seconds": float("nan")},
        {"planner_round_timeout_s": 0},
        {"request_timeout_s": float("inf")},
        {"finalize_reserve_s": None},
        {"finalize_reserve_s": 0},
        {"max_run_seconds": 60.0, "finalize_reserve_s": 60.0},
        {"max_run_seconds": 30.0},  # default reserve 120 >= run
    ],
)
def test_constraint_time_validation(kwargs):
    with pytest.raises(ValueError):
        RunConstraints(**kwargs)


def test_outcome_and_exit_code_mapping_for_deadline():
    outcome = derive_objective_outcome(
        RunLifecycleStatus.COMPLETED, EngineStopReason.DEADLINE_EXCEEDED
    )
    assert outcome is ObjectiveOutcome.INCOMPLETE and objective_exit_code(outcome) == 2
    cancelled = derive_objective_outcome(RunLifecycleStatus.CANCELLED, EngineStopReason.CANCELLED)
    assert objective_exit_code(cancelled) == 130


# ------------------------------------------------------------------------------ deadline unit
def test_deadline_clipping_and_exhaustion():
    clock = FakeClock()
    dl = Deadline.after(10, clock=clock, request_timeout_s=4)
    with deadline_scope(dl):
        assert effective_timeout(30.0) == 4.0  # request cap
        assert effective_timeout(30.0, request=False) == 10.0  # tools: remaining only
        clock.advance(8)
        assert effective_timeout(30.0) == pytest.approx(2.0)  # remaining
        assert effective_timeout(1.0) == 1.0  # configured smaller wins
        clock.advance(2)
        with pytest.raises(DeadlineExceeded):
            effective_timeout(30.0)
    assert effective_timeout(30.0) == 30.0 and effective_timeout(None) is None
    child = Deadline.after(100, clock=clock).child(5, label="c")
    assert child.remaining() == pytest.approx(5.0)
    assert Deadline.after(3, clock=clock).child(50, label="c").remaining() == pytest.approx(3.0)


# ------------------------------------------------------------------------------ I/O clipping
class _Sdk:
    def __init__(self) -> None:
        self.kwargs: list[dict[str, Any]] = []
        self.responses = self

    def create(self, **kwargs):
        self.kwargs.append(kwargs)
        raise ModelError("stop", retryable=False)


def test_model_call_timeout_is_min_of_request_cap_provider_and_remaining():
    clock = FakeClock()
    sdk = _Sdk()
    client = OpenAICompatClient(ModelConfig(timeout_s=60.0), client=sdk)  # type: ignore[arg-type]
    msgs = [Message("user", "hi")]

    with pytest.raises(ModelError):
        client.complete(msgs, [])
    assert "timeout" not in sdk.kwargs[-1]  # no scope: SDK client's own timeout

    with deadline_scope(Deadline.after(100, clock=clock, request_timeout_s=20)):
        with pytest.raises(ModelError):
            client.complete(msgs, [])
        assert sdk.kwargs[-1]["timeout"] == 20.0
    with deadline_scope(Deadline.after(7, clock=clock, request_timeout_s=20)):
        with pytest.raises(ModelError):
            client.complete(msgs, [])
        assert sdk.kwargs[-1]["timeout"] == 7.0
    with deadline_scope(Deadline.after(500, clock=clock, request_timeout_s=500)):
        with pytest.raises(ModelError):
            client.complete(msgs, [])
        assert "timeout" not in sdk.kwargs[-1]  # provider 60 s is already the smallest
    calls = len(sdk.kwargs)
    with deadline_scope(Deadline(clock() - 1, clock=clock)), pytest.raises(DeadlineExceeded):
        client.complete(msgs, [])
    assert len(sdk.kwargs) == calls  # nothing was sent


def test_tool_timeout_is_clipped_to_remaining_and_not_started_when_exhausted():
    clock = FakeClock()
    seen: list[float] = []
    registry = ToolRegistry()
    registry.register_all(
        [
            ToolSpec(
                "probe",
                "p",
                {"type": "object"},
                lambda args, ctx: seen.append(ctx.timeout_s) or "ok",
            )
        ]
    )
    executor = DefaultToolExecutor(
        registry, DefaultPolicyGuard(PolicyConfig()), ToolLimits(timeout_s=30.0)
    )
    call = ToolCall("c1", "probe", {})
    ctx = ToolContext("r", "c1")
    with deadline_scope(Deadline.after(5, clock=clock, request_timeout_s=1)):
        assert executor.execute(call, ctx).status is ToolStatus.OK
    assert seen == [5.0]  # clipped to remaining; the model request cap does not apply to tools
    assert executor.execute(call, ctx).status is ToolStatus.OK and seen[-1] == 30.0
    with deadline_scope(Deadline(clock() - 1, clock=clock)):
        res = executor.execute(call, ctx)
    assert res.status is ToolStatus.TIMEOUT and "not started" in res.content
    assert len(seen) == 2  # handler never ran


def test_agent_loop_stops_between_steps_when_deadline_expires():
    clock = FakeClock()
    calls: list[int] = []

    class Model:
        def complete(self, messages, tools):
            calls.append(1)
            clock.advance(50)
            return ModelResponse(
                Message("assistant", tool_calls=(ToolCall(f"c{len(calls)}", "probe", {}),)),
                FinishReason.TOOL_CALLS,
            )

    registry = ToolRegistry()
    registry.register_all([ToolSpec("probe", "p", {"type": "object"}, lambda a, c: "ok")])
    executor = DefaultToolExecutor(registry, DefaultPolicyGuard(PolicyConfig()), ToolLimits())

    class Sink:
        def emit(self, event: EventType, **data: Any) -> None:
            pass

    limits = LoopLimits(max_steps=10, max_tool_calls=10)
    loop = AgentLoop(Model(), registry, executor, Sink(), limits)
    with deadline_scope(Deadline.after(120, clock=clock)):
        result = loop.run("task")
    assert result.stop_reason is StopReason.TIMEOUT
    assert len(calls) == 3  # 50 + 50 + 50 > 120: stops before a 4th step


# ------------------------------------------------------------------------------ engine
def test_planner_can_make_more_than_two_tool_calls_in_one_round():
    registry = ToolRegistry()
    ran: list[str] = []
    registry.register_all(
        [ToolSpec("look", "l", {"type": "object"}, lambda a, c: ran.append(c.call_id) or "seen")]
    )
    executor = DefaultToolExecutor(registry, DefaultPolicyGuard(PolicyConfig()), ToolLimits())

    def calls(n: int) -> ModelResponse:
        return ModelResponse(
            Message("assistant", tool_calls=(ToolCall(f"p{n}", "look", {"n": n}),)),
            FinishReason.TOOL_CALLS,
        )

    done = ModelResponse(
        Message("assistant", json.dumps({"action": "complete", "summary": "ok", "intents": []})),
        FinishReason.STOP,
    )
    model = ScriptedClient([calls(1), calls(2), calls(3), calls(4), done])
    planner = Planner(model, registry)
    spec = ObjectiveSpec("Goal", constraints=RunConstraints(planner_tools=("look",)))
    result = ExplorationEngine(planner, FakeWorker(), planner_executor=executor).run(spec)
    assert result.stop_reason is EngineStopReason.PLANNER_COMPLETED
    assert result.state.planner_steps_used == 5 and len(ran) == 4  # old cap of 2 would fail


@pytest.mark.parametrize("max_total_steps", [1, 24])
def test_planner_round_timeout_abandons_planner_and_only_uses_reserved_step(max_total_steps):
    clock = FakeClock()
    release = Event()

    def hang() -> None:
        clock.advance(150)  # past the 100 s round deadline (+ grace)
        release.wait(5)

    planner = FakePlanner([_continue(_task("a"))], on_decide=hang)
    worker = FakeWorker()
    try:
        result, events = _run(
            planner, worker, clock, replace(TIMED, max_total_steps=max_total_steps)
        )
    finally:
        release.set()
    assert result.stop_reason is EngineStopReason.DEADLINE_EXCEEDED
    assert result.status is RunLifecycleStatus.COMPLETED
    assert result.objective_outcome is ObjectiveOutcome.INCOMPLETE
    assert objective_exit_code(result.objective_outcome) == 2
    assert [(w.intent_id, w.reason) for w in result.state.incomplete_work] == [
        ("planner-round-1", "round_timeout")
    ]
    assert worker.executed == []
    assert any(e.event == EngineEventType.PLANNER_ROUND_TIMEOUT.value for e in events)
    if max_total_steps == 1:
        assert planner.finalize_remaining == []
        assert result.synthesis_status is SynthesisStatus.UNAVAILABLE
    else:
        assert len(planner.finalize_remaining) == 1
        assert result.synthesis_status is SynthesisStatus.COMPLETED
    assert planner.decide_remaining[0] == pytest.approx(100.0)  # round deadline, not run


def test_run_deadline_stops_scheduling_and_preserves_results():
    clock = FakeClock()
    planner = FakePlanner([_continue(_task("a")), _continue(_task("b"))])
    worker = FakeWorker(on_execute=lambda item: clock.advance(499.5))
    result, events = _run(planner, worker, clock)
    assert worker.executed == ["a"]  # round 2 never started: 0.5 s < MIN_PHASE_SECONDS left
    assert result.stop_reason is EngineStopReason.DEADLINE_EXCEEDED
    assert result.objective_outcome is ObjectiveOutcome.INCOMPLETE
    assert objective_exit_code(result.objective_outcome) == 2
    assert [s.intent_id for s in result.state.summaries] == ["a"]  # results preserved
    assert any(e.event == EngineEventType.INTENT_COMPLETED.value for e in events)
    assert events[-1].event == EngineEventType.ENGINE_RUN_FINISHED.value
    assert [(w.intent_id, w.reason) for w in result.state.incomplete_work] == [
        ("planner-round-2", "timeout")
    ]
    assert worker.deadlines[0] == pytest.approx(500.0)  # worker saw the work deadline
    assert "a" in result.worker_artifacts  # evidence of the finished intent is preserved
    assert [s.intent_id for s in result.state.summaries] == ["a"]


def test_finalize_reserve_is_honoured_after_workers_use_all_work_time():
    clock = FakeClock()
    planner = FakePlanner([_continue(_task("a"))])
    worker = FakeWorker(on_execute=lambda item: clock.advance(500))  # exactly the work window
    result, _ = _run(planner, worker, clock)
    assert result.stop_reason is EngineStopReason.DEADLINE_EXCEEDED
    assert result.synthesis_status is SynthesisStatus.COMPLETED
    assert planner.finalize_remaining == [pytest.approx(100.0)]  # full reserve


@pytest.mark.parametrize("wait_for_abandonment", [False, True])
def test_finalize_timeout_is_recorded_not_raised(wait_for_abandonment):
    clock = FakeClock()
    release = Event()

    def slow() -> None:
        clock.advance(500)  # reserve is 100 s
        if wait_for_abandonment:
            release.wait(5)

    planner = FakePlanner([_continue(_task("a"))], on_finalize=slow)
    worker = FakeWorker(on_execute=lambda item: clock.advance(499.5))
    try:
        result, events = _run(planner, worker, clock)
    finally:
        release.set()
    assert result.synthesis_status is SynthesisStatus.FAILED
    assert result.state.planner_steps_used == 2
    assert result.stop_reason is EngineStopReason.DEADLINE_EXCEEDED
    assert result.exit_code == 2
    final = [e for e in events if e.event == EngineEventType.FINAL_SYNTHESIS.value][0]
    assert "timed out" in final.data["detail"]
    assert result.status is RunLifecycleStatus.COMPLETED
    assert events[-1].event == EngineEventType.ENGINE_RUN_FINISHED.value


def test_abandoned_worker_late_completion_does_not_mutate_settled_state():
    clock = FakeClock()
    started, release, finished = Event(), Event(), Event()

    def hang(item: IntentTask) -> None:
        started.set()
        clock.advance(10_000)  # blows through work deadline + grace
        release.wait(5)

    class Wrapped(FakeWorker):
        def execute_intent(self, intent, **kwargs):
            try:
                return super().execute_intent(intent, **kwargs)
            finally:
                finished.set()

    planner = FakePlanner([_continue(_task("a"))])
    worker = Wrapped(on_execute=hang)
    result, events = _run(planner, worker, clock)
    assert started.is_set() and not finished.is_set()  # still running: not killed
    assert result.stop_reason is EngineStopReason.DEADLINE_EXCEEDED
    assert [(w.intent_id, w.reason) for w in result.state.incomplete_work] == [("a", "timeout")]
    assert result.skipped_intent_ids == ("a",) and result.state.summaries == ()
    snapshot_state, seen_events = copy.deepcopy(result.state), len(events)

    release.set()  # the "late result" arrives after the run settled
    assert finished.wait(5)
    for thread in [t for t in __import__("threading").enumerate() if t.name.startswith("engine-")]:
        thread.join(2)
    assert result.state == snapshot_state and result.state.summaries == ()
    assert result.worker_artifacts == {} and result.vulnerabilities == ()
    assert len(events) == seen_events  # nothing emitted after ENGINE_RUN_FINISHED
    assert events[-1].event == EngineEventType.ENGINE_RUN_FINISHED.value
    assert events[-1].data["abandoned_intents"] == 1


class _DeadlineRaisingModel:
    """Model whose call fails with the time budget's own error (as the OpenAI client does)."""

    def complete(self, messages, tools):
        raise DeadlineExceeded("planner_round deadline leaves no time to retry")


def test_model_deadline_inside_planner_round_is_time_budget_not_planner_error():
    clock = FakeClock()
    planner = Planner(_DeadlineRaisingModel(), ToolRegistry())  # type: ignore[arg-type]
    worker = FakeWorker()
    result, events = _run(planner, worker, clock)  # round still has time: 100 s
    assert result.stop_reason is EngineStopReason.DEADLINE_EXCEEDED
    assert result.objective_outcome is ObjectiveOutcome.INCOMPLETE
    assert objective_exit_code(result.objective_outcome) == 2
    assert result.status is not RunLifecycleStatus.FAILED
    assert "planning model failed" not in result.error
    assert [(w.intent_id, w.reason) for w in result.state.incomplete_work] == [
        ("planner-round-1", "round_timeout")
    ]
    timeout = [e for e in events if e.event == EngineEventType.PLANNER_ROUND_TIMEOUT.value]
    assert timeout and timeout[0].data["abandoned"] is False
    assert "time budget refused the model call" in result.error
    assert worker.executed == []


def test_cancel_during_blocking_planner_settles_cancelled_quickly():
    clock = FakeClock()
    token = CancellationToken()
    release = Event()

    def block() -> None:
        Timer(0.05, token.cancel, args=("stop",)).start()  # fake clock never advances
        release.wait(5)

    planner = FakePlanner([_continue(_task("a"))], on_decide=block)
    worker = FakeWorker()
    engine = ExplorationEngine(planner, worker, monotonic=clock)
    started = time.monotonic()
    try:
        result = engine.run(ObjectiveSpec("Goal", constraints=TIMED), cancel_token=token)
    finally:
        release.set()
    assert time.monotonic() - started < 5  # grace is ~1 s real time, not the 100 s round budget
    assert result.status is RunLifecycleStatus.CANCELLED
    assert result.stop_reason is EngineStopReason.CANCELLED
    assert objective_exit_code(result.objective_outcome) == 130
    assert worker.executed == []


def test_cancel_abandons_blocked_worker_without_waiting_for_the_run_budget():
    clock = FakeClock()
    token = CancellationToken()
    release = Event()

    def block(item: IntentTask) -> None:
        Timer(0.05, token.cancel, args=("stop",)).start()
        release.wait(5)

    planner = FakePlanner([_continue(_task("a"))])
    worker = FakeWorker(on_execute=block)
    engine = ExplorationEngine(planner, worker, monotonic=clock)
    started = time.monotonic()
    try:
        result = engine.run(ObjectiveSpec("Goal", constraints=TIMED), cancel_token=token)
    finally:
        release.set()
    assert time.monotonic() - started < 5
    assert result.stop_reason is EngineStopReason.CANCELLED
    assert objective_exit_code(result.objective_outcome) == 130
    assert [(w.intent_id, w.reason) for w in result.state.incomplete_work] == [("a", "cancelled")]


def test_cancellation_still_wins_over_deadline_mapping():
    clock = FakeClock()
    token = CancellationToken()
    planner = FakePlanner([_continue(_task("a"))])
    worker = FakeWorker(on_execute=lambda item: token.cancel("stop"))
    engine = ExplorationEngine(planner, worker, monotonic=clock)
    result = engine.run(ObjectiveSpec("Goal", constraints=TIMED), cancel_token=token)
    assert result.stop_reason is EngineStopReason.CANCELLED
    assert objective_exit_code(result.objective_outcome) == 130


# ------------------------------------------------------------------------------ experiment JSON
BASE = {
    "schema_version": "experiment-1",
    "name": "t",
    "objective": "Audit {base_url}/",
    "target": {"base_url": "http://127.0.0.1:9/", "allowed_hosts": ["127.0.0.1:9"]},
}


def _load(tmp_path, **sections):
    path = tmp_path / "e.json"
    path.write_text(json.dumps({**BASE, **sections}), encoding="utf-8")
    return load_experiment(path)


def test_experiment_time_fields_defaults_and_effective_dict(tmp_path):
    cfg = _load(tmp_path)
    c = cfg.constraints
    assert (c.max_run_seconds, c.planner_round_timeout_s) == (1800.0, 300.0)
    assert (c.finalize_reserve_s, c.max_planner_steps_per_round) == (120.0, 8)
    assert cfg.wait_timeout_s == 1860.0  # derived: run_s + 60
    t = cfg.to_dict()["timeouts"]
    assert t["run_s"] == 1800.0 and t["request_s"] is None and t["run_wait_s"] == 1860.0
    assert cfg.to_dict()["budgets"]["max_planner_steps_per_round"] == 8

    cfg = _load(
        tmp_path,
        budgets={"max_planner_steps_per_round": 5, "max_planner_tool_calls_per_round": 0},
        timeouts={"run_s": 100, "planner_round_s": 50, "request_s": 20, "finalize_reserve_s": 10},
    )
    assert cfg.constraints.max_planner_steps_per_round == 5
    assert cfg.constraints.max_planner_tool_calls_per_round == 0
    assert (cfg.constraints.request_timeout_s, cfg.wait_timeout_s) == (20.0, 160.0)
    assert _load(tmp_path, timeouts={"run_s": None}).constraints.max_run_seconds is None


@pytest.mark.parametrize(
    ("timeouts", "needle"),
    [
        ({"run_s": "5"}, "finite number"),
        ({"run_s": True}, "finite number"),
        ({"run_s": 0}, "out of range"),
        ({"run_s": -1}, "out of range"),
        ({"run_s": 200_000}, "out of range"),
        ({"finalize_reserve_s": None}, "null is not allowed"),
        ({"run_s": 60, "finalize_reserve_s": 60}, "less than run_s"),
        ({"run_s": 600, "planner_round_s": 700}, "must not exceed run_s"),
        ({"run_s": 600, "request_s": 700}, "must not exceed run_s"),
        ({"run_s": 600, "run_wait_s": 300}, "run_wait_s"),
        ({"run_s": 600, "bogus_s": 1}, "unknown field"),
    ],
)
def test_experiment_time_validation(tmp_path, timeouts, needle):
    with pytest.raises(ExperimentError, match=needle):
        _load(tmp_path, timeouts=timeouts)


@pytest.mark.parametrize(
    "budgets",
    [
        {"max_planner_steps_per_round": 0},
        {"max_planner_steps_per_round": 1.5},
        {"max_planner_tool_calls_per_round": -1},
        {"max_planner_tool_calls_per_round": True},
        {"max_planner_steps_per_round": 101},
    ],
)
def test_experiment_planner_cap_validation(tmp_path, budgets):
    with pytest.raises(ExperimentError):
        _load(tmp_path, budgets=budgets)


def test_unused_imports_guard():
    # keep helper imports referenced (Thread/replace) without side effects
    assert Thread is not None and replace is not None
