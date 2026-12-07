"""Bounded round-level planner recovery (max_consecutive_planner_errors).

Contract owner: ExplorationEngine.run in engine/runtime.py. A planner round that fails with a
transient model error (a retryable ModelError anywhere in the cause chain, with no terminal cause)
is retried for the same round_index after a cancellation- and deadline-aware cooldown, at most
max_consecutive_planner_errors times in a row. Every other failure keeps today's immediate
terminal outcome. Expected values come from that contract, not from the implementation.
"""

from __future__ import annotations

import json
import shutil
from collections.abc import Callable
from dataclasses import replace
from pathlib import Path
from typing import Any

import pytest
from test_engine import _decision_json, _text
from test_planner_defects import _complete, _continue, _FakeWorker, _task
from test_planner_round_diagnostics import _intent_dict as _diag_intent
from test_planner_round_diagnostics import _manager as _diag_manager
from test_planner_round_diagnostics import _spec as _diag_spec

from base_harness.deadline import DeadlineExceeded
from base_harness.engine import CancellationToken, ExplorationEngine, runtime
from base_harness.errors import (
    ModelContextLimitError,
    ModelError,
    PlannerError,
    PlannerRefusalError,
    PlannerRoundBudgetExhausted,
    XssWorkflowPlanError,
)
from base_harness.run_db import RunDB
from base_harness.run_plan import _BUDGET_RANGES, load_experiment
from base_harness.settlement import Criteria, Rule
from base_harness.types import (
    EngineEvent,
    EngineEventType,
    EngineStopReason,
    ObjectiveSpec,
    RunConstraints,
    RunLifecycleStatus,
    to_jsonable,
)

RETRY = EngineEventType.PLANNER_ROUND_RETRY.value
STARTED = EngineEventType.PLANNER_ROUND_STARTED.value
DECISION = EngineEventType.PLANNER_DECISION.value

BASE = RunConstraints(
    max_rounds=4,
    max_total_steps=40,
    max_total_intents=8,
    max_total_tool_calls=60,
    max_run_seconds=None,
    max_consecutive_planner_errors=3,
)


def _transient(message: str = "upstream 503") -> ModelError:
    return ModelError(message, retryable=True)


def _wrapped(inner: BaseException, message: str = "planning model failed") -> PlannerError:
    try:
        raise PlannerError(message) from inner
    except PlannerError as exc:
        return exc


def _wrapped2(inner: BaseException) -> PlannerError:
    """Depth 2: PlannerError -> PlannerError -> inner (as nested planner layers raise)."""
    return _wrapped(_wrapped(inner, "inner planner failure"), "outer planner failure")


class _ScriptPlanner:
    """Each decide() consumes one item: an exception is raised, a decision is returned.

    Every attempt charges one planner step through the engine's event sink, as the real
    planner does before it fails or decides.
    """

    def __init__(self, script: list[Any], *, on_call: Callable[[int], None] | None = None):
        self._script = list(script)
        self._on_call = on_call
        self.calls = 0

    def decide(self, spec, state, **kwargs):
        self.calls += 1
        if self._on_call is not None:
            self._on_call(self.calls)
        record = getattr(kwargs.get("event_sink"), "_record_planner_cost", None)
        item = self._script.pop(0)
        if isinstance(item, BaseException):
            if record is not None:
                record(steps=1)
            raise item
        return replace(item, planner_steps=1)

    def finalize(self, spec, state, **kwargs):
        from base_harness.types import PlannerFinalization

        return PlannerFinalization(text="synthesis")


def _run(
    planner,
    constraints: RunConstraints = BASE,
    *,
    sleep: Callable[[float], None] | None = None,
    token: CancellationToken | None = None,
    worker: _FakeWorker | None = None,
):
    events: list[EngineEvent] = []
    slept: list[float] = []

    def default_sleep(seconds: float) -> None:
        slept.append(seconds)

    engine = ExplorationEngine(
        planner, worker or _FakeWorker(), cooldown_sleep=sleep or default_sleep
    )
    result = engine.run(
        ObjectiveSpec("Goal", constraints=constraints),
        on_event=events.append,
        cancel_token=token,
    )
    return result, events, slept


def _kinds(events, kind):
    return [e for e in events if e.event == kind]


# --------------------------------------------------------------------------- predicate


def test_predicate_requires_retryable_model_error_in_full_chain():
    assert runtime._recoverable_planner_error(_transient())
    assert runtime._recoverable_planner_error(_wrapped(_transient()))
    assert runtime._recoverable_planner_error(_wrapped2(_transient()))
    assert not runtime._recoverable_planner_error(ModelError("bad request", retryable=False))
    assert not runtime._recoverable_planner_error(PlannerError("scheduled no intents"))
    assert not runtime._recoverable_planner_error(RuntimeError("foreign"))
    assert not runtime._recoverable_planner_error(None)
    # A terminal cause anywhere in the chain wins over a retryable error above or below it.
    for terminal in (
        PlannerRefusalError("refused"),
        PlannerRoundBudgetExhausted(2),
        ModelContextLimitError("too large"),
        DeadlineExceeded("no time"),
        XssWorkflowPlanError("chain"),
    ):
        assert not runtime._recoverable_planner_error(_wrapped(terminal))
        terminal.__cause__ = _transient()
        assert not runtime._recoverable_planner_error(_wrapped(terminal))


def test_predicate_fails_closed_on_cause_cycle():
    a = ModelError("a", retryable=True)
    b = PlannerError("b")
    b.__cause__ = a
    a.__cause__ = b
    assert not runtime._recoverable_planner_error(b)


# --------------------------------------------------------------------------- recovery


@pytest.mark.parametrize("make", [_transient, lambda: _wrapped(_transient()),
                                  lambda: _wrapped2(_transient())])
def test_transient_failure_is_retried_on_same_round(make):
    planner_error = make()
    planner = _ScriptPlanner([planner_error, _continue(1, _task("a")), _complete()])
    worker = _FakeWorker()
    result, events, slept = _run(planner, worker=worker)

    assert (result.status, result.stop_reason) == (
        RunLifecycleStatus.COMPLETED, EngineStopReason.PLANNER_COMPLETED,
    )
    assert planner.calls == 3
    assert [e.round_index for e in _kinds(events, STARTED)] == [1, 2]
    (retry,) = _kinds(events, RETRY)
    assert retry.round_index == 1
    assert (retry.data["attempt"], retry.data["cooldown_s"]) == (1, 15.0)
    assert retry.data["error"] == str(planner_error)
    assert [e.round_index for e in _kinds(events, DECISION)] == [1, 2]
    assert result.incomplete_work == ()
    assert result.rounds_started == 2
    # Failed attempt (1) + round 1 decision (1) + worker (1) + round 2 decision (1).
    assert result.state.planner_steps_used == 3
    assert result.state.steps_used == 4
    assert [t.id for t in worker.executed] == ["a"]
    # Cooldown waited in poll slices adding up to the 15 s first cooldown.
    assert max(slept) <= runtime._POLL_S + 1e-9
    assert sum(slept) == pytest.approx(15.0)
    # Retry event comes after the failed round's start and before its decision.
    order = [e.event for e in events if e.event in (STARTED, RETRY, DECISION)]
    assert order == [STARTED, RETRY, DECISION, STARTED, DECISION]


def test_retry_error_text_is_capped():
    planner = _ScriptPlanner([_transient("x" * 1000), _complete()])
    _, events, _ = _run(planner)
    (retry,) = _kinds(events, RETRY)
    assert len(retry.data["error"]) == 300


def test_n_plus_one_consecutive_failures_terminate_with_count():
    planner = _ScriptPlanner([_wrapped(_transient()) for _ in range(4)] + [_complete()])
    result, events, slept = _run(planner)

    assert (result.status, result.stop_reason) == (
        RunLifecycleStatus.FAILED, EngineStopReason.PLANNER_ERROR,
    )
    assert planner.calls == 4
    assert "3 consecutive recovery attempts" in result.error
    assert [e.data["attempt"] for e in _kinds(events, RETRY)] == [1, 2, 3]
    assert [e.data["cooldown_s"] for e in _kinds(events, RETRY)] == [15.0, 30.0, 60.0]
    assert sum(slept) == pytest.approx(105.0)
    assert len(_kinds(events, STARTED)) == 1
    assert not _kinds(events, DECISION)


def test_cooldown_is_capped_at_sixty_seconds():
    constraints = replace(BASE, max_consecutive_planner_errors=5)
    planner = _ScriptPlanner([_transient() for _ in range(5)] + [_complete()])
    result, events, _ = _run(planner, constraints)
    assert result.stop_reason is EngineStopReason.PLANNER_COMPLETED
    assert [e.data["cooldown_s"] for e in _kinds(events, RETRY)] == [15, 30, 60, 60, 60]


def test_counter_resets_after_accepted_decision():
    script = [
        _transient(), _transient(), _transient(), _continue(1, _task("a")),
        _transient(), _transient(), _transient(), _complete(),
    ]
    planner = _ScriptPlanner(script)
    result, events, _ = _run(planner)
    assert result.stop_reason is EngineStopReason.PLANNER_COMPLETED
    retries = [(e.round_index, e.data["attempt"]) for e in _kinds(events, RETRY)]
    assert retries == [(1, 1), (1, 2), (1, 3), (2, 1), (2, 2), (2, 3)]
    assert [e.round_index for e in _kinds(events, STARTED)] == [1, 2]


# --------------------------------------------------------------------------- terminal classes


def _assert_terminal(result, events, planner, status, reason):
    assert (result.status, result.stop_reason) == (status, reason)
    assert planner.calls == 1
    assert not _kinds(events, RETRY)


@pytest.mark.parametrize(
    "error",
    [
        ModelError("bad request", retryable=False),
        _wrapped(ModelError("bad request", retryable=False)),
        PlannerError("planner returned invalid JSON"),
        PlannerError("scheduled no intents"),
        PlannerRefusalError("refused"),
        _wrapped(PlannerRefusalError("refused")),
        _wrapped(ModelContextLimitError("input too large")),
        RuntimeError("foreign"),
    ],
    ids=lambda e: f"{type(e).__name__}:{e}",
)
def test_non_recoverable_errors_fail_immediately(error):
    planner = _ScriptPlanner([error, _complete()])
    result, events, slept = _run(planner)
    _assert_terminal(
        result, events, planner, RunLifecycleStatus.FAILED, EngineStopReason.PLANNER_ERROR
    )
    assert not slept


def test_cause_cycle_fails_immediately():
    a = ModelError("a", retryable=True)
    b = PlannerError("b")
    b.__cause__ = a
    a.__cause__ = b
    planner = _ScriptPlanner([b, _complete()])
    result, events, _ = _run(planner)
    _assert_terminal(
        result, events, planner, RunLifecycleStatus.FAILED, EngineStopReason.PLANNER_ERROR
    )


def test_default_zero_keeps_fail_immediately():
    planner = _ScriptPlanner([_transient(), _complete()])
    result, events, slept = _run(planner, RunConstraints(max_run_seconds=None))
    _assert_terminal(
        result, events, planner, RunLifecycleStatus.FAILED, EngineStopReason.PLANNER_ERROR
    )
    assert result.error == "upstream 503"
    assert not slept


def test_round_budget_exhaustion_stays_terminal():
    error = PlannerRoundBudgetExhausted(2)
    error.__cause__ = _transient()
    planner = _ScriptPlanner([error, _complete()])
    result, events, _ = _run(planner)
    _assert_terminal(
        result, events, planner, RunLifecycleStatus.COMPLETED,
        EngineStopReason.PLANNER_ROUND_BUDGET,
    )


def test_xss_workflow_plan_error_stays_terminal():
    error = XssWorkflowPlanError("incomplete chain")
    error.__cause__ = _transient()
    planner = _ScriptPlanner([error, _complete()])
    result, events, _ = _run(planner)
    _assert_terminal(
        result, events, planner, RunLifecycleStatus.COMPLETED, EngineStopReason.XSS_REVIEW
    )


def test_bare_deadline_exceeded_stays_terminal():
    planner = _ScriptPlanner([DeadlineExceeded("refused to start"), _complete()])
    result, events, _ = _run(planner)
    _assert_terminal(
        result, events, planner, RunLifecycleStatus.COMPLETED,
        EngineStopReason.DEADLINE_EXCEEDED,
    )


def test_round_expired_error_stays_terminal():
    clock = [0.0]

    def on_call(_n):
        clock[0] += 50.0  # the attempt returns after the 10 s round deadline

    planner = _ScriptPlanner([_transient(), _complete()], on_call=on_call)
    engine = ExplorationEngine(
        planner, _FakeWorker(), monotonic=lambda: clock[0], cooldown_sleep=lambda s: None
    )
    events: list[EngineEvent] = []
    result = engine.run(
        ObjectiveSpec("Goal", constraints=replace(
            BASE, max_run_seconds=1000.0, planner_round_timeout_s=10.0, finalize_reserve_s=10.0,
        )),
        on_event=events.append,
    )
    _assert_terminal(
        result, events, planner, RunLifecycleStatus.COMPLETED,
        EngineStopReason.DEADLINE_EXCEEDED,
    )


def test_abandoned_planner_thread_stays_terminal(monkeypatch):
    monkeypatch.setattr(runtime, "ABANDON_GRACE_SECONDS", 0.0)
    clock = [0.0]

    class _Hung(_ScriptPlanner):
        def decide(self, spec, state, **kwargs):
            self.calls += 1
            clock[0] = 100.0  # past the round deadline; the engine stops waiting
            import time

            time.sleep(0.3)
            raise _transient()

    planner = _Hung([])
    engine = ExplorationEngine(
        planner, _FakeWorker(), monotonic=lambda: clock[0], cooldown_sleep=lambda s: None
    )
    events: list[EngineEvent] = []
    result = engine.run(
        ObjectiveSpec("Goal", constraints=replace(
            BASE, max_run_seconds=1000.0, planner_round_timeout_s=10.0, finalize_reserve_s=10.0,
        )),
        on_event=events.append,
    )
    assert result.stop_reason is EngineStopReason.DEADLINE_EXCEEDED
    assert planner.calls == 1
    assert not _kinds(events, RETRY)
    (timeout,) = _kinds(events, EngineEventType.PLANNER_ROUND_TIMEOUT.value)
    assert timeout.data["abandoned"] is True


# --------------------------------------------------------------------------- interrupted cooldown


def test_cancellation_during_cooldown_stops_within_one_slice():
    token = CancellationToken()
    slept: list[float] = []

    def sleep(seconds):
        slept.append(seconds)
        if len(slept) == 3:
            token.cancel("operator stop")

    planner = _ScriptPlanner([_transient(), _complete()])
    result, events, _ = _run(planner, sleep=sleep, token=token)
    assert (result.status, result.stop_reason) == (
        RunLifecycleStatus.CANCELLED, EngineStopReason.CANCELLED,
    )
    assert len(slept) == 3  # the next slice observed the cancellation
    assert planner.calls == 1
    assert not _kinds(events, RETRY)


def test_cooldown_longer_than_remaining_time_stops_without_waiting():
    planner = _ScriptPlanner([_transient(), _complete()])
    constraints = replace(BASE, max_run_seconds=12.0, finalize_reserve_s=2.0)
    result, events, slept = _run(planner, constraints)
    assert (result.status, result.stop_reason) == (
        RunLifecycleStatus.FAILED, EngineStopReason.PLANNER_ERROR,
    )
    assert "cooldown 15s exceeds the remaining run time" in result.error
    assert not slept
    assert planner.calls == 1
    assert not _kinds(events, RETRY)


def test_budget_exhausted_on_reentry_stops_without_retry_event():
    # max_total_steps=2 reserves one assessment step; the failed attempt spends the other.
    planner = _ScriptPlanner([_transient(), _complete()])
    result, events, slept = _run(planner, replace(BASE, max_total_steps=2))
    assert result.stop_reason is EngineStopReason.MAX_TOTAL_STEPS
    assert result.status is RunLifecycleStatus.COMPLETED
    assert planner.calls == 1
    assert sum(slept) == pytest.approx(15.0)
    assert not _kinds(events, RETRY)
    assert len(_kinds(events, STARTED)) == 1


# --------------------------------------------------------------------------- configuration


@pytest.mark.parametrize("value", [-1, 11, True, 1.0, "3"])
def test_constraint_range_is_validated(value):
    with pytest.raises(ValueError, match="max_consecutive_planner_errors"):
        RunConstraints(max_consecutive_planner_errors=value)


def test_constraint_accepts_bounds():
    assert RunConstraints(max_consecutive_planner_errors=10).max_consecutive_planner_errors == 10
    assert RunConstraints().max_consecutive_planner_errors == 0


def test_default_is_left_out_of_serialized_constraints():
    # Published report bytes of runs that do not opt in must not change.
    assert "max_consecutive_planner_errors" not in to_jsonable(RunConstraints())
    assert to_jsonable(BASE)["max_consecutive_planner_errors"] == 3


@pytest.mark.parametrize("value,accepted", [(0, True), (10, True), (11, False), (-1, False),
                                            (True, False)])
def test_http_constraints_range(value, accepted):
    from base_harness.server.api import _HttpApiError, _parse_constraints

    raw = {"max_consecutive_planner_errors": value}
    if accepted:
        assert _parse_constraints(raw).max_consecutive_planner_errors == value
    else:
        with pytest.raises(_HttpApiError):
            _parse_constraints(raw)


def test_experiment_budget_round_trips_and_is_range_checked(tmp_path):
    path = Path("experiments/bank-full-checklist-basalt-qwen4-oracle.json")
    if not path.exists():
        pytest.skip("experiment file not present")
    cfg = load_experiment(path)
    assert cfg.constraints.max_consecutive_planner_errors == 3
    assert cfg.to_dict()["budgets"]["max_consecutive_planner_errors"] == 3
    assert _BUDGET_RANGES["max_consecutive_planner_errors"] == (0, 10)


# --------------------------------------------------------------------------- closed archive


def _archived_run(root, *, fail_first: bool):
    """One manager run with a worker-satisfied CSV criterion; returns result and closed copy."""
    responses = [_decision_json(
        "continue", "write", [_diag_intent("write", max_steps=1, max_tool_calls=0)],
    ), _decision_json("complete", "finished")]
    if fail_first:
        responses.insert(0, _transient("gateway timeout"))
    manager, planner, worker, _ = _diag_manager(
        root / "author", responses, worker_responses=[_text("item\nlocal observation\n")],
    )
    criteria = Criteria(rules=(Rule(
        "inventory", "csv", columns=("item",), attempts=("write",), producer="worker_output",
    ),))
    base = _diag_spec(configured=1, total=10, planner_tools=())
    spec = replace(
        base,
        criteria=criteria,
        constraints=replace(base.constraints, max_consecutive_planner_errors=3),
    )
    try:
        result = manager.run(spec, run_id=ARCHIVED_RUN)
        assert len(planner.calls) == len(responses) and len(worker.calls) == 1
        archive = manager.archive(ARCHIVED_RUN)
        path = archive.path
        rev0 = {fmt: archive.report(ARCHIVED_RUN, fmt, 0) for fmt in ("json", "markdown")}
    finally:
        manager.shutdown()
    copied = root / "detached.sqlite3"
    shutil.copyfile(path, copied)
    shutil.rmtree(root / "author")
    return result, rev0, RunDB(copied)


ARCHIVED_RUN = "recovery-job"


def test_recovered_round_is_archived_in_detached_sqlite(tmp_path, monkeypatch):
    monkeypatch.setattr(runtime, "_cooldown_sleep", lambda seconds: None)
    baseline, _, _ = _archived_run(tmp_path / "baseline", fail_first=False)
    result, rev0, detached = _archived_run(tmp_path / "recovered", fail_first=True)

    # The recovered run settles exactly like the same run without the transient failure.
    for key in ("status", "stop_reason", "assessment", "objective_outcome", "validations"):
        assert result.settlement[key] == baseline.settlement[key], key
    assert (result.settlement["assessment"], result.settlement["objective_outcome"]) == (
        "complete", "achieved",
    )
    assert (result.status.value, result.stop_reason.value) == ("completed", "planner_completed")
    assert result.incomplete_work == ()
    assert (result.rounds_started, result.rounds_decided) == (2, 2)
    # The failed attempt's one model step stays charged to the run.
    assert result.state.planner_steps_used == baseline.state.planner_steps_used + 1
    assert result.state.steps_used == baseline.state.steps_used + 1

    events = detached.events(ARCHIVED_RUN)
    assert [e["round_index"] for e in events if e["event"] == STARTED] == [1, 2]
    retries = [e for e in events if e["event"] == RETRY]
    assert [(e["round_index"], e["data"]["attempt"]) for e in retries] == [(1, 1)]
    assert "gateway timeout" in retries[0]["data"]["error"]
    assert [e["round_index"] for e in events if e["event"] == DECISION] == [1, 2]
    order = [e["event"] for e in events if e["event"] in (STARTED, RETRY, DECISION)]
    assert order == [STARTED, RETRY, DECISION, STARTED, DECISION]
    for fmt, data in rev0.items():
        assert detached.report(ARCHIVED_RUN, fmt, 0) == data
    doc = json.loads(rev0["json"])
    assert (doc["status"], doc["stop_reason"]) == ("completed", "planner_completed")
    assert doc["settlement"]["id"] == result.settlement["id"]
    assert not doc["state"].get("incomplete_work")
