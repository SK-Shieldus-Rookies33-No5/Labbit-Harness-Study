"""Offline planner and publication boundary regressions."""

import json
from dataclasses import replace
from threading import Event, Thread, current_thread
from types import SimpleNamespace

import pytest
from test_engine import _decision_json, _text
from test_engine import _intent_dict as _engine_intent_dict
from test_planner_round_diagnostics import _call, _manager, _spec, _terminal
from test_time_budgets import TIMED, FakeClock, FakeWorker

from base_harness.deadline import DeadlineExceeded
from base_harness.engine import CancellationToken, ExplorationEngine, RunManager
from base_harness.errors import EngineError, ModelError, PlanningError
from base_harness.model import ScriptedClient
from base_harness.planner import Planner, iterative
from base_harness.run_db import RunDB
from base_harness.settlement import Criteria, Rule, SettlementStore
from base_harness.tools import ToolRegistry
from base_harness.types import (
    EngineEvent,
    EngineRunResult,
    EngineStopReason,
    ExplorationState,
    FinishReason,
    ObjectiveSpec,
    RunLifecycleStatus,
)


def _intent_dict(intent_id, **kwargs):
    """Engine intent fixture without harness-owned tools; profile selects the tools."""
    kwargs.pop("tools", None)
    item = _engine_intent_dict(intent_id, **kwargs)
    item.pop("tools", None)
    item.setdefault("profile_id", "general")
    return item


COMPLETE = _decision_json("complete", "done")
CONTINUE = _decision_json("continue", "go", [_intent_dict("write", tools=[], max_steps=1)])
ABORT = _decision_json("abort", "stop", stop_reason="stop")
FINAL = _text('{"summary":"done","objective_outcome":"incomplete"}')


@pytest.mark.parametrize("first", [COMPLETE, CONTINUE, ABORT])
@pytest.mark.parametrize("elapsed,reason", [(100.0, "round_timeout"), (500.0, "run_deadline")])
def test_late_decision(first, elapsed, reason):
    clock = FakeClock()

    class Model(ScriptedClient):
        def complete(self, messages, tools):
            if not self.calls:
                clock.advance(elapsed)
            return super().complete(messages, tools)

    model = Model([first, FINAL])
    worker, events = FakeWorker(), []
    accepted = []
    audit = SimpleNamespace(
        failed=False, keys=(), prepare=lambda: None, accept_decision=accepted.append
    )
    # In the run case the work deadline clips the round. At either boundary,
    # even a delayed poll is still inside the abandonment grace period.
    constraints = replace(TIMED, planner_round_timeout_s=600) if reason == "run_deadline" else TIMED
    result = ExplorationEngine(
        Planner(model, ToolRegistry()), worker, monotonic=clock, model_capture=audit
    ).run(
        ObjectiveSpec("offline", constraints=constraints),
        on_event=events.append,
    )
    assert result.stop_reason.value == "deadline_exceeded"
    assert worker.executed == [] and accepted == []
    assert result.rounds_decided == 0
    assert result.state.planner_steps_used == 2  # discarded returned step + synthesis
    assert not any(e.event == "planner_decision" for e in events)
    (timeout,) = (e for e in events if e.event == "planner_round_timeout")
    assert timeout.data["reason"] == reason and timeout.data["abandoned"] is False


@pytest.mark.parametrize("configured,calls", [(2, 1), (1, 1), (2, 0)])
def test_other_with_tool_calls_is_rejected_before_dispatch(
    tmp_path, monkeypatch, configured, calls
):
    reply = replace(_call("unused"), finish_reason=FinishReason.OTHER)
    manager, model, _, executed = _manager(tmp_path, [reply, COMPLETE])
    outcomes = []
    def record_outcome(model, validation, disposition, **kwargs):
        outcomes.append((validation, disposition))

    monkeypatch.setattr(iterative, "decision_outcome", record_outcome)
    spec = _spec(configured=configured)
    try:
        result = manager.run(
            replace(
                spec,
                constraints=replace(
                    spec.constraints,
                    max_planner_tool_calls_per_round=calls,
                ),
            )
        )
        assert result.stop_reason.value == "planner_error"
        assert result.planner_failure is None and result.exit_code == 1
        assert executed == [] and len(model.calls) == 1
        assert outcomes == [("not_checked", "rejected")]
        assert result.rounds_decided == result.state.planner_tool_calls_used == 0
        assert result.state.planner_steps_used == 1
    finally:
        manager.shutdown()


@pytest.mark.parametrize(
    "responses,steps,calls,reason",
    [
        ([_call("one"), *([_text("{")] * 3)], 4, 1, "planner_error"),
        ([ModelError("failed")], 1, 0, "planner_error"),
        ([RuntimeError("failed")], 1, 0, "planner_error"),
        # A truncated response is retried twice (each a charged step) before the round fails.
        ([replace(_text("partial"), finish_reason=FinishReason.LENGTH)] * 3, 3, 0, "planner_error"),
        ([_call("one"), ModelError("failed")], 2, 1, "planner_error"),
        ([DeadlineExceeded()], 0, 0, "deadline_exceeded"),
        ([COMPLETE], 1, 0, "planner_completed"),
        (
            [replace(_call("one"), finish_reason=FinishReason.STOP), COMPLETE],
            2,
            1,
            "planner_completed",
        ),
        ([_call("one"), _call("two"), _call("unused")], 3, 2, "planner_round_budget"),
    ],
)
def test_observed_cost(tmp_path, responses, steps, calls, reason):
    manager, model, _, executed = _manager(tmp_path, responses)
    try:
        result = manager.run(_spec(configured=max(3, len(responses))))
        assert result.stop_reason.value == reason
        # The optional synthesis consumes one separate step on deadline termination.
        expected = steps + (reason == "deadline_exceeded")
        assert result.state.planner_steps_used == result.state.steps_used == expected
        assert result.state.planner_tool_calls_used == result.state.tool_calls_used == calls
        assert len(executed) == calls
        assert len(model.calls) == len(responses) + (reason == "deadline_exceeded")
        published = manager.archive(result.run_id).result(result.run_id, revision=0)
        assert (published.state.planner_steps_used, published.state.planner_tool_calls_used) == (
            expected,
            calls,
        )
    finally:
        manager.shutdown()


@pytest.mark.parametrize("when", ["before", "collect", "publish", "finish"])
def test_publication_cancel_boundary(tmp_path, monkeypatch, when):
    responses = [CONTINUE, COMPLETE]
    manager, _, _, _ = _manager(tmp_path, responses, worker_responses=[_text("item\nrow\n")])
    seen = []

    def cancel(reason="later cancellation"):
        try:
            seen.append(manager.cancel_run("job", reason=reason).status.value)
        except EngineError as exc:
            from base_harness.server.api import _RunHttpHandler

            responses = []
            handler = SimpleNamespace(
                _send_error_json=lambda status, code, *_: responses.append((status, code))
            )
            _RunHttpHandler._send_engine_error(handler, exc)
            assert responses == [(409, "run_not_settled")]
            seen.append("closed")

    factory = manager._factory

    def build(spec, directory):
        engine = factory(spec, directory)
        run = engine.run

        def hooked(*args, on_event, **kwargs):
            def observed(event):
                on_event(event)
                if (
                    when == "before"
                    and event.event == "planner_decision"
                    and event.data["action"] == "complete"
                ):
                    cancel("first cancellation")
                    cancel()
                if when == "finish" and event.event == "engine_run_finished":
                    cancel()

            return run(*args, on_event=observed, **kwargs)

        engine.run = hooked
        return engine

    manager._factory = build
    collect = SettlementStore.collect_outputs

    def collecting(*args, **kwargs):
        if when == "collect":
            cancel()
        return collect(*args, **kwargs)

    monkeypatch.setattr(SettlementStore, "collect_outputs", collecting)
    publish = manager._on_run_complete

    def publishing(*args):
        if when in {"before", "publish"}:
            cancel()
        return publish(*args)

    manager._on_run_complete = publishing

    cancelled = when == "before"
    expected = (
        ("cancelled", "cancelled", "cancelled", 130)
        if cancelled
        else (
            "completed",
            "planner_completed",
            "achieved",
            0,
        )
    )
    try:
        result = manager.run(
            ObjectiveSpec(
                "offline",
                criteria=Criteria(
                    (
                        Rule(
                            "table",
                            "csv",
                            columns=("item",),
                            attempts=("write",),
                            producer="worker_output",
                        ),
                    )
                ),
            ),
            run_id="job",
        )
        assert seen == (["cancel_requested"] * 3 if cancelled else ["closed"])
        assert (
            result.status.value,
            result.stop_reason.value,
            result.objective_outcome.value,
            result.exit_code,
        ) == expected
        archive = manager.archive("job")
        original = archive.report("job", "json", 0)
    finally:
        manager.shutdown()
    copied = tmp_path / "restored.sqlite3"
    archive.backup(copied)
    archive = RunDB(copied)
    assert archive.report("job", "json", 0) == original
    doc = json.loads(original)
    assert (
        tuple(doc[k] for k in ("status", "stop_reason", "objective_outcome", "exit_code"))
        == expected
    )
    events = archive.events("job")
    end = _terminal(events)
    assert tuple(end[k] for k in ("status", "stop_reason", "objective_outcome")) == expected[:3]
    reasons = [e["data"]["reason"] for e in events if e["event"] == "cancel_requested"]
    assert reasons == (["first cancellation"] if cancelled else [])
    if cancelled:
        assert result.error == end["error"] == "first cancellation"


def test_direct_token_is_closed_in_publish_callback():
    token, attempts = CancellationToken(), []
    result = ExplorationEngine(
        Planner(ScriptedClient([COMPLETE]), ToolRegistry()), FakeWorker()
    ).run(
        "offline",
        cancel_token=token,
        publish_result=lambda _: attempts.append(token.cancel()),
    )
    assert attempts == [False] and not token.is_cancelled()
    assert result.stop_reason.value == "planner_completed"


def test_capture_failure_racing_first_cancel_at_settlement():
    token = CancellationToken()

    class Audit:
        keys = ()
        racing = False
        broken = False

        def prepare(self):
            pass

        def accept_decision(self, decision):
            pass

        @property
        def failed(self):
            previous = self.broken
            if self.racing:
                self.racing = False
                assert token.cancel("stop")
                self.broken = True
            return previous

    audit = Audit()
    seal = token._close_for_settlement

    def seal_with_race(check):
        audit.racing = True
        return seal(check)

    token._close_for_settlement = seal_with_race
    engine = ExplorationEngine(
        Planner(ScriptedClient([COMPLETE]), ToolRegistry()), FakeWorker(), model_capture=audit
    )
    result = engine.run("offline", cancel_token=token)
    assert result.stop_reason.value == "model_exchange_capture_failed" and result.exit_code == 1


def test_direct_publication_error_survives_accepted_cancel(tmp_path):
    token = CancellationToken()
    token.cancel()
    store = SettlementStore(tmp_path / "run.sqlite3")

    def fail(result):
        assert result.exit_code == 130
        raise OSError("fault during publication")

    engine = ExplorationEngine(Planner(ScriptedClient([]), ToolRegistry()), FakeWorker())
    with pytest.raises(OSError, match="fault during publication"):
        engine.run(
            "offline", run_id="job", cancel_token=token, settlement_store=store, publish_result=fail
        )
    assert store.read("job") is None


def test_first_cancel_can_remove_job_during_queue_registration(tmp_path, monkeypatch):
    entered, release, attempted = Event(), Event(), Event()

    def factory(*_):
        entered.set()
        release.wait()
        return ExplorationEngine(Planner(ScriptedClient([COMPLETE]), ToolRegistry()), FakeWorker())

    manager = RunManager(factory, out_dir=tmp_path, max_concurrent_runs=1)
    snapshots = []

    def cancel_during_submit():
        # If registration is already visible, cancel before submit returns. Otherwise
        # release submit and let cancellation observe the fully registered future.
        if manager._table_lock.acquire(blocking=False):
            try:
                snapshots.append(manager.cancel_run("queued"))
            finally:
                manager._table_lock.release()
                attempted.set()
        else:
            attempted.set()
            snapshots.append(manager.cancel_run("queued"))

    canceller = Thread(target=cancel_during_submit)
    try:
        manager.start_run("offline", run_id="first", background=True)
        assert entered.wait(2)
        submit = manager._pool.submit

        def with_cancel(*args):
            future = submit(*args)
            canceller.start()
            assert attempted.wait(2)
            return future

        monkeypatch.setattr(manager._pool, "submit", with_cancel)
        manager.start_run("offline", run_id="queued", background=True)
        canceller.join(2)
        assert [snap.status.value for snap in snapshots] == ["cancelled"]
        assert manager.wait("queued", timeout_s=1).objective_outcome.value == "cancelled"
    finally:
        release.set()
        manager.shutdown()


@pytest.mark.parametrize("fault", [OSError, KeyboardInterrupt])
def test_queued_cancel_publish_error_wakes_waiters(tmp_path, monkeypatch, fault):
    entered, release = Event(), Event()

    def factory(*args):
        entered.set()
        release.wait()
        return ExplorationEngine(Planner(ScriptedClient([COMPLETE]), ToolRegistry()), FakeWorker())

    manager = RunManager(factory, out_dir=tmp_path, max_concurrent_runs=1)
    try:
        manager.start_run("offline", run_id="first", background=True)
        assert entered.wait(2)
        manager.start_run("offline", run_id="queued", background=True)
        publish = RunDB.publish_summary

        def fail(db, result, **kwargs):
            if result.run_id == "queued":
                raise fault("queued publication fault")
            return publish(db, result, **kwargs)

        monkeypatch.setattr(RunDB, "publish_summary", fail)
        with pytest.raises(fault, match="queued publication fault"):
            manager.cancel_run("queued")
        snap = manager.wait("queued", timeout_s=1)
        assert snap.status.value == "failed" and snap.objective_outcome is None
        assert "queued publication fault" in snap.error
        assert manager.get_result("queued") is None
        assert snap.last_event_seq == 0 and manager.archive("queued").events("queued") == []
    finally:
        release.set()
        manager.shutdown()


@pytest.mark.parametrize(
    "publish_error,expected",
    [
        (None, ("cancelled", "cancelled", 130)),
        (OSError, ("failed", "planner_aborted", 1)),
        (PlanningError, ("failed", "planner_error", 1)),
    ],
)
def test_manager_settles_legacy_cancel_and_preserves_publication_error(
    tmp_path, publish_error, expected
):
    class Engine:
        def run(self, spec, *, run_id, on_event, **kwargs):
            assert (
                manager.cancel_run(run_id, reason="operator stopped").status.value
                == "cancel_requested"
            )
            on_event(
                EngineEvent(
                    1,
                    "now",
                    run_id,
                    "engine_run_finished",
                    data={
                        "error": "old error",
                        "planner_failure": {"code": "stale"},
                    },
                )
            )
            return EngineRunResult(
                run_id,
                spec,
                RunLifecycleStatus.COMPLETED,
                EngineStopReason.PLANNER_COMPLETED,
                ExplorationState(run_id),
            )

    def publish(result, directory):
        if publish_error:
            raise publish_error("synthetic publication fault")
        RunDB(directory / "run.sqlite3").publish_summary(result)
        return {}, ""

    manager = RunManager(lambda *_: Engine(), out_dir=tmp_path, on_run_complete=publish)
    try:
        result = manager.run("offline", run_id="job")
        assert (result.status.value, result.stop_reason.value, result.exit_code) == expected
        assert result.settlement["status"] == expected[0]
        events = manager.archive("job").events("job")
        terminal = _terminal(events)
        assert terminal["status"] == expected[0]
        if not publish_error:
            assert [e["event"] for e in events] == ["cancel_requested", "engine_run_finished"]
            assert terminal["error"] == "operator stopped" and "planner_failure" not in terminal
        if publish_error:
            assert "synthetic publication fault" in result.error
    finally:
        manager.shutdown()


@pytest.mark.parametrize("when", ["decision", "accept", "publication", "late_cancel"])
def test_audit_failure_and_cancel_precedence(when):
    from base_harness.errors import ModelExchangeCaptureError

    token = CancellationToken()
    clock, worker, events, accepted = FakeClock(), FakeWorker(), [], []
    audit = SimpleNamespace(failed=False, keys=(), prepare=lambda: None)

    def accept(decision):
        accepted.append(decision.action.value)
        if when == "accept":
            token.cancel()
            audit.failed = True
            raise ModelExchangeCaptureError()

    audit.accept_decision = accept

    class Model(ScriptedClient):
        def complete(self, messages, tools):
            if when == "decision":
                clock.advance(100)
                audit.failed = True
                token.cancel()
            elif when == "late_cancel":
                clock.advance(100)
                token.cancel()
            return super().complete(messages, tools)

    def publish(_):
        if when == "publication":
            assert not token.cancel()
            audit.failed = True

    engine = ExplorationEngine(
        Planner(Model([CONTINUE if when == "late_cancel" else COMPLETE]), ToolRegistry()),
        worker,
        monotonic=clock,
        model_capture=audit,
    )
    result = engine.run(
        ObjectiveSpec("offline", constraints=TIMED),
        cancel_token=token,
        publish_result=publish,
        on_event=events.append,
    )
    assert result.stop_reason.value == {
        "decision": "model_exchange_capture_failed",
        "accept": "model_exchange_capture_failed",
        "publication": "planner_completed",
        "late_cancel": "cancelled",
    }[when]
    assert result.state.planner_steps_used == 1
    assert worker.executed == []
    assert not any(event.event == "planner_round_timeout" for event in events)
    if when == "late_cancel":
        assert accepted == ["continue"] and result.rounds_decided == 1 and result.exit_code == 130
        assert [(item.intent_id, item.reason) for item in result.incomplete_work] == [
            ("write", "cancelled")
        ]


@pytest.mark.parametrize("cancel", [True, False])
def test_abandoned_round_cost_stays_frozen_after_late_return(tmp_path, cancel):
    entered, release, clock, threads = Event(), Event(), FakeClock(), []
    manager, model, _, executed = _manager(tmp_path, [_call("first"), COMPLETE, FINAL])
    original = model.complete

    def delayed(*args):
        response = original(*args)
        if response is COMPLETE:
            threads.append(current_thread())
            entered.set()
            release.wait()
        return response

    model.complete = delayed
    factory = manager._factory

    def build(*args):
        engine = factory(*args)
        engine._monotonic = clock
        return engine

    manager._factory = build
    try:
        spec = _spec()
        manager.start_run(
            replace(spec, constraints=replace(spec.constraints, planner_round_timeout_s=100)),
            run_id="job",
            background=True,
        )
        assert entered.wait(2)
        if cancel:
            manager.cancel_run("job")
        else:
            clock.advance(102)
        manager.wait("job", timeout_s=3)
        result = manager.get_result("job")
        assert result.stop_reason.value == ("cancelled" if cancel else "deadline_exceeded")
        assert result.state.planner_steps_used == (1 if cancel else 2)
        assert result.state.planner_tool_calls_used == 1 and executed == ["first"]
        archive = manager.archive("job")
        original_bytes = archive.report("job", "json", 0)
        original_events = archive.events("job")
        manager.shutdown()
    finally:
        release.set()
        manager.shutdown()
    threads[0].join(2)
    assert not threads[0].is_alive()
    copied = tmp_path / "frozen.sqlite3"
    archive.backup(copied)
    restored = RunDB(copied)
    assert restored.report("job", "json", 0) == original_bytes
    assert restored.events("job") == original_events
    assert restored.result("job").state.planner_steps_used == (1 if cancel else 2)


def test_on_time_completion_is_not_late_due_to_engine_wakeup(monkeypatch):
    clock = FakeClock()
    engine = ExplorationEngine(
        Planner(ScriptedClient([COMPLETE]), ToolRegistry()), FakeWorker(), monotonic=clock
    )
    bounded = engine._call_bounded

    def delay_wakeup(*args, **kwargs):
        returned = bounded(*args, **kwargs)
        clock.advance(501)
        return returned

    monkeypatch.setattr(engine, "_call_bounded", delay_wakeup)
    result = engine.run(ObjectiveSpec("offline", constraints=TIMED))
    assert result.stop_reason.value == "planner_completed"


def test_cli_wait_and_ui_registration_error_when_cancellation_is_closed(tmp_path, monkeypatch):
    from unittest.mock import Mock

    from test_ui_existing_jobs import _write_cli_job

    from base_harness.app import Harness
    from base_harness.errors import _CancellationClosed
    from base_harness.run_plan import CANCEL_WAIT_TIMEOUT_S, _run_lifecycle
    from base_harness.ui_jobs import UiJobApiError, UiJobService

    manager = Mock()
    manager.wait.side_effect = [TimeoutError(), "settled"]
    manager.cancel_run.side_effect = _CancellationClosed("run has not settled")
    assert _run_lifecycle(manager, "offline", "job", 1) == "settled"
    manager.wait.assert_called_with("job", timeout_s=CANCEL_WAIT_TIMEOUT_S)

    root = tmp_path / "jobs"
    _write_cli_job(root, name="test", objective="Offline example")
    service = UiJobService(
        experiments_dir=root, out_dir=tmp_path / "runs", model_factory=lambda _: ScriptedClient([])
    )
    monkeypatch.setattr(Harness, "create_manager", lambda *a, **kw: manager)
    monkeypatch.setattr(service._store, "mark_started", Mock(side_effect=OSError("store fault")))
    try:
        with pytest.raises(UiJobApiError) as exc:
            service.start_job("local", "test", "req-test-00000001")
        assert exc.value.code == "start_record_failed" and isinstance(exc.value.__cause__, OSError)
        manager.shutdown.assert_called_once_with(wait=False)
    finally:
        service.close()
