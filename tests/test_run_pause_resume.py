"""Pause/resume contract for active runs: engine checkpoints, RunManager, HTTP API, UI jobs API.

Acceptance criteria protected here:
- A pause request never interrupts in-flight work; the engine parks only at a safe checkpoint
  (before a planner round / before dispatching intents) and no planner call happens while parked.
- Time spent parked does not consume the run's time budget (no spurious deadline stop).
- Resume wakes the parked engine and the run settles normally; `run_paused`/`run_resumed`
  events are recorded in order.
- Cancel while paused wakes the gate at once and the run settles as CANCELLED.
- Invalid transitions (pause terminal/paused/cancel-requested, resume running/terminal) are
  refused with 409 and leave the run untouched; pause states are never terminal.
"""

from __future__ import annotations

import json
import threading
import time
from collections.abc import Sequence
from pathlib import Path
from types import SimpleNamespace
from typing import Any

import httpx
import pytest

from base_harness.app import Harness
from base_harness.config import HarnessConfig
from base_harness.engine import RunManager
from base_harness.engine.pause import PauseControl
from base_harness.errors import RunStateConflict
from base_harness.server import LocalRunServer
from base_harness.types import (
    EngineStopReason,
    FinishReason,
    Message,
    ModelResponse,
    ObjectiveSpec,
    RunConstraints,
    RunLifecycleStatus,
    RunSnapshot,
    ToolCall,
    ToolSpec,
)

PAUSE_EVENTS = {"run_paused", "run_resumed"}


def _text(value: str) -> ModelResponse:
    return ModelResponse(Message("assistant", value), FinishReason.STOP)


def _calls(*items: tuple[str, str, dict[str, Any]]) -> ModelResponse:
    return ModelResponse(
        Message("assistant", tool_calls=tuple(ToolCall(c, n, a) for c, n, a in items)),
        FinishReason.TOOL_CALLS,
    )


def _decision(action: str, intents: list[dict[str, Any]] | None = None) -> ModelResponse:
    payload: dict[str, Any] = {"action": action, "summary": action, "intents": intents or []}
    if action != "continue":
        payload["proposed_outcome"] = "achieved"
    return _text(json.dumps(payload))


def _intent(intent_id: str) -> dict[str, Any]:
    return {
        "id": intent_id,
        "intent": f"Explore {intent_id}",
        "task": f"Execute {intent_id}",
        "instructions": f"Instructions for {intent_id}",
        "profile_id": "general",
        "max_steps": 3,
        "max_tool_calls": 2,
        "target": "",
    }


class _Scenario:
    """Round 1 schedules one intent whose tool blocks until released; round 2 completes."""

    def __init__(self) -> None:
        self.tool_started = threading.Event()
        self.release_tool = threading.Event()
        self.planner_rounds: list[int] = []
        self._lock = threading.Lock()

    def model(self, messages: Sequence[Message], _tools) -> ModelResponse:
        if "iterative exploration planner" in messages[0].content:
            round_index = json.loads(messages[-1].content)["round_index"]
            with self._lock:
                self.planner_rounds.append(round_index)
            if round_index == 1:
                return _decision("continue", [_intent("w1")])
            return _decision("complete")
        if messages[-1].role == "user":
            return _calls(("c1", "block", {}))
        return _text("done")

    def tool(self, _args: dict[str, Any], _ctx) -> str:
        self.tool_started.set()
        assert self.release_tool.wait(10)
        return "tool finished"


class _Client:
    def __init__(self, fn) -> None:
        self._fn = fn

    def complete(self, messages, tools) -> ModelResponse:
        return self._fn(messages, tools)


def _manager(tmp_path: Path, scenario: _Scenario) -> RunManager:
    harness = Harness(
        HarnessConfig(capture_model_exchanges=False, log_dir=tmp_path),
        model=_Client(scenario.model),
        tools=[ToolSpec("block", "Blocking tool", {"type": "object"}, scenario.tool)],
    )
    return harness.create_manager()


def _wait_status(manager: RunManager, run_id: str, status: RunLifecycleStatus) -> RunSnapshot:
    deadline = time.monotonic() + 10
    while time.monotonic() < deadline:
        snap = manager.get_snapshot(run_id)
        if snap.status is status:
            return snap
        time.sleep(0.02)
    raise AssertionError(f"{run_id} never reached {status}; last {snap.status}")


def _event_names(manager: RunManager, run_id: str) -> list[str]:
    return [e.event for e in manager.get_events(run_id).events]


# --------------------------------------------------------------------------- PauseControl


def test_pause_control_states_and_wake():
    gate = PauseControl()
    assert gate.state == "running"
    assert gate.request_resume() is False
    assert gate.request_pause() is True
    assert gate.request_pause() is False
    assert gate.state == "pause_requested"

    parked: list[float | None] = []
    thread = threading.Thread(target=lambda: parked.append(gate.wait_while_paused(lambda: False)))
    thread.start()
    deadline = time.monotonic() + 5
    while gate.state != "paused" and time.monotonic() < deadline:
        time.sleep(0.01)
    assert gate.state == "paused"
    assert gate.request_resume() is True
    assert gate.state == "running"  # resume reads running before the thread wakes
    thread.join(2)
    assert len(parked) == 1 and parked[0] is not None and parked[0] >= 0.0
    assert not thread.is_alive()

    # wake() releases a parked thread and refuses later requests.
    assert gate.request_pause() is True
    thread = threading.Thread(target=lambda: gate.wait_while_paused(lambda: False))
    thread.start()
    time.sleep(0.05)
    gate.wake()
    thread.join(2)
    assert not thread.is_alive()
    assert gate.request_pause() is False and gate.state == "running"
    assert PauseControl().wait_while_paused(lambda: False) is None  # no request: no park


@pytest.mark.parametrize("status", list(RunLifecycleStatus))
def test_pause_states_are_never_terminal(status):
    if status in (RunLifecycleStatus.PAUSE_REQUESTED, RunLifecycleStatus.PAUSED):
        assert status.is_terminal is False
    assert RunLifecycleStatus("paused") is RunLifecycleStatus.PAUSED
    assert RunLifecycleStatus("pause_requested") is RunLifecycleStatus.PAUSE_REQUESTED


# --------------------------------------------------------------------------- engine + manager


def test_pause_parks_at_checkpoint_then_resume_completes_without_burning_time(tmp_path):
    scenario = _Scenario()
    manager = _manager(tmp_path, scenario)
    # Work deadline is 2s; the run stays paused longer than that. Without the deadline
    # extension the run would stop with deadline_exceeded instead of completing.
    spec = ObjectiveSpec(
        "Pause test",
        constraints=RunConstraints(
            max_rounds=3, max_concurrency=1, max_run_seconds=4.0, finalize_reserve_s=2.0
        ),
    )
    try:
        manager.start_run(spec, run_id="pause_ok", background=True)
        assert scenario.tool_started.wait(5)

        # The worker is mid-tool: the request is accepted but nothing is interrupted.
        snap = manager.pause_run("pause_ok")
        assert snap.status is RunLifecycleStatus.PAUSE_REQUESTED
        assert snap.status.is_terminal is False
        with pytest.raises(RunStateConflict):
            manager.pause_run("pause_ok")  # duplicate pause is an invalid transition
        time.sleep(0.2)
        assert manager.get_snapshot("pause_ok").status is RunLifecycleStatus.PAUSE_REQUESTED

        scenario.release_tool.set()
        paused = _wait_status(manager, "pause_ok", RunLifecycleStatus.PAUSED)
        assert paused.status.is_terminal is False
        assert manager.managed_status("pause_ok") is RunLifecycleStatus.PAUSED
        assert [s.run_id for s in manager.list_runs(status=RunLifecycleStatus.PAUSED)] == [
            "pause_ok"
        ]
        rounds_when_parked = list(scenario.planner_rounds)
        assert rounds_when_parked == [1]
        time.sleep(2.5)  # longer than the whole work deadline
        assert scenario.planner_rounds == rounds_when_parked  # no planner call while parked
        assert manager.get_snapshot("pause_ok").status is RunLifecycleStatus.PAUSED
        with pytest.raises(TimeoutError):
            manager.wait("pause_ok", timeout_s=0.1)

        resumed = manager.resume_run("pause_ok")
        assert resumed.status is RunLifecycleStatus.RUNNING
        assert resumed.paused_seconds >= 2.5  # exposed so a UI countdown can add it back
        final = manager.wait("pause_ok", timeout_s=10)
        assert final.status is RunLifecycleStatus.COMPLETED
        assert final.stop_reason is EngineStopReason.PLANNER_COMPLETED
        assert scenario.planner_rounds == [1, 2]

        events = manager.get_events("pause_ok").events
        names = [e.event for e in events]
        assert [n for n in names if n in PAUSE_EVENTS] == ["run_paused", "run_resumed"]
        paused_event = next(e for e in events if e.event == "run_paused")
        resumed_event = next(e for e in events if e.event == "run_resumed")
        # The worker was mid-tool when the pause arrived: it parks between its steps, right
        # before its next model call (round 1), instead of running on to the next planner round.
        assert paused_event.round_index == 1
        assert paused_event.data["checkpoint"] == "before_worker_step"
        assert resumed_event.data["cancelled"] is False
        assert resumed_event.data["paused_seconds"] >= 2.5
        assert names.index("run_resumed") < names.index("engine_run_finished")
        # Persisted (not just in memory): the archive holds the same events.
        stored = [e["event"] for e in manager.archive("pause_ok").events("pause_ok")]
        assert [n for n in stored if n in PAUSE_EVENTS] == ["run_paused", "run_resumed"]

        with pytest.raises(RunStateConflict):
            manager.pause_run("pause_ok")
        with pytest.raises(RunStateConflict):
            manager.resume_run("pause_ok")
        assert manager.get_snapshot("pause_ok").status is RunLifecycleStatus.COMPLETED
    finally:
        scenario.release_tool.set()
        manager.shutdown()


def test_resume_running_run_is_refused_and_does_not_disturb_it(tmp_path):
    scenario = _Scenario()
    manager = _manager(tmp_path, scenario)
    try:
        manager.start_run("Resume refused", run_id="running", background=True)
        assert scenario.tool_started.wait(5)
        with pytest.raises(RunStateConflict, match="cannot be resumed in state running"):
            manager.resume_run("running")
        assert manager.get_snapshot("running").status is RunLifecycleStatus.RUNNING
        scenario.release_tool.set()
        assert manager.wait("running", timeout_s=10).status is RunLifecycleStatus.COMPLETED
        assert not PAUSE_EVENTS & set(_event_names(manager, "running"))
    finally:
        scenario.release_tool.set()
        manager.shutdown()


def test_cancel_while_paused_wakes_immediately(tmp_path):
    scenario = _Scenario()
    manager = _manager(tmp_path, scenario)
    try:
        manager.start_run("Cancel while paused", run_id="pause_cancel", background=True)
        assert scenario.tool_started.wait(5)
        manager.pause_run("pause_cancel")
        scenario.release_tool.set()
        _wait_status(manager, "pause_cancel", RunLifecycleStatus.PAUSED)

        started = time.monotonic()
        snap = manager.cancel_run("pause_cancel", reason="stop while paused")
        assert snap.status is RunLifecycleStatus.CANCEL_REQUESTED
        with pytest.raises(RunStateConflict):
            manager.pause_run("pause_cancel")  # cancel_requested cannot be paused
        with pytest.raises(RunStateConflict):
            manager.resume_run("pause_cancel")
        final = manager.wait("pause_cancel", timeout_s=5)
        assert time.monotonic() - started < 3.0
        assert final.status is RunLifecycleStatus.CANCELLED
        assert scenario.planner_rounds == [1]  # round 2 never planned

        events = manager.get_events("pause_cancel").events
        names = [e.event for e in events]
        assert [n for n in names if n in PAUSE_EVENTS] == ["run_paused", "run_resumed"]
        assert next(e for e in events if e.event == "run_resumed").data["cancelled"] is True
        assert "cancel_requested" in names
        assert names[-1] == "engine_run_finished"
    finally:
        scenario.release_tool.set()
        manager.shutdown()


@pytest.mark.parametrize("queued", [False, True])
def test_checkpoint_only_engine_never_runs_through_pending_pause(tmp_path, monkeypatch, queued):
    entered, release, start = threading.Event(), threading.Event(), threading.Event()

    class CheckpointOnly:
        def run(self, spec, *, run_id, cancel_token, settlement_store, publish_result,
                on_event, on_state, permission_window, checkpoint):
            entered.set()
            assert release.wait(5)
            raise RuntimeError("stop")

    manager = RunManager(lambda *_: CheckpointOnly(), out_dir=tmp_path, max_concurrent_runs=1)
    monkeypatch.setattr(manager, "_open_checkpoint", lambda *_: object())
    try:
        if queued:
            manager._pool.submit(start.wait, 5)
        manager.start_run("job", run_id="job", background=True)
        if queued:
            manager.pause_run("job")
            start.set()
            snap = manager.wait("job", timeout_s=3)
            assert snap.status is RunLifecycleStatus.FAILED and "pause" in snap.error
            assert not entered.is_set()
        else:
            assert entered.wait(3)
            with pytest.raises(RunStateConflict):
                manager.pause_run("job")
    finally:
        start.set()
        release.set()
        manager.shutdown()


def test_custom_engine_without_pause_support_refuses_pause(tmp_path):
    entered, release = threading.Event(), threading.Event()

    class LegacyEngine:
        def run(self, spec, *, run_id, cancel_token, settlement_store, publish_result,
                on_event, on_state, permission_window):
            entered.set()
            assert release.wait(5)
            raise RuntimeError("stop")

    manager = RunManager(lambda *_: LegacyEngine(), out_dir=tmp_path)
    try:
        manager.start_run("legacy", run_id="legacy", background=True)
        assert entered.wait(5)
        with pytest.raises(RunStateConflict):
            manager.pause_run("legacy")
        assert manager.get_snapshot("legacy").status is RunLifecycleStatus.RUNNING
    finally:
        release.set()
        manager.shutdown()


# --------------------------------------------------------------------------- HTTP API


def test_pause_resume_http_endpoints(tmp_path):
    scenario = _Scenario()
    manager = _manager(tmp_path, scenario)
    try:
        with (
            LocalRunServer(manager) as server,
            httpx.Client(base_url=server.url, trust_env=False, timeout=10.0) as client,
        ):
            started = client.post("/runs", json={"run_id": "http_run", "objective": "x"})
            assert started.status_code == 201
            assert scenario.tool_started.wait(5)

            missing = client.post("/runs/absent/pause")
            assert missing.status_code == 404
            assert missing.json()["error"]["code"] == "run_not_found"
            refused = client.post("/runs/http_run/resume")
            assert refused.status_code == 409
            assert refused.json()["error"]["code"] == "invalid_run_state"
            assert client.post("/runs/http_run/pause", json={"x": 1}).status_code == 400
            assert client.get("/runs/http_run/pause").status_code == 405
            assert client.get("/runs/http_run").json()["status"] == "running"

            paused = client.post("/runs/http_run/pause")
            assert paused.status_code == 200
            assert paused.json()["status"] == "pause_requested"
            assert paused.json()["is_terminal"] is False
            assert client.post("/runs/http_run/pause").status_code == 409

            scenario.release_tool.set()
            _wait_status(manager, "http_run", RunLifecycleStatus.PAUSED)
            body = client.get("/runs/http_run").json()
            assert body["status"] == "paused" and body["is_terminal"] is False
            listed = client.get("/runs", params={"status": "paused"}).json()
            assert [r["run_id"] for r in listed["runs"]] == ["http_run"]

            resumed = client.post("/runs/http_run/resume", json={})
            assert resumed.status_code == 200
            assert resumed.json()["status"] == "running"
            assert resumed.json()["paused_seconds"] > 0
            assert manager.wait("http_run", timeout_s=10).status is RunLifecycleStatus.COMPLETED

            for action in ("pause", "resume"):
                late = client.post(f"/runs/http_run/{action}")
                assert late.status_code == 409, action
                assert late.json()["error"]["code"] == "invalid_run_state"
            assert client.get("/runs/http_run").json()["status"] == "completed"
    finally:
        scenario.release_tool.set()
        manager.shutdown()


# --------------------------------------------------------------------------- UI jobs API


def test_ui_jobs_pause_resume_routes(tmp_path, monkeypatch):
    from test_ui_existing_jobs import (
        _http_json,
        _register_snapshot_run,
        _snapshot_archive,
        _snapshot_service,
    )

    from base_harness.ui_jobs import UiJobServer

    run = "pause-run"
    archive = _snapshot_archive(tmp_path, run)
    service = _snapshot_service(tmp_path)
    try:
        _register_snapshot_run(service, run, archive.path.parent)
        state = {"status": RunLifecycleStatus.RUNNING, "calls": []}

        def snapshot(_run):
            return RunSnapshot(run, ObjectiveSpec("Inspect"), state["status"])

        def toggle(action, allowed, after):
            def call(_run):
                state["calls"].append(action)
                if state["status"] not in allowed:
                    raise RunStateConflict(f"run {_run} cannot be {action}d")
                state["status"] = after
                return snapshot(_run)
            return call

        manager = SimpleNamespace(
            get_snapshot=snapshot,
            pause_run=toggle(
                "pause", {RunLifecycleStatus.RUNNING}, RunLifecycleStatus.PAUSE_REQUESTED
            ),
            resume_run=toggle(
                "resume",
                {RunLifecycleStatus.PAUSE_REQUESTED, RunLifecycleStatus.PAUSED},
                RunLifecycleStatus.RUNNING,
            ),
        )
        monkeypatch.setattr(service, "_manager_for", lambda _: manager)
        with UiJobServer(service, port=0, token_principals={"a": "alice", "b": "bob"}) as server:
            pause, resume = (f"{server.url}/runs/{run}/{a}" for a in ("pause", "resume"))
            assert _http_json(pause, method="POST", body={})[0] == 401
            absent = f"{server.url}/runs/absent/pause"
            assert _http_json(absent, method="POST", body={}, token="a")[0] == 404
            assert _http_json(pause, method="POST", body={}, token="b")[0] == 403
            assert _http_json(pause, method="POST", body={"x": 1}, token="a")[0] == 400
            assert state["calls"] == []

            status, body = _http_json(resume, method="POST", body={}, token="a")
            assert (status, body["error"]["code"]) == (409, "invalid_run_state")
            status, body = _http_json(pause, method="POST", body={}, token="a")
            assert (status, body["status"], body["is_terminal"]) == (200, "pause_requested", False)
            state["status"] = RunLifecycleStatus.PAUSED
            status, body = _http_json(resume, method="POST", body={}, token="a")
            assert (status, body["status"]) == (200, "running")
            assert state["calls"] == ["resume", "pause", "resume"]

            state["status"] = RunLifecycleStatus.COMPLETED
            assert _http_json(pause, method="POST", body={}, token="a")[0] == 409
            assert _http_json(resume, method="POST", body={}, token="a")[0] == 409
            assert state["calls"] == ["resume", "pause", "resume"]  # terminal: manager untouched
    finally:
        service.close()


# --------------------------------------------------------------------------- review regressions


def test_pause_control_reports_no_park_when_resume_wins_the_race():
    gate = PauseControl()
    calls: list[str] = []
    assert gate.request_pause() and gate.request_resume()
    assert gate.wait_while_paused(lambda: False, lambda: calls.append("parked")) is None
    assert calls == [] and gate.paused_seconds == 0.0


def test_pause_control_caps_cumulative_parked_time():
    for bad in (0, -1, float("inf"), float("nan"), True, "10"):
        with pytest.raises(ValueError):
            PauseControl(max_total_pause_s=bad)
    gate = PauseControl(max_total_pause_s=0.4)
    assert gate.request_pause()
    resume = threading.Timer(0.15, gate.request_resume)
    resume.start()
    first = gate.wait_while_paused(lambda: False)
    resume.join()
    assert first is not None and 0.1 <= first < 0.4 and not gate.limit_reached

    assert gate.request_pause()  # nobody resumes: the allowance ends the park by itself
    started = time.monotonic()
    second = gate.wait_while_paused(lambda: False)
    assert time.monotonic() - started < 1.0
    assert gate.limit_reached and gate.closed and gate.state == "running"
    assert first + second == pytest.approx(0.4, abs=1e-6)
    assert gate.paused_seconds == pytest.approx(0.4, abs=1e-6)
    assert gate.request_pause() is False


def test_engine_emits_and_credits_nothing_when_resume_wins_before_parking(tmp_path):
    class RacingGate(PauseControl):
        """A resume lands after the engine decided to check the gate, before it parks."""

        def wait_while_paused(self, is_cancelled, on_parked=None):
            self.request_resume()
            return super().wait_while_paused(is_cancelled, on_parked)

    scenario = _Scenario()
    scenario.release_tool.set()
    manager = _manager(tmp_path, scenario)
    try:
        gate = RacingGate()
        assert gate.request_pause()
        manager.start_run("Race", run_id="race", background=True)
        entry = manager._require("race")
        entry.pause_control = gate  # swapped before the queued run starts its engine
        final = manager.wait("race", timeout_s=10)
        assert final.status is RunLifecycleStatus.COMPLETED
        assert final.stop_reason is EngineStopReason.PLANNER_COMPLETED
        assert not PAUSE_EVENTS & set(_event_names(manager, "race"))
        assert final.paused_seconds == 0.0
    finally:
        manager.shutdown()


def test_pause_allowance_exhausted_stops_run_on_its_deadline(tmp_path):
    scenario = _Scenario()
    harness_manager = _manager(tmp_path, scenario)
    harness_manager.shutdown()
    manager = RunManager(harness_manager._factory, out_dir=tmp_path / "cap", max_total_pause_s=0.5)
    try:
        manager.start_run("Cap", run_id="cap", background=True)
        assert scenario.tool_started.wait(5)
        manager.pause_run("cap")
        scenario.release_tool.set()
        final = manager.wait("cap", timeout_s=10)
        assert final.stop_reason is EngineStopReason.DEADLINE_EXCEEDED
        assert scenario.planner_rounds == [1]  # round 2 was never planned
        assert final.paused_seconds == pytest.approx(0.5, abs=0.05)
        resumed = next(
            e for e in manager.get_events("cap").events if e.event == "run_resumed"
        )
        assert resumed.data["pause_limit_reached"] is True
    finally:
        scenario.release_tool.set()
        manager.shutdown()


def test_pause_refused_once_finalization_starts(tmp_path):
    scenario = _Scenario()
    scenario.release_tool.set()
    finalizing, release_final = threading.Event(), threading.Event()
    plain = scenario.model

    def model(messages, tools):
        if "FINAL synthesis" in messages[0].content:
            finalizing.set()
            assert release_final.wait(10)
            return _text("final synthesis")
        return plain(messages, tools)

    scenario.model = model
    manager = _manager(tmp_path, scenario)
    try:
        # max_rounds=1 stops on the round budget, which runs the final synthesis.
        spec = ObjectiveSpec("Finalize", constraints=RunConstraints(max_rounds=1))
        manager.start_run(spec, run_id="final", background=True)
        assert finalizing.wait(10)
        assert manager.get_snapshot("final").status is RunLifecycleStatus.RUNNING
        with pytest.raises(RunStateConflict):
            manager.pause_run("final")
        assert manager.get_snapshot("final").status is RunLifecycleStatus.RUNNING
        release_final.set()
        final = manager.wait("final", timeout_s=10)
        assert final.stop_reason is EngineStopReason.MAX_ROUNDS
        assert not PAUSE_EVENTS & set(_event_names(manager, "final"))
    finally:
        release_final.set()
        manager.shutdown()


def test_pause_parks_before_intent_dispatch(tmp_path):
    scenario = _Scenario()
    deciding, release_decision = threading.Event(), threading.Event()
    plain = scenario.model

    def model(messages, tools):
        if "iterative exploration planner. Decide" in messages[0].content and not deciding.is_set():
            deciding.set()
            assert release_decision.wait(10)
        return plain(messages, tools)

    scenario.model = model
    manager = _manager(tmp_path, scenario)
    try:
        manager.start_run("Dispatch", run_id="dispatch", background=True)
        assert deciding.wait(5)
        assert manager.pause_run("dispatch").status is RunLifecycleStatus.PAUSE_REQUESTED
        release_decision.set()  # the planner call in flight completes normally
        _wait_status(manager, "dispatch", RunLifecycleStatus.PAUSED)
        time.sleep(0.2)
        assert not scenario.tool_started.is_set()  # parked before the worker started
        paused = next(e for e in manager.get_events("dispatch").events if e.event == "run_paused")
        assert (paused.round_index, paused.data["checkpoint"]) == (1, "before_intent_dispatch")
        assert "intent_started" not in _event_names(manager, "dispatch")

        scenario.release_tool.set()
        manager.resume_run("dispatch")
        assert manager.wait("dispatch", timeout_s=10).status is RunLifecycleStatus.COMPLETED
        assert scenario.tool_started.is_set()
    finally:
        release_decision.set()
        scenario.release_tool.set()
        manager.shutdown()


def test_queued_run_pause_parks_before_its_first_planner_round(tmp_path):
    scenario = _Scenario()
    harness_manager = _manager(tmp_path, scenario)
    harness_manager.shutdown()
    manager = RunManager(harness_manager._factory, out_dir=tmp_path / "q", max_concurrent_runs=1)
    try:
        manager.start_run("First", run_id="first", background=True)
        assert scenario.tool_started.wait(5)
        assert manager.start_run("Second", run_id="second", background=True).status is (
            RunLifecycleStatus.QUEUED
        )
        assert manager.pause_run("second").status is RunLifecycleStatus.PAUSE_REQUESTED
        scenario.release_tool.set()
        assert manager.wait("first", timeout_s=10).status is RunLifecycleStatus.COMPLETED
        _wait_status(manager, "second", RunLifecycleStatus.PAUSED)
        rounds = list(scenario.planner_rounds)
        time.sleep(0.2)
        assert scenario.planner_rounds == rounds  # the queued run never planned
        paused = next(e for e in manager.get_events("second").events if e.event == "run_paused")
        assert (paused.round_index, paused.data["checkpoint"]) == (1, "before_planner_round")
        manager.resume_run("second")
        assert manager.wait("second", timeout_s=10).status is RunLifecycleStatus.COMPLETED
    finally:
        scenario.release_tool.set()
        manager.shutdown()


@pytest.mark.parametrize("parked", [True, False], ids=["paused", "pause_requested"])
def test_shutdown_while_paused_returns_promptly_and_cancels(tmp_path, parked):
    scenario = _Scenario()
    manager = _manager(tmp_path, scenario)
    try:
        manager.start_run("Shutdown", run_id="shut", background=True)
        assert scenario.tool_started.wait(5)
        manager.pause_run("shut")
        if parked:
            scenario.release_tool.set()
            _wait_status(manager, "shut", RunLifecycleStatus.PAUSED)
        else:
            threading.Timer(0.3, scenario.release_tool.set).start()

        done = threading.Event()
        threading.Thread(
            target=lambda: (manager.shutdown(wait=True), done.set()), daemon=True
        ).start()
        assert done.wait(5), "shutdown(wait=True) hung on a paused run"
        final = manager.get_snapshot("shut")
        assert final.status is RunLifecycleStatus.CANCELLED
        assert scenario.planner_rounds == [1]  # shutdown did not resume scanning
        assert "cancel_requested" in _event_names(manager, "shut")
    finally:
        scenario.release_tool.set()
        manager.shutdown()


def test_lifecycle_controls_refuse_cross_origin_browser_requests(tmp_path):
    scenario = _Scenario()
    manager = _manager(tmp_path, scenario)
    try:
        with (
            LocalRunServer(manager) as server,
            httpx.Client(base_url=server.url, trust_env=False, timeout=10.0) as client,
        ):
            started = client.post("/runs", json={"run_id": "xo", "objective": "x"})
            assert started.status_code == 201
            assert scenario.tool_started.wait(5)
            host = server.url.removeprefix("http://")
            foreign = [
                {"Origin": "https://evil.example"},
                {"Origin": "null"},
                {"Sec-Fetch-Site": "cross-site"},
                {"Origin": server.url, "Sec-Fetch-Site": "same-site"},
            ]
            for action in ("pause", "resume", "cancel"):
                for headers in foreign:
                    refused = client.post(f"/runs/xo/{action}", headers=headers)
                    assert refused.status_code == 403, (action, headers)
                    assert refused.json()["error"]["code"] == "cross_origin_forbidden"
            assert manager.get_snapshot("xo").status is RunLifecycleStatus.RUNNING

            same = {"Origin": f"http://{host}", "Sec-Fetch-Site": "same-origin"}
            assert client.post("/runs/xo/pause", headers=same).status_code == 200
            assert client.post("/runs/xo/resume", headers=same).status_code == 200
            scenario.release_tool.set()
            assert manager.wait("xo", timeout_s=10).status is RunLifecycleStatus.COMPLETED
    finally:
        scenario.release_tool.set()
        manager.shutdown()


def test_ui_jobs_pause_resume_against_real_manager(tmp_path, monkeypatch):
    from test_ui_existing_jobs import _http_json, _register_snapshot_run, _snapshot_service

    from base_harness.ui_jobs import UiJobServer

    scenario = _Scenario()
    manager = _manager(tmp_path, scenario)
    service = _snapshot_service(tmp_path)
    run = "ui-real"
    try:
        manager.start_run("UI real", run_id=run, background=True)
        assert scenario.tool_started.wait(5)
        _register_snapshot_run(service, run, tmp_path / run)
        monkeypatch.setattr(service, "_manager_for", lambda _: manager)
        with UiJobServer(service, port=0, token_principals={"a": "alice"}) as server:
            pause, resume = (f"{server.url}/runs/{run}/{a}" for a in ("pause", "resume"))
            status, body = _http_json(resume, method="POST", body={}, token="a")
            assert (status, body["error"]["code"]) == (409, "invalid_run_state")
            status, body = _http_json(pause, method="POST", body={}, token="a")
            assert (status, body["status"]) == (200, "pause_requested")
            scenario.release_tool.set()
            _wait_status(manager, run, RunLifecycleStatus.PAUSED)
            status, body = _http_json(f"{server.url}/runs/{run}", token="a")
            assert (status, body["status"], body["is_terminal"]) == (200, "paused", False)
            status, body = _http_json(resume, method="POST", body={}, token="a")
            assert (status, body.get("status")) == (200, "running"), body
            assert body["paused_seconds"] > 0
            assert manager.wait(run, timeout_s=10).status is RunLifecycleStatus.COMPLETED
            assert _http_json(pause, method="POST", body={}, token="a")[0] == 409
        names = _event_names(manager, run)
        assert [n for n in names if n in PAUSE_EVENTS] == ["run_paused", "run_resumed"]
    finally:
        scenario.release_tool.set()
        service.close()
        manager.shutdown()


# --------------------------------------------------------------------------- round 2 residuals


class _FakeClock:
    def __init__(self, now: float = 100.0) -> None:
        self.now = now

    def __call__(self) -> float:
        return self.now


def test_resume_during_on_parked_credits_only_time_until_resume():
    clock = _FakeClock()
    gate = PauseControl(clock=clock)
    assert gate.request_pause()

    def slow_paused_event() -> None:
        clock.now += 2.0
        assert gate.request_resume()  # the operator resumes while run_paused is being written
        clock.now += 40.0  # ...and the event write is slow
        assert gate.paused_seconds == pytest.approx(2.0)

    assert gate.wait_while_paused(lambda: False, slow_paused_event) == pytest.approx(2.0)
    assert gate.paused_seconds == pytest.approx(2.0)
    assert not gate.limit_reached and gate.request_pause()


@pytest.mark.parametrize(
    ("resume_after", "expired"), [(4.0, False), (5.0, True), (9.0, True)]
)
def test_resume_at_or_past_the_allowance_still_expires(resume_after, expired):
    clock = _FakeClock()
    gate = PauseControl(max_total_pause_s=5.0, clock=clock)
    assert gate.request_pause()

    def late_resume() -> None:
        clock.now += resume_after
        assert gate.request_resume()

    credited = gate.wait_while_paused(lambda: False, late_resume)
    assert credited == pytest.approx(min(resume_after, 5.0))
    assert gate.limit_reached is expired
    assert gate.closed is expired
    assert gate.request_pause() is (not expired)


def test_pause_racing_shutdown_is_refused_not_silently_dropped(tmp_path):
    scenario = _Scenario()
    manager = _manager(tmp_path, scenario)
    try:
        manager.start_run("Race shutdown", run_id="race_sd", background=True)
        assert scenario.tool_started.wait(5)
        entry = manager._require("race_sd")
        done = threading.Event()
        with entry.lock:  # hold the run lock: shutdown has closed admission but not this run
            threading.Thread(
                target=lambda: (manager.shutdown(wait=True), done.set()), daemon=True
            ).start()
            deadline = time.monotonic() + 5
            while not manager._closed and time.monotonic() < deadline:
                time.sleep(0.01)
            assert manager._closed
            with pytest.raises(RunStateConflict):
                manager.pause_run("race_sd")
        scenario.release_tool.set()
        assert done.wait(10)
        final = manager.get_snapshot("race_sd")
        assert final.status is RunLifecycleStatus.COMPLETED  # never paused, never cancelled
        assert not PAUSE_EVENTS & set(_event_names(manager, "race_sd"))
    finally:
        scenario.release_tool.set()
        manager.shutdown()


def test_lifecycle_controls_compare_origin_scheme_and_authority(tmp_path):
    scenario = _Scenario()
    manager = _manager(tmp_path, scenario)
    try:
        with (
            LocalRunServer(manager) as server,
            httpx.Client(base_url=server.url, trust_env=False, timeout=10.0) as client,
        ):
            started = client.post("/runs", json={"run_id": "scheme", "objective": "x"})
            assert started.status_code == 201
            assert scenario.tool_started.wait(5)
            host = server.url.removeprefix("http://")
            for origin in (f"https://{host}", f"ws://{host}", f"HTTPS://{host}"):
                for action in ("pause", "resume", "cancel"):
                    refused = client.post(f"/runs/scheme/{action}", headers={"Origin": origin})
                    assert refused.status_code == 403, (origin, action)
                    assert refused.json()["error"]["code"] == "cross_origin_forbidden"
            assert manager.get_snapshot("scheme").status is RunLifecycleStatus.RUNNING
            ok = client.post("/runs/scheme/pause", headers={"Origin": f"http://{host}"})
            assert ok.status_code == 200
            scenario.release_tool.set()
            manager.resume_run("scheme")
            assert manager.wait("scheme", timeout_s=10).status is RunLifecycleStatus.COMPLETED
    finally:
        scenario.release_tool.set()
        manager.shutdown()


def test_repause_and_resume_during_on_parked_credit_only_paused_segments():
    """Parked at 0s, resumed at 2s, re-paused at 42s, resumed at 43s: credit 2 + 1 = 3s."""
    clock = _FakeClock(0.0)
    gate = PauseControl(clock=clock)
    assert gate.request_pause()

    def slow_paused_event() -> None:
        clock.now = 2.0
        assert gate.request_resume()
        clock.now = 42.0
        assert gate.paused_seconds == pytest.approx(2.0)  # the running gap is not paused time
        assert gate.request_pause()
        clock.now = 43.0
        assert gate.paused_seconds == pytest.approx(3.0)
        assert gate.request_resume()
        clock.now = 60.0  # the event write is slow; nothing more is credited

    assert gate.wait_while_paused(lambda: False, slow_paused_event) == pytest.approx(3.0)
    assert gate.paused_seconds == pytest.approx(3.0)
    assert not gate.limit_reached and gate.state == "running"

    # A later park starts fresh segments on top of the 3s already credited.
    assert gate.request_pause()

    def resume_after_one_second() -> None:
        clock.now += 1.0
        assert gate.request_resume()

    assert gate.wait_while_paused(lambda: False, resume_after_one_second) == pytest.approx(1.0)
    assert gate.paused_seconds == pytest.approx(4.0)


def test_segment_credit_counts_toward_the_allowance():
    clock = _FakeClock(0.0)
    gate = PauseControl(max_total_pause_s=3.0, clock=clock)
    assert gate.request_pause()

    def segments() -> None:
        clock.now = 2.0
        assert gate.request_resume()
        clock.now = 42.0
        assert gate.request_pause()
        clock.now = 43.5  # second segment pushes the park to 3.5s > 3s allowance
        assert gate.request_resume()

    assert gate.wait_while_paused(lambda: False, segments) == pytest.approx(3.0)
    assert gate.limit_reached and gate.closed
