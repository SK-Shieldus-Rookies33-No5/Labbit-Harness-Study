"""Pause/resume inside a running worker's step loop (Iteration 8, slice 8B).

Contract protected here (owner: `ExplorationEngine` pause checkpoints + `AgentLoop` step loop +
`PauseControl`; observed by a UI operator pressing 일시정지 while a long worker runs):

- A pause requested while a worker is running parks that worker between two steps, right before
  its next model call; no further model call is made while the run is paused and the snapshot
  reads `paused` (not a minutes-long `pause_requested`).
- Resume wakes the parked worker at once; it finishes its remaining steps and the paused time is
  added back to the run deadline (a pause longer than the whole work budget does not time out the
  worker or make the engine abandon it).
- Cancel while a worker is parked wakes it at once; it makes no further model call and the run
  settles as CANCELLED.
- A resume that lands while the engine's round wait is reading the deadline does not make it
  abandon the round: the wait reads the deadline and the not-yet-credited paused time as one.
- Concurrent parkers share one park: paused time and deadline credit are counted once, and the
  `credited_seconds` of all `run_resumed` events add up to the snapshot `paused_seconds`.
- The run reads `paused` (and the pause clock runs) only once every active worker has parked or
  finished: while another worker's tool call is still in flight it stays `pause_requested`.
- Paused time credited to the run deadline extends an open permission-review window by the same
  amount, so a pause does not discard an immediately approved narrowed re-request.
- The loop layer does not import the engine package (the checkpoint seam lives in
  `base_harness.pause_checkpoint`).

Expected values come from the lifecycle contract (RunLifecycleStatus, run_paused/run_resumed
events, worker run_end payload), not from the implementation.
"""

from __future__ import annotations

import json
import subprocess
import sys
import threading
import time
from collections.abc import Sequence
from dataclasses import replace
from pathlib import Path
from typing import Any

import pytest
from test_permission_recovery import setup as permission_recovery_setup

from base_harness.app import Harness
from base_harness.config import HarnessConfig, LoopLimits
from base_harness.deadline import ABANDON_GRACE_SECONDS, Deadline
from base_harness.engine import RunManager
from base_harness.engine.pause import PauseControl
from base_harness.loop.agent_loop import AgentLoop
from base_harness.pause_checkpoint import (
    RUN_CANCELLED_ERROR,
    current_worker_pause_checkpoint,
    worker_pause_scope,
)
from base_harness.types import (
    EngineEvent,
    EngineStopReason,
    FinishReason,
    Message,
    ModelResponse,
    ObjectiveSpec,
    RunConstraints,
    RunLifecycleStatus,
    RunSnapshot,
    StopReason,
    ToolCall,
    ToolResult,
    ToolSpec,
    ToolStatus,
)

PAUSE_EVENTS = {"run_paused", "run_resumed"}
WORKER_STEPS = 5


def _text(value: str) -> ModelResponse:
    return ModelResponse(Message("assistant", value), FinishReason.STOP)


def _tool_call(call_id: str, n: int) -> ModelResponse:
    return ModelResponse(
        Message("assistant", tool_calls=(ToolCall(call_id, "step", {"n": n}),)),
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
        "max_steps": WORKER_STEPS,
        "max_tool_calls": WORKER_STEPS,
        "target": "",
    }


class _MultiStepWorker:
    """Round 1 schedules `intents`; each worker makes WORKER_STEPS model calls (four tool steps,
    then a final answer). Every worker's first tool call blocks until released, so the test can
    request a pause while the worker is mid-step 1."""

    def __init__(self, intents: tuple[str, ...] = ("w1",)) -> None:
        self.intents = intents
        self.release_first = threading.Event()
        self.first_entered = threading.Semaphore(0)
        self.worker_calls: dict[str, list[float]] = {name: [] for name in intents}
        self.planner_rounds: list[int] = []
        self._lock = threading.Lock()

    def model(self, messages: Sequence[Message], tools: Sequence[Any]) -> ModelResponse:
        system = messages[0].content
        if "iterative exploration planner" in system:
            round_index = json.loads(messages[-1].content)["round_index"]
            with self._lock:
                self.planner_rounds.append(round_index)
            if round_index == 1:
                return _decision("continue", [_intent(name) for name in self.intents])
            return _decision("complete")
        if '"step"' not in json.dumps(tools, default=str):
            return _text("final synthesis")  # finalization / assessment calls
        owner = next(name for name in self.intents if f"Execute {name}" in messages[1].content)
        with self._lock:
            self.worker_calls[owner].append(time.monotonic())
            made = len(self.worker_calls[owner])
        if made < WORKER_STEPS:
            return _tool_call(f"{owner}-c{made}", made)
        return _text(f"{owner} done")

    def tool(self, args: dict[str, Any], _ctx) -> str:
        if args["n"] == 1:
            self.first_entered.release()
            assert self.release_first.wait(15)
        return f"step {args['n']} ok"

    def calls(self, intent_id: str = "w1") -> int:
        with self._lock:
            return len(self.worker_calls[intent_id])


class _Client:
    def __init__(self, fn) -> None:
        self._fn = fn

    def complete(self, messages, tools) -> ModelResponse:
        return self._fn(messages, tools)


def _manager(tmp_path: Path, scenario: _MultiStepWorker) -> RunManager:
    harness = Harness(
        HarnessConfig(capture_model_exchanges=False, log_dir=tmp_path),
        model=_Client(scenario.model),
        tools=[ToolSpec("step", "One worker step", {"type": "object"}, scenario.tool)],
    )
    return harness.create_manager()


def _wait_status(manager: RunManager, run_id: str, status: RunLifecycleStatus) -> RunSnapshot:
    deadline = time.monotonic() + 10
    snap = manager.get_snapshot(run_id)
    while time.monotonic() < deadline:
        snap = manager.get_snapshot(run_id)
        if snap.status is status:
            return snap
        time.sleep(0.02)
    raise AssertionError(f"{run_id} never reached {status}; last {snap.status}")


def _events(manager: RunManager, run_id: str) -> list[EngineEvent]:
    return list(manager.get_events(run_id).events)


def _intent_completed(events: list[EngineEvent], intent_id: str) -> dict[str, Any]:
    done = [e.data for e in events if e.event == "intent_completed" and e.intent_id == intent_id]
    assert len(done) == 1, done
    return done[0]


def _wait_parked(manager: RunManager, run_id: str, count: int) -> None:
    deadline = time.monotonic() + 10
    while time.monotonic() < deadline:
        if sum(e.event == "run_paused" for e in _events(manager, run_id)) >= count:
            return
        time.sleep(0.02)
    raise AssertionError(f"{run_id}: fewer than {count} run_paused events")


# --------------------------------------------------------------------------- engine + manager


def test_pause_mid_worker_parks_before_next_model_call_and_resume_completes(tmp_path):
    scenario = _MultiStepWorker()
    manager = _manager(tmp_path, scenario)
    # Work deadline = 4 - 2 = 2s; the worker stays parked for 3.5s, past the deadline plus the
    # engine's abandon grace. Without the credit the worker would time out at step 2 (or be
    # abandoned by the round wait) instead of finishing all five steps.
    spec = ObjectiveSpec(
        "Mid-worker pause",
        constraints=RunConstraints(
            max_rounds=3, max_concurrency=1, max_run_seconds=4.0, finalize_reserve_s=2.0
        ),
    )
    try:
        manager.start_run(spec, run_id="mid", background=True)
        assert scenario.first_entered.acquire(timeout=5)  # step 1's tool call is in flight
        assert scenario.calls() == 1

        assert manager.pause_run("mid").status is RunLifecycleStatus.PAUSE_REQUESTED
        scenario.release_first.set()  # step 1 finishes normally; nothing is interrupted
        paused = _wait_status(manager, "mid", RunLifecycleStatus.PAUSED)
        assert paused.active_intent_ids == ("w1",)  # parked inside the worker, not after it

        time.sleep(3.5)
        assert scenario.calls() == 1  # no model call while paused
        assert scenario.planner_rounds == [1]
        assert manager.get_snapshot("mid").status is RunLifecycleStatus.PAUSED

        resumed_at = time.monotonic()
        assert manager.resume_run("mid").status is RunLifecycleStatus.RUNNING
        final = manager.wait("mid", timeout_s=15)
        assert final.status is RunLifecycleStatus.COMPLETED
        assert final.stop_reason is EngineStopReason.PLANNER_COMPLETED
        assert final.paused_seconds >= 3.5

        times = scenario.worker_calls["w1"]
        assert len(times) == WORKER_STEPS  # steps 2-5 ran after the resume
        assert times[1] - resumed_at < 1.0  # resume wakes the parked worker at once

        events = _events(manager, "mid")
        names = [e.event for e in events]
        assert [n for n in names if n in PAUSE_EVENTS] == ["run_paused", "run_resumed"]
        paused_event = next(e for e in events if e.event == "run_paused")
        resumed_event = next(e for e in events if e.event == "run_resumed")
        assert (paused_event.round_index, paused_event.intent_id) == (1, "w1")
        assert paused_event.data["checkpoint"] == "before_worker_step"
        assert paused_event.data["step"] == 2
        assert resumed_event.data["cancelled"] is False
        assert resumed_event.data["pause_limit_reached"] is False
        assert resumed_event.data["paused_seconds"] >= 3.5

        completed = _intent_completed(events, "w1")
        assert completed["stop_reason"] == StopReason.COMPLETED.value  # not timeout
        assert completed["steps"] == WORKER_STEPS
        assert "intent_skipped" not in names and "late_result_discarded" not in names
    finally:
        scenario.release_first.set()
        manager.shutdown()


def test_cancel_while_worker_model_in_flight_never_dispatches_returned_call(tmp_path):
    entered, release = threading.Event(), threading.Event()
    dispatched = []

    class Scenario(_MultiStepWorker):
        def model(self, messages, tools):
            response = super().model(messages, tools)
            if response.message.tool_calls:
                entered.set()
                assert release.wait(5)
            return response

        def tool(self, args, ctx):
            dispatched.append(args)
            return "done"

    scenario = Scenario()
    manager = _manager(tmp_path, scenario)
    try:
        manager.start_run("stop", run_id="stop", background=True)
        assert entered.wait(5)
        manager.cancel_run("stop")
        release.set()
        assert manager.wait("stop", timeout_s=5).status is RunLifecycleStatus.CANCELLED
        assert scenario.calls() == 1 and dispatched == []
    finally:
        release.set()
        manager.shutdown()


def test_cancel_while_worker_parked_wakes_immediately_and_settles_cancelled(tmp_path):
    scenario = _MultiStepWorker()
    manager = _manager(tmp_path, scenario)
    try:
        manager.start_run("Cancel parked worker", run_id="cxl", background=True)
        assert scenario.first_entered.acquire(timeout=5)
        manager.pause_run("cxl")
        scenario.release_first.set()
        _wait_status(manager, "cxl", RunLifecycleStatus.PAUSED)

        started = time.monotonic()
        assert manager.cancel_run("cxl", reason="stop").status is (
            RunLifecycleStatus.CANCEL_REQUESTED
        )
        final = manager.wait("cxl", timeout_s=5)
        assert time.monotonic() - started < 3.0
        assert final.status is RunLifecycleStatus.CANCELLED
        assert final.stop_reason is EngineStopReason.CANCELLED
        assert scenario.calls() == 1  # the woken worker made no further model call
        assert scenario.planner_rounds == [1]

        events = _events(manager, "cxl")
        names = [e.event for e in events]
        assert [n for n in names if n in PAUSE_EVENTS] == ["run_paused", "run_resumed"]
        resumed_event = next(e for e in events if e.event == "run_resumed")
        assert resumed_event.data["checkpoint"] == "before_worker_step"
        assert resumed_event.data["cancelled"] is True
        completed = _intent_completed(events, "w1")
        assert completed["steps"] == 1
        assert completed["error"] == "run cancelled"
        assert names[-1] == "engine_run_finished"
    finally:
        scenario.release_first.set()
        manager.shutdown()


def test_concurrent_workers_park_together_and_paused_time_counts_once(tmp_path):
    scenario = _MultiStepWorker(("w1", "w2"))
    manager = _manager(tmp_path, scenario)
    spec = ObjectiveSpec(
        "Two workers", constraints=RunConstraints(max_rounds=3, max_concurrency=2)
    )
    try:
        manager.start_run(spec, run_id="two", background=True)
        assert scenario.first_entered.acquire(timeout=5)
        assert scenario.first_entered.acquire(timeout=5)  # both workers are mid-step 1
        manager.pause_run("two")
        scenario.release_first.set()
        _wait_parked(manager, "two", 2)
        assert manager.get_snapshot("two").status is RunLifecycleStatus.PAUSED
        time.sleep(1.0)
        assert (scenario.calls("w1"), scenario.calls("w2")) == (1, 1)

        resumed = manager.resume_run("two")
        # One shared park: ~1s, not the ~2s two parkers would add up to.
        assert 1.0 <= resumed.paused_seconds < 1.8
        final = manager.wait("two", timeout_s=15)
        assert final.status is RunLifecycleStatus.COMPLETED
        assert 1.0 <= final.paused_seconds < 1.8
        assert (scenario.calls("w1"), scenario.calls("w2")) == (WORKER_STEPS, WORKER_STEPS)

        events = _events(manager, "two")
        paused = [e for e in events if e.event == "run_paused"]
        resumed_events = [e for e in events if e.event == "run_resumed"]
        assert sorted(e.intent_id for e in paused) == ["w1", "w2"]
        assert sorted(e.intent_id for e in resumed_events) == ["w1", "w2"]
        assert {e.data["checkpoint"] for e in paused} == {"before_worker_step"}
    finally:
        scenario.release_first.set()
        manager.shutdown()


class _OneToolInFlight(_MultiStepWorker):
    """Two workers; the first to enter its step-1 tool call returns on `release_first`, the
    second stays in flight until `release_second`."""

    def __init__(self) -> None:
        super().__init__(("w1", "w2"))
        self.release_second = threading.Event()
        self.in_flight = 0
        self._entered = 0

    def tool(self, args: dict[str, Any], _ctx) -> str:
        if args["n"] == 1:
            with self._lock:
                self._entered += 1
                mine = self._entered
                self.in_flight += 1
            self.first_entered.release()
            assert (self.release_first if mine == 1 else self.release_second).wait(15)
            with self._lock:
                self.in_flight -= 1
        return f"step {args['n']} ok"


def test_status_stays_pause_requested_while_another_worker_tool_call_is_in_flight(tmp_path):
    scenario = _OneToolInFlight()
    manager = _manager(tmp_path, scenario)
    spec = ObjectiveSpec(
        "One parked, one in flight",
        constraints=RunConstraints(max_rounds=3, max_concurrency=2),
    )
    try:
        manager.start_run(spec, run_id="mixed", background=True)
        assert scenario.first_entered.acquire(timeout=5)
        assert scenario.first_entered.acquire(timeout=5)  # both workers are mid-step 1
        manager.pause_run("mixed")
        scenario.release_first.set()  # only one worker reaches its checkpoint
        _wait_parked(manager, "mixed", 1)

        time.sleep(0.6)
        snap = manager.get_snapshot("mixed")
        assert scenario.in_flight == 1  # the other worker's tool call is still running
        assert snap.status is RunLifecycleStatus.PAUSE_REQUESTED  # not paused yet
        assert snap.paused_seconds == 0.0  # the pause clock has not started

        quiescent_at = time.monotonic()
        scenario.release_second.set()  # the second worker finishes its tool call and parks
        _wait_parked(manager, "mixed", 2)
        assert _wait_status(manager, "mixed", RunLifecycleStatus.PAUSED).status is (
            RunLifecycleStatus.PAUSED
        )
        time.sleep(1.0)
        assert (scenario.calls("w1"), scenario.calls("w2")) == (1, 1)
        resumed = manager.resume_run("mixed")
        quiescent_s = time.monotonic() - quiescent_at
        # Only the quiescent interval counts: not the 0.6s while the second tool call ran.
        assert 1.0 <= resumed.paused_seconds <= quiescent_s

        final = manager.wait("mixed", timeout_s=15)
        assert final.status is RunLifecycleStatus.COMPLETED
        assert (scenario.calls("w1"), scenario.calls("w2")) == (WORKER_STEPS, WORKER_STEPS)
        resumed_events = [e for e in _events(manager, "mixed") if e.event == "run_resumed"]
        assert sorted(e.intent_id for e in resumed_events) == ["w1", "w2"]
        credited = sum(e.data["credited_seconds"] for e in resumed_events)
        assert credited == pytest.approx(final.paused_seconds, abs=0.002)
    finally:
        scenario.release_first.set()
        scenario.release_second.set()
        manager.shutdown()


def test_run_resumed_credited_seconds_sum_to_snapshot_paused_seconds(tmp_path):
    scenario = _MultiStepWorker(("w1", "w2"))
    manager = _manager(tmp_path, scenario)
    spec = ObjectiveSpec(
        "Credit once", constraints=RunConstraints(max_rounds=3, max_concurrency=2)
    )
    try:
        manager.start_run(spec, run_id="credit", background=True)
        assert scenario.first_entered.acquire(timeout=5)
        assert scenario.first_entered.acquire(timeout=5)
        manager.pause_run("credit")
        scenario.release_first.set()
        _wait_status(manager, "credit", RunLifecycleStatus.PAUSED)
        time.sleep(0.8)
        manager.resume_run("credit")
        final = manager.wait("credit", timeout_s=15)
        assert final.status is RunLifecycleStatus.COMPLETED

        resumed_events = [e for e in _events(manager, "credit") if e.event == "run_resumed"]
        assert len(resumed_events) == 2
        # Each parker reports the whole shared park; only one of them claims its credit.
        assert all(
            e.data["paused_seconds"] == pytest.approx(final.paused_seconds, abs=0.002)
            for e in resumed_events
        )
        credits = sorted(e.data["credited_seconds"] for e in resumed_events)
        assert credits[0] == 0.0
        assert sum(credits) == pytest.approx(final.paused_seconds, abs=0.002)
        assert final.paused_seconds >= 0.8
    finally:
        scenario.release_first.set()
        manager.shutdown()


def test_resume_between_the_round_waits_deadline_and_credit_reads_does_not_abandon(
    tmp_path, monkeypatch
):
    """The round wait counts paused time that is not yet credited to the deadline. On resume the
    waking worker moves that time from the gate to the deadline (claim, then extend); a wait that
    read the deadline before the move and the gate after it would find the time in neither and
    abandon a healthy round as timed out. The resume is forced into exactly that window here:
    it is issued at the wait's read of the unclaimed credit, i.e. after its deadline read.

    Normal-resume control: test_pause_mid_worker_parks_before_next_model_call_and_resume_completes.
    """
    work_budget_s = 3.0
    pause_s = work_budget_s + ABANDON_GRACE_SECONDS + 0.3  # past the deadline and the grace
    real_unclaimed = PauseControl.unclaimed_paused_seconds.fget
    armed = threading.Event()
    fired = threading.Event()

    def resume_during_read(gate: PauseControl) -> float:
        if armed.is_set() and not fired.is_set():
            fired.set()
            assert gate.request_resume()  # the operator's resume lands inside the wait's read
            # Give the woken worker every chance to claim the credit before this read returns.
            # A wait that reads atomically keeps the claim out until it is done, so the credit
            # is still unclaimed when this gives up.
            give_up = time.monotonic() + 1.0
            while real_unclaimed(gate) > 0 and time.monotonic() < give_up:
                time.sleep(0.005)
        return real_unclaimed(gate)

    monkeypatch.setattr(PauseControl, "unclaimed_paused_seconds", property(resume_during_read))
    scenario = _MultiStepWorker()
    manager = _manager(tmp_path, scenario)
    spec = ObjectiveSpec(
        "Resume inside the round wait",
        constraints=RunConstraints(
            max_rounds=3,
            max_concurrency=1,
            max_run_seconds=work_budget_s + 2.0,
            finalize_reserve_s=2.0,
        ),
    )
    try:
        manager.start_run(spec, run_id="toctou", background=True)
        assert scenario.first_entered.acquire(timeout=5)
        manager.pause_run("toctou")
        scenario.release_first.set()
        _wait_status(manager, "toctou", RunLifecycleStatus.PAUSED)
        time.sleep(pause_s)
        assert scenario.calls() == 1

        armed.set()
        assert fired.wait(5)  # the round wait reached its credit read and triggered the resume
        final = manager.wait("toctou", timeout_s=15)

        events = _events(manager, "toctou")
        names = [e.event for e in events]
        assert final.stop_reason is EngineStopReason.PLANNER_COMPLETED  # not deadline_exceeded
        assert final.status is RunLifecycleStatus.COMPLETED
        assert scenario.calls() == WORKER_STEPS  # steps 2-5 ran after the resume
        assert "intent_skipped" not in names and "late_result_discarded" not in names
        completed = _intent_completed(events, "w1")
        assert completed["stop_reason"] == StopReason.COMPLETED.value
        assert completed["steps"] == WORKER_STEPS
        # The race precondition held: the pause outlasted the work budget plus the grace, and
        # all of it was credited to the deadline by the one woken worker.
        assert final.paused_seconds >= pause_s
        resumed = [e.data for e in events if e.event == "run_resumed"]
        assert len(resumed) == 1
        assert resumed[0]["credited_seconds"] == pytest.approx(final.paused_seconds, abs=0.002)
    finally:
        scenario.release_first.set()
        manager.shutdown()


def _permission_review_round(tmp_path, *, pause_s: float) -> tuple[Any, ...]:
    """Original round with a 3s review window: B is independent, A/C wait behind a narrowed
    re-request that the reviewer approves at once. B parks at its next step checkpoint (as
    AgentLoop does) while a pause holds the run for `pause_s`."""
    b_started, go = threading.Event(), threading.Event()
    manager, spec, docs, _planner, worker = permission_recovery_setup(tmp_path)
    spec = replace(
        spec,
        constraints=replace(
            spec.constraints,
            planner_round_timeout_s=3.0,
            max_run_seconds=600,
            finalize_reserve_s=1,
        ),
    )
    real_execute = worker.execute_intent

    def execute_intent(intent, **kwargs):
        if intent.id == "B":
            checkpoint = current_worker_pause_checkpoint()
            b_started.set()
            assert go.wait(5)
            time.sleep(0.1)  # B's own work
            assert checkpoint is not None
            assert checkpoint(2) is False  # parked before its next model call, not cancelled
        return real_execute(intent, **kwargs)

    worker.execute_intent = execute_intent
    try:
        manager.start_run(spec, run_id="review", documents=docs, background=True)
        assert b_started.wait(5)
        if pause_s:
            manager.pause_run("review")
        go.set()
        if pause_s:
            _wait_status(manager, "review", RunLifecycleStatus.PAUSED)
            time.sleep(pause_s)
            manager.resume_run("review")
        final = manager.wait("review", timeout_s=15)
        events = _events(manager, "review")
        decisions = [
            (e.data["approved"], e.data.get("revision_status"))
            for e in events
            if e.event == "permission_decision"
        ]
        return final, list(worker.calls), decisions, [e.event for e in events]
    finally:
        go.set()
        manager.shutdown()


@pytest.mark.parametrize("pause_s", [0.0, 2.5], ids=["unpaused_control", "paused_in_review"])
def test_pause_during_permission_review_window_does_not_discard_approval(tmp_path, pause_s):
    final, calls, decisions, names = _permission_review_round(tmp_path, pause_s=pause_s)
    assert final.stop_reason.value == "permission_recovery_completed"
    assert calls == ["B", "A", "C"]  # every follow-up intent ran
    assert decisions[-1] == (True, "approved")  # not discarded / permission_denied
    if pause_s:
        assert final.paused_seconds >= pause_s
        assert [n for n in names if n in PAUSE_EVENTS] == ["run_paused", "run_resumed"]
    else:
        assert final.paused_seconds == 0.0


# --------------------------------------------------------------------------- AgentLoop


class _Catalog:
    def names(self) -> tuple[str, ...]:
        return ("step",)

    def schemas(self) -> list[dict[str, Any]]:
        return [{"type": "function", "function": {"name": "step", "parameters": {}}}]


class _Executor:
    def __init__(self) -> None:
        self.calls = 0

    def execute(self, call: ToolCall, context) -> ToolResult:
        self.calls += 1
        return ToolResult(call.id, call.name, ToolStatus.OK, "ok")


class _Sink:
    def __init__(self) -> None:
        self.events: list[tuple[Any, dict[str, Any]]] = []

    def emit(self, event, **data) -> None:
        self.events.append((event, data))


class _ScriptedModel:
    def __init__(self, log: list[str]) -> None:
        self.log = log

    def complete(self, messages, tools) -> ModelResponse:
        made = sum(entry.startswith("model") for entry in self.log) + 1
        self.log.append(f"model{made}")
        return _tool_call(f"c{made}", made) if made < 3 else _text("done")


def _loop(log: list[str], checkpoint=None) -> tuple[AgentLoop, _Sink]:
    sink = _Sink()
    loop = AgentLoop(
        _ScriptedModel(log), _Catalog(), _Executor(), sink,
        LoopLimits(max_steps=5, max_tool_calls=5), pause_checkpoint=checkpoint,
    )
    return loop, sink


def test_agent_loop_calls_pause_checkpoint_before_every_model_call():
    log: list[str] = []

    def checkpoint(step: int) -> bool:
        log.append(f"checkpoint{step}")
        return False

    loop, _ = _loop(log, checkpoint)
    result = loop.run("task")
    assert result.stop_reason is StopReason.COMPLETED
    assert log == ["checkpoint1", "model1", "checkpoint2", "model2", "checkpoint3", "model3"]


def test_agent_loop_stops_without_model_call_when_cancelled_while_parked():
    log: list[str] = []

    def checkpoint(step: int) -> bool:
        log.append(f"checkpoint{step}")
        return step == 2  # cancelled while parked before step 2

    loop, sink = _loop(log, checkpoint)
    result = loop.run("task")
    assert log == ["checkpoint1", "model1", "checkpoint2"]
    assert result.stop_reason is StopReason.MODEL_ERROR
    assert (result.error, result.steps) == (RUN_CANCELLED_ERROR, 1)
    assert sink.events[-1][1]["error"] == RUN_CANCELLED_ERROR


def test_agent_loop_uses_the_ambient_worker_pause_scope():
    log: list[str] = []

    def checkpoint(step: int) -> bool:
        log.append(f"ambient{step}")
        return False

    assert current_worker_pause_checkpoint() is None
    with worker_pause_scope(checkpoint):
        assert current_worker_pause_checkpoint() is checkpoint
        loop, _ = _loop(log)
        loop.run("task")
    assert current_worker_pause_checkpoint() is None
    assert log == ["ambient1", "model1", "ambient2", "model2", "ambient3", "model3"]

    seen: list[object] = []
    thread = threading.Thread(target=lambda: seen.append(current_worker_pause_checkpoint()))
    with worker_pause_scope(checkpoint):
        thread.start()
        thread.join(2)
    assert seen == [None]  # per thread: the engine installs it in each worker thread


# --------------------------------------------------------------------------- PauseControl


class _FakeClock:
    def __init__(self, now: float = 0.0) -> None:
        self.now = now

    def __call__(self) -> float:
        return self.now


def _park(gate: PauseControl, out: list[float | None], cancelled=lambda: False):
    thread = threading.Thread(target=lambda: out.append(gate.wait_while_paused(cancelled)))
    thread.start()
    return thread


def _wait_until(predicate, timeout: float = 5.0) -> None:
    deadline = time.monotonic() + timeout
    while not predicate():
        assert time.monotonic() < deadline, "condition never held"
        time.sleep(0.005)


def test_concurrent_parkers_share_one_park_and_credit_it_once():
    clock = _FakeClock(10.0)
    gate = PauseControl(clock=clock)
    assert gate.request_pause()
    first: list[float | None] = []
    second: list[float | None] = []
    a = _park(gate, first)
    _wait_until(lambda: gate.state == "paused")
    clock.now = 12.0
    b = _park(gate, second)  # joins the open park two seconds later
    _wait_until(lambda: gate.parked_threads == 2)
    clock.now = 15.0
    assert gate.paused_seconds == pytest.approx(5.0)  # not 5 + 3
    assert gate.unclaimed_paused_seconds == pytest.approx(5.0)
    assert gate.claim_paused_credit() == 0.0  # the open segment is not claimable yet

    assert gate.request_resume()
    a.join(2)
    b.join(2)
    assert not a.is_alive() and not b.is_alive()
    assert first == [pytest.approx(5.0)] and second == [pytest.approx(5.0)]
    assert gate.state == "running"
    assert gate.paused_seconds == pytest.approx(5.0)

    # The deadline owner gets the park's time once, whichever parker claims first.
    assert gate.claim_paused_credit() == pytest.approx(5.0)
    assert gate.claim_paused_credit() == 0.0
    assert gate.unclaimed_paused_seconds == 0.0

    # A later park is credited on top, again once.
    assert gate.request_pause()
    third: list[float | None] = []
    c = _park(gate, third)
    _wait_until(lambda: gate.state == "paused")
    clock.now = 16.5
    assert gate.request_resume()
    c.join(2)
    assert gate.paused_seconds == pytest.approx(6.5)
    assert gate.claim_paused_credit() == pytest.approx(1.5)


def test_claim_after_resume_while_another_parker_is_still_leaving():
    """The first woken parker claims the closed segment; the last one out books nothing twice."""
    clock = _FakeClock(0.0)
    gate = PauseControl(clock=clock)
    assert gate.request_pause()
    release_hook = threading.Event()
    hook_entered = threading.Event()
    slow: list[float | None] = []

    def slow_on_parked() -> None:
        hook_entered.set()
        assert release_hook.wait(5)  # e.g. a slow run_paused write

    thread = threading.Thread(
        target=lambda: slow.append(gate.wait_while_paused(lambda: False, slow_on_parked))
    )
    thread.start()
    assert hook_entered.wait(5)
    fast: list[float | None] = []
    other = _park(gate, fast)
    _wait_until(lambda: gate.parked_threads == 2)
    clock.now = 4.0
    assert gate.request_resume()
    other.join(2)
    assert fast == [pytest.approx(4.0)]
    assert gate.claim_paused_credit() == pytest.approx(4.0)  # park still open (slow parker)
    clock.now = 9.0
    release_hook.set()
    thread.join(2)
    assert slow == [pytest.approx(4.0)]
    assert gate.paused_seconds == pytest.approx(4.0)
    assert gate.claim_paused_credit() == 0.0


def test_cancel_and_cap_wake_every_parker():
    cancelled = threading.Event()
    gate = PauseControl()
    assert gate.request_pause()
    outs: list[float | None] = []
    threads = [_park(gate, outs, cancelled.is_set) for _ in range(3)]
    _wait_until(lambda: gate.parked_threads == 3)
    started = time.monotonic()
    cancelled.set()  # token only, no wake(): every parker notices within its poll period
    for thread in threads:
        thread.join(2)
    assert time.monotonic() - started < 1.0
    assert len(outs) == 3 and gate.state == "pause_requested"  # request stays until resumed

    capped = PauseControl(max_total_pause_s=0.3)
    assert capped.request_pause()
    outs = []
    threads = [_park(capped, outs) for _ in range(2)]
    for thread in threads:
        thread.join(3)
    assert len(outs) == 2 and capped.limit_reached and capped.closed
    assert capped.paused_seconds == pytest.approx(0.3, abs=1e-6)  # counted once


def test_worker_park_stays_pause_requested_until_every_active_worker_is_quiescent():
    clock = _FakeClock(0.0)
    gate = PauseControl(clock=clock)
    leave_running = threading.Event()
    running_entered = threading.Event()
    parked: list[float | None] = []

    def parking_worker() -> None:
        with gate.active_worker():
            parked.append(gate.wait_while_paused(lambda: False))

    def running_worker() -> None:
        with gate.active_worker():
            running_entered.set()
            assert leave_running.wait(5)  # an in-flight tool call

    runner = threading.Thread(target=running_worker, daemon=True)
    parker = threading.Thread(target=parking_worker, daemon=True)
    try:
        runner.start()
        assert running_entered.wait(5)
        assert gate.request_pause()
        parker.start()
        _wait_until(lambda: gate.parked_threads == 1)
        assert gate.active_workers == 2
        clock.now = 2.0
        assert gate.state == "pause_requested"  # one worker is still running
        assert gate.paused_seconds == 0.0 and gate.unclaimed_paused_seconds == 0.0

        leave_running.set()  # the running worker finishes and exits: the run is quiescent now
        runner.join(2)
        _wait_until(lambda: gate.state == "paused")
        assert gate.active_workers == 1
        clock.now = 5.0
        assert gate.paused_seconds == pytest.approx(3.0)
        assert gate.request_resume()
        parker.join(2)
        assert parked == [pytest.approx(3.0)]
        assert gate.claim_paused_credit() == pytest.approx(3.0)
        assert gate.active_workers == 0 and gate.parked_threads == 0
    finally:
        leave_running.set()
        gate.wake()


def test_new_worker_starting_during_a_park_stops_the_clock_until_it_parks():
    clock = _FakeClock(0.0)
    gate = PauseControl(clock=clock)
    assert gate.request_pause()
    first: list[float | None] = []
    second: list[float | None] = []
    may_park = threading.Event()

    def worker(out: list[float | None], wait_for: threading.Event | None) -> None:
        with gate.active_worker():
            if wait_for is not None:
                assert wait_for.wait(5)  # step 1's model call before the checkpoint
            out.append(gate.wait_while_paused(lambda: False))

    a = threading.Thread(target=worker, args=(first, None), daemon=True)
    b = threading.Thread(target=worker, args=(second, may_park), daemon=True)
    try:
        a.start()
        _wait_until(lambda: gate.state == "paused")
        clock.now = 1.0
        b.start()
        _wait_until(lambda: gate.active_workers == 2)
        assert gate.state == "pause_requested"
        clock.now = 4.0  # B runs for 3s: not paused time
        may_park.set()
        _wait_until(lambda: gate.parked_threads == 2)
        assert gate.state == "paused"
        clock.now = 6.0
        assert gate.request_resume()
        a.join(2)
        b.join(2)
        assert gate.paused_seconds == pytest.approx(3.0)  # 1s + 2s, not the 3s B was running
        assert gate.claim_paused_credit() == pytest.approx(3.0)
    finally:
        may_park.set()
        gate.wake()


# --------------------------------------------------------------------------- Deadline / layering


def test_linked_child_deadline_follows_pause_credit_and_expiry():
    clock = _FakeClock(100.0)
    run = Deadline.after(600, clock=clock)
    review = run.child(3.0, label="permission_review", linked=True)
    detached = run.child(3.0, label="snapshot")
    clock.now = 102.5
    run.extend(2.5)  # the credit the run deadline got for a pause in the window
    assert review.remaining() == pytest.approx(3.0)
    assert detached.remaining() == pytest.approx(0.5)
    run.extend(0.0)
    assert review.remaining() == pytest.approx(3.0)
    run.expire()  # pause allowance spent: a linked child is never later than its parent
    assert review.expired() and not detached.expired()


def test_loop_layer_does_not_import_the_engine_package():
    code = (
        "import sys, base_harness.loop.agent_loop; "
        "leaked = sorted(m for m in sys.modules if m.startswith('base_harness.engine')); "
        "assert not leaked, leaked"
    )
    done = subprocess.run([sys.executable, "-c", code], capture_output=True, text=True)
    assert done.returncode == 0, done.stderr
