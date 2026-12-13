"""Initial review can outlive its run without granting the reviewed permission."""

import json
from dataclasses import replace
from threading import Event, current_thread

import pytest
from test_planner_round_diagnostics import _terminal
from test_time_budgets import TIMED, FakeClock, FakePlanner, FakeWorker, _continue, _task

from base_harness import app
from base_harness.app import Harness
from base_harness.config import HarnessConfig, PolicyConfig
from base_harness.model import ScriptedClient
from base_harness.run_db import RunDB
from base_harness.types import ObjectiveSpec, PlannerAction, PlannerDecision, ToolSpec


@pytest.mark.parametrize("answer, expected", [
    ("request_revision", "request_index_required"),
    ({"decision": "request_revision", "request_index": 1}, 1),
    ({"decision": "request_revision", "request_index": True}, "invalid_request_index"),
    ({"decision": "request_revision", "request_index": 2}, "invalid_request_index"),
    ({"decision": "request_revision", "request_index": -1}, "invalid_request_index"),
])
def test_batch_revision_never_guesses_a_target(tmp_path, answer, expected):
    harness = Harness(
        HarnessConfig(log_dir=tmp_path, policy=PolicyConfig(allowed_hosts=("local.test",))),
        model=ScriptedClient([]),
        tools=[ToolSpec(
            "http_send", "synthetic", {"type": "object", "properties": {"url": {"type": "string"}}},
            lambda *_: pytest.fail("unexpected dispatch"), url_params=("url",), mutating=True,
        )],
    )
    manager = harness.create_manager(permission_reviewer=lambda items: answer)
    factory = manager._factory
    worker = FakeWorker()
    decision = replace(
        _continue(_task("t")),
        permission_requests=tuple(
            dict(tool="http_send", method="POST", url=f"https://local.test/{n}", max_calls=1)
            for n in (1, 2)
        ),
        permission_intents={0: ("t",), 1: ("t",)},
    )
    revisions = []

    class Planner(FakePlanner):
        def revise_permission(self, request, *, request_index, **kwargs):
            revisions.append((request_index, request["url"]))
            return None  # A request for changes is never itself an approval.

    def build(spec, directory):
        engine = factory(spec, directory)
        engine._planner, engine._worker = Planner([decision]), worker
        return engine

    manager._factory = build
    try:
        manager.start_run(ObjectiveSpec("offline"), run_id="batch")
        events = manager.archive("batch").events("batch")
        decisions = [e["data"] for e in events if e["event"] == "permission_decision"]
        denial = decisions[0]
        assert all(item["approved"] is False for item in decisions)
        assert denial["reason_code"] == "request_revision"
        assert worker.executed == []
        if expected == 1:
            assert type(denial["request_index"]) is int and denial["request_index"] == 1
            assert revisions == [(1, "https://local.test/2")]
            assert _terminal(events)["permission_review"]["reason_code"] == "invalid_revision"
        else:
            assert revisions == []
            assert "request_index" not in denial
            assert denial["revision_not_started_reason"] == expected
            assert _terminal(events)["permission_review"]["revision_status"] == "not_started"
    finally:
        manager.shutdown()


@pytest.mark.parametrize("builtin", [False, True])
@pytest.mark.parametrize(
    "stop",
    ["cancel", "timeout", "insufficient", "callback_cancel", "late_answer", "approved", "denied"],
)
def test_initial_review_commit(tmp_path, monkeypatch, builtin, stop):
    guards = []
    base_guard = app.DefaultPolicyGuard

    class Guard(base_guard):
        def __init__(self, *args, **kwargs):
            super().__init__(*args, **kwargs)
            guards.append(self)

    class NoSocketProxy:
        def __init__(self, *args, **kwargs):
            pass

        def start(self):
            return self

        def close(self):
            pass

    monkeypatch.setattr(app, "DefaultPolicyGuard", Guard)
    monkeypatch.setattr(app, "HttpForwardProxy", NoSocketProxy)
    clock, entered, release, threads = FakeClock(), Event(), Event(), []

    def reviewer(requests):
        assert len(requests) == 1
        threads.append(current_thread())
        entered.set()
        if stop in {"cancel", "timeout"}:
            release.wait()
        if stop == "insufficient":
            clock.advance(499.5)
        elif stop == "late_answer":
            clock.advance(500)
        elif stop == "callback_cancel":
            manager.cancel_run("r")
        return stop != "denied"

    def unexpected(*args):
        pytest.fail("synthetic permission must never dispatch a tool")

    tools = (
        []
        if builtin
        else [
            ToolSpec(
                "http_send",
                "synthetic",
                {"type": "object", "properties": {"url": {"type": "string"}}},
                unexpected,
                url_params=("url",),
                mutating=True,
            )
        ]
    )
    harness = Harness(
        HarnessConfig(log_dir=tmp_path, policy=PolicyConfig(allowed_hosts=("local.test",))),
        model=ScriptedClient([]),
        tools=None if builtin else tools,
    )
    manager = harness.create_manager(permission_reviewer=reviewer, use_http_proxy=builtin)
    task = _task("t")
    decision = replace(
        _continue(task),
        permission_requests=(
            {"tool": "http_send", "method": "POST", "url": "https://local.test/a", "max_calls": 1},
        ),
        permission_intents={0: ("t",)},
    )
    worker = FakeWorker()
    planner = FakePlanner([decision, PlannerDecision(2, PlannerAction.COMPLETE, "done")])
    factory = manager._factory

    def build(spec, path):
        engine = factory(spec, path)
        engine._planner, engine._worker, engine._monotonic = planner, worker, clock
        return engine

    manager._factory = build
    try:
        manager.start_run(ObjectiveSpec("offline", constraints=TIMED), run_id="r", background=True)
        assert entered.wait(2)
        if stop == "timeout":
            clock.advance(502)
        elif stop == "cancel":
            manager.cancel_run("r")
        manager.wait("r", timeout_s=2.5)
        result = manager.get_result("r")
        archive = manager.archive("r")
        original = archive.report("r", "json", 0)
        original_events = archive.events("r")
        assert not release.is_set()
        manager.shutdown()
    finally:
        release.set()
        manager.shutdown()
    threads[0].join(2)
    assert not threads[0].is_alive()
    assert archive.events("r") == original_events
    assert [revision["revision"] for revision in archive.history("r")] == [0]
    cancelled = stop in {"cancel", "callback_cancel"}
    expected_reason = {
        "cancel": "cancelled",
        "timeout": "deadline_exceeded",
        "insufficient": "deadline_exceeded",
        "callback_cancel": "cancelled",
        "late_answer": "deadline_exceeded",
        "approved": "planner_completed",
        "denied": "permission_denied",
    }[stop]
    expected = (
        "cancelled" if cancelled else "completed",
        expected_reason,
        "cancelled" if cancelled else "incomplete",
        130 if cancelled else 2,
    )
    assert (
        result.status.value,
        result.stop_reason.value,
        result.objective_outcome.value,
        result.exit_code,
    ) == expected
    assert worker.executed == (["t"] if stop == "approved" else [])
    expected_grants = ["http_send", "http_proxy"] if builtin else ["http_send"]
    assert sorted(p.tool for guard in guards for p in guard._http_permissions) == (
        sorted(expected_grants) if stop == "approved" else []
    )
    decisions = [
        e["data"]["approved"] for e in original_events if e["event"] == "permission_decision"
    ]
    assert decisions == {
        "approved": [True],
        "denied": [False],
        "insufficient": [True],
        "callback_cancel": [True],
    }.get(stop, [])
    if stop in {"cancel", "timeout", "insufficient", "callback_cancel", "late_answer"}:
        assert len(planner.decide_remaining) == 1
        assert any(
            w.intent_id == "t"
            and w.reason == ("cancelled" if cancelled else "timeout")
            for w in result.incomplete_work
        )
    detached = tmp_path / "detached.sqlite3"
    archive.backup(detached)
    restored = RunDB(detached)
    assert restored.report("r", "json", 0) == original
    doc = json.loads(original)
    fields = ("status", "stop_reason", "objective_outcome", "exit_code")
    assert tuple(doc[k] for k in fields) == expected
    terminal = _terminal(restored.events("r"))
    assert tuple(terminal[k] for k in fields[:3]) == expected[:3]
    if cancelled or expected_reason == "deadline_exceeded":
        assert terminal["permission_review"] == {
            "phase": "initial", "reason_code": expected_reason, "revision_status": "not_started",
        }
