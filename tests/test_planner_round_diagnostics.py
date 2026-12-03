"""Public terminal diagnostics, exercised with scripted models and a local stub only."""

import json
import shutil
from dataclasses import replace
from threading import Event

import pytest
from test_engine import _calls, _decision_json, _text
from test_engine import _intent_dict as _engine_intent_dict

from base_harness.app import Harness
from base_harness.config import HarnessConfig
from base_harness.deadline import DeadlineExceeded
from base_harness.errors import ModelError
from base_harness.model import ScriptedClient
from base_harness.planner import iterative
from base_harness.report.reporter import TrafficReporter
from base_harness.run_db import RunDB, publish_correction
from base_harness.settlement import Criteria, Rule, SettlementStore
from base_harness.traffic import TrafficStore
from base_harness.types import (
    FinishReason,
    ObjectiveSpec,
    PlannerRoundFailure,
    PlannerRoundFailureCode,
    PlannerRoundLimitSource,
    RunConstraints,
    ToolOutput,
    ToolSpec,
    to_jsonable,
)


def _intent_dict(intent_id, **kwargs):
    """Engine intent fixture without harness-owned tools; profile selects the tools."""
    kwargs.pop("tools", None)
    item = _engine_intent_dict(intent_id, **kwargs)
    item.pop("tools", None)
    item.setdefault("profile_id", "general")
    return item


RUN = "synthetic-job"
EXHAUSTED = "planner exceeded max_planner_steps_per_round without a final decision"
FIELDS = ("rounds_started", "rounds_decided", "planner_failure")


def _manager(tmp_path, responses, *, worker_responses=(), max_concurrent_runs=4):
    executed = []

    def observe(args, context):
        executed.append(args["label"])
        return ToolOutput("local observation")

    planner = ScriptedClient(responses)
    worker = ScriptedClient(worker_responses)
    harness = Harness(
        HarnessConfig(log_dir=tmp_path),
        model=worker,
        tools=[
            ToolSpec(
                "observe",
                "Return a local observation",
                {"type": "object", "properties": {"label": {"type": "string"}}},
                observe,
            )
        ],
    )
    manager = harness.create_manager(
        planner_model=planner, use_http_proxy=False, max_concurrent_runs=max_concurrent_runs
    )
    return manager, planner, worker, executed


def _spec(*, configured=2, total=5, planner_tools=("observe",)):
    return ObjectiveSpec(
        "Produce a synthetic local result",
        constraints=RunConstraints(
            max_planner_steps_per_round=configured,
            max_planner_tool_calls_per_round=2,
            max_total_steps=total,
            planner_tools=planner_tools,
        ),
    )


def _call(label):
    return _calls((label, "observe", {"label": label}))


def _terminal(events):
    finished = [event["data"] for event in events if event["event"] == "engine_run_finished"]
    assert len(finished) == 1
    return finished[0]


def _failure(round_index, configured, effective, attempt, limited_by):
    return {
        "code": "planner_round_budget_exhausted",
        "round_index": round_index,
        "configured_limit": configured,
        "effective_limit": effective,
        "attempt_limit": attempt,
        "limited_by": limited_by,
    }


def _assert_unobserved(archive, run=RUN, revision=0):
    doc = json.loads(archive.report(run, "json", revision))
    assert all(doc.get(key) is None for key in FIELDS)
    md = archive.report(run, "markdown", revision).decode()
    assert "시작한 플래너 라운드" not in md
    assert "결정을 기록한 플래너 라운드" not in md
    assert "플래너 세부 종료 사유" not in md
    assert all(key not in md for key in FIELDS)


@pytest.mark.parametrize("configured,limited_by", [(2, "round"), (3, "remaining_run_steps")])
def test_second_round_exhaustion_is_published_to_detached_sqlite(tmp_path, configured, limited_by):
    root = tmp_path / "author"
    manager, planner, worker, executed = _manager(
        root,
        [
            _decision_json(
                "continue",
                "write",
                [_intent_dict("write", tools=[], max_steps=1, max_tool_calls=0)],
            ),
            _call("observed"),
            _call("not-executed"),
        ],
        worker_responses=[_text("item\nlocal observation\n")],
    )
    expected = _failure(2, configured, 2, 2, limited_by)
    try:
        criteria = Criteria(rules=(Rule(
            "inventory", "csv", columns=("item",), attempts=("write",),
            producer="worker_output",
        ),))
        spec = replace(_spec(configured=configured), criteria=criteria)
        result = manager.run(spec, run_id=RUN)
        assert (result.status.value, result.stop_reason.value, result.exit_code) == (
            "completed",
            "planner_round_budget",
            2,
        )
        assert not result.error
        assert result.state.round_index == 1
        assert (result.state.steps_used, result.state.tool_calls_used) == (4, 1)
        assert len(planner.calls) == 3 and len(worker.calls) == 1
        assert executed == ["observed"]
        assert (result.rounds_started, result.rounds_decided) == (2, 1)
        assert to_jsonable(result.planner_failure) == expected
        assert result.settlement["assessment"] == "complete"

        archive = manager.archive(RUN)
        path = archive.path
        rev0 = {fmt: archive.report(RUN, fmt, 0) for fmt in ("json", "markdown")}
        store = SettlementStore(path)
        parent = result.settlement["id"]
        with pytest.raises(ValueError, match="unfinished planner round"):
            store.correct(RUN, parent, reason="reviewed", assessment="complete")
        with archive.connect(write=True) as db:
            with pytest.raises(ValueError, match="unfinished planner round"):
                publish_correction(db, RUN, {
                    "parent": parent,
                    "assessment": "complete",
                    "objective_outcome": "achieved",
                })
            assert db.execute("SELECT count(*) FROM decisions").fetchone() == (1,)
        assert store.read(RUN) == to_jsonable(result.settlement)
        assert archive.history(RUN)[-1]["revision"] == 0
        for fmt, data in rev0.items():
            assert archive.report(RUN, fmt, 0) == data
        with TrafficStore(path) as traffic:
            rev = TrafficReporter(traffic)(
                archive.result(RUN), out_dir=path.parent, auto_discover=False, note="offline review"
            )
        assert rev.revision == 1
        rev1 = {fmt: archive.report(RUN, fmt, 1) for fmt in ("json", "markdown")}
    finally:
        manager.shutdown()

    copied = tmp_path / "detached.sqlite3"
    shutil.copyfile(path, copied)
    shutil.rmtree(root)
    detached = RunDB(copied)
    events = detached.events(RUN)
    assert [e["round_index"] for e in events if e["event"] == "planner_round_started"] == [1, 2]
    assert [e["round_index"] for e in events if e["event"] == "planner_decision"] == [1]
    outputs = [e for e in events if e["event"] == "planner_tool_result"]
    assert [(e["round_index"], e["data"]["call_id"], e["data"]["content"]) for e in outputs] == [
        (2, "observed", "local observation"),
    ]
    terminal = _terminal(events)
    assert (terminal["rounds_started"], terminal["rounds_decided"], terminal["rounds"]) == (2, 1, 1)
    assert terminal["planner_failure"] == expected
    assert (terminal["status"], terminal["stop_reason"], terminal["error"]) == (
        "completed",
        "planner_round_budget",
        "",
    )
    assert (terminal["objective_outcome"], terminal["steps_used"], terminal["tool_calls_used"]) == (
        "incomplete", 4, 1,
    )
    for revision, saved, schema in (
        (0, rev0, "base-harness-export-1"),
        (1, rev1, "base-harness-report-rev-1"),
    ):
        assert detached.report(RUN, "json", revision) == saved["json"]
        assert detached.report(RUN, "markdown", revision) == saved["markdown"]
        doc = json.loads(saved["json"])
        assert doc["schema_version"] == schema
        assert (doc["status"], doc["stop_reason"]) == ("completed", "planner_round_budget")
        assert doc["objective_outcome"] == "incomplete" and doc["exit_code"] == 2
        assert doc["settlement"]["assessment"] == "complete"
        assert doc["state"]["round_index"] == 1 and not doc["error"]
        work = doc["state"]["incomplete_work"]
        assert [(w["intent_id"], w["round_index"], w["reason"], w["detail"]) for w in work] == [
            ("planner-round-2", 2, "budget", "2 planner steps, 1 tool calls; " + EXHAUSTED),
        ]
        assert (doc["rounds_started"], doc["rounds_decided"]) == (2, 1)
        assert doc["planner_failure"] == expected
        md = saved["markdown"].decode()
        if revision == 0:
            assert "**시작한 플래너 라운드:** 2" in md
            assert "**결정을 기록한 플래너 라운드:** 1" in md
        else:
            assert "| 시작한 플래너 라운드 | 2 |" in md
            assert "| 결정을 기록한 플래너 라운드 | 1 |" in md
        assert f"`planner_round_budget_exhausted` · 라운드 2 · 설정 {configured}" in md
        assert f"유효 2 · 시도 2 · `{limited_by}`" in md
        restored = detached.result(RUN, revision=revision)
        assert isinstance(restored.planner_failure, PlannerRoundFailure)
        assert restored.planner_failure.code is PlannerRoundFailureCode.BUDGET_EXHAUSTED
        assert restored.planner_failure.limited_by is PlannerRoundLimitSource(limited_by)
        assert to_jsonable(restored.planner_failure) == expected


@pytest.mark.parametrize("tool_limit", [1, 2])
def test_valid_decision_on_last_step_is_recorded(tmp_path, tool_limit):
    manager, planner, _, executed = _manager(
        tmp_path, [_call("observed"), _decision_json("complete", "finished")]
    )
    try:
        spec = _spec()
        spec = replace(spec, constraints=replace(
            spec.constraints, max_planner_tool_calls_per_round=tool_limit,
        ))
        result = manager.run(spec, run_id=RUN)
        assert (result.status.value, result.stop_reason.value) == ("completed", "planner_completed")
        assert result.planner_failure is None
        assert len(planner.calls) == 2 and executed == ["observed"]
        archive = manager.archive(RUN)
        terminal = _terminal(archive.events(RUN))
        doc = json.loads(archive.report(RUN, "json", 0))
        for public in (terminal, doc):
            assert (public["rounds_started"], public["rounds_decided"]) == (1, 1)
            assert public.get("planner_failure") is None
    finally:
        manager.shutdown()


@pytest.mark.parametrize(
    "response,tools,stop_reason,error",
    [
        (_text("{"), True, "planner_error", "malformed plan JSON"),
        (_call("tool-free"), False, "planner_error", "did not finish normally"),
        (
            replace(_call("tool-free"), finish_reason=FinishReason.STOP),
            False,
            "planner_error",
            "must be assistant JSON without tool calls",
        ),
        (
            replace(_call("truncated"), finish_reason=FinishReason.LENGTH),
            True,
            "planner_error",
            "planner decision truncated",
        ),
        (ModelError(EXHAUSTED), True, "planner_error", EXHAUSTED),
        (DeadlineExceeded("synthetic timeout"), True, "deadline_exceeded", "synthetic timeout"),
    ],
)
def test_non_exhaustion_terminal_failures_are_not_classified(
    tmp_path, monkeypatch, response, tools, stop_reason, error
):
    manager, planner, _, executed = _manager(tmp_path, [response])
    if not tools:
        factory = manager._factory

        def tool_free_factory(*args):
            engine = factory(*args)
            # The app otherwise replaces the empty tool selection with a default.
            engine._default_planner_tools = ()
            return engine

        monkeypatch.setattr(manager, "_factory", tool_free_factory)
    try:
        result = manager.run(
            _spec(configured=1, total=1, planner_tools=("observe",) if tools else ()), run_id=RUN
        )
        assert result.stop_reason.value == stop_reason
        assert error in result.error
        assert result.planner_failure is None
        assert len(planner.calls) == 1 and not executed
        assert bool(planner.calls[0][1]) == tools
        archive = manager.archive(RUN)
        terminal = _terminal(archive.events(RUN))
        doc = json.loads(archive.report(RUN, "json", 0))
        for public in (terminal, doc):
            assert (public["rounds_started"], public["rounds_decided"]) == (1, 0)
            assert public.get("planner_failure") is None
    finally:
        manager.shutdown()


def test_validation_retry_budget_stop_keeps_total_usage_and_existing_error_event(tmp_path):
    manager, planner, _, executed = _manager(
        tmp_path, [_call("observed"), _text("{"), _call("not-executed")],
    )
    # Exercise the alternate rev-0 publisher with observed values.
    manager._on_run_complete = None
    try:
        result = manager.run(_spec(configured=3), run_id=RUN)
        expected = _failure(1, 3, 3, 1, "round")
        assert to_jsonable(result.planner_failure) == expected
        assert result.stop_reason.value == "planner_round_budget" and not result.error
        assert result.settlement["assessment"] == "incomplete" and result.exit_code == 2
        assert len(planner.calls) == 3 and executed == ["observed"]
        assert (result.state.steps_used, result.state.tool_calls_used) == (3, 1)
        detail = result.state.incomplete_work[0].detail
        assert detail.startswith("3 planner steps, 1 tool calls; malformed plan JSON:")
        assert detail.endswith(f"; retry failed: {EXHAUSTED}")
        archive = manager.archive(RUN)
        events = archive.events(RUN)
        errors = [event["data"] for event in events if event["event"] == "model_error"]
        assert [(e["phase"], e["retrying"]) for e in errors] == [
            ("planner_decision_validation", True),
            ("planner_decision_retry", False),
        ]
        doc = json.loads(archive.report(RUN, "json", 0))
        for public in (doc, _terminal(events)):
            assert (public["rounds_started"], public["rounds_decided"]) == (1, 0)
            assert public["planner_failure"] == expected
        md = archive.report(RUN, "markdown", 0).decode()
        assert "**rounds_started:** 1" in md and "**rounds_decided:** 0" in md
        assert "**planner_failure:** `planner_round_budget_exhausted`" in md
        assert "**effective_limit:** `3`" in md and "**attempt_limit:** `1`" in md
    finally:
        manager.shutdown()


def test_trailing_json_characters_are_rejected_then_retried_without_repair(tmp_path):
    valid = _decision_json("complete", "finished")
    manager, planner, _, executed = _manager(
        tmp_path,
        [_text(valid.message.content + "]}"), valid],
    )
    try:
        result = manager.run(_spec(configured=3), run_id=RUN)
        assert result.stop_reason.value == "planner_completed"
        assert result.state.steps_used == 2
        assert len(planner.calls) == 2 and not executed
        retry_messages = planner.calls[1][0]
        assert retry_messages[-2].content == valid.message.content + "]}"
        assert "trailing characters" in retry_messages[-1].content
        errors = [
            event["data"] for event in manager.archive(RUN).events(RUN)
            if event["event"] == "model_error"
        ]
        assert len(errors) == 1
        assert errors[0]["phase"] == "planner_decision_validation"
        assert "Extra data" in errors[0]["error"]
    finally:
        manager.shutdown()


def test_defensive_conversation_fallthrough_is_not_typed_as_exhaustion(tmp_path, monkeypatch):
    # Positive validated limits normally make this branch unreachable; force only this module's
    # loop to fall through so the same error text cannot accidentally drive classification.
    monkeypatch.setattr(iterative, "range", lambda *args: (), raising=False)
    manager, planner, _, executed = _manager(tmp_path, [])
    try:
        result = manager.run(_spec(), run_id=RUN)
        assert (result.stop_reason.value, result.error) == ("planner_error", EXHAUSTED)
        assert result.planner_failure is None
        assert not planner.calls and not executed
        terminal = _terminal(manager.archive(RUN).events(RUN))
        assert (terminal["rounds_started"], terminal["rounds_decided"]) == (1, 0)
        assert terminal.get("planner_failure") is None
    finally:
        manager.shutdown()


def test_legacy_report_is_read_without_backfilling_counts_or_rewriting_bytes(tmp_path):
    path = tmp_path / "run.sqlite3"
    db = RunDB(path)
    db.initialize(RUN)
    ledger = SettlementStore(path)
    ledger.start(RUN, Criteria())
    decision = ledger.settle(RUN, "failed", "planner_error")
    old_json = (
        b'{"schema_version":"base-harness-export-1","run_id":"synthetic-job",'
        b'"objective":{"objective":"Legacy synthetic run"},"status":"failed",'
        b'"stop_reason":"planner_error","settlement":{"id":"%s"},'
        b'"state":{"run_id":"synthetic-job","round_index":7}}\n' % decision["id"].encode()
    )
    old_markdown = "# Legacy synthetic report\n\n- **탐색 라운드:** 7\n".encode()
    db.publish(RUN, 0, {"run_id": RUN, "revision": 0}, old_json, old_markdown, previous=None)
    restored = db.result(RUN, revision=0)
    assert restored.state.round_index == 7 and restored.exit_code == 1
    assert all(getattr(restored, key) is None for key in FIELDS)
    with TrafficStore(path) as traffic:
        revision = TrafficReporter(traffic)(restored, out_dir=tmp_path, auto_discover=False)
    assert revision.revision == 1
    assert db.report(RUN, "json", 0) == old_json
    assert db.report(RUN, "markdown", 0) == old_markdown
    _assert_unobserved(db, revision=1)


def test_manager_exception_summary_does_not_invent_counts(tmp_path):
    manager, _, _, _ = _manager(tmp_path, [_decision_json("complete", "finished")])

    def fail_publish(result, directory):
        assert result.rounds_started == 1
        raise OSError("synthetic publication failure")

    manager._on_run_complete = fail_publish
    try:
        result = manager.run(_spec(), run_id=RUN)
        assert result.status.value == "failed"
        assert all(getattr(result, key) is None for key in FIELDS)
        archive = manager.archive(RUN)
        assert all(_terminal(archive.events(RUN)).get(key) is None for key in FIELDS)
        _assert_unobserved(archive)
    finally:
        manager.shutdown()


def test_queued_cancel_summary_does_not_invent_counts(tmp_path, monkeypatch):
    manager, planner, _, _ = _manager(
        tmp_path, [_decision_json("complete", "first run finished")], max_concurrent_runs=1
    )
    started, release = Event(), Event()
    complete = planner.complete

    def block(*args):
        started.set()
        assert release.wait(timeout=5)
        return complete(*args)

    monkeypatch.setattr(planner, "complete", block)
    try:
        manager.start_run(_spec(), run_id="first-job", background=True)
        assert started.wait(timeout=5)
        manager.start_run(_spec(), run_id=RUN, background=True)
        assert manager.cancel_run(RUN).status.value == "cancelled"
        archive = manager.archive(RUN)
        events = archive.events(RUN)
        assert not any(event["event"] == "planner_round_started" for event in events)
        assert all(_terminal(events).get(key) is None for key in FIELDS)
        _assert_unobserved(archive)
    finally:
        release.set()
        manager.shutdown()
