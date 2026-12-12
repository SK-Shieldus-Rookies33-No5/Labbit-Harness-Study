"""Iter43 slice C: what a run publishes about its discoveries (RFC 3.3 seal, 4.1, 6.2).

Contract owners: `discovery_release.release_public_state` / `withhold_all_discoveries` / rule D,
the seal in `engine/runtime.py` (`_RunAccumulator.seal_release`), the snapshot observer, and
the planner trace (`ui_node_trace.read_node_trace` with `trace_decision_content`, served by
`UiJobService.get_node_trace`).

What a user would observe if it broke: a failed run's report, status view, result artifacts or
event log names a discovery or quotes it in a decision text or in the run's `error`; the owner's
planner trace shows a decision text every other surface withheld; or, for the twins, a clean
run loses its discoveries and decision texts.

Publication is checked on a closed `run.sqlite3` that is copied to a separate folder and opened
there (AGENTS.md); the expectations are literal markers and IDs fixed below.
"""

from __future__ import annotations

import json
import os
import shutil
import sqlite3
from contextlib import closing
from pathlib import Path
from typing import Any

import pytest
from discovery_release_support import (
    RUN,
    AppModel,
    ScriptPlanner,
    ScriptWorker,
    call_reply,
    complete,
    continue_,
    decision_text,
    intent,
    intent_body,
    policy,
    record,
    text_reply,
)

from base_harness.app import Harness
from base_harness.config import HarnessConfig, PolicyConfig
from base_harness.discovery_release import WITHHELD_TEXT, trace_decision_content
from base_harness.engine import ExplorationEngine, RunManager
from base_harness.engine.run_state import _RunAccumulator
from base_harness.errors import ModelError
from base_harness.model import exchanges
from base_harness.run_db import NAME as RUN_DB_NAME
from base_harness.run_db import RunDB
from base_harness.tools.builtin import record_discovery_tool
from base_harness.types import (
    EngineEventType,
    EngineRunResult,
    ObjectiveSpec,
    PlannerAction,
    RunConstraints,
    RunLifecycleStatus,
    ScopeSpec,
    ToolSpec,
    discovery_id,
    to_jsonable,
)
from base_harness.ui_node_trace import read_node_trace

VALUE = "https://t.test/MRKVALUE-7731/admin"
NOTE = "linked from MRKNOTE-5512 footer"
ITEM = record(VALUE, note=NOTE, intent="i1", worker="w-i1")
QUIET = "Assess the routes the first worker found"


TOOLS_READ = "read"


def _app_run(
    tmp_path: Path, planner_replies, workers, *, stop_on_worker_failure: bool = False,
    raising: bool = False, monkeypatch: pytest.MonkeyPatch | None = None,
) -> dict[str, Any]:
    """One run through the application (custom-tool assembly, its release policy and ledger,
    the real planner and worker loop), published by the run manager into `run.sqlite3`."""
    model = AppModel(planner_replies, workers)
    tools = [
        ToolSpec(TOOLS_READ, "Read", {"type": "object", "properties": {
            "target": {"type": "string"}}}, lambda _args, _ctx: "observed"),
        record_discovery_tool(),
    ]
    harness = Harness(
        HarnessConfig(capture_model_exchanges=False, log_dir=tmp_path / "runs",
                      policy=PolicyConfig(allowed_hosts=("t.test",))),
        model=model, tools=tools,
    )
    if raising:
        assert monkeypatch is not None
        original = _RunAccumulator.record_summary
        calls = {"n": 0}

        def record_then_raise(self, *args, **kwargs):
            calls["n"] += 1
            if calls["n"] == 2:
                raise RuntimeError("engine fault")
            return original(self, *args, **kwargs)

        monkeypatch.setattr(_RunAccumulator, "record_summary", record_then_raise)
    manager = harness.create_manager(max_concurrent_runs=1)
    results: list[EngineRunResult] = []
    try:
        manager.start_run(
            ObjectiveSpec(
                "find things", scope=ScopeSpec(target_urls=("https://t.test/",)),
                constraints=RunConstraints(
                    max_rounds=4, stop_on_worker_failure=stop_on_worker_failure,
                ),
            ),
            run_id=RUN, after_run=lambda result, _path: results.append(result),
        )
        snapshot = manager.get_snapshot(RUN)
        live_state = manager.get_state(RUN)
    finally:
        manager.shutdown()
    copied = tmp_path / "copied"
    copied.mkdir()
    shutil.copy2(tmp_path / "runs" / RUN / RUN_DB_NAME, copied / RUN_DB_NAME)
    db = RunDB(copied / RUN_DB_NAME)
    report = db.report(RUN, "json")
    return {
        "model": model,
        "result": results[0] if results else None,
        "snapshot": snapshot,
        "live_state": live_state,
        "db": db,
        "report": report if isinstance(report, bytes) else str(report).encode(),
        "events": db.events(RUN),
        "archived": db.result(RUN),
    }


ID = ITEM.discovery_id
P1 = [
    call_reply(("c1", TOOLS_READ, {"target": "x"})),
    call_reply(("d1", "record_discovery", {
        "kind": "url", "value": VALUE, "note": NOTE, "source_call_id": "c1",
    })),
    text_reply("recorded"),
]
LOOK = decision_text("continue", "look", [intent_body("p1")])
ROUTE = decision_text("continue", QUIET, [intent_body("p2", discovery_ids=[ID])])
ABORT_QUOTING = decision_text(
    "abort", f"stopping after {VALUE[:300]}", stop_reason=f"see {NOTE}",
)


def _rows_text(db: RunDB) -> str:
    with closing(sqlite3.connect(db.path)) as conn:
        rows = conn.execute("SELECT body FROM public_events").fetchall()
    return "\n".join(str(row[0]) for row in rows)


def _discovery_free(state, *, value: bool = True) -> bool:
    """No record, no discovery ID, no discovery node; and, unless `value` is False, no copy of
    the value anywhere in the state (a failed worker's own error text is out of rule D)."""
    blob = json.dumps(to_jsonable(state), ensure_ascii=False)
    return (
        (not value or VALUE not in blob) and ITEM.discovery_id not in blob
        and not any(n.node_id.startswith("discovery:") for n in state.nodes)
        and not any(s.discoveries for s in state.summaries)
    )


# ------------------------------------------------------------------ C-14 (a): planner ABORT


def _check_failed_publication(seen: dict[str, Any], *, value: bool = True) -> None:
    result, archived = seen["result"], seen["archived"]
    assert result.status is RunLifecycleStatus.FAILED
    for state in (result.state, seen["live_state"], archived.state):
        assert _discovery_free(state, value=value)
        assert state.discovery_withheld_count == 1
    assert not any(
        a.summary.discoveries for a in result.worker_artifacts.values() if a.summary
    )
    assert seen["snapshot"].error == result.error == archived.error


def test_c14a_a_planner_abort_that_quotes_a_record_publishes_neither_record_nor_text(
    tmp_path,
):
    seen = _app_run(tmp_path, [LOOK, ROUTE, ABORT_QUOTING],
                    {"p1": P1, "p2": [text_reply("done")]})
    _check_failed_publication(seen)
    result = seen["result"]
    assert result.stop_reason.value == "planner_aborted"
    for state in (result.state, seen["live_state"], seen["archived"].state):
        aborting = state.decisions[-1]
        assert (aborting.summary, aborting.stop_reason) == (WITHHELD_TEXT, WITHHELD_TEXT)
        assert (aborting.round_index, aborting.action) == (3, PlannerAction.ABORT)
        assert state.decisions[1].summary == QUIET  # quotes no record: kept
    assert result.error == WITHHELD_TEXT
    finished = [e for e in seen["events"] if e["event"] == "engine_run_finished"]
    assert finished[-1]["data"]["error"] == WITHHELD_TEXT
    decision_events = [e for e in seen["events"] if e["event"] == "planner_decision"]
    assert decision_events[-1]["data"]["summary"] == WITHHELD_TEXT
    assert decision_events[-1]["data"]["stop_reason"] == WITHHELD_TEXT
    for marker in ("MRKVALUE-7731", "MRKNOTE-5512"):
        assert marker.encode() not in seen["report"]
        assert marker not in _rows_text(seen["db"])


def test_c14a_twin_an_abort_quoting_no_record_keeps_its_texts(tmp_path):
    seen = _app_run(tmp_path, [
        LOOK, ROUTE,
        decision_text("abort", "nothing more to do", stop_reason="budget feels spent"),
    ], {"p1": P1, "p2": [text_reply("done")]})
    _check_failed_publication(seen)
    result = seen["result"]
    aborting = result.state.decisions[-1]
    assert (aborting.summary, aborting.stop_reason) == (
        "nothing more to do", "budget feels spent",
    )
    assert result.error == "budget feels spent"
    decision_events = [e for e in seen["events"] if e["event"] == "planner_decision"]
    assert decision_events[-1]["data"]["summary"] == "nothing more to do"
    assert decision_events[-1]["data"]["stop_reason"] == "budget feels spent"


# ------------------------------------------------------------------ C-14 (b): worker failure


def test_c14b_a_worker_failure_quoting_the_value_publishes_no_record(tmp_path):
    seen = _app_run(
        tmp_path, [LOOK, ROUTE, decision_text("complete", "done")],
        {"p1": P1, "p2": [ModelError(f"upstream refused {VALUE}")]},
        stop_on_worker_failure=True,
    )
    _check_failed_publication(seen, value=False)
    assert seen["result"].stop_reason.value == "worker_failed"
    assert seen["result"].error == WITHHELD_TEXT
    assert ID.encode() not in seen["report"]
    assert ID not in _rows_text(seen["db"])
    # Not covered (RFC 6.2, S-2/S-24): the worker's own error text in its summary and in
    # `incomplete_work` is model text of another section and is not passed through rule D.
    rows = [(LOOK, "accepted"), (ROUTE, "accepted")]
    planner = _trace(tmp_path, seen, rows)["planner"]
    blob = json.dumps(planner["turns"], ensure_ascii=False)
    assert "MRKVALUE-7731" not in blob and ID not in blob


# ------------------------------------------------------------------ C-14 (c): engine exception


def test_c14c_an_exception_inside_the_engine_publishes_no_record(tmp_path, monkeypatch):
    seen = _app_run(
        tmp_path, [LOOK, ROUTE, decision_text("complete", "done")],
        {"p1": P1, "p2": [text_reply("done")]}, raising=True, monkeypatch=monkeypatch,
    )
    assert seen["snapshot"].status is RunLifecycleStatus.FAILED
    # The manager publishes the state it holds: the failure projection the engine installed
    # over its last snapshot before the exception left it.
    held = seen["live_state"]
    assert _discovery_free(held) and held.discovery_withheld_count == 1
    assert _discovery_free(seen["archived"].state)
    assert b"MRKVALUE-7731" not in seen["report"]
    assert ID.encode() not in seen["report"]
    assert "MRKVALUE-7731" not in _rows_text(seen["db"])
    # The archive holds the manager's failure receipt; its trace is restricted.
    rows = [(LOOK, "accepted"), (ROUTE, "accepted"),
            (decision_text("continue", f"next after {VALUE}"), "accepted")]
    for state in ("archived", "live"):
        planner = _trace(tmp_path / state, {**seen, "live": seen["live_state"]}, rows,
                         state=state)["planner"]
        blob = json.dumps(planner, ensure_ascii=False)
        assert "MRKVALUE-7731" not in blob and ID not in blob


# ------------------------------------------------------------------ C-14 (d) and twins


def test_c14d_a_seal_that_cannot_verify_coverage_publishes_nothing(tmp_path):
    class _Sink:
        def count(self, *, run_id: str, source: str | None = None) -> int:
            return 0 if source else 1  # one durable capture the index never counted

    worker = ScriptWorker(records={"i1": (ITEM,)})

    def late_gap(state):
        seen_store.set_durable_sink(_Sink())
        return complete(2)

    release, seen_store = policy()
    planner = ScriptPlanner([continue_(1, "look", intent("i1")), late_gap])
    manager = RunManager(
        ExplorationEngine(planner, worker, discovery_release=release),
        out_dir=tmp_path / "runs",
    )
    results: list[EngineRunResult] = []
    try:
        manager.start_run(
            ObjectiveSpec("x", constraints=RunConstraints(max_rounds=3)), run_id=RUN,
            after_run=lambda result, _p: results.append(result),
        )
    finally:
        manager.shutdown()
    assert results[0].status is RunLifecycleStatus.COMPLETED
    assert _discovery_free(results[0].state)
    assert results[0].state.discovery_withheld_count == 1


@pytest.mark.parametrize("ending", ["completed", "cancelled"])
def test_c14_twins_a_completed_or_cancelled_run_publishes_the_record(tmp_path, ending):
    worker = ScriptWorker(records={"i1": (ITEM,)})
    last = complete(2)
    if ending == "cancelled":
        from base_harness.engine import CancellationToken

        token = CancellationToken()

        def cancel(state):
            token.cancel("operator")
            return continue_(2, QUIET)

        last = cancel
    release, store = policy()
    planner = ScriptPlanner([continue_(1, "look", intent("i1")), last])
    engine = ExplorationEngine(planner, worker, discovery_release=release)
    kwargs = {"cancel_token": token} if ending == "cancelled" else {}
    result = engine.run(
        ObjectiveSpec("x", constraints=RunConstraints(max_rounds=3)), run_id=RUN, **kwargs
    )
    assert result.status.value == ending
    assert [d for s in result.state.summaries for d in s.discoveries] == [ITEM]
    assert [
        d for a in result.worker_artifacts.values() if a.summary for d in a.summary.discoveries
    ] == [ITEM]
    (node,) = [n for n in result.state.nodes if n.node_id == f"discovery:{ITEM.discovery_id}"]
    assert node.label == f"url {VALUE}"
    assert result.state.discovery_withheld_count == 0


# ------------------------------------------------------------------ C-8: artifacts, graph, text


def test_c8_a_withheld_record_leaves_artifacts_graph_ids_and_decision_texts(tmp_path):
    release, store = policy()

    def withdraw_then_route(state):
        store.register_run_secrets(RUN, "MRKVALUE-7731")
        decision = continue_(
            2, f"follow {VALUE}", intent("i2", discovery_ids=(ITEM.discovery_id,)),
        )
        from dataclasses import replace

        return replace(decision, stop_reason=f"because {NOTE}")

    planner = ScriptPlanner([continue_(1, QUIET, intent("i1")), withdraw_then_route,
                             complete(3)])
    worker = ScriptWorker(records={"i1": (ITEM,)})
    events: list[Any] = []
    result = ExplorationEngine(planner, worker, discovery_release=release).run(
        ObjectiveSpec("x", constraints=RunConstraints(max_rounds=4)), run_id=RUN,
        on_event=events.append,
    )
    state = result.state
    assert result.status is RunLifecycleStatus.COMPLETED
    assert _discovery_free(state)
    assert not any(e.source_id.startswith("discovery:") or e.target_id.startswith("discovery:")
                   for e in state.edges)
    assert not any(
        ITEM.discovery_id in item.discovery_ids for d in state.decisions for item in d.intents
    )
    second = state.decisions[1]
    assert (second.summary, second.stop_reason) == (WITHHELD_TEXT, WITHHELD_TEXT)
    assert state.decisions[0].summary == QUIET  # quotes neither: kept
    emitted = [e for e in events if e.event == EngineEventType.PLANNER_DECISION.value]
    assert emitted[1].data["summary"] == WITHHELD_TEXT
    assert emitted[1].data["stop_reason"] == WITHHELD_TEXT
    # Twin: released, the record and both texts stay.
    release, store = policy()
    planner = ScriptPlanner([
        continue_(1, QUIET, intent("i1")),
        continue_(2, f"follow {VALUE}", intent("i2", discovery_ids=(ITEM.discovery_id,))),
        complete(3),
    ])
    result = ExplorationEngine(planner, ScriptWorker(records={"i1": (ITEM,)}),
                               discovery_release=release).run(
        ObjectiveSpec("x", constraints=RunConstraints(max_rounds=4)), run_id=RUN,
    )
    assert result.state.decisions[1].summary == f"follow {VALUE}"
    assert result.state.decisions[1].intents[0].discovery_ids == (ITEM.discovery_id,)
    assert any(n.node_id == f"discovery:{ITEM.discovery_id}" for n in result.state.nodes)


# ------------------------------------------------------------------ C-13: publication


CLEAN = "https://t.test/clean-page"
LATE = "https://t.test/MRKLATE-4410"


def test_c13_a_published_report_holds_the_clean_record_and_the_withheld_count(tmp_path):
    holder: dict[str, Any] = {}

    def register_then_complete() -> str:
        holder["harness_store"].register_run_secrets(RUN, "MRKLATE-4410")
        return decision_text("complete", "done")

    worker = [
        call_reply(("c1", TOOLS_READ, {"target": "x"})),
        call_reply(("d1", "record_discovery", {
            "kind": "url", "value": CLEAN, "source_call_id": "c1"})),
        call_reply(("d2", "record_discovery", {
            "kind": "url", "value": LATE, "source_call_id": "c1"})),
        text_reply("recorded"),
    ]
    original_init = Harness.__init__

    def keep_store(self, *args, **kwargs):
        original_init(self, *args, **kwargs)
        holder["harness_store"] = self._store

    with pytest.MonkeyPatch.context() as patch:
        patch.setattr(Harness, "__init__", keep_store)
        seen = _app_run(tmp_path, [LOOK, register_then_complete], {"p1": worker})
    assert seen["result"].status is RunLifecycleStatus.COMPLETED
    document = json.loads(seen["report"])
    rows = [
        (d["discovery_id"], d["value"], d["source_call_id"])
        for s in document["state"]["summaries"] for d in s.get("discoveries", [])
    ]
    assert rows == [(discovery_id("url", CLEAN), CLEAN, "c1")]
    assert document["state"]["discovery_withheld_count"] == 1
    assert b"MRKLATE-4410" not in seen["report"]
    assert discovery_id("url", LATE).encode() not in seen["report"]
    assert "MRKLATE-4410" not in _rows_text(seen["db"])
    # The node of the clean record keeps today's label.
    labels = [n["label"] for n in document["state"]["nodes"] if n["kind"] == "discovery"]
    assert labels == [f"url {CLEAN}"]


def test_c13_an_earlier_revision_with_a_display_preview_restores_byte_identically(tmp_path):
    """Published revisions are immutable: a 240-char preview stays exactly as published."""
    preview = "https://t.test/" + "p" * 225 + "... [truncated 360 chars]"
    worker = [
        call_reply(("c1", TOOLS_READ, {"target": "x"})),
        call_reply(("d1", "record_discovery", {
            "kind": "url", "value": preview, "source_call_id": "c1"})),
        text_reply("recorded"),
    ]
    seen = _app_run(tmp_path, [LOOK, decision_text("complete", "done")], {"p1": worker})
    original = RunDB(tmp_path / "runs" / RUN / RUN_DB_NAME).report(RUN, "json")
    assert seen["report"] == (original if isinstance(original, bytes) else original.encode())
    assert preview.encode() in seen["report"]


# ------------------------------------------------------------------ C-14: the planner trace


def _normalized(content: str) -> bytes:
    return json.dumps({
        "message": {"role": "assistant", "content": content, "tool_calls": []},
        "finish_reason": "stop", "model": "m-1", "latency_s": 1.0, "usage": None,
        "reasoning": "",
    }, ensure_ascii=False).encode()


def _write_exchanges(run_dir: Path, contents: list[tuple[str, str]]) -> None:
    private = run_dir / "private"
    private.mkdir(mode=0o700, exist_ok=True)
    path = private / "model_exchanges.sqlite3"
    with closing(sqlite3.connect(path)) as db, db:
        db.execute(exchanges._SCHEMA)
        db.execute("PRAGMA user_version=1")
        db.executemany(
            "INSERT INTO attempts(seq, logical_call_id, attempt, phase, request_body, "
            "request_bytes, request_redactions, response_state, response_body, "
            "normalized_response, disposition) VALUES(?,?,?,?,?,?,'[]','received',?,?,?)",
            [(seq, f"p-{seq}", 1, "planner_decision", b"{}", 2, b"{}", _normalized(text),
              disposition)
             for seq, (text, disposition) in enumerate(contents, start=1)],
        )
    os.chmod(path, 0o600)


REJECTED = '{"action": "continue", "summary": "about ' + VALUE[:300] + '", "intents": ['
# The texts the planner returned in the ABORT run, in order, plus one attempt the planner
# client rejected (invalid JSON quoting the shown text).
_TRACE_ROWS = [
    (LOOK, "accepted"), (ROUTE, "accepted"), (REJECTED, "rejected"), (ABORT_QUOTING, "accepted"),
]


def _trace(tmp_path: Path, seen: dict[str, Any], rows, *, state="archived") -> dict:
    run_dir = tmp_path / "trace-run"
    run_dir.mkdir(parents=True)
    _write_exchanges(run_dir, rows)
    public_state = (
        seen["archived"].state if state == "archived"
        else seen["live_state"] if state == "live" else None
    )
    return read_node_trace(
        run_dir, RUN, seen["events"], scope="planner", public_state=public_state,
    )


def test_c14_trace_of_a_failed_abort_shows_only_what_the_public_state_shows(tmp_path):
    seen = _app_run(tmp_path, [LOOK, ROUTE, ABORT_QUOTING],
                    {"p1": P1, "p2": [text_reply("done")]})
    trace = _trace(tmp_path, seen, _TRACE_ROWS)["planner"]
    blob = json.dumps(trace, ensure_ascii=False)
    for marker in ("MRKVALUE-7731", "MRKNOTE-5512", ID):
        assert marker not in blob
    contents = [json.loads(t["content"]) if t["content"].startswith("{") else t["content"]
                for t in trace["turns"]]
    assert contents[0] == {"action": "continue", "summary": "look", "intent_count": 1}
    # Its intents name the record's ID; only their number is shown.
    assert contents[1] == {"action": "continue", "summary": QUIET, "intent_count": 1}
    assert contents[2] == WITHHELD_TEXT  # rejected, invalid JSON
    assert contents[3] == {
        "action": "abort", "proposed_outcome": "incomplete", "summary": WITHHELD_TEXT,
        "stop_reason": WITHHELD_TEXT, "intent_count": 0,
    }
    assert [t["round_index"] for t in trace["turns"]][:2] == [1, 2]
    # Read with no state: both fields of every turn are withheld.
    blind = _trace(tmp_path / "blind", seen, _TRACE_ROWS, state=None)["planner"]
    for turn in blind["turns"]:
        if turn["content"].startswith("{"):
            assert json.loads(turn["content"])["summary"] == WITHHELD_TEXT


@pytest.mark.parametrize("ending", ["completed", "failed_without_discovery"])
def test_c14_trace_twins_an_open_run_keeps_every_turn_byte_for_byte(tmp_path, ending):
    if ending == "completed":
        replies = [LOOK, decision_text("complete", "done")]
        workers = {"p1": P1}
    else:
        replies = [LOOK, decision_text("abort", "nothing found", stop_reason="give up")]
        workers = {"p1": [text_reply("nothing")]}
    seen = _app_run(tmp_path, replies, workers)
    rows = [(LOOK, "accepted"), (REJECTED, "rejected"), (replies[1], "accepted")]
    trace = _trace(tmp_path, seen, rows)["planner"]
    assert [t["content"] for t in trace["turns"]] == [text for text, _ in rows]


def test_c14_trace_an_abort_quoting_no_record_shows_both_texts(tmp_path):
    quiet_abort = decision_text("abort", "nothing more to do", stop_reason="budget feels spent")
    seen = _app_run(tmp_path, [LOOK, ROUTE, quiet_abort],
                    {"p1": P1, "p2": [text_reply("done")]})
    (turn,) = _trace(tmp_path, seen, [(quiet_abort, "accepted")])["planner"]["turns"]
    assert json.loads(turn["content"]) == {
        "action": "abort", "proposed_outcome": "incomplete", "summary": "nothing more to do",
        "stop_reason": "budget feels spent", "intent_count": 0,
    }


def test_trace_projection_drops_every_other_key():
    content = json.dumps({"action": "continue", "summary": "s", "extra": VALUE,
                          "intents": [{"discovery_ids": [ITEM.discovery_id]}]})
    out = json.loads(trace_decision_content(content, {"decisions": [{"summary": "s"}],
                                                        "discovery_withheld_count": 1}))
    assert out == {"action": "continue", "summary": "s", "intent_count": 1}
