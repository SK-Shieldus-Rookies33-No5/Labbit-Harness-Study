"""Local CSV/summary producers; no model, server, proxy, target or tool execution."""

import json
import sqlite3
from concurrent.futures import ThreadPoolExecutor
from dataclasses import replace
from pathlib import Path
from threading import Event
from types import SimpleNamespace

import pytest
from test_time_budgets import FakePlanner, FakeWorker, _continue, _task

from base_harness.app import _write_engine_reports
from base_harness.engine import CancellationToken, ExplorationEngine, RunManager
from base_harness.run_db import NAME, RunDB
from base_harness.run_plan import main
from base_harness.server.api import (
    _parse_start_run,
    _RunHttpHandler,
    _serialize_result,
    _serialize_snapshot,
)
from base_harness.settlement import Criteria, IntegrityError, Rule, SettlementStore, digest
from base_harness.types import (
    EngineRunResult,
    EngineStopReason,
    ExplorationState,
    ExportFormat,
    ObjectiveSpec,
    PlannerAction,
    PlannerDecision,
    RunLifecycleStatus,
    StopReason,
)

CSV = b"name\nAda\n"
EMPTY = b"name\n"
RULE = Rule("table", "csv", allow_empty=True, columns=("name",))
SUMMARY = Rule("summary", "summary", allow_empty=True, source="table")
EXTRA = Rule("extra", "csv", required=False, columns=("tag",))
CRITERIA = Criteria((RULE, SUMMARY, EXTRA))


def summary(data=CSV, rows=1):
    return json.dumps({"source_sha256": digest(data), "rows": rows}).encode()


def send(store, artifact="table", data=CSV, **options):
    defaults = dict(origin="job", attempt=f"worker-{artifact}", sha256=digest(data), completed=True)
    return store.receive("job", artifact, data=data, **(defaults | options))


def start(tmp_path, criteria=CRITERIA):
    store = SettlementStore(tmp_path / NAME)
    RunDB(store.path).initialize("job")
    store.start("job", criteria)
    return store


def finish(store, status="completed"):
    return store.settle("job", status, "planner_completed" if status == "completed" else status)


def test_bola_coverage_omission_prevents_complete_settlement(tmp_path):
    store = start(tmp_path)
    send(store, "table", CSV)
    send(store, "summary", summary())
    decision = store.settle(
        "job", "completed", "planner_completed",
        coverage_unfinished=("bola-candidate-cap:worker",),
    )
    assert decision["validations"]["table"] == "valid"
    assert decision["validations"]["summary"] == "valid"
    assert decision["assessment"] == "incomplete"
    assert decision["reason"] == "coverage_unfinished"
    assert decision["objective_outcome"] == "incomplete"
    assert decision["unfinished"] == ["bola-candidate-cap:worker"]


def test_general_inventory_without_bola_obligation_can_achieve(tmp_path):
    store = start(tmp_path)
    send(store, "table", CSV)
    send(store, "summary", summary())
    decision = finish(store)
    assert decision["validations"]["table"] == "valid"
    assert decision["validations"]["summary"] == "valid"
    assert decision["assessment"] == "complete"
    assert decision["objective_outcome"] == "achieved"


def test_manager_first_settlement_requires_worker_completion(tmp_path):
    class ReceiptOnly:
        def run(self, spec, *, run_id, settlement_store, **kwargs):
            send(settlement_store)
            return EngineRunResult(run_id, spec, RunLifecycleStatus.COMPLETED,
                                   EngineStopReason.PLANNER_COMPLETED, ExplorationState(run_id))

    manager = RunManager(lambda *_: ReceiptOnly(), out_dir=tmp_path)
    try:
        spec = ObjectiveSpec("offline", criteria=Criteria((RULE,)),
                             required_work={"delivery": ("writer",)})
        result = manager.run(spec, run_id="job")
        assert result.exit_code == 2
        assert result.settlement["validations"]["table"] == "valid"
        assert tuple(result.settlement["unfinished"]) == ("delivery",)
    finally:
        manager.shutdown()


def test_exception_during_failure_publication_leaves_no_verdict(tmp_path, monkeypatch):
    def unavailable(*args):
        raise OSError("offline fault injection")

    monkeypatch.setattr(RunDB, "publish_summary", unavailable)
    manager = RunManager(unavailable, out_dir=tmp_path)
    try:
        snap = manager.start_run("offline", run_id="job")
        assert snap.status is RunLifecycleStatus.FAILED
        assert snap.objective_outcome is None
        assert manager.archive("job").outcome("job") is None
        assert manager.archive("job").history("job") == []
    finally:
        manager.shutdown()


def test_status_rejects_malformed_published_decision(tmp_path, capsys):
    store = start(tmp_path)
    finish(store)
    assert main(["status", str(tmp_path)]) == 2
    capsys.readouterr()
    with store._tx() as db:
        db.execute("UPDATE decisions SET body='{}'")
    assert main(["status", str(tmp_path)]) == 64
    assert capsys.readouterr().out == ""


@pytest.mark.parametrize(
    "case,reason,validation",
    [
        ("missing", "required_evidence_unverified", "missing"),
        ("wrong_run", "required_evidence_unverified", "invalid"),
        ("hash", "required_evidence_unverified", "invalid"),
        ("rows", "required_evidence_unverified", "invalid"),
        ("wrong_source", "inconsistent_set", "valid"),
        ("good", "verified", "valid"),
    ],
)
def test_summary_evidence(tmp_path, case, reason, validation):
    store = start(tmp_path)
    send(store)
    if case != "missing":
        data = summary(EMPTY if case == "wrong_source" else CSV, 42 if case == "rows" else 1)
        options = (
            {"origin": "other"}
            if case == "wrong_run"
            else {"sha256": "zzz"}
            if case == "hash"
            else {}
        )
        send(store, "summary", data, **options)
    d = finish(store)
    assert (d["reason"], d["validations"]["summary"]) == (reason, validation)
    assert d["objective_outcome"] == ("achieved" if case == "good" else "incomplete")


@pytest.mark.parametrize(
    "completed,allowed,outcome",
    [(True, True, "achieved"), (False, True, "incomplete"), (True, False, "incomplete")],
)
def test_negative_requires_performed_and_allowed(tmp_path, completed, allowed, outcome):
    rule = Rule("table", "csv", columns=("name",), allow_empty=allowed)
    store = start(tmp_path, Criteria((rule,)))
    send(store, data=EMPTY, completed=completed)
    d = finish(store)
    assert d["objective_outcome"] == outcome
    assert d["validations"]["table"] == ("valid_empty" if outcome == "achieved" else "invalid")


@pytest.mark.parametrize(
    "selection,reason", [("unique", "conflicting_results"), ("lowest_hash", "verified")]
)
def test_select_coherent_set_before_tiebreak(tmp_path, selection, reason):
    store = start(tmp_path, Criteria((RULE, SUMMARY), selection))
    for data in (CSV, EMPTY, CSV):
        send(store, data=data)
        send(store, "summary", summary(data, int(data == CSV)))
    d = finish(store)
    assert d["reason"] == reason
    if selection == "lowest_hash":
        chosen = min((CSV, EMPTY), key=digest)
        assert d["selected"] == {
            "table": digest(chosen),
            "summary": digest(summary(chosen, int(chosen == CSV))),
        }


@pytest.mark.parametrize("status,code", [("cancelled", 130), ("failed", 1)])
def test_complete_evidence_independent_of_lifecycle(tmp_path, status, code):
    store = start(tmp_path, Criteria((RULE,)))
    send(store)
    decision = finish(store, status)
    assert decision["assessment"] == "complete" and decision["objective_outcome"] == status
    # Directory name is the managed run identifier for the offline CLI.
    (tmp_path / "job").mkdir()
    store.path.rename(tmp_path / "job" / NAME)
    assert main(["status", str(tmp_path / "job")]) == code


def test_cutoff_restart_concurrent_publication_and_divergence(tmp_path):
    store = start(tmp_path)
    seq, _ = send(store)
    with ThreadPoolExecutor(2) as pool:
        a, b = pool.map(lambda _: finish(SettlementStore(store.path)), range(2))
    assert a == b and a["cutoff"] == seq
    assert send(store, "summary", summary())[1] == "late_receipt"
    assert [r["disposition"] for r in store.receipt_history("job")] == ["accepted", "late_receipt"]
    assert finish(SettlementStore(store.path)) == a
    with pytest.raises(IntegrityError):
        finish(store, "cancelled")
    with sqlite3.connect(store.path) as db:
        assert db.execute("select count(*) from decisions").fetchone() == (1,)
        assert db.execute("select count(*) from alerts").fetchone() == (1,)
        db.execute("update receipts set data=? where seq=?", (EMPTY, seq))
    with pytest.raises(IntegrityError):
        store.open_receipt("job", seq)
    assert store.read("job") == a


def test_free_text_never_infers_success(tmp_path):
    planner = FakePlanner(
        [PlannerDecision(1, PlannerAction.COMPLETE, "achieved", proposed_outcome="achieved")]
    )
    result = ExplorationEngine(planner, FakeWorker()).run(
        "write CSV", settlement_store=SettlementStore(tmp_path / "db")
    )
    assert (result.status.value, result.settlement["reason"], result.exit_code) == (
        "completed",
        "criteria_unspecified",
        2,
    )


def test_real_final_event_consumers_cas_and_replay(tmp_path, capsys):
    directory = tmp_path / "job"
    store = SettlementStore(directory / NAME)

    def produce(intent):
        if intent.id == "first":
            send(store, completed=False, attempt="timed-out")
            send(store, "extra", b"wrong header\n", attempt="optional")
        else:
            send(store, attempt="successor")
            send(store, "summary", summary(), attempt="writer")

    planner = FakePlanner(
        [
            _continue(_task("first")),
            _continue(_task("second")),
            PlannerDecision(3, PlannerAction.COMPLETE, "stop"),
        ]
    )

    class Worker(FakeWorker):
        def execute_intent(self, intent, **kwargs):
            artifact = super().execute_intent(intent, **kwargs)
            if intent.id == "first":
                return replace(
                    artifact,
                    result=replace(artifact.result, stop_reason=StopReason.MAX_STEPS),
                    summary=replace(artifact.summary, stop_reason=StopReason.MAX_STEPS),
                )
            return artifact

    engine = ExplorationEngine(planner, Worker(on_execute=produce))
    manager = RunManager(
        engine,
        out_dir=tmp_path,
        on_run_complete=lambda r, p: (_write_engine_reports(r, p), ""),
    )
    try:
        result = manager.run(ObjectiveSpec("offline conversion", criteria=CRITERIA), run_id="job")
        original = store.read("job")
        assert original["objective_outcome"] == "achieved" and result.exit_code == 0
        assert original["validations"]["extra"] == "invalid"
        event = RunDB(store.path).events("job")[-1]
        assert event["data"]["settlement"] == original
        assert json.loads(RunDB(store.path).report("job", "json"))["settlement"] == original
        assert original["id"] in RunDB(store.path).report("job", "markdown").decode()
        assert _serialize_snapshot(manager.get_snapshot("job"))["settlement"] == original
        assert _serialize_result(result)["settlement"] == original
        assert main(["status", str(directory)]) == 0
        assert json.loads(capsys.readouterr().out)["id"] == original["id"]

        def correct(reason):
            return store.correct("job", original["id"], reason=reason, assessment="incomplete")

        with ThreadPoolExecutor(2) as pool:
            rows = list(pool.map(correct, ("review A", "review B")))
        winner, loser = sorted(rows, key=lambda row: row["conflict"])
        assert (
            not winner["conflict"] and loser["conflict"] and loser["current"] == winner["current"]
        )
        corrected = winner["decision"]
        assert manager.get_result("job").exit_code == 2
        # Exercise actual GET handlers in-process, capturing the response without a socket.
        http = object.__new__(_RunHttpHandler)
        http.server = SimpleNamespace(manager=manager, exporter=None)
        responses = []
        http._send_json = lambda status, data: responses.append((status, data))
        for handler in (
            http._handle_get_result,
            http._handle_get_snapshot,
            http._handle_get_artifacts,
        ):
            handler("job", {})
        assert [(status, d["settlement"]) for status, d in responses] == [(200, corrected)] * 3
        assert _serialize_snapshot(manager.get_snapshot("job"))["settlement"] == corrected
        assert manager.get_artifacts("job")["settlement"]["id"] == corrected["id"]
        exported = manager.export_run("job", ExportFormat.JSON)
        assert json.loads(Path(exported.path).read_text())["settlement"] == corrected
        assert main(["status", str(directory)]) == 2
        child = store.correct("job", corrected["id"], reason="new review", assessment="complete")
        replay = correct(corrected["reason"])
        assert replay == {"decision": corrected, "current": child["current"], "conflict": False}
        assert store.read("job", original["id"]) == original
    finally:
        manager.shutdown()


@pytest.mark.parametrize("cancel,code", [(True, 130), (False, 1)])
def test_engine_cancel_or_abort_after_valid_receipt(tmp_path, cancel, code):
    store = SettlementStore(tmp_path / "db")
    token = CancellationToken()

    def produce(intent):
        send(store)
        if cancel:
            token.cancel("offline cancellation")

    planner = FakePlanner(
        [_continue(_task("write")), PlannerDecision(2, PlannerAction.ABORT, "stop")]
    )
    engine = ExplorationEngine(planner, FakeWorker(produce))
    events = []
    result = engine.run(
        ObjectiveSpec("offline", criteria=Criteria((RULE,))),
        run_id="job",
        settlement_store=store,
        cancel_token=token,
        on_event=events.append,
    )
    assert result.exit_code == code
    assert result.settlement["assessment"] == "complete"
    assert events[-1].data["settlement"] == result.settlement


def test_pinned_criteria_and_duplicate_content(tmp_path):
    store = start(tmp_path)
    with pytest.raises(IntegrityError):
        store.start("job", Criteria((RULE,)))
    for data in (EMPTY, CSV, CSV):
        send(store, data=data)
    send(store, "summary", summary(CSV))
    decision = finish(store)
    assert decision["reason"] == "verified"
    assert decision["selected"]["table"] == digest(CSV)


def test_attempt_scope(tmp_path):
    store = SettlementStore(tmp_path / "db")
    rule = replace(RULE, attempts=("permitted",))
    store.start("job", Criteria((rule,)))
    send(store, attempt="different")
    decision = finish(store)
    assert decision["validations"]["table"] == "invalid"
    assert decision["objective_outcome"] == "incomplete"


def test_semantic_summary_duplicate_and_retry_after_correction(tmp_path):
    store = start(tmp_path)
    send(store)
    send(store, "summary", summary())
    send(store, "summary", json.dumps({"rows": 1, "source_sha256": digest(CSV)}).encode())
    base = finish(store)
    assert base["objective_outcome"] == "achieved"
    with pytest.raises(ValueError, match="before the first public report"):
        store.correct("job", base["id"], reason="review", assessment="incomplete")
    assert finish(store) == base
    archive = RunDB(store.path)
    assert archive.history("job") == []
    initial = json.dumps({"run_id":"job","settlement":base,"objective_outcome":"achieved"}).encode()
    archive.publish("job",0,{"run_id":"job","revision":0}, initial,
                    b"# Report\n" + "- **목표 결과:** `achieved`\n".encode(),previous=None)
    revised = store.correct("job", base["id"], reason="review", assessment="incomplete")
    assert finish(store) == revised["decision"]
    assert archive.report("job","json",0) == initial
    assert json.loads(archive.report("job","json"))["settlement"]["id"] == revised["current"]


def test_queued_cancel_and_factory_failure_publish_once(tmp_path):
    entered, release = Event(), Event()

    def factory(spec, directory):
        entered.set()
        assert release.wait(5)
        raise RuntimeError("offline factory unavailable")

    manager = RunManager(factory, out_dir=tmp_path, max_concurrent_runs=1)
    try:
        manager.start_run("first", run_id="first", background=True)
        assert entered.wait(5)
        spec, _, _ = _parse_start_run(
            {
                "objective": "queued",
                "criteria": {"rules": [{"artifact": "table", "kind": "csv", "columns": ["name"]}]},
            }
        )
        queued = manager.start_run(spec, run_id="job", background=True)
        assert queued.settlement is None and queued.objective_outcome is None
        store = SettlementStore(tmp_path / "job" / NAME)
        send(store)
        manager.cancel_run("job")
        release.set()
        for name, expected in (("job", "cancelled"), ("first", "failed")):
            snap = manager.wait(name, timeout_s=5)
            result = manager.get_result(name)
            assert snap.settlement["objective_outcome"] == expected
            assert snap.settlement == result.settlement
            events = RunDB(result.events_path).events(name)
            final = [e for e in events if e["event"] == "engine_run_finished"]
            assert len(final) == 1 and final[0]["data"]["settlement"]["id"] == snap.settlement["id"]
        assert manager.get_snapshot("job").settlement["assessment"] == "complete"
    finally:
        release.set()
        manager.shutdown()


# --- Stage 2 P3: pre-dispatch typo exemption for required_work ---------------------


def _p3_unconfirmed(*activities):
    from base_harness.engine.run_state import unconfirmed_required_work
    from base_harness.types import (
        IntentExecutionSummary,
        RunResult,
        ToolActivitySummary,
        WorkerExecutionArtifact,
    )

    acts = tuple(
        ToolActivitySummary(f"c{n}", name, status) for n, (name, status) in enumerate(activities)
    )
    result = RunResult("w1", "task", StopReason.COMPLETED, "done", (), 1, len(acts), "t0", "t1")
    summary = IntentExecutionSummary(
        "a1", "w1", 1, "inspect", "target", StopReason.COMPLETED, "done", 1, len(acts),
        tool_activities=acts, progressed=True,
    )
    artifact = WorkerExecutionArtifact("a1", "w1", result, "", "", summary=summary)
    spec = ObjectiveSpec("Goal", required_work={"delivery": ("a1",)})
    return unconfirmed_required_work(spec, {"a1": artifact}, ())


def test_invalid_args_then_ok_same_tool_counts_clean():
    from base_harness.settlement import blocking_tool_activities, clean_tool_activities
    from base_harness.types import ToolActivitySummary, ToolStatus

    assert _p3_unconfirmed(
        ("http_request", ToolStatus.INVALID_ARGS),
        ("nope_tool", ToolStatus.UNKNOWN_TOOL),
        ("nope_tool", ToolStatus.OK),
        ("http_request", ToolStatus.OK),
    ) == []
    acts = (
        ToolActivitySummary("c0", "http_request", ToolStatus.UNKNOWN_TOOL),
        ToolActivitySummary("c1", "http_request", ToolStatus.OK),
    )
    assert clean_tool_activities(acts) is True and blocking_tool_activities(acts) == ()
    assert clean_tool_activities(()) is True
    # settlement keeps raw StrEnum values (no runtime import of types): guard drift
    from base_harness import settlement

    pre_dispatch, tool_ok = settlement._PRE_DISPATCH, settlement._TOOL_OK
    assert pre_dispatch == {ToolStatus.INVALID_ARGS, ToolStatus.UNKNOWN_TOOL}
    assert tool_ok == ToolStatus.OK


def test_invalid_args_without_later_ok_stays_unfinished():
    from base_harness.settlement import clean_tool_activities
    from base_harness.types import ToolActivitySummary, ToolStatus

    # the OK precedes the reject: no recovery AFTER the typo
    assert _p3_unconfirmed(
        ("http_request", ToolStatus.OK),
        ("http_request", ToolStatus.INVALID_ARGS),
    ) == ["delivery"]
    assert clean_tool_activities(
        (ToolActivitySummary("c0", "http_request", ToolStatus.UNKNOWN_TOOL),)
    ) is False


def test_invalid_args_followed_by_different_tool_ok_stays_unfinished():
    from base_harness.types import ToolStatus

    assert _p3_unconfirmed(
        ("http_request", ToolStatus.INVALID_ARGS),
        ("read_file", ToolStatus.OK),
    ) == ["delivery"]


@pytest.mark.parametrize("status", ["blocked", "timeout", "skipped", "error"])
def test_blocked_call_followed_by_ok_stays_unfinished(status):
    from base_harness.settlement import blocking_tool_activities, clean_tool_activities
    from base_harness.types import ToolActivitySummary, ToolStatus

    failed = ToolStatus(status)
    assert _p3_unconfirmed(
        ("http_request", failed),
        ("http_request", ToolStatus.OK),
    ) == ["delivery"]
    acts = (
        ToolActivitySummary("c0", "http_request", failed),
        ToolActivitySummary("c1", "http_request", ToolStatus.OK),
    )
    assert clean_tool_activities(acts) is False
    assert blocking_tool_activities(acts) == acts[:1]


# --------------------------------------------------------------------------- planner give-up
# Contract: the planner's own terminal claim (proposed_outcome) can only lower a mechanically
# complete settlement. "incomplete" -> objective_outcome incomplete with a distinct reason;
# "achieved" never raises an unverified settlement. Paired cases catch an always-incomplete fix.


@pytest.mark.parametrize(
    "planner_outcome,assessment,reason,outcome",
    [
        (None, "complete", "verified", "achieved"),
        ("achieved", "complete", "verified", "achieved"),
        ("incomplete", "incomplete", "planner_reported_incomplete", "incomplete"),
    ],
)
def test_planner_incomplete_lowers_only_a_complete_settlement(
    tmp_path, planner_outcome, assessment, reason, outcome
):
    store = start(tmp_path)
    send(store, "table", CSV)
    send(store, "summary", summary())
    decision = store.settle(
        "job", "completed", "planner_completed", planner_outcome=planner_outcome
    )
    assert (decision["assessment"], decision["reason"], decision["objective_outcome"]) == (
        assessment, reason, outcome,
    )


def test_planner_achieved_cannot_raise_missing_evidence(tmp_path):
    store = start(tmp_path)  # no receipts: required evidence is missing
    decision = store.settle("job", "completed", "planner_completed", planner_outcome="achieved")
    assert decision["reason"] == "required_evidence_unverified"
    assert decision["objective_outcome"] == "incomplete"


def test_planner_outcome_rejects_unknown_values_and_ignores_failed_runs(tmp_path):
    store = start(tmp_path)
    with pytest.raises(ValueError, match="planner_outcome"):
        store.settle("job", "completed", "planner_completed", planner_outcome="partial")
    assert store.read("job") is None  # the rejected call wrote no decision
    send(store, "table", CSV)
    send(store, "summary", summary())
    failed = store.settle("job", "failed", "planner_error", planner_outcome="incomplete")
    assert (failed["assessment"], failed["objective_outcome"]) == ("complete", "failed")


@pytest.mark.parametrize(
    "proposed,outcome,exit_code",
    [("incomplete", "incomplete", 2), ("achieved", "achieved", 0)],
)
def test_engine_settles_planner_give_up_as_incomplete_and_reports_it(
    tmp_path, proposed, outcome, exit_code
):
    from base_harness.report.exporter import render_report_json, render_report_markdown

    store = SettlementStore(tmp_path / "db")
    give_up = (
        "No observed navigation or route evidence provided an actionable board entry point"
    )

    def produce(intent):
        send(store, "table", CSV)
        send(store, "summary", summary())

    planner = FakePlanner([
        _continue(_task("write")),
        PlannerDecision(
            2, PlannerAction.COMPLETE, "Exploration is incomplete",
            stop_reason=give_up, proposed_outcome=proposed,
        ),
    ])
    result = ExplorationEngine(planner, FakeWorker(produce)).run(
        ObjectiveSpec("offline", criteria=CRITERIA), run_id="job", settlement_store=store,
    )
    assert result.stop_reason is EngineStopReason.PLANNER_COMPLETED
    assert result.objective_outcome.value == outcome
    assert result.exit_code == exit_code
    assert store.read("job")["objective_outcome"] == outcome
    if proposed == "incomplete":
        assert result.settlement["reason"] == "planner_reported_incomplete"

    report = json.loads(render_report_json(result))
    assert report["objective_outcome"] == outcome
    assert report["planner_terminal"] == {
        "round_index": 2,
        "action": "complete",
        "proposed_outcome": proposed,
        "stop_reason": give_up,
        "summary": "Exploration is incomplete",
    }
    markdown = render_report_markdown(result)
    assert f"- **목표 결과:** `{outcome}`" in markdown
    assert f"- **계획기 종료 결정:** `complete` · 계획기 판단 `{proposed}`" in markdown
    assert f"- **계획기 종료 사유:** {give_up}" in markdown


@pytest.mark.parametrize("fault", ["foreign", "missing", "id", "criteria", "parent", "stale"])
def test_all_current_access_rejects_a_broken_chain(tmp_path, fault):
    store = start(tmp_path)
    base = finish(store)
    initial = json.dumps({"run_id": "job", "settlement": base}).encode()
    RunDB(store.path).publish("job", 0, {"run_id": "job", "revision": 0}, initial,
                              "# Report\n- **목표 결과:** `incomplete`\n".encode(), previous=None)
    first = store.correct("job", base["id"], reason="first", assessment="incomplete")
    latest = store.correct("job", first["current"], reason="second", assessment="incomplete")
    assert finish(store) == latest["decision"]
    second = SettlementStore(tmp_path / "other.sqlite3")
    second.start("other", CRITERIA)
    foreign = second.settle("other", "completed", "planner_completed")
    with sqlite3.connect(store.path) as db:
        db.execute("ATTACH DATABASE ? AS source", (str(second.path),))
        db.execute("INSERT INTO main.runs SELECT * FROM source.runs")
        db.execute("INSERT INTO main.decisions SELECT * FROM source.decisions")
        if fault in {"foreign", "missing", "stale"}:
            pointer = {
                "foreign": foreign["id"], "missing": "missing", "stale": first["current"],
            }[fault]
            db.execute("UPDATE runs SET current=? WHERE run='job'", (pointer,))
        elif fault == "parent":
            db.execute("UPDATE decisions SET parent='missing' WHERE id=?", (first["current"],))
        else:
            field = "id" if fault == "id" else "criteria_hash"
            db.execute("UPDATE decisions SET body=? WHERE id=?",
                       (json.dumps({**base, field: "wrong"}), base["id"]))
        before = list(db.iterdump())
    with pytest.raises(IntegrityError):
        store.read("job")
    with pytest.raises(IntegrityError):
        finish(store)
    with pytest.raises(IntegrityError):
        store.correct("job", latest["current"], reason="third", assessment="incomplete")
    with sqlite3.connect(store.path) as db:
        assert list(db.iterdump()) == before
