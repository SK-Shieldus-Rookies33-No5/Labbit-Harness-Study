"""Offline archive acceptance: scripted model, synthetic records, no sockets or target."""

import json
import shutil
import sqlite3
import subprocess
import sys
from contextlib import closing
from dataclasses import replace
from types import SimpleNamespace

import pytest
from test_engine import _decision_json, _intent_dict, _text
from test_reporter import _multi_result, _tx

from base_harness.app import Harness
from base_harness.config import HarnessConfig
from base_harness.model import ScriptedClient
from base_harness.report.reporter import EvidenceBindingSpec, TrafficReporter
from base_harness.run_db import NAME, RunDB
from base_harness.server.api import _RunHttpHandler
from base_harness.settlement import Criteria, Rule, SettlementStore
from base_harness.traffic import TrafficStore
from base_harness.types import FindingAssessment, ObjectiveSpec, Verdict
from base_harness.verdict_tiers import bind_public_assurance, claim_digest


def scripted(tmp, output="name\nAda\n"):
    planner = ScriptedClient(
        [
            _decision_json("continue", "write", [_intent_dict("write")]),
            _decision_json("complete", "finished"),
        ]
    )
    harness = Harness(HarnessConfig(log_dir=tmp), model=ScriptedClient([_text(output)]), tools=[])
    return harness, harness.create_manager(planner_model=planner)


def spec(**kwargs):
    return ObjectiveSpec(
        "Write the public name table",
        criteria=Criteria(
            (
                Rule(
                    "table", "csv", columns=("name",), attempts=("write",), producer="worker_output"
                ),
            )
        ),
        **kwargs,
    )


@pytest.mark.parametrize(
    "required,output,reason",
    [
        ({}, "name\nAda\n", "verified"),
        ({"delivery": ("other",)}, "name\nAda\n", "required_work_unfinished"),
        ({}, "Authorization: Bearer PRIVATE-TRANSCRIPT", "required_evidence_unverified"),
    ],
)
def test_actual_worker_production(tmp_path, required, output, reason):
    _, manager = scripted(tmp_path, output)
    try:
        result = manager.run(spec(required_work=required), run_id="job")
        archive = manager.archive("job")
        assert result.settlement["reason"] == reason
        assert result.completed == (reason == "verified")
        assert (
            json.loads(archive.report("job", "json"))["settlement"]["id"] == result.settlement["id"]
        )
        assert b"PRIVATE-TRANSCRIPT" not in archive.path.read_bytes()
    finally:
        manager.shutdown()


def test_portable_standalone_and_live_backup(tmp_path):
    root = tmp_path / "author"
    run_id = "job"
    _, manager = scripted(root)
    try:
        result = manager.run(spec(), run_id=run_id)
        archive = manager.archive("job")
        original = archive.report("job", "json", 0)
        (archive.path.parent / "run-report.json").write_text("DO-NOT-IMPORT")
        (archive.path.parent / "revalidation.history.json").write_text("DO-NOT-IMPORT")
        with TrafficStore(archive.path) as traffic:
            tx = _tx("receipt", "/table", "public quote")
            tx["request"]["headers"] = [
                {"name": "Authorization", "value": "Bearer SYNTH-PRIVATE-AUTH"}
            ]
            traffic.append(
                run_id="job",
                worker_run_id="writer",
                intent_id="intent-headers",
                record=tx,
            )
            # Inject a purely synthetic reporting subject; no revalidation or query to any target.
            subject = _multi_result([("row", "writer", "/table")], run_id="job")
            # The run keeps its one frozen policy in every revision, so the injected row
            # carries a host assessment bound to it and the state copy holds the same finding;
            # a tier-aware writer refuses a row it could not have issued.
            rows = tuple(
                replace(
                    row,
                    assessment=FindingAssessment(
                        assurance_tier=(
                            "unassessed" if row.finding.verdict is Verdict.REVIEW
                            else "llm_assessed"
                        ),
                        reason_code="SYNTHETIC_REPORTING_SUBJECT",
                        producer_kind="model",
                        producer_tool="report_finding",
                        producer_call_id="receipt",
                        worker_run_id=row.worker_run_id,
                        finding_index=0,
                        claim_digest=claim_digest(row.finding),
                    ),
                )
                for row in subject.vulnerabilities
            )
            enriched = replace(
                result,
                vulnerabilities=rows,
                state=replace(result.state, findings=tuple(row.finding for row in rows)),
            )
            reporter = TrafficReporter(traffic)
            rev = reporter(
                enriched,
                bindings_by_vulnerability={
                    "row": [
                        EvidenceBindingSpec(
                            "receipt", field="/response/body/text", quote="public quote"
                        )
                    ]
                },
                out_dir=archive.path.parent,
                auto_discover=False,
            )
            assert rev.added_snapshots
            sid = rev.added_snapshots[0].snapshot_id
            second = reporter(rev.result, out_dir=archive.path.parent, note="reviewed")
            assert second.revision == 2
            before = {
                (i, f): archive.report("job", f, i) for i in range(3) for f in ("json", "markdown")
            }
            assert before[0, "json"] == original
            copied = tmp_path / "relocated" / "random-name.db"
            copied.parent.mkdir()
            with closing(sqlite3.connect(archive.path)) as writer:
                assert writer.execute("PRAGMA journal_mode").fetchone() == ("wal",)
                writer.execute("BEGIN IMMEDIATE")
                writer.execute("UPDATE archive SET head=0")
                archive.backup(copied)
                writer.rollback()
        after_close = tmp_path / "closed.db"
        shutil.copyfile(archive.path, after_close)
    finally:
        manager.shutdown()
    shutil.rmtree(root)

    def restarted_report(path, fmt, number):
        return subprocess.check_output(
            [
                sys.executable,
                "-c",
                "import sys;from base_harness.run_db import RunDB;"
                "d=RunDB(sys.argv[1]);sys.stdout.buffer.write(d.report(d.run_id(),sys.argv[2],int(sys.argv[3])))",
                str(path),
                fmt,
                str(number),
            ],
            cwd=tmp_path,
        )

    assert b"DO-NOT-IMPORT" not in copied.read_bytes()
    assert b"SYNTH-PRIVATE-AUTH" not in copied.read_bytes()
    for (number, fmt), expected in before.items():
        assert restarted_report(copied, fmt, number) == expected
    db = RunDB(copied)
    finished = [e for e in db.events(run_id) if e["event"] == "engine_run_finished"]
    assert len(finished) == 1
    assert finished[0]["run_id"] == run_id
    assert finished[0]["data"]["objective_outcome"] == "achieved"
    assert finished[0]["data"]["stop_reason"] == "planner_completed"
    assert RunDB(after_close).report("job", "json") == db.report("job", "json") == before[2, "json"]
    assert (
        next(s for s in db.result("job").evidence_snapshots if s.snapshot_id == sid).quote
        == "public quote"
    )
    assert db.traffic("job", "writer", "receipt")["response"]["status"] == 200
    assert db.outcome("job")["objective_outcome"] == "achieved"
    assert db.history("job")[0]["created_at"] == result.ended_at
    # A fresh service resolves the copied database at its own root, not the publishing host.
    _, fresh = scripted(tmp_path / "new-service")
    try:
        assert fresh.mount_archive(copied) == "job"
        handler = object.__new__(_RunHttpHandler)
        handler.server = SimpleNamespace(
            manager=fresh, config=SimpleNamespace(max_export_bytes=2 << 20)
        )

        def assert_restored_response(get):
            responses = []
            handler._send_json = lambda status, data: responses.append((status, data))
            get(run_id, {})
            assert len(responses) == 1
            status, payload = responses[0]
            assert status == 200
            assert payload["run_id"] == run_id
            assert payload["objective_outcome"] == "achieved"

        assert_restored_response(handler._handle_get_result)
        assert_restored_response(handler._handle_get_snapshot)
        assert fresh.read_report_revision("job", 2)["revision"] == 2
        assert len(fresh.get_report_history("job").revisions) == 3
        assert fresh.search_traffic("job", transaction_id="receipt")[0].worker_run_id == "writer"
        bodies = []
        handler._send_attachment = lambda data, mime, name: bodies.append(data)
        handler._send_published("job", "markdown", 0)
        handler._handle_export_run("job", "json", {})
        assert bodies == [before[0, "markdown"], before[2, "json"]]
    finally:
        fresh.shutdown()


def test_archive_uses_decision_even_when_report_omits_it(tmp_path):
    _, manager = scripted(tmp_path)
    try:
        assert manager.run(spec(), run_id="job").exit_code == 0
        archive = manager.archive("job")
        doc = json.loads(archive.report("job", "json"))
        del doc["settlement"]
        with closing(sqlite3.connect(archive.path)) as db, db:
            db.execute("UPDATE public_reports SET json=?", (json.dumps(doc).encode(),))
        assert archive.result("job").settlement["reason"] == "verified"
        assert archive.result("job").exit_code == 0
        with closing(sqlite3.connect(archive.path)) as db, db:
            db.execute("DELETE FROM decisions")
        with pytest.raises(ValueError, match="decision"):
            archive.result("job")
    finally:
        manager.shutdown()


def test_failed_publication_rolls_back_terminal_group(tmp_path):
    _, manager = scripted(tmp_path)
    publish = manager._on_run_complete

    def broken(result, directory):
        publish(result, directory)
        raise OSError("disk fault after report insert")

    manager._on_run_complete = broken
    try:
        result = manager.run(spec(), run_id="job")
        archive = manager.archive("job")
        assert result.status.value == "failed"
        assert len(archive.history("job")) == 1
        assert json.loads(archive.report("job", "json"))["status"] == "failed"
        assert SettlementStore(archive.path).read("job")["objective_outcome"] == "failed"
        terminal = [e for e in archive.events("job") if e["event"] == "engine_run_finished"]
        assert len(terminal) == 1 and terminal[0]["data"]["objective_outcome"] == "failed"
    finally:
        manager.shutdown()


def test_process_death_during_publish_preserves_prior_head(tmp_path):
    db = RunDB(tmp_path / NAME)
    db.initialize("job")
    db.publish("job", 0, {"run_id": "job", "revision": 0}, b'{"old":1}', b"old\n", previous=None)
    code = (
        "import os,sys;from base_harness.run_db import RunDB,publication;"
        "d=RunDB(sys.argv[1]);"
        "\nwith publication(d.path):\n"
        " d.publish('job',1,{'run_id':'job','revision':1},b'{\"new\":1}',b'new',previous=0);"
        " os._exit(17)"
    )
    assert subprocess.run([sys.executable, "-c", code, str(db.path)], cwd=tmp_path).returncode == 17
    assert db.report("job", "markdown") == b"old\n"
    assert [r["revision"] for r in db.history("job")] == [0]


def test_correction_refuses_a_head_under_another_policy(tmp_path):
    """A correction never advances a head that the result reader refuses."""
    _, manager = scripted(tmp_path)
    try:
        result = manager.run(spec(), run_id="job")
        archive = manager.archive("job")
        assert result.assurance_policy is not None
        with TrafficStore(archive.path) as traffic:
            revision = TrafficReporter(traffic)(
                result, out_dir=archive.path.parent, auto_discover=False
            ).revision
        assert revision == 1
        original = archive.report("job", "json", 1)
        store = SettlementStore(archive.path)
        parent = result.settlement["id"]

        # Revision 1 under another policy than revision 0, internally consistent and bound.
        doc = json.loads(original)
        families = [] if doc["assurance_policy"]["reserved_families"] else ["sqli"]
        doc["assurance_policy"]["reserved_families"] = families
        doc["summary"]["assurance_policy"]["reserved_families"] = list(families)
        bind_public_assurance(doc)

        def store_head(body):
            with closing(sqlite3.connect(archive.path)) as db, db:
                db.execute("UPDATE public_reports SET json=? WHERE revision=1", (body,))

        store_head(json.dumps(doc).encode())
        with pytest.raises(ValueError, match="policy differs"):
            archive.result("job")
        with pytest.raises(ValueError, match="policy differs"):
            store.correct("job", parent, reason="operator review", assessment="incomplete")
        # Nothing was published and the decision ledger did not move.
        assert archive.summary("job")["latest_revision"] == 1
        assert [row["revision"] for row in archive.history("job")] == [0, 1]
        assert store.read("job")["id"] == parent

        # Paired allow case: the head as published is corrected and stays readable.
        store_head(original)
        corrected = store.correct(
            "job", parent, reason="operator review", assessment="incomplete"
        )
        assert archive.summary("job")["latest_revision"] == 2
        restored = archive.result("job")
        assert restored.settlement["id"] == corrected["current"]
        assert restored.assurance_policy == result.assurance_policy
    finally:
        manager.shutdown()


@pytest.mark.parametrize("unfinished", [False, True])
def test_correct_copied_archive_after_restart(tmp_path, unfinished):
    """Refused requests publish nothing; accepted corrections leave both historical formats intact."""
    _, source = scripted(tmp_path / "source")
    copied = tmp_path / "relocated.sqlite"
    try:
        result = source.run(
            spec(required_work={"delivery": ("other",)} if unfinished else {}), run_id="job"
        )
        archive = source.archive("job")
        original = {fmt: archive.report("job", fmt) for fmt in ("json", "markdown")}
        archive.backup(copied)
    finally:
        source.shutdown()
    shutil.rmtree(tmp_path / "source")
    _, reader = scripted(tmp_path / "restart")
    try:
        reader.mount_archive(copied)
        db = reader.archive("job")
        store = SettlementStore(copied)
        parent = result.settlement["id"]
        old_head = db.summary("job")["latest_revision"]
        if unfinished:
            assert result.settlement["unfinished"] == ("delivery",)
            with pytest.raises(ValueError, match="unfinished mandatory work"):
                store.correct("job", parent, reason="override", assessment="complete")
            assert db.summary("job")["latest_revision"] == old_head
            assert store.read("job")["id"] == parent
            assert [db.report("job", f) for f in original] == list(original.values())
        else:
            first = store.correct("job", parent, reason="operator review", assessment="incomplete")
            assert reader.get_snapshot("job").objective_outcome.value == "incomplete"
            assert (
                store.settle("job", result.status.value, result.stop_reason.value)["id"]
                == first["current"]
            )
            doc = json.loads(db.report("job", "json"))
            assert (doc["objective_outcome"], doc["completed"], doc["exit_code"]) == (
                "incomplete",
                False,
                2,
            )
            assert doc["operator_correction"] == {"parent": parent, "reason": "operator review"}
            md = db.report("job", "markdown").decode()
            assert "목표 결과:** `incomplete`" in md and "종료 코드: `2`" in md
            assert parent in md and first["current"] in md
            next_d = store.correct(
                "job", first["current"], reason="confirmed", assessment="complete"
            )
            assert store.read("job")["id"] == next_d["current"]
            assert reader.get_result("job").exit_code == 0
            assert "목표 결과:** `achieved`" in db.report("job", "markdown").decode()
            assert "종료 코드: `2`" not in db.report("job", "markdown").decode()
            assert json.loads(reader.read_public_report("job", revision=old_head + 1)) == doc
        for fmt, expected in original.items():
            assert db.report("job", fmt, old_head) == expected
    finally:
        reader.shutdown()


def test_changed_closed_snapshot_is_not_returned(tmp_path):
    """Force a writer to checkpoint after an immutable reader established its snapshot."""
    from base_harness.errors import TrafficStoreBusy

    db = RunDB(tmp_path / NAME)
    db.initialize("job")
    with pytest.raises(TrafficStoreBusy, match="changed during snapshot"), db.connect() as reader:
        assert reader.execute("SELECT count(*) FROM public_events").fetchone() == (0,)
        db.append_events([{"seq": 1, "event": "fixture", "run_id": "job"}])
    assert len(db.events("job")) == 1
