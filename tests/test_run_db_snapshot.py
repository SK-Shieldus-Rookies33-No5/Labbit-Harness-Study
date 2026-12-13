"""Exercise private reads and portable backups without a harness run."""

import json
import sqlite3
from contextlib import closing
from pathlib import Path

import pytest

from base_harness.run_db import RunDB, publication
from base_harness.settlement import Criteria, SettlementStore
from base_harness.traffic import TrafficStore
from base_harness.traffic.store import TrafficNotConfigured


@pytest.mark.parametrize("invalid", [0, -1, None, True, 1.0, "1", 2**63])
def test_event_cursor_requires_positive_sqlite_integer(tmp_path, invalid):
    archive = RunDB(tmp_path / "run.sqlite3")
    archive.initialize("r")
    with pytest.raises(ValueError, match="seq"):
        archive.append_events([{"seq": invalid, "run_id": "r", "event": "fixture"}])
    with archive.connect() as db:
        assert db.execute("SELECT count(*) FROM public_events").fetchone() == (0,)


def test_event_cursor_rejects_late_writer_and_rolls_back_entire_batch(tmp_path):
    archive = RunDB(tmp_path / "run.sqlite3")
    archive.initialize("r")
    peer = RunDB(archive.path)

    def event(seq, name="fixture"):
        return {"seq": seq, "run_id": "r", "event": name, "ts": str(seq)}

    first = event(12, "engine_run_started")
    archive.append_events([first])
    assert peer.events("r") == [first]
    for late in (11, 12):
        with pytest.raises(ValueError, match="seq"):
            peer.append_events([event(late)])
    with publication(archive.path), pytest.raises(ValueError, match="seq"):
        peer.append_events([event(16, "engine_run_finished"), event(15)])
    summary = archive.summary("r")
    assert (summary["started_at"], summary["ended_at"], summary["last_event_seq"]) == ("12", "", 12)
    following = [event(18), event(2**63 - 1, "engine_run_finished")]
    peer.append_events(following)
    assert archive.events("r", after=12) == following
    assert archive.events("r", after=2**63 - 1) == []


@pytest.fixture
def published(tmp_path):
    archive = RunDB(tmp_path / "run.sqlite3")
    archive.initialize("r")
    ledger = SettlementStore(archive.path)
    ledger.start("r", Criteria(()))
    decision = ledger.settle("r", "completed", "max_rounds")
    assert decision["objective_outcome"] == "incomplete"
    raw = json.dumps({
        "run_id": "r", "objective": {"objective": "fixture"}, "state": {"run_id": "r"},
        "settlement": decision, "status": "completed", "stop_reason": "max_rounds",
        "evidence_snapshots": [{
            "snapshot_id": "s1", "run_id": "r", "worker_run_id": "w", "intent_id": "i",
            "call_id": "c", "transaction_id": "receipt", "finding_check": "", "finding_target": "",
        }],
    }).encode()
    md = "# Receipt\n- **목표 결과:** `incomplete`\n".encode()
    archive.publish("r", 0, {"run_id": "r", "revision": 0}, raw, md, previous=None)
    return archive, ledger, decision, raw, md


@pytest.mark.parametrize(
    "damage", ["outcome", "markdown", "id", "missing", "status", "stop_reason"],
)
def test_publication_and_restore_refuse_conflicting_verdict(published, damage):
    archive, _, _, raw, md = published
    doc = json.loads(raw)
    altered_md = md
    if damage == "markdown":
        altered_md = md.replace(b"incomplete", b"achieved")
    elif damage == "outcome":
        doc["settlement"]["objective_outcome"] = "achieved"
    elif damage == "id":
        doc["settlement"]["id"] = "other"
    elif damage == "missing":
        with archive.connect(write=True) as db:
            db.execute("DELETE FROM decisions")
    else:
        doc[damage] = "other"
    altered = json.dumps(doc).encode()
    with pytest.raises(ValueError):
        archive.publish("r", 1, {"run_id": "r", "revision": 1}, altered, altered_md, previous=0)
    with archive.connect(write=True) as db:
        assert db.execute("SELECT head FROM archive").fetchone() == (0,)
        assert db.execute("SELECT json,markdown FROM public_reports").fetchall() == [(raw, md)]
        db.execute("UPDATE public_reports SET json=?,markdown=?", (altered, altered_md))
    for fmt in ("json", "markdown"):
        with pytest.raises(ValueError):
            archive.report("r", fmt)
    for read in (archive.result, archive.outcome, archive.summary):
        with pytest.raises(ValueError):
            read("r")


def test_preview_cannot_commit_without_its_decision(tmp_path):
    archive = RunDB(tmp_path / "run.sqlite3")
    archive.initialize("r")
    SettlementStore(archive.path).start("r", Criteria(()))
    with pytest.raises(ValueError, match="decision"), publication(archive.path):
        archive.publish(
            "r", 0, {"run_id": "r", "revision": 0},
            b'{"settlement":{"id":"uncommitted"}}', b"preview", previous=None,
        )
    assert archive.history("r") == []


def test_correction_cannot_overwrite_disagreement_in_parent_bytes(published):
    archive, ledger, original, raw, md = published
    altered = md.replace(b"incomplete", b"achieved")
    with archive.connect(write=True) as db:
        db.execute("UPDATE public_reports SET markdown=?", (altered,))
    with pytest.raises(ValueError, match="Markdown"):
        ledger.correct("r", original["id"], reason="checked", assessment="complete")
    with archive.connect() as db:
        assert db.execute("SELECT current FROM runs").fetchone() == (original["id"],)
        assert db.execute("SELECT head FROM archive").fetchone() == (0,)
        assert db.execute("SELECT json,markdown FROM public_reports").fetchall() == [(raw, altered)]


def test_detached_correction_uses_each_revisions_own_decision(published, tmp_path):
    archive, ledger, original, raw, md = published
    correction = ledger.correct("r", original["id"], reason="checked", assessment="complete")
    with archive.connect() as db:
        revised = db.execute("SELECT json,markdown FROM public_reports WHERE revision=1").fetchone()
    target = tmp_path / "detached" / "run.sqlite3"
    target.parent.mkdir()
    archive.backup(target)
    restored = RunDB(target)
    for revision, expected, decision, outcome in (
        (0, (raw, md), original, "incomplete"),
        (1, revised, correction["decision"], "achieved"),
    ):
        assert restored.report("r", "json", revision) == expected[0]
        assert restored.report("r", "markdown", revision) == expected[1]
        result = restored.result("r", revision=revision)
        assert result.settlement["id"] == decision["id"]
        assert result.objective_outcome.value == outcome
        assert [(s.snapshot_id, s.transaction_id) for s in result.evidence_snapshots] == [
            ("s1", "receipt")
        ]


def test_report_only_archive_delays_traffic_schema_until_append(tmp_path):
    source = tmp_path / "source"
    source.mkdir()
    archive = RunDB(source / "run.sqlite3")
    run, worker, transaction = "synthetic", "worker", "receipt"
    report = b'{"evidence_ref":"receipt"}\n'
    markdown = b"# Synthetic report\nEvidence: receipt\n"
    sent_at = "2026-11-26T03:00:00+00:00"
    record = {"transaction_id": transaction, "execution": {"sent_at": sent_at}}
    archive.initialize(run)
    archive.publish(run, 0, {"revision": 0, "run_id": run}, report, markdown, previous=None)
    before = archive.path.read_bytes()

    with pytest.raises(TrafficNotConfigured):
        TrafficStore(archive.path, read_only=True)
    with TrafficStore(archive.path, open_on_append=True) as traffic:
        assert traffic.search(run_id=run) == ()
        assert list(source.iterdir()) == [archive.path]
        assert archive.path.read_bytes() == before
        traffic.append(run_id=run, worker_run_id=worker, record=record)

    restored = tmp_path / "restored"
    restored.mkdir()
    path = archive.path.rename(restored / archive.path.name)
    assert list(source.iterdir()) == []
    before = path.read_bytes()

    with TrafficStore(path, read_only=True) as traffic:
        rows = traffic.search(run_id=run)
        assert [(row.seq, row.run_id, row.worker_run_id, row.transaction_id) for row in rows] == [
            (1, run, worker, transaction)
        ]
        row = traffic.get(run_id=run, worker_run_id=worker, transaction_id=transaction)
        assert row.created_at == sent_at
        assert row.record == record

    reopened = RunDB(path)
    assert reopened.report(run, "json", 0) == report
    assert reopened.report(run, "markdown", 0) == markdown
    assert reopened.traffic(run, worker, transaction) == record
    assert list(restored.iterdir()) == [path]
    assert path.read_bytes() == before


def test_private_read_and_standalone_backup_keep_committed_wal_revision(tmp_path):
    source = tmp_path / "source"
    source.mkdir()
    restored = tmp_path / "restored"
    restored.mkdir()
    archive = RunDB(source / "run.sqlite3")
    destination = restored / "backup.sqlite3"
    run, worker, transaction = "synthetic", "worker", "receipt"
    report = b'{"evidence_ref":"receipt"}\n'
    markdown = b"# Synthetic report\nEvidence: receipt\n"
    archive.initialize(run)

    def source_bytes():
        return {path.name: path.read_bytes() for path in source.iterdir()}

    with TrafficStore(archive.path) as traffic, closing(sqlite3.connect(archive.path)) as writer:
        writer.execute("PRAGMA wal_checkpoint(TRUNCATE)")
        main_before = archive.path.read_bytes()
        traffic.append(run_id=run, worker_run_id=worker, record={"transaction_id": transaction})
        archive.publish(run, 0, {"revision": 0, "run_id": run}, report, markdown, previous=None)
        assert archive.path.read_bytes() == main_before
        assert Path(f"{archive.path}-wal").stat().st_size > 0
        writer.execute("BEGIN IMMEDIATE")
        writer.execute("UPDATE public_reports SET json=?", (b"uncommitted",))

        original = source_bytes()
        with archive.connect(private_read=True) as snapshot:
            private_path = Path(snapshot.execute("PRAGMA database_list").fetchone()[2])
            assert private_path != archive.path
            assert snapshot.execute(
                "SELECT json, markdown FROM public_reports WHERE revision=0"
            ).fetchone() == (report, markdown)
        assert not private_path.parent.exists()
        assert source_bytes() == original

        archive.backup(destination)
        with pytest.raises(FileExistsError):
            archive.backup(destination)
        writer.rollback()

    archive.path.rename(source / "offline.sqlite3")
    backup = RunDB(destination)
    assert backup.report(run, "json", 0) == report
    assert backup.report(run, "markdown", 0) == markdown
    assert backup.traffic(run, worker, transaction)["transaction_id"] == transaction
    assert list(restored.iterdir()) == [destination]
