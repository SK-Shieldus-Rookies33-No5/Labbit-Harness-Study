"""Exercise private reads and portable backups without a harness run."""

import sqlite3
from contextlib import closing
from pathlib import Path

import pytest

from base_harness.run_db import RunDB
from base_harness.traffic import TrafficStore
from base_harness.traffic.store import TrafficNotConfigured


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
