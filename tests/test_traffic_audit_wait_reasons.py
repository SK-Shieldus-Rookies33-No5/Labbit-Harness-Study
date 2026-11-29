# ruff: noqa: F811  (pytest fixture imported from the shared workflow module)
"""Synthetic regressions for audit wait reasons on two otherwise unobserved paths.

1. A rollback journal that appears while the private WAL snapshot is being copied.
2. A busy condition raised after the report reader opened the store (mid-read).

Each case has an allowed control so an implementation that always waits is distinguished.
"""

from __future__ import annotations

import hashlib
import sqlite3
import tempfile
from contextlib import closing

import pytest

from base_harness.errors import TrafficReadWait, TrafficStoreBusy
from base_harness.run_db import NAME, RunDB
from base_harness.traffic import TrafficStore
from tests.test_reporter_workflow import _outcomes, _tx, stack  # noqa: F401  (fixture reuse)

JOURNAL_BYTES = b"synthetic nonempty rollback journal"


def _digests(root):
    return {
        p.name: hashlib.sha256(p.read_bytes()).hexdigest()
        for p in sorted(root.glob(f"{NAME}*"))
    }


def _private_dir(tmp_path, monkeypatch):
    private = tmp_path / "private"
    private.mkdir()
    monkeypatch.setattr(tempfile, "tempdir", str(private))
    return private


# --- 1. journal appearing during the private WAL copy ---------------------------------


@pytest.mark.parametrize("journal_after", [None, "main", "wal"], ids=["control", "main", "wal"])
def test_journal_created_during_private_wal_copy_is_reported(tmp_path, monkeypatch, journal_after):
    db = tmp_path / "run" / "traffic.sqlite3"
    journal = db.parent / "traffic.sqlite3-journal"
    private = _private_dir(tmp_path, monkeypatch)
    writer = TrafficStore(db)  # kept open so the committed row stays in a nonempty WAL
    try:
        writer.append(
            run_id="r1", intent_id="i", worker_run_id="w", record=_tx("wal-row", "/x", "stored")
        )
        assert (db.parent / "traffic.sqlite3-wal").stat().st_size > 0
        original = TrafficStore._copy_snapshot_file
        copied, injected = [], []

        def copy_then_maybe_journal(source, target, size, deadline):
            original(source, target, size, deadline)
            kind = "wal" if source.name.endswith("-wal") else "main"
            copied.append(kind)
            if kind == journal_after and kind not in injected:
                injected.append(kind)
                journal.write_bytes(JOURNAL_BYTES)

        monkeypatch.setattr(
            TrafficStore, "_copy_snapshot_file", staticmethod(copy_then_maybe_journal)
        )
        if journal_after is None:
            with TrafficStore(db, read_only=True) as reader:
                assert [e.transaction_id for e in reader.search(run_id="r1")] == ["wal-row"]
            assert copied == ["main", "wal"]
            assert not journal.exists()
        else:
            with pytest.raises(TrafficStoreBusy) as caught:
                TrafficStore(db, read_only=True)
            assert caught.value.reason is TrafficReadWait.ROLLBACK_JOURNAL_PRESENT
            assert caught.value.reason.next_action == "consult_store_owner"
            # The reader neither recovers nor removes the owner's journal.
            assert journal.read_bytes() == JOURNAL_BYTES
            assert copied[0] == "main"
        assert list(private.iterdir()) == []
    finally:
        writer.close()


def test_journal_during_wal_copy_reaches_http_reason(stack, tmp_path, monkeypatch):
    _, client, root = stack
    db = root / NAME
    journal = root / f"{NAME}-journal"
    private = _private_dir(tmp_path, monkeypatch)
    writer = TrafficStore(db)
    try:
        writer.append(
            run_id="run_one",
            intent_id="intent-x",
            worker_run_id="worker-none",
            record=_tx("wal-http", "/none", "stored"),
        )
        original = TrafficStore._copy_snapshot_file

        injected = []

        def copy_then_journal(source, target, size, deadline):
            original(source, target, size, deadline)
            if not source.name.endswith("-wal") and not injected:
                injected.append(source.name)
                journal.write_bytes(JOURNAL_BYTES)

        monkeypatch.setattr(TrafficStore, "_copy_snapshot_file", staticmethod(copy_then_journal))
        response = client.get("/runs/run_one/traffic", params={"transaction_id": "wal-http"})
        before = _digests(root)
        error = response.json()["error"]
        assert response.status_code == 503
        assert (error["code"], error["reason"], error["next_action"]) == (
            "traffic_store_busy",
            "rollback_journal_present",
            "consult_store_owner",
        )
        # A repeated read leaves DB, WAL, SHM and journal bytes untouched.
        assert client.get("/runs/run_one/traffic").status_code == 503
        assert _digests(root) == before
        journal.unlink()  # owner action in this fixture
        ok = client.get("/runs/run_one/traffic", params={"transaction_id": "wal-http"})
        assert ok.status_code == 200 and ok.json()["matched_total"] == 1
        assert list(private.iterdir()) == []
    finally:
        writer.close()


# --- 2. busy raised after the report reader opened the store (mid-read) ---------------


def _copied_publication(directory, data):
    directory.mkdir()
    db = directory / NAME
    db.write_bytes(data)
    archive = RunDB(db)
    with archive.revision_snapshot("run_one") as (_, _, head):
        pass
    return (
        head,
        archive.history("run_one"),
        archive.report("run_one", "json", 0),
        archive.report("run_one", "markdown", 0),
    )


def _checkpoint_write(root):
    with closing(sqlite3.connect(root / NAME)) as conn, conn:
        conn.execute(
            "INSERT INTO traffic_entries (run_id,intent_id,worker_run_id,transaction_id,source,"
            "created_at,method,url,status_code,record_json) VALUES "
            "('run_one','intent-x','worker-none','mid-read','tool','fixture','GET','/none',200,'{}')"
        )


@pytest.mark.parametrize(
    ("interfere", "expected"),
    [
        (None, None),
        ("journal", ("rollback_journal_present", "consult_store_owner")),
        ("checkpoint", ("snapshot_unavailable", "retry_after_writes_settle")),
        ("transient-journal", ("rollback_journal_present", "consult_store_owner")),
    ],
    ids=["control", "journal", "checkpoint", "transient-journal"],
)
def test_report_busy_raised_mid_read_keeps_reason(
    stack, tmp_path, monkeypatch, interfere, expected
):
    _, client, root = stack
    db = root / NAME
    # Precondition: no WAL content, so the report reader uses the sidecar-free snapshot path.
    wal = root / f"{NAME}-wal"
    assert not wal.exists() or wal.stat().st_size == 0
    assert db.exists()
    journal = root / f"{NAME}-journal"
    assert not journal.exists()
    if interfere == "journal":
        initial_db = db.read_bytes()
        previous = _copied_publication(tmp_path / "before-request", initial_db)
        assert previous[0] == 0
        assert [meta["revision"] for meta in previous[1]] == [0]

    original = TrafficStore.last_seq
    original_check = TrafficStore._check_rollback_journal
    opened = []
    injected = []
    detected = []
    frozen = {}

    def archive_files():
        return {path.name: path.read_bytes() for path in root.glob(f"{NAME}*")}

    def check_and_remove_fixture_journal(path):
        try:
            original_check(path)
        except TrafficStoreBusy as exc:
            if path == db and exc.reason is TrafficReadWait.ROLLBACK_JOURNAL_PRESENT:
                assert not detected
                assert journal.read_bytes() == JOURNAL_BYTES
                journal.unlink()
                detected.append(exc)
                monkeypatch.setattr(
                    TrafficStore, "_check_rollback_journal", staticmethod(original_check)
                )
            raise

    def interfere_after_open(store, run_id):
        opened.append(run_id)  # the store is already open and pinned here
        if interfere == "checkpoint":
            _checkpoint_write(root)
        elif interfere in {"journal", "transient-journal"}:
            assert not injected
            if interfere == "journal":
                assert db.read_bytes() == initial_db
            journal.write_bytes(JOURNAL_BYTES)
            injected.append(run_id)
            if interfere == "journal":
                frozen.update(archive_files())
        sequence = original(store, run_id)
        if interfere == "transient-journal":
            # Arm only the opened reader's upcoming verify_snapshot check.
            monkeypatch.setattr(
                TrafficStore, "_check_rollback_journal",
                staticmethod(check_and_remove_fixture_journal),
            )
        return sequence

    monkeypatch.setattr(TrafficStore, "last_seq", interfere_after_open)
    response = client.post(
        "/runs/run_one/report",
        json={
            "vulnerability_ids": ["v-none"],
            "bindings": {"v-none": [{"transaction_id": "absent"}]},
        },
    )
    assert opened, "interference must happen after the reader opened the store"
    if interfere == "journal":
        assert response.status_code == 503, response.text
        error = response.json()["error"]
        assert (error["code"], error["reason"], error["next_action"]) == (
            "traffic_store_busy",
            "rollback_journal_present",
            "consult_store_owner",
        )
        assert injected == ["run_one"]
        assert frozen[NAME] == initial_db
        assert frozen.get(wal.name, b"") == b""
        assert frozen[journal.name] == JOURNAL_BYTES
        after = archive_files()
        assert after == frozen
        assert _copied_publication(tmp_path / "after-request", after[NAME]) == previous
        return

    assert response.status_code == 200, response.text
    if interfere == "transient-journal":
        assert injected == ["run_one"]
        assert len(detected) == 1
        assert not journal.exists()
    body = response.json()
    assert body["report_revision"]["revision"] == 1
    search = _outcomes(body)["v-none"]["search"]
    binding = body["report_revision"]["binding_outcomes"][0]
    archive = RunDB(db)
    persisted = archive.report("run_one", "json", 1).decode("utf-8")
    markdown = archive.report("run_one", "markdown", 1).decode("utf-8")
    if expected is None:
        assert search["storage"] == "available"
        assert "reason" not in search and "next_action" not in search
        assert binding["reason_code"] != "TRAFFIC_STORE_BUSY"
        assert "저장소 대기 사유" not in markdown
    else:
        reason, action = expected
        assert (search["storage"], search["coverage"]) == ("busy", "not_searched")
        assert (search["reason"], search["next_action"]) == (reason, action)
        assert binding["reason_code"] == "TRAFFIC_STORE_BUSY" and not binding["accepted"]
        assert f'"reason": "{reason}"' in persisted and f'"next_action": "{action}"' in persisted
        assert f"저장소 대기 사유: {reason}, 후속 조치: {action}" in markdown
