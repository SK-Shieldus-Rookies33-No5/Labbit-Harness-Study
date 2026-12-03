"""Approval traffic schema checks on closed, detached SQLite archives."""

import json
import os
import sqlite3
import subprocess
import sys
import time
from concurrent.futures import ThreadPoolExecutor
from contextlib import closing
from pathlib import Path
from threading import Event
from types import SimpleNamespace

import pytest

from base_harness.app import Harness, ReportReviewCoordinator, ReviewInvocation
from base_harness.capture_generation import capture_generation
from base_harness.config import HarnessConfig
from base_harness.errors import (
    RevisionReadError,
    TrafficReadWait,
    TrafficSchemaError,
    TrafficStoreBusy,
)
from base_harness.model import ScriptedClient
from base_harness.report.retrospective_accounting import load_retrospective_accounting
from base_harness.report.revision_view import load_revision_view
from base_harness.run_db import ReviewArchive, ReviewFailure, ReviewSelection, RunDB
from base_harness.run_db_cli import main as run_db_main
from base_harness.server.api import _HttpApiError, _RunHttpHandler
from base_harness.tools.builtin.run_archive import run_archive_tools
from base_harness.traffic import TrafficStore
from base_harness.traffic.store import (
    TrafficNotConfigured,
    prepare_traffic_schema,
)

RUN, WORKER, TX = "synthetic", "worker", "receipt"
RECORD = {"transaction_id": TX, "response": {"status": 200}}
MARKDOWN = b"# Synthetic report\n"
WRITE_RECORD = {
    "transaction_id": "new-receipt",
    "execution": {"sent_at": "2026-11-26T03:00:00+00:00"},
    "response": {
        "status": 200,
        "headers": [{"name": "content-type", "value": "text/html"}],
        "body": {"state": "captured", "text": "<script></script>", "bytes": 17},
    },
}
DENIED = "^revision_schema_unsupported$"


def _seed_approval_revision(archive, revision, report, markdown):
    # Synthetic approved publications bypass the legacy report writer on purpose.
    with closing(sqlite3.connect(archive.path)) as db, db:
        meta = json.dumps({"revision": revision, "run_id": RUN})
        db.execute(
            "INSERT INTO public_reports VALUES (?,?,?,?)", (revision, meta, report, markdown),
        )
        db.execute("UPDATE archive SET head=?", (revision,))


def closed_archive(
    tmp_path, *, mode="approval-workflow-v1", populated=False, damage="", published=True,
):
    original = tmp_path / "original"
    original.mkdir()
    archive = RunDB(original / "run.sqlite3")
    archive.initialize(RUN)
    with closing(sqlite3.connect(archive.path)) as db, db:
        db.execute("PRAGMA journal_mode=WAL")
        db.execute("BEGIN IMMEDIATE")
        if mode is None:
            db.execute("CREATE TABLE runs(run TEXT PRIMARY KEY, current TEXT, criteria TEXT)")
            db.execute("INSERT INTO runs(run) VALUES (?)", (RUN,))
        else:
            db.execute(
                "CREATE TABLE runs(run TEXT PRIMARY KEY, current TEXT, cutoff INTEGER, "
                "criteria TEXT, version TEXT)"
            )
            db.execute("INSERT INTO runs(run,version) VALUES (?,?)", (RUN, mode))
        db.execute("CREATE TABLE decisions(id TEXT PRIMARY KEY, run TEXT, body TEXT)")
        if damage != "report-only":
            prepare_traffic_schema(db)
        if populated:
            db.execute(
                "INSERT INTO traffic_entries(run_id,worker_run_id,transaction_id,source,"
                "created_at,status_code,record_json) VALUES (?,?,?,'proxy','',200,?)",
                (RUN, WORKER, TX, json.dumps(RECORD)),
            )
        if damage and damage != "report-only":
            db.executescript(damage)

    # Use the existing report format to exercise its reader with only the stored
    # ruleset and traffic schema changed.
    report = json.dumps({
        "schema_version": "base-harness-export-1",
        "run_id": RUN,
        "state": {"run_id": RUN},
        "vulnerabilities": [],
        "evidence_snapshots": [],
        "reviewed_evidence_supply": {"traffic": [{"id": TX, "worker_run_id": WORKER}]
                                     if populated else []},
    }).encode() + b"\n"
    if published:
        if mode in ("approval-workflow-v1", "reviewed-evidence-v1"):
            _seed_approval_revision(archive, 0, report, MARKDOWN)
        else:
            archive.publish(RUN, 0, {"revision": 0, "run_id": RUN}, report, MARKDOWN, previous=None)
    detached = tmp_path / "detached"
    detached.mkdir()
    path = archive.path.rename(detached / archive.path.name)
    assert not list(original.iterdir())
    assert set(detached.iterdir()) == {path}
    return RunDB(path), report


def file_bytes(path):
    return {item.name: item.read_bytes() for item in path.parent.iterdir()}


def traffic_entries(archive):
    with TrafficStore(archive.path, read_only=True) as store:
        return store.search(run_id=RUN)


def append_public_traffic(store):
    return store.append(run_id=RUN, worker_run_id=WORKER, source="proxy", record=WRITE_RECORD)


def stored_state(path):
    with closing(sqlite3.connect(path.as_uri() + "?immutable=1", uri=True)) as db:
        return db.execute("PRAGMA user_version").fetchone(), tuple(db.iterdump())


@pytest.mark.parametrize(("populated", "journal_mode"), [(False, "delete"), (True, "wal")])
@pytest.mark.parametrize("mode", ["approval-workflow-v1", "reviewed-evidence-v1"])
def test_frozen_traffic_rejects_direct_and_delayed_writes(tmp_path, populated, journal_mode, mode):
    archive, _ = closed_archive(tmp_path, populated=populated, published=populated, mode=mode)
    with closing(sqlite3.connect(archive.path, isolation_level=None)) as db:
        assert db.execute(f"PRAGMA journal_mode={journal_mode}").fetchone() == (journal_mode,)
    before, state = file_bytes(archive.path), stored_state(archive.path)

    with pytest.raises(TrafficSchemaError, match=DENIED):
        TrafficStore(archive.path)
    assert file_bytes(archive.path) == before
    with TrafficStore(archive.path, open_on_append=True) as store:
        expected = [TX] if populated else []
        for _ in range(2):
            with pytest.raises(TrafficSchemaError, match=DENIED):
                append_public_traffic(store)
            assert [row.transaction_id for row in store.search(run_id=RUN)] == expected
            assert file_bytes(archive.path) == before
    assert stored_state(archive.path) == state
    assert [row.transaction_id for row in traffic_entries(archive)] == expected
    assert file_bytes(archive.path) == before


def test_approval_traffic_rejects_write_before_repairing_missing_schema(tmp_path):
    archive, _ = closed_archive(tmp_path, damage="report-only")
    before = file_bytes(archive.path)
    with pytest.raises(TrafficSchemaError, match=DENIED):
        TrafficStore(archive.path)
    with pytest.raises(TrafficSchemaError, match="missing required traffic tables"):
        TrafficStore(archive.path, read_only=True)
    assert file_bytes(archive.path) == before


@pytest.mark.parametrize(("mode", "deferred", "drop_runs"), [
    ("csv-summary-v2", False, False), (None, True, False), (None, True, True),
])
def test_v2_traffic_still_writes_fixed_record(tmp_path, mode, deferred, drop_runs):
    archive, _ = closed_archive(tmp_path, mode=mode, damage="report-only")
    with closing(sqlite3.connect(archive.path, isolation_level=None)) as db:
        assert db.execute("PRAGMA journal_mode=DELETE").fetchone() == ("delete",)
        if mode is not None:
            db.execute("INSERT INTO runs(run,version) VALUES ('other','reviewed-evidence-v1')")
        if drop_runs:
            db.execute("DROP TABLE runs")
    generation = capture_generation(archive.path)
    with TrafficStore(archive.path, open_on_append=deferred) as store:
        first = append_public_traffic(store)
        with pytest.raises(ValueError, match="duplicate traffic entry"):
            append_public_traffic(store)
        assert store.search(run_id=RUN) == (first,)
    assert generation.current() == 1
    assert set(file_bytes(archive.path)) == {archive.path.name}
    with closing(sqlite3.connect(archive.path)) as db:
        assert db.execute("PRAGMA journal_mode").fetchone() == ("wal",)
        assert db.execute("SELECT seq,run_id,worker_run_id,transaction_id,created_at "
                          "FROM traffic_entries").fetchall() == [
            (1, RUN, WORKER, "new-receipt", "2026-11-26T03:00:00+00:00"),
        ]
        assert db.execute("SELECT * FROM capture_script_elements").fetchall() == [
            (1, '[{"kind": "inline", "line": 1, "column": 0}]'),
        ]


@pytest.mark.parametrize("mode", ["approval-workflow-v1", "reviewed-evidence-v1"])
def test_open_traffic_rechecks_committed_ruleset_under_append_lock(tmp_path, mode):
    archive, _ = closed_archive(tmp_path, mode="csv-summary-v2")
    with (
        TrafficStore(archive.path) as store,
        closing(sqlite3.connect(archive.path, isolation_level=None)) as owner,
        ThreadPoolExecutor(max_workers=1) as pool,
    ):
        entering_lock, committed = Event(), Event()

        def at_begin(sql):
            if sql == "BEGIN IMMEDIATE":
                entering_lock.set()
                committed.wait(timeout=5)

        store._conn.set_trace_callback(at_begin)
        owner.execute("BEGIN IMMEDIATE")
        owner.execute("UPDATE runs SET version=?", (mode,))
        future = pool.submit(append_public_traffic, store)
        try:
            assert entering_lock.wait(timeout=5)
            owner.execute("COMMIT")
        finally:
            committed.set()
        with pytest.raises(TrafficSchemaError, match=DENIED):
            future.result(timeout=5)
        assert owner.execute("SELECT * FROM traffic_entries").fetchall() == []
        assert owner.execute("SELECT * FROM capture_script_elements").fetchall() == []
        assert not store._conn.in_transaction
        owner.execute("UPDATE runs SET version='csv-summary-v2'")
        assert append_public_traffic(store).seq == 1


@pytest.mark.parametrize("mode", ["approval-workflow-v1", "reviewed-evidence-v1"])
def test_delayed_traffic_detects_frozen_ruleset_committed_only_in_live_wal(tmp_path, mode):
    archive, _ = closed_archive(tmp_path, mode="csv-summary-v2")
    with (
        TrafficStore(archive.path, open_on_append=True) as store,
        closing(sqlite3.connect(archive.path, isolation_level=None)) as owner,
    ):
        main = archive.path.read_bytes()
        owner.execute("UPDATE runs SET version=?", (mode,))
        before = file_bytes(archive.path)
        assert archive.path.read_bytes() == main
        assert before["run.sqlite3-wal"]

        with pytest.raises(TrafficSchemaError, match=DENIED):
            append_public_traffic(store)
        with pytest.raises(TrafficSchemaError, match=DENIED):
            TrafficStore(archive.path)
        assert file_bytes(archive.path) == before
        assert owner.execute("SELECT * FROM traffic_entries").fetchall() == []
        assert owner.execute("SELECT * FROM capture_script_elements").fetchall() == []
        owner.execute("UPDATE runs SET version='csv-summary-v2'")
        assert append_public_traffic(store).seq == 1


def assert_denied_wal_preserved(archive, before, generation):
    current = file_bytes(archive.path)
    assert set(current) == set(before)
    # SQLite may update SHM read marks while acquiring the write lock.
    for name in (archive.path.name, f"{archive.path.name}-wal"):
        assert current[name] == before[name]
    with archive.connect(private_read=True) as reader:
        assert reader.execute("SELECT version FROM runs").fetchone() == ("reviewed-evidence-v1",)
        assert reader.execute("SELECT * FROM traffic_entries").fetchall() == []
        assert reader.execute("SELECT * FROM capture_script_elements").fetchall() == []
    assert file_bytes(archive.path) == current
    assert generation.current() == 0


@pytest.mark.parametrize("deferred", [False, True])
def test_traffic_late_wal_transition_survives_rejected_open(tmp_path, monkeypatch, deferred):
    archive, _ = closed_archive(tmp_path, mode="csv-summary-v2")
    generation = capture_generation(archive.path)
    original_main = archive.path.read_bytes()
    preflight = TrafficStore._check_write_destination
    before = {}

    def transition_after_preflight(self, path):
        preflight(self, path)
        # The competing process commits and releases its locks without checkpointing.
        subprocess.run([sys.executable, "-c", """
import os, sqlite3, sys
db = sqlite3.connect(sys.argv[1], isolation_level=None)
db.execute("UPDATE runs SET version='reviewed-evidence-v1'")
os._exit(0)
""", str(path)], check=True, timeout=5)
        before.update(file_bytes(path))
        assert before[path.name] == original_main
        assert before[f"{path.name}-wal"]

    monkeypatch.setattr(TrafficStore, "_check_write_destination", transition_after_preflight)
    if deferred:
        with TrafficStore(archive.path, open_on_append=True) as store:
            with pytest.raises(TrafficSchemaError, match=DENIED):
                append_public_traffic(store)
            assert store.search(run_id=RUN) == ()
    else:
        with pytest.raises(TrafficSchemaError, match=DENIED):
            TrafficStore(archive.path)
    assert_denied_wal_preserved(archive, before, generation)


@pytest.mark.parametrize("deferred", [False, True])
def test_traffic_rejection_survives_late_checkpoint(tmp_path, monkeypatch, deferred):
    archive, _ = closed_archive(tmp_path, mode="csv-summary-v2")
    path = archive.path
    original_main = path.read_bytes()
    generation = capture_generation(path)
    preflight = TrafficStore._check_write_destination
    peer_state = []

    def checkpoint_after_preflight(self, destination):
        preflight(self, destination)
        with closing(sqlite3.connect(path, isolation_level=None)) as peer:
            peer.execute("UPDATE runs SET version='reviewed-evidence-v1'")
            pending = file_bytes(path)
            assert pending[path.name] == original_main
            assert pending[f"{path.name}-wal"]
            assert peer.execute("PRAGMA wal_checkpoint(TRUNCATE)").fetchone() == (0, 0, 0)
        checkpointed = file_bytes(path)
        assert set(checkpointed) == {path.name}
        assert checkpointed[path.name] != original_main
        peer_state.append(checkpointed[path.name])

    monkeypatch.setattr(TrafficStore, "_check_write_destination", checkpoint_after_preflight)
    with (
        pytest.raises(TrafficSchemaError, match=DENIED),
        TrafficStore(path, open_on_append=deferred) as store,
    ):
        append_public_traffic(store)

    after = file_bytes(path)
    assert peer_state == [after[path.name]]
    assert set(after) <= {path.name, f"{path.name}-wal", f"{path.name}-shm"}
    assert not after.get(f"{path.name}-wal")
    with archive.connect(private_read=True) as reader:
        assert reader.execute("SELECT version FROM runs").fetchone() == ("reviewed-evidence-v1",)
        assert reader.execute("SELECT * FROM traffic_entries").fetchall() == []
        assert reader.execute("SELECT * FROM capture_script_elements").fetchall() == []
    assert file_bytes(path) == after
    assert generation.current() == 0


def test_traffic_busy_then_denied_append_preserves_wal_on_final_close(tmp_path):
    archive, _ = closed_archive(tmp_path, mode="csv-summary-v2")
    generation = capture_generation(archive.path)
    original_main = archive.path.read_bytes()
    with TrafficStore(archive.path) as store:
        with closing(sqlite3.connect(archive.path, isolation_level=None)) as owner:
            store._conn.execute("PRAGMA busy_timeout=0")
            owner.execute("BEGIN IMMEDIATE")
            owner.execute("UPDATE runs SET version='reviewed-evidence-v1'")
            with pytest.raises(sqlite3.OperationalError) as busy:
                append_public_traffic(store)
            assert busy.value.sqlite_errorcode == sqlite3.SQLITE_BUSY
            owner.execute("COMMIT")
        before = file_bytes(archive.path)
        assert before[archive.path.name] == original_main
        assert before[f"{archive.path.name}-wal"]
        with pytest.raises(TrafficSchemaError, match=DENIED):
            append_public_traffic(store)
        assert not store._conn.in_transaction
    assert_denied_wal_preserved(archive, before, generation)


def assert_last_close_state(tmp_path, archive, before, mode, marker):
    path = archive.path
    after = file_bytes(path)
    if mode == "csv-summary-v2":
        assert set(after) == {path.name}
        assert after[path.name] != before[path.name]
    else:
        assert set(after) == set(before)
        for name in (path.name, f"{path.name}-wal"):
            assert after[name] == before[name]

    restored = tmp_path / "restored"
    restored.mkdir()
    for name in (path.name, f"{path.name}-wal"):
        if name in after:
            (restored / name).write_bytes(after[name])
    with closing(sqlite3.connect(restored / path.name)) as reader:
        assert reader.execute("SELECT version, current FROM runs").fetchone() == (mode, marker)
        assert reader.execute("SELECT seq, transaction_id FROM traffic_entries").fetchall() == [
            (1, "new-receipt"),
        ]
        assert reader.execute("SELECT * FROM capture_script_elements").fetchall() == [
            (1, '[{"kind": "inline", "line": 1, "column": 0}]'),
        ]
    assert file_bytes(path) == after


@pytest.mark.parametrize("deferred", [False, True])
@pytest.mark.parametrize(("mode", "idle_peer"), [
    ("reviewed-evidence-v1", False), ("csv-summary-v2", False), ("csv-summary-v2", True),
])
def test_traffic_last_close_after_success_checks_peer_ruleset(tmp_path, deferred, mode, idle_peer):
    archive, _ = closed_archive(tmp_path, mode="csv-summary-v2")
    path = archive.path
    generation = capture_generation(path)
    if not deferred:
        with TrafficStore(path) as seed:
            assert append_public_traffic(seed).seq == 1
    original_main = path.read_bytes()

    with TrafficStore(path, open_on_append=deferred) as store:
        if deferred:
            assert append_public_traffic(store).seq == 1
        with closing(sqlite3.connect(path, isolation_level=None)) as peer:
            peer.execute("UPDATE runs SET version=?, current='after-success'", (mode,))
            before = file_bytes(path)
            assert before[path.name] == original_main
            assert before[f"{path.name}-wal"]
            if idle_peer:
                assert not peer.in_transaction
                store.close()
                during = file_bytes(path)
                assert during.keys() == before.keys()
                for name in (path.name, f"{path.name}-wal"):
                    assert during[name] == before[name]
        if not idle_peer:
            assert file_bytes(path) == before

    assert_last_close_state(tmp_path, archive, before, mode, "after-success")
    assert generation.current() == 1


@pytest.mark.parametrize("deferred", [False, True])
@pytest.mark.parametrize("mode", ["csv-summary-v2", "reviewed-evidence-v1"])
def test_traffic_close_after_busy_without_retry_with_second_peer(tmp_path, deferred, mode):
    archive, _ = closed_archive(tmp_path, mode="csv-summary-v2")
    path = archive.path
    original_main = path.read_bytes()
    generation = capture_generation(path)
    with TrafficStore(path, open_on_append=deferred) as store:
        assert append_public_traffic(store).seq == 1
        with closing(sqlite3.connect(path, isolation_level=None)) as first_peer:
            store._conn.execute("PRAGMA busy_timeout=0")
            first_peer.execute("BEGIN IMMEDIATE")
            first_peer.execute("UPDATE runs SET current='first-peer'")
            with pytest.raises(sqlite3.OperationalError) as busy:
                append_public_traffic(store)
            assert busy.value.sqlite_errorcode == sqlite3.SQLITE_BUSY
            first_peer.execute("COMMIT")
        first_wal = file_bytes(path)[f"{path.name}-wal"]
        with closing(sqlite3.connect(path, isolation_level=None)) as second_peer:
            second_peer.setconfig(sqlite3.SQLITE_DBCONFIG_NO_CKPT_ON_CLOSE, True)
            second_peer.execute("UPDATE runs SET version=?, current='second-peer'", (mode,))
        before = file_bytes(path)
        assert before[path.name] == original_main
        assert len(before[f"{path.name}-wal"]) > len(first_wal)
        assert before[f"{path.name}-wal"].startswith(first_wal)

    assert_last_close_state(tmp_path, archive, before, mode, "second-peer")
    assert generation.current() == 1


@pytest.mark.parametrize("deferred", [False, True])
@pytest.mark.parametrize("mode", ["csv-summary-v2", "reviewed-evidence-v1"])
def test_traffic_close_after_initial_write_lock_is_busy(tmp_path, monkeypatch, deferred, mode):
    archive, _ = closed_archive(tmp_path, mode="csv-summary-v2")
    path = archive.path
    original_main = path.read_bytes()
    generation = capture_generation(path)
    initialize = TrafficStore._init_and_verify_schema
    before = {}

    def initialize_with_competing_writer(self):
        with closing(sqlite3.connect(path, isolation_level=None)) as owner:
            self._conn.execute("PRAGMA busy_timeout=0")
            owner.execute("BEGIN IMMEDIATE")
            owner.execute("UPDATE runs SET version=?, current='peer'", (mode,))
            with pytest.raises(sqlite3.OperationalError) as blocked:
                initialize(self)
            assert blocked.value.sqlite_errorcode == sqlite3.SQLITE_BUSY
            owner.execute("COMMIT")
        before.update(file_bytes(path))
        assert before[path.name] == original_main
        assert before[f"{path.name}-wal"]
        raise blocked.value

    monkeypatch.setattr(TrafficStore, "_init_and_verify_schema", initialize_with_competing_writer)
    with (
        pytest.raises(TrafficSchemaError) as busy,
        TrafficStore(path, open_on_append=deferred) as store,
    ):
        if deferred:
            append_public_traffic(store)
    assert str(busy.value) == "invalid or corrupted traffic database: database is locked"
    assert busy.value.__cause__.sqlite_errorcode == sqlite3.SQLITE_BUSY

    after = file_bytes(path)
    if mode == "csv-summary-v2":
        assert set(after) == {path.name}
        assert after[path.name] != original_main
    else:
        assert set(after) == set(before)
        for name in (path.name, f"{path.name}-wal"):
            assert after[name] == before[name]
    with archive.connect(private_read=True) as reader:
        assert reader.execute("SELECT version, current FROM runs").fetchone() == (mode, "peer")
        assert reader.execute("SELECT * FROM traffic_entries").fetchall() == []
        assert reader.execute("SELECT * FROM capture_script_elements").fetchall() == []
    assert file_bytes(path) == after
    assert generation.current() == 0


@pytest.mark.parametrize("deferred", [False, True])
def test_traffic_rechecks_rollback_db_before_wal_conversion(tmp_path, monkeypatch, deferred):
    archive, _ = closed_archive(tmp_path, mode="csv-summary-v2")
    connect = sqlite3.connect
    with closing(connect(archive.path, isolation_level=None)) as db:
        assert db.execute("PRAGMA journal_mode=DELETE").fetchone() == ("delete",)

    committed = {}

    def sqlite_connect(destination, **kwargs):
        db = connect(destination, **kwargs)
        if str(destination) == str(archive.path):
            def commit_approval(sql):
                # The legacy statement lets this regression also run on the baseline.
                if sql in ("BEGIN EXCLUSIVE", "PRAGMA journal_mode = WAL") and not committed:
                    with closing(connect(archive.path, isolation_level=None)) as owner:
                        owner.execute("UPDATE runs SET version='approval-workflow-v1'")
                    committed.update(file_bytes(archive.path))

            db.set_trace_callback(commit_approval)
        return db

    monkeypatch.setattr(sqlite3, "connect", sqlite_connect)
    if deferred:
        with (
            TrafficStore(archive.path, open_on_append=True) as store,
            pytest.raises(TrafficSchemaError, match=DENIED),
        ):
            append_public_traffic(store)
    else:
        with pytest.raises(TrafficSchemaError, match=DENIED):
            TrafficStore(archive.path)
    assert committed and file_bytes(archive.path) == committed
    with closing(connect(archive.path)) as db:
        assert db.execute("PRAGMA journal_mode").fetchone() == ("delete",)
        assert db.execute("SELECT * FROM traffic_entries").fetchall() == []
        assert db.execute("SELECT * FROM capture_script_elements").fetchall() == []


def test_traffic_keeps_rollback_db_locked_through_wal_conversion(tmp_path, monkeypatch):
    archive, _ = closed_archive(tmp_path, mode="csv-summary-v2")
    connect = sqlite3.connect
    with closing(connect(archive.path, isolation_level=None)) as db:
        assert db.execute("PRAGMA journal_mode=DELETE").fetchone() == ("delete",)
    competing_results = []

    def sqlite_connect(destination, **kwargs):
        db = connect(destination, **kwargs)
        if str(destination) == str(archive.path):
            def try_competing_commit(sql):
                if sql not in ("PRAGMA main.journal_mode=WAL", "PRAGMA journal_mode = WAL"):
                    return
                with closing(connect(archive.path, timeout=0, isolation_level=None)) as owner:
                    try:
                        owner.execute("UPDATE runs SET version='approval-workflow-v1'")
                    except sqlite3.OperationalError as exc:
                        competing_results.append(exc.sqlite_errorcode)
                    else:
                        competing_results.append(sqlite3.SQLITE_OK)

            db.set_trace_callback(try_competing_commit)
        return db

    monkeypatch.setattr(sqlite3, "connect", sqlite_connect)
    with TrafficStore(archive.path) as store:
        assert append_public_traffic(store).seq == 1
    assert competing_results == [sqlite3.SQLITE_BUSY]


@pytest.mark.parametrize(("mode", "populated", "damage"), [
    ("approval-workflow-v1", False, ""),
    ("approval-workflow-v1", True, ""),
    ("csv-summary-v2", False, "report-only"),
    ("csv-summary-v2", True, "DROP TABLE capture_script_elements"),
])
def test_backup_restores_revisions_and_refs_from_pinned_snapshot(
    tmp_path, monkeypatch, capsysbinary, mode, populated, damage,
):
    archive, first = closed_archive(tmp_path, mode=mode, populated=populated, damage=damage)
    refs = [{"id": TX, "worker_run_id": WORKER}] if populated else []
    second = (
        json.dumps({"run_id": RUN, "reviewed_evidence_supply": {"traffic": refs}}).encode(),
        b"# Revision 1\r\n",
    )
    if mode == "approval-workflow-v1":
        _seed_approval_revision(archive, 1, *second)
    else:
        archive.publish(RUN, 1, {"revision": 1, "run_id": RUN}, *second, previous=0)
    destination = tmp_path / "restored" / "run.sqlite3"
    destination.parent.mkdir()

    # Commit after identity pins the source snapshot but before schema validation or copying.
    check_tables = archive._check_tables
    with closing(sqlite3.connect(archive.path)) as writer:
        def commit_after_pin(db):
            check_tables(db)
            with writer:
                writer.execute("PRAGMA user_version=42")
                writer.execute("UPDATE public_reports SET json=? WHERE revision=1", (b"late",))

        monkeypatch.setattr(archive, "_check_tables", commit_after_pin)
        archive.backup(destination)
        assert writer.execute("PRAGMA user_version").fetchone() == (42,)
    archive.path.unlink()
    archive.path.parent.rmdir()

    restored = RunDB(destination)
    before = file_bytes(destination)
    assert set(before) == {destination.name}
    expected_version = 0 if damage == "report-only" else 1
    with restored.connect() as db:
        assert db.execute("PRAGMA journal_mode").fetchone() == ("delete",)
        assert db.execute("PRAGMA user_version").fetchone() == (expected_version,)
    for revision, (report, markdown) in enumerate(((first, MARKDOWN), second)):
        data = restored.report(RUN, "json", revision, validate_traffic=True)
        assert data == report
        assert restored.report(RUN, "markdown", revision) == markdown
        assert json.loads(data)["reviewed_evidence_supply"]["traffic"] == refs
        for fmt, expected in (("json", report), ("md", markdown)):
            assert run_db_main([
                "export", str(destination), "--revision", str(revision), "--format", fmt,
            ]) == 0
            assert capsysbinary.readouterr().out == expected
    if damage == "report-only":
        with pytest.raises(TrafficNotConfigured):
            traffic_entries(restored)
    else:
        rows = traffic_entries(restored)
        assert [(row.seq, row.run_id, row.worker_run_id, row.transaction_id) for row in rows] == (
            [(1, RUN, WORKER, TX)] if populated else []
        )
        if populated:
            assert restored.traffic(RUN, WORKER, TX) == RECORD
    with pytest.raises(FileExistsError):
        archive.backup(destination)
    assert file_bytes(destination) == before


@pytest.mark.parametrize(("damage", "error"), [
    ("report-only", TrafficSchemaError),
    ("PRAGMA user_version=42", TrafficSchemaError),
    ("DROP TABLE capture_script_elements", TrafficSchemaError),
    ("CREATE TABLE private_data(body TEXT)", ValueError),
])
def test_backup_rejects_invalid_approval_archive_without_installing(tmp_path, damage, error):
    archive, _ = closed_archive(tmp_path, damage=damage)
    with closing(sqlite3.connect(archive.path)) as db:
        assert db.execute("PRAGMA journal_mode=DELETE").fetchone() == ("delete",)
    before = file_bytes(archive.path)
    destination = tmp_path / "restored" / "run.sqlite3"
    destination.parent.mkdir()
    with pytest.raises(error):
        archive.backup(destination)
    assert not list(destination.parent.iterdir())
    assert file_bytes(archive.path) == before


def test_backup_removes_installed_file_when_directory_sync_fails(tmp_path, monkeypatch):
    archive, _ = closed_archive(tmp_path)
    destination = tmp_path / "restored" / "run.sqlite3"
    destination.parent.mkdir()

    def reject_sync(_fd):
        raise OSError("directory sync failed")

    monkeypatch.setattr(os, "fsync", reject_sync)
    with pytest.raises(OSError, match="directory sync failed"):
        archive.backup(destination)
    assert not list(destination.parent.iterdir())


def test_reporting_cli_does_not_install_backup_with_invalid_approval_schema(tmp_path):
    archive, first = closed_archive(tmp_path, damage="DROP TABLE capture_script_elements")
    report = json.loads(first)
    report.update(
        objective={"objective": "synthetic", "scope": {"allowed_hosts": [], "target_urls": []}},
        status="completed", stop_reason="planner_completed",
    )
    _seed_approval_revision(archive, 1, json.dumps(report).encode(), MARKDOWN)
    with closing(sqlite3.connect(archive.path)) as db:
        assert db.execute("PRAGMA journal_mode=DELETE").fetchone() == ("delete",)
    before = file_bytes(archive.path)
    output = tmp_path / "reporting"
    script = Path(__file__).resolve().parents[1] / "examples/04_reporting/reporter_workflow.py"
    result = subprocess.run(
        [
            sys.executable, str(script),
            "--run-dir", str(archive.path.parent), "--out-dir", str(output),
        ],
        capture_output=True, check=False,
    )
    assert result.returncode == 1
    error = b"TrafficSchemaError: approval archive is missing required traffic tables"
    assert error in result.stderr
    assert output.is_dir() and not list(output.iterdir())
    assert file_bytes(archive.path) == before


@pytest.mark.parametrize("populated", [False, True])
def test_approval_traffic_reads_detached_bytes_and_refs(tmp_path, populated):
    archive, report = closed_archive(tmp_path, populated=populated)
    before = file_bytes(archive.path)

    with TrafficStore(archive.path, read_only=True) as store:
        rows = store.search(run_id=RUN)
        match = store.get(run_id=RUN, worker_run_id=WORKER, transaction_id=TX)
    assert [(row.seq, row.run_id, row.worker_run_id, row.transaction_id) for row in rows] == (
        [(1, RUN, WORKER, TX)] if populated else []
    )
    if populated:
        assert match == rows[0]
        assert match.record == RECORD
        assert archive.traffic(RUN, WORKER, TX) == RECORD
    else:
        assert match is None
        with pytest.raises(KeyError, match="unknown public traffic record"):
            archive.traffic(RUN, WORKER, TX)
    graph = archive.capture_graph(RUN)
    assert [edge["provenance"]["transaction_id"] for edge in graph["edges"]] == (
        [TX] if populated else []
    )
    capture, query, graph_tool = run_archive_tools(archive.path, RUN, live=False)
    output = capture.handler({}, None)
    assert not output.is_error
    assert json.loads(output.content) == {
        "status": "ok",
        "observations": [{"seq": 1, "status_code": 200}] if populated else [],
        "next_cursor": None,
    }
    output = graph_tool.handler({}, None)
    assert not output.is_error
    assert json.loads(output.content)["edges"] == graph["edges"]
    output = query.handler({"query": "revisions"}, None)
    assert not output.is_error
    assert json.loads(output.content) == {
        "status": "ok", "revisions": [{"revision": 0}], "next_cursor": None,
    }
    assert archive.report(RUN, "json", 0) == report
    assert archive.report(RUN, "markdown", 0) == MARKDOWN
    # This fixture declares approval storage but has a legacy report envelope.
    # A summary cannot publish a verdict from that unsupported envelope either.
    with pytest.raises(RevisionReadError) as exc:
        archive.summary(RUN)
    assert (exc.value.status, exc.value.code) == (422, "revision_schema_unsupported")
    with pytest.raises(RevisionReadError) as exc:
        load_revision_view(archive.path.parent, RUN, 0, None, False)
    assert (exc.value.status, exc.value.code) == (422, "revision_schema_unsupported")
    assert file_bytes(archive.path) == before


@pytest.mark.parametrize("damage", ["", "DROP TABLE capture_script_elements"])
def test_closed_archive_tools_preserve_checkpointed_sidecars(tmp_path, damage):
    archive, _ = closed_archive(tmp_path, damage=damage)
    archive.path.with_name(archive.path.name + "-wal").touch()
    archive.path.with_name(archive.path.name + "-shm").write_bytes(b"synthetic retained sidecar")
    before = file_bytes(archive.path)

    capture, _, graph = run_archive_tools(archive.path, RUN, live=False)
    for tool, field in ((capture, "observations"), (graph, "edges")):
        output = tool.handler({}, None)
        page = json.loads(output.content)
        assert output.is_error == bool(damage)
        if damage:
            assert page["status"] == "unavailable"
        else:
            assert page["status"] == "ok"
            assert page[field] == []
        assert file_bytes(archive.path) == before


# Keep the same columns while mutating the sequence and composite keys separately.
_REPLACE_ENTRIES = """
DROP TABLE traffic_entries;
CREATE TABLE traffic_entries(
 seq {seq}, run_id TEXT NOT NULL, intent_id TEXT NOT NULL,
 worker_run_id TEXT NOT NULL, transaction_id TEXT {nullability}, source TEXT NOT NULL,
 created_at TEXT NOT NULL, method TEXT NOT NULL, url TEXT NOT NULL,
 status_code INTEGER, record_json TEXT NOT NULL
);
{index}
"""
_SEQ_KEY = "INTEGER PRIMARY KEY AUTOINCREMENT"
_UNIQUE_KEY = (
    "CREATE UNIQUE INDEX traffic_key ON traffic_entries(run_id,worker_run_id,transaction_id)"
)


@pytest.mark.parametrize("damage", [
    pytest.param("report-only", id="all-tables-missing"),
    pytest.param("PRAGMA user_version = 0", id="file-version"),
    pytest.param("DELETE FROM traffic_meta", id="missing-schema-version"),
    pytest.param("UPDATE traffic_meta SET value='unsupported'", id="schema-version"),
    pytest.param(
        "DROP TABLE traffic_meta; CREATE TABLE traffic_meta(key TEXT, value TEXT);"
        "INSERT INTO traffic_meta VALUES('schema_version','base-harness-traffic-sqlite-1');",
        id="meta-key",
    ),
    pytest.param("DROP TABLE traffic_entries", id="missing-entries"),
    pytest.param("ALTER TABLE traffic_entries DROP COLUMN method", id="missing-column"),
    pytest.param(_REPLACE_ENTRIES.format(
        seq="INTEGER PRIMARY KEY DESC", nullability="NOT NULL", index=_UNIQUE_KEY,
    ), id="non-rowid-sequence-primary-key"),
    pytest.param(_REPLACE_ENTRIES.format(
        seq=_SEQ_KEY, nullability="NOT NULL", index="",
    ), id="missing-unique"),
    pytest.param(_REPLACE_ENTRIES.format(
        seq=_SEQ_KEY,
        nullability="NOT NULL",
        index="CREATE UNIQUE INDEX wrong_order ON "
              "traffic_entries(worker_run_id,run_id,transaction_id)",
    ), id="key-order"),
    pytest.param(_REPLACE_ENTRIES.format(
        seq=_SEQ_KEY,
        nullability="NOT NULL",
        index="CREATE UNIQUE INDEX partial_key ON "
              "traffic_entries(run_id,worker_run_id,transaction_id)"
              " WHERE source='proxy'",
    ), id="partial-key"),
    pytest.param(_REPLACE_ENTRIES.format(
        seq=_SEQ_KEY, nullability="", index=_UNIQUE_KEY,
    ), id="nullable-key"),
    pytest.param("DROP TABLE capture_script_elements", id="missing-script-table"),
    pytest.param(
        "ALTER TABLE capture_script_elements RENAME COLUMN nodes TO body", id="script-column",
    ),
    pytest.param(
        "DROP TABLE capture_script_elements;"
        "CREATE TABLE capture_script_elements(seq INT PRIMARY KEY, nodes TEXT NOT NULL)",
        id="script-key",
    ),
])
def test_approval_traffic_rejects_invalid_schema_in_empty_archive(tmp_path, damage):
    archive, report = closed_archive(tmp_path, damage=damage)
    before = file_bytes(archive.path)

    for read in (
        lambda: traffic_entries(archive),
        lambda: archive.traffic(RUN, WORKER, TX),
        lambda: archive.capture_graph(RUN),
    ):
        with pytest.raises(TrafficSchemaError):
            read()
        assert file_bytes(archive.path) == before

    capture, _, graph = run_archive_tools(archive.path, RUN, live=False)
    for tool in (capture, graph):
        output = tool.handler({}, None)
        assert output.is_error
        assert json.loads(output.content)["status"] == "unavailable"
        assert file_bytes(archive.path) == before

    for read in (
        lambda: load_revision_view(archive.path.parent, RUN, 0, None, False),
        lambda: load_retrospective_accounting(archive.path, RUN, 0),
        lambda: archive.result(RUN),
        lambda: archive.summary(RUN),
    ):
        with pytest.raises(RevisionReadError) as exc:
            read()
        assert (exc.value.status, exc.value.code) == (422, "revision_unreadable")
        assert isinstance(exc.value.__cause__, TrafficSchemaError)
        assert file_bytes(archive.path) == before
    assert archive.report(RUN, "json", 0) == report
    assert archive.report(RUN, "markdown", 0) == MARKDOWN
    assert file_bytes(archive.path) == before


@pytest.mark.parametrize("mode", ["csv-summary-v2", None])
def test_non_approval_traffic_keeps_legacy_schema_checks(tmp_path, mode):
    archive, report = closed_archive(
        tmp_path, mode=mode, populated=True,
        damage=(
            "DROP TABLE capture_script_elements;"
            "INSERT INTO runs(run,version) VALUES('another-run','approval-workflow-v1');"
            if mode else "DROP TABLE capture_script_elements"
        ),
    )
    before = file_bytes(archive.path)
    assert [row.transaction_id for row in traffic_entries(archive)] == [TX]
    assert archive.traffic(RUN, WORKER, TX) == RECORD
    assert len(archive.capture_graph(RUN)["edges"]) == 1
    assert run_archive_tools(archive.path, RUN, live=False)[0].handler({}, None).is_error is False
    assert archive.report(RUN, "json", 0) == report
    assert file_bytes(archive.path) == before


@pytest.mark.parametrize("mode", ["csv-summary-v2", None])
def test_legacy_report_only_traffic_keeps_empty_or_missing_results(tmp_path, mode):
    archive, _ = closed_archive(tmp_path, mode=mode, damage="report-only")
    before = file_bytes(archive.path)
    with pytest.raises(TrafficNotConfigured):
        traffic_entries(archive)
    with pytest.raises(sqlite3.OperationalError, match="no such table: traffic_entries"):
        archive.traffic(RUN, WORKER, TX)
    assert archive.capture_graph(RUN) == {"edges": [], "next_after": 0}
    capture, _, _ = run_archive_tools(archive.path, RUN, live=False)
    assert json.loads(capture.handler({}, None).content) == {
        "status": "ok", "observations": [], "next_cursor": None,
    }
    assert file_bytes(archive.path) == before


@pytest.mark.parametrize("damage", ["", "DROP TABLE capture_script_elements"])
def test_scoped_capture_checks_empty_approval_schema(tmp_path, damage):
    archive, _ = closed_archive(tmp_path, damage=damage)
    before = file_bytes(archive.path)
    invocation = ReviewInvocation(RUN, "reviewer")
    coordinator = ReportReviewCoordinator(lambda *args: True)
    pin = ReviewArchive(archive.path, RUN, mode="backup")
    selection = ReviewSelection(frozenset({"capture"}))
    try:
        if damage:
            with pytest.raises(ReviewFailure, match="unavailable"):
                coordinator.issue(pin, invocation, selection)
        else:
            key = coordinator.issue(pin, invocation, selection)
            reader = coordinator.verify(key, invocation)
            assert json.loads(reader.read("capture", deadline=time.monotonic() + 2, cap=200)) == {
                "status": "ok", "observations": [], "next_cursor": None,
            }
            coordinator.retire(key)
    finally:
        pin.close()
    assert file_bytes(archive.path) == before


def test_approval_traffic_preserves_existing_rollback_journal(tmp_path):
    archive, _ = closed_archive(tmp_path)
    journal = archive.path.with_name(archive.path.name + "-journal")
    journal.write_bytes(b"synthetic nonempty rollback journal")
    before = file_bytes(archive.path)
    for read in (lambda: traffic_entries(archive), lambda: archive.capture_graph(RUN)):
        with pytest.raises(TrafficStoreBusy) as exc:
            read()
        assert exc.value.reason is TrafficReadWait.ROLLBACK_JOURNAL_PRESENT
        assert file_bytes(archive.path) == before


def test_approval_traffic_schema_failure_reaches_cli_summary(tmp_path, capsys):
    archive, _ = closed_archive(tmp_path, damage="DROP TABLE capture_script_elements")
    before = file_bytes(archive.path)
    with pytest.raises(SystemExit) as exc:
        run_db_main(["summary", str(archive.path)])
    assert exc.value.code == 1
    assert capsys.readouterr() == ("", "run-db: revision_unreadable\n")
    assert file_bytes(archive.path) == before


@pytest.mark.parametrize("damage", ["", "DROP TABLE traffic_meta"])
def test_approval_traffic_schema_maps_to_http_without_network(tmp_path, damage):
    archive, _ = closed_archive(tmp_path, damage=damage)
    before = file_bytes(archive.path)
    harness = Harness(HarnessConfig(log_dir=tmp_path), model=ScriptedClient([]))
    handler = object.__new__(_RunHttpHandler)
    handler.server = SimpleNamespace(manager=SimpleNamespace(
        search_traffic_page=lambda run, **filters: harness.search_traffic_page(
            run, archive.path, **filters,
        ),
    ))
    responses = []
    handler._send_json = lambda status, payload: responses.append((status, payload))
    if damage:
        with pytest.raises(_HttpApiError) as exc:
            handler._handle_search_traffic(RUN, {})
        assert (exc.value.status, exc.value.code) == (500, "traffic_store_unreadable")
        assert not responses
    else:
        handler._handle_search_traffic(RUN, {})
        [(status, payload)] = responses
        assert status == 200
        assert payload["entries"] == []
        assert payload["search"]["storage"] == "available"
    assert file_bytes(archive.path) == before


@pytest.mark.parametrize("damage", ["", "DROP TABLE capture_script_elements"])
def test_approval_schema_checks_main_instead_of_temp_or_attached_tables(tmp_path, damage):
    from base_harness.traffic.store import validate_approval_traffic_schema

    archive, _ = closed_archive(tmp_path, damage=damage)
    before = file_bytes(archive.path)
    uri = archive.path.as_uri() + "?mode=ro&immutable=1"
    with closing(sqlite3.connect(uri, uri=True)) as db:
        db.execute("ATTACH ':memory:' AS other")
        db.executescript(
            "CREATE TEMP TABLE runs(run TEXT PRIMARY KEY, version TEXT);"
            "INSERT INTO temp.runs VALUES('synthetic','csv-summary-v2');"
            "CREATE TEMP TABLE traffic_meta(key TEXT, value TEXT);"
            "INSERT INTO temp.traffic_meta VALUES('schema_version','invalid');"
            "CREATE TABLE other.capture_script_elements"
            "(seq INTEGER PRIMARY KEY, nodes TEXT NOT NULL);"
            "BEGIN;"
        )
        if damage:
            with pytest.raises(TrafficSchemaError):
                validate_approval_traffic_schema(db)
        else:
            assert validate_approval_traffic_schema(db)
        assert db.in_transaction
    assert file_bytes(archive.path) == before
