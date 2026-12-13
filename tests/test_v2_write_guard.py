"""Exercise report and settlement storage using synthetic local SQLite archives."""

import json
import os
import sqlite3
import subprocess
import sys
from contextlib import closing, nullcontext
from dataclasses import replace

import pytest

from base_harness import run_db
from base_harness.app import _write_engine_reports
from base_harness.errors import TrafficReadWait, TrafficStoreBusy
from base_harness.report.reporter import TrafficReporter
from base_harness.run_db import NAME, RunDB, publication, publish_correction
from base_harness.settlement import Criteria, Rule, SettlementStore, canonical, digest, identity
from base_harness.sqlite_snapshot import copy_snapshot_file
from base_harness.types import (
    EngineRunResult,
    EngineStopReason,
    ExplorationState,
    ObjectiveSpec,
    RunLifecycleStatus,
)

RUN = "stored-run"
STOP = "planner_completed"
CRITERIA = Criteria((Rule("table", "csv", columns=("name",)),))
CSV = b"name\nAda\n"
FROZEN = b'{"fixture":"fixed public input"}'
PARENT = "fixture-decision"
REPORT = b'{"run_id":"stored-run","settlement":{"id":"fixture-decision"}}\n'
MARKDOWN = "- **목표 결과:** `achieved`\n".encode()
META = {"run_id": RUN, "revision": 0}
NOW = "2026-11-27T00:00:00+00:00"
EVENT = {"seq": 1, "run_id": RUN, "event": "engine_run_finished", "ts": NOW, "data": {}}


def _result():
    return EngineRunResult(
        RUN, ObjectiveSpec("synthetic"), RunLifecycleStatus.COMPLETED,
        EngineStopReason.PLANNER_COMPLETED, ExplorationState(run_id=RUN), ended_at=NOW,
    )


def _seed(path, mode, published, *, missing_legacy_schema=False):
    with closing(sqlite3.connect(path)) as db, db:
        db.execute("BEGIN IMMEDIATE")
        RunDB.prepare_public_schema(db)
        db.execute("INSERT INTO archive(singleton,run,version) VALUES (1,?,1)", (RUN,))
        db.execute(
            "INSERT INTO runs(run,criteria,criteria_hash,version) VALUES (?,?,?,?)",
            (RUN, FROZEN.decode(), digest(FROZEN), mode),
        )
        if published:
            db.execute("INSERT INTO public_reports VALUES (0,?,?,?)", (
                json.dumps(META), REPORT, MARKDOWN,
            ))
            db.execute("UPDATE archive SET head=0")
            db.execute("UPDATE runs SET cutoff=0,current=?", (PARENT,))
            decision = {"id": PARENT, "status": "completed", "stop_reason": STOP,
                        "assessment": "complete", "objective_outcome": "achieved"}
            db.execute("INSERT INTO decisions VALUES (?,?,'',?)", (
                PARENT, RUN, canonical(decision),
            ))
        if missing_legacy_schema:
            # Missing legacy tables expose accidental DDL during v2 start/initialize.
            db.execute("DROP TABLE alerts")
            db.execute("DROP TABLE public_revalidation")


def _receive(ledger):
    return ledger.receive(
        RUN, "table", origin=RUN, attempt="worker", sha256=digest(CSV), completed=True, data=CSV,
    )


def _fallback(archive, result):
    with publication(archive.path):
        archive.append_events([EVENT])
        archive.publish_summary(result)


def _direct_correction(path):
    with closing(sqlite3.connect(path)) as db, db:
        db.execute("BEGIN IMMEDIATE")
        publish_correction(db, RUN, {
            "parent": PARENT, "id": "correction", "reason": "review", "status": "completed",
            "stop_reason": STOP, "assessment": "incomplete", "objective_outcome": "incomplete",
        })


def _files(path):
    return {file.name: file.read_bytes() for file in path.parent.iterdir()}


@pytest.mark.parametrize("mode", ["approval-workflow-v1", "reviewed-evidence-v1"])
@pytest.mark.parametrize("published", [False, True], ids=["initial", "published"])
@pytest.mark.parametrize("operation", [
    "initialize", "start", "receipt", "settle", "correct", "direct_correction",
    "publish", "summary", "ordinary_report", "followup_report", "fallback",
])
def test_new_modes_reject_v2_writers_without_side_effects(tmp_path, mode, published, operation):
    archive = RunDB(tmp_path / NAME)
    missing_schema = operation in ("initialize", "start")
    _seed(archive.path, mode, published, missing_legacy_schema=missing_schema)
    ledger, result = SettlementStore(archive.path), _result()
    before = _files(archive.path)
    revision = int(published)
    operations = {
        "initialize": lambda: archive.initialize("caller-selected-run"),
        "start": lambda: ledger.start("caller-selected-run", CRITERIA),
        "receipt": lambda: _receive(ledger),
        "settle": lambda: ledger.settle(RUN, "completed", STOP),
        "correct": lambda: ledger.correct(RUN, PARENT, reason="review", assessment="incomplete"),
        "direct_correction": lambda: _direct_correction(archive.path),
        "publish": lambda: archive.publish(
            RUN, revision, META | {"revision": revision}, REPORT, MARKDOWN,
            previous=0 if published else None,
        ),
        "summary": lambda: archive.publish_summary(result),
        "ordinary_report": lambda: _write_engine_reports(result, tmp_path),
        "followup_report": lambda: TrafficReporter(None).verify_and_bind(
            result, out_dir=tmp_path, include_persisted_revalidation=False,
        ),
        "fallback": lambda: _fallback(archive, result),
    }
    with pytest.raises(ValueError, match="^revision_schema_unsupported$"):
        operations[operation]()
    assert _files(archive.path) == before
    assert archive.history(RUN) == ([META] if published else [])
    assert ledger.receipt_history(RUN) == []
    assert archive.events(RUN) == []
    if not missing_schema:
        with archive.connect() as reader:
            assert reader.execute("SELECT * FROM alerts").fetchall() == []
    if published:
        assert archive.report(RUN, "json", 0) == REPORT
        assert archive.report(RUN, "markdown", 0) == MARKDOWN
    assert _files(archive.path) == before


def test_v2_writers_and_detached_reader_keep_fixed_bytes(tmp_path):
    source = tmp_path / "source"
    source.mkdir()
    archive = RunDB(source / NAME)
    ledger = SettlementStore(archive.path)
    archive.initialize(RUN)
    ledger.start(RUN, CRITERIA)
    assert _receive(ledger) == (1, "accepted")
    decision = ledger.settle(RUN, "completed", STOP)
    parent = identity([RUN, digest(canonical({"rules": [{
        "artifact": "table", "kind": "csv", "required": True, "allow_empty": False,
        "columns": ["name"], "source": "", "producer": "receipt", "attempts": [],
    }], "selection": "unique"}).encode()), 1, "csv-summary-v2"])
    assert decision["id"] == parent
    report = REPORT.replace(PARENT.encode(), parent.encode())
    archive.publish(RUN, 0, META, report, MARKDOWN, previous=None)
    correction = ledger.correct(RUN, parent, reason="review", assessment="incomplete")
    expected = identity([RUN, parent, "csv-summary-v2", "review", "incomplete"])
    assert correction["current"] == expected
    assert ledger.correct(RUN, parent, reason="review", assessment="incomplete") == correction
    moved = archive.path.rename(tmp_path / "detached.sqlite3")
    source.rmdir()
    before = moved.read_bytes()
    restored = RunDB(moved)
    assert restored.report(RUN, "json", 0) == report
    assert restored.report(RUN, "markdown", 0) == MARKDOWN
    assert json.loads(restored.report(RUN, "json", 1))["settlement"]["id"] == expected
    assert SettlementStore(moved).open_receipt(RUN, 1) == CSV
    assert moved.read_bytes() == before


def test_v2_summary_without_settlement_and_followup_are_allowed(tmp_path):
    archive = RunDB(tmp_path / NAME)
    archive.initialize(RUN)
    result = _result()
    _fallback(archive, result)
    prior = {fmt: archive.report(RUN, fmt, 0) for fmt in ("json", "markdown")}
    archive.publish_summary(result)
    revision = TrafficReporter(None).verify_and_bind(
        replace(result, reports={"run_db": str(archive.path)}),
        out_dir=tmp_path, include_persisted_revalidation=False,
    )
    assert revision.revision == 1
    assert archive.events(RUN) == [EVENT]
    assert [entry["revision"] for entry in archive.history(RUN)] == [0, 1]
    for fmt, expected in prior.items():
        assert archive.report(RUN, fmt, 0) == expected


def test_summary_still_requires_an_existing_archive(tmp_path):
    archive = RunDB(tmp_path / NAME)
    with pytest.raises(FileNotFoundError):
        archive.publish_summary(_result())
    assert list(tmp_path.iterdir()) == []


def test_new_mode_in_uncheckpointed_wal_is_read_without_touching_files(tmp_path):
    archive = RunDB(tmp_path / NAME)
    archive.initialize(RUN)
    script = """
import os, sqlite3, sys
db = sqlite3.connect(sys.argv[1])
db.execute('PRAGMA wal_autocheckpoint=0')
db.execute('BEGIN IMMEDIATE')
db.execute('CREATE TABLE runs(run TEXT PRIMARY KEY, version TEXT)')
db.execute('INSERT INTO runs VALUES (?,?)', ('stored-run','reviewed-evidence-v1'))
db.commit()
os._exit(0)
"""
    subprocess.run([sys.executable, "-c", script, os.fspath(archive.path)], check=True)
    before = _files(archive.path)
    assert before[f"{NAME}-wal"]
    for write in (lambda: archive.initialize(RUN), lambda: archive.publish_summary(_result()),
                  lambda: SettlementStore(archive.path).start(RUN, CRITERIA)):
        with pytest.raises(ValueError, match="^revision_schema_unsupported$"):
            write()
        assert _files(archive.path) == before


@pytest.mark.parametrize("writer", ["initialize", "start", "publish"])
def test_storage_rechecks_mode_after_another_connection_commits(tmp_path, monkeypatch, writer):
    archive = RunDB(tmp_path / NAME)
    _seed(archive.path, "csv-summary-v2", False)
    inspect = RunDB._check_v2_write_destination
    competitor_commit = []

    def change_mode_after_read(self):
        inspect(self)
        with closing(sqlite3.connect(self.path)) as db, db:
            db.execute("UPDATE runs SET version='approval-workflow-v1'")
        competitor_commit.append(_files(self.path))

    monkeypatch.setattr(RunDB, "_check_v2_write_destination", change_mode_after_read)
    operations = {
        "initialize": lambda: archive.initialize(RUN),
        "start": lambda: SettlementStore(archive.path).start(RUN, CRITERIA),
        "publish": lambda: archive.publish(RUN, 0, META, REPORT, MARKDOWN, previous=None),
    }
    with pytest.raises(ValueError, match="^revision_schema_unsupported$"):
        operations[writer]()
    assert competitor_commit == [_files(archive.path)]


def test_initialize_holds_the_write_boundary_until_wal_transition(tmp_path, monkeypatch):
    archive = RunDB(tmp_path / NAME)
    _seed(archive.path, "csv-summary-v2", False)
    real_connect = sqlite3.connect
    attempted = []

    class ObserveTransition(sqlite3.Connection):
        def execute(self, sql, parameters=()):
            if sql in ("PRAGMA main.journal_mode=WAL", "PRAGMA journal_mode=WAL"):
                with closing(real_connect(archive.path, timeout=0)) as other, other:
                    try:
                        other.execute("UPDATE runs SET version='approval-workflow-v1'")
                    except sqlite3.OperationalError as exc:
                        attempted.append(exc.sqlite_errorcode)
                    else:
                        attempted.append(None)
            return super().execute(sql, parameters)

    def connect(database, *args, **kwargs):
        if database == archive.path.as_uri() + "?mode=rwc":
            kwargs["factory"] = ObserveTransition
        return real_connect(database, *args, **kwargs)

    monkeypatch.setattr(sqlite3, "connect", connect)
    archive.initialize(RUN)
    assert attempted == [sqlite3.SQLITE_BUSY]
    with archive.connect() as db:
        assert db.execute("SELECT version FROM runs").fetchone() == ("csv-summary-v2",)
    assert archive.path.read_bytes()[18:20] == b"\x02\x02"


def test_direct_correction_guard_uses_main_and_connection_factories_do_not_hide_it(tmp_path):
    path = tmp_path / NAME
    _seed(path, "approval-workflow-v1", True)
    before = _files(path)
    with closing(sqlite3.connect(path)) as db, db:
        db.execute("CREATE TEMP TABLE archive(singleton,run)")
        db.execute("CREATE TEMP TABLE runs(run,version)")
        db.execute("INSERT INTO temp.archive VALUES (1,?)", (RUN,))
        db.execute("INSERT INTO temp.runs VALUES (?,'csv-summary-v2')", (RUN,))
        db.text_factory = bytes
        db.row_factory = sqlite3.Row
        with pytest.raises(ValueError, match="^revision_schema_unsupported$"):
            publish_correction(db, RUN, {"parent": PARENT})
        assert db.text_factory is bytes and db.row_factory is sqlite3.Row
    assert _files(path) == before


NEW_MODES = ("approval-workflow-v1", "reviewed-evidence-v1")
REVALIDATION = {"run_id": RUN, "entry_id": "check-1", "reason": "합성 확인"}


def _write_public_entry(archive, operation):
    if operation == "event":
        archive.append_events([EVENT])
    else:
        archive.append_revalidation(RUN, REVALIDATION)


def _public_entries(path):
    with closing(sqlite3.connect(path.as_uri() + "?mode=ro&immutable=1", uri=True)) as reader:
        return (
            reader.execute("SELECT seq,body FROM public_events ORDER BY seq").fetchall(),
            reader.execute("SELECT ended_at FROM archive").fetchone()[0],
            reader.execute("SELECT id,body FROM public_revalidation ORDER BY rowid").fetchall(),
        )


@pytest.mark.parametrize("mode", NEW_MODES)
@pytest.mark.parametrize("published", [False, True])
@pytest.mark.parametrize("bundled", [False, True])
@pytest.mark.parametrize("operation", ["event", "revalidation"])
def test_public_entry_rejects_new_mode_and_preserves_archive(
    tmp_path, mode, published, bundled, operation,
):
    archive = RunDB(tmp_path / NAME)
    _seed(archive.path, mode, published)
    if published:
        # Model a terminal event written by the synthetic original publisher.
        prior_event = EVENT | {"seq": 2, "ts": "2026-11-27T00:10:00+00:00"}
        prior_record = REVALIDATION | {"entry_id": "prior-check"}
        with closing(sqlite3.connect(archive.path)) as db, db:
            db.execute("INSERT INTO public_events VALUES (2,'','engine_run_finished',?)", (
                json.dumps(prior_event),
            ))
            db.execute("UPDATE archive SET ended_at=?", (prior_event["ts"],))
            db.execute("INSERT INTO public_revalidation VALUES ('prior-check',?)", (
                json.dumps(prior_record),
            ))
    before, entries = _files(archive.path), _public_entries(archive.path)
    boundary = publication(archive.path) if bundled else nullcontext()
    with pytest.raises(ValueError, match="^revision_schema_unsupported$"), boundary:
        _write_public_entry(archive, operation)
    assert _files(archive.path) == before
    assert _public_entries(archive.path) == entries


@pytest.mark.parametrize("mode", NEW_MODES)
@pytest.mark.parametrize("operation", ["event", "revalidation"])
def test_public_entry_rechecks_mode_under_write_lock(tmp_path, monkeypatch, mode, operation):
    archive = RunDB(tmp_path / NAME)
    _seed(archive.path, "csv-summary-v2", False)
    inspect = RunDB._check_v2_write_destination
    snapshots = []

    def transition(self):
        inspect(self)
        with closing(sqlite3.connect(self.path)) as writer, writer:
            writer.execute("UPDATE runs SET version=?", (mode,))
        snapshots.append(_files(self.path))

    monkeypatch.setattr(RunDB, "_check_v2_write_destination", transition)
    with pytest.raises(ValueError, match="^revision_schema_unsupported$"):
        _write_public_entry(archive, operation)
    assert snapshots == [_files(archive.path)]
    assert _public_entries(archive.path) == ([], "", [])


@pytest.mark.parametrize("operation", ["event", "revalidation"])
def test_public_entry_rechecks_mode_in_borrowed_transaction(tmp_path, operation):
    archive = RunDB(tmp_path / NAME)
    _seed(archive.path, "csv-summary-v2", False)
    before = _files(archive.path)
    with (
        pytest.raises(ValueError, match="^revision_schema_unsupported$"),
        publication(archive.path),
        archive.connect(write=True) as borrowed,
    ):
        borrowed.execute("UPDATE archive SET started_at='uncommitted'")
        borrowed.execute("UPDATE runs SET version='approval-workflow-v1'")
        _write_public_entry(archive, operation)
    assert _files(archive.path) == before
    assert _public_entries(archive.path) == ([], "", [])


@pytest.mark.parametrize("bundled", [False, True])
@pytest.mark.parametrize("pinned", [False, True])
def test_public_entry_v2_commit_rollback_and_detached_bytes(tmp_path, bundled, pinned):
    source = tmp_path / "source"
    source.mkdir()
    archive = RunDB(source / NAME)
    archive.initialize(RUN)
    # Ruleset registration alone has no decision to cite.
    report, markdown = b'{"run_id":"stored-run"}', b"# Stored run"
    if pinned:
        SettlementStore(archive.path).start(RUN, Criteria())
    before = _files(archive.path)
    if bundled:
        with (
            pytest.raises(RuntimeError, match="synthetic terminal publication failure"),
            publication(archive.path),
        ):
            archive.append_events([EVENT])
            archive.append_revalidation(RUN, REVALIDATION)
            archive.publish(RUN, 0, META, report, markdown, previous=None)
            assert _public_entries(archive.path) == ([], "", [])
            raise RuntimeError("synthetic terminal publication failure")
        assert _files(archive.path) == before
    with publication(archive.path) if bundled else nullcontext():
        archive.append_events([EVENT])
        archive.append_revalidation(RUN, REVALIDATION)
        if bundled:
            archive.publish(RUN, 0, META, report, markdown, previous=None)
    detached = archive.path.rename(tmp_path / "detached.sqlite3")
    source.rmdir()
    original = detached.read_bytes()
    restored = RunDB(detached)
    assert restored.events(RUN) == [EVENT]
    assert restored.revalidation(RUN) == [REVALIDATION]
    if bundled:
        assert restored.report(RUN, "json") == report
        assert restored.report(RUN, "markdown") == markdown
    assert _public_entries(detached) == (
        [(1, json.dumps(EVENT, ensure_ascii=False))], NOW,
        [(REVALIDATION["entry_id"], json.dumps(REVALIDATION))],
    )
    assert detached.read_bytes() == original


@pytest.mark.parametrize("operation", ["event", "revalidation"])
def test_public_entry_v2_write_lock_is_busy_then_retryable(tmp_path, monkeypatch, operation):
    archive = RunDB(tmp_path / NAME)
    archive.initialize(RUN)
    real_connect = sqlite3.connect

    def without_wait(database, *args, **kwargs):
        if database == archive.path.as_uri() + "?mode=rwc":
            kwargs["timeout"] = 0
        return real_connect(database, *args, **kwargs)

    monkeypatch.setattr(sqlite3, "connect", without_wait)
    with closing(real_connect(archive.path)) as writer, writer:
        writer.execute("BEGIN IMMEDIATE")
        before = _files(archive.path)
        with pytest.raises(TrafficStoreBusy) as error:
            _write_public_entry(archive, operation)
        assert error.value.__cause__.sqlite_errorcode == sqlite3.SQLITE_BUSY
        assert _files(archive.path) == before
        assert _public_entries(archive.path) == ([], "", [])
    _write_public_entry(archive, operation)
    if operation == "event":
        assert archive.events(RUN) == [EVENT]
    else:
        assert archive.revalidation(RUN) == [REVALIDATION]


def _commit_mode_to_wal(path, mode):
    script = """
import os, sqlite3, sys
db = sqlite3.connect(sys.argv[1])
db.execute('UPDATE runs SET version=?', (sys.argv[2],))
db.commit()
os._exit(0)
"""
    subprocess.run([sys.executable, "-c", script, os.fspath(path), mode], check=True)


@pytest.mark.parametrize("mode", NEW_MODES)
@pytest.mark.parametrize("operation", ["event", "revalidation"])
def test_public_entry_preserves_uncheckpointed_wal_with_live_archive(tmp_path, mode, operation):
    archive = RunDB(tmp_path / NAME, live=True)
    archive.initialize(RUN)
    SettlementStore(archive.path).start(RUN, Criteria())
    _commit_mode_to_wal(archive.path, mode)
    before = _files(archive.path)
    assert set(before) == {NAME, f"{NAME}-wal", f"{NAME}-shm"}
    assert before[f"{NAME}-wal"]
    with pytest.raises(ValueError, match="^revision_schema_unsupported$"):
        _write_public_entry(archive, operation)
    assert _files(archive.path) == before
    assert _public_entries(archive.path) == ([], "", [])


@pytest.mark.parametrize("operation", ["event", "revalidation", "initialize", "start"])
def test_public_entry_late_wal_transition_does_not_checkpoint_on_denial(
    tmp_path, monkeypatch, operation,
):
    archive = RunDB(tmp_path / NAME)
    archive.initialize(RUN)
    SettlementStore(archive.path).start(RUN, Criteria())
    inspect = RunDB._check_v2_write_destination
    snapshots = []

    def transition(self):
        inspect(self)
        _commit_mode_to_wal(self.path, "reviewed-evidence-v1")
        snapshots.append(_files(self.path))

    monkeypatch.setattr(RunDB, "_check_v2_write_destination", transition)
    with pytest.raises(ValueError, match="^revision_schema_unsupported$"):
        if operation == "initialize":
            archive.initialize(RUN)
        elif operation == "start":
            SettlementStore(archive.path).start(RUN, Criteria())
        else:
            _write_public_entry(archive, operation)
    current = _files(archive.path)
    assert set(current) == set(snapshots[0]) == {NAME, f"{NAME}-wal", f"{NAME}-shm"}
    # SQLite may update read marks in SHM when acquiring the WAL write lock.
    for name in (NAME, f"{NAME}-wal"):
        assert current[name] == snapshots[0][name]
    with archive.connect(private_read=True) as reader:
        assert reader.execute("SELECT version FROM runs").fetchone() == ("reviewed-evidence-v1",)
        assert reader.execute("SELECT ended_at FROM archive").fetchone() == ("",)
        assert reader.execute("SELECT * FROM public_events").fetchall() == []
        assert reader.execute("SELECT * FROM public_revalidation").fetchall() == []
    assert _files(archive.path) == current


def test_v2_preflight_retries_a_sqlite_writer_then_publishes_next_revision(tmp_path, monkeypatch):
    archive = RunDB(tmp_path / NAME)
    archive.initialize(RUN)
    # Ruleset registration alone has no decision to cite.
    report, markdown = b'{"run_id":"stored-run"}', b"# Stored run"
    SettlementStore(archive.path).start(RUN, Criteria())
    archive.publish(RUN, 0, META, report, markdown, previous=None)
    next_report, next_markdown = report + b" ", markdown + b"\n"
    real_copy = run_db.copy_wal_snapshot
    attempts = []

    with closing(sqlite3.connect(archive.path)) as peer:
        peer.execute("UPDATE archive SET started_at='peer-0'")
        peer.commit()

        def copy_with_peer_writes(path, wal, copy, **kwargs):
            attempts.append(kwargs)
            if len(attempts) > 1:
                return real_copy(path, wal, copy, **kwargs)

            def changing_copy(source, target, size, deadline):
                copy_snapshot_file(source, target, size, deadline)
                if source == path:
                    peer.execute("UPDATE archive SET started_at=started_at || 'x'")
                    peer.commit()

            return real_copy(path, wal, copy, copy_file=changing_copy, **kwargs)

        with monkeypatch.context() as patch:
            patch.setattr(run_db, "copy_wal_snapshot", copy_with_peer_writes)
            archive.publish(
                RUN, 1, META | {"revision": 1}, next_report, next_markdown, previous=0,
            )
        assert len(attempts) == 2
        assert attempts[0]["deadline"] == attempts[1]["deadline"]
        assert peer.execute("SELECT started_at,head FROM archive").fetchone() == ("peer-0xxxxx", 1)

    before = _files(archive.path)
    assert archive.history(RUN) == [META, META | {"revision": 1}]
    for revision, expected in enumerate(((report, markdown), (next_report, next_markdown))):
        assert tuple(archive.report(RUN, fmt, revision) for fmt in ("json", "markdown")) == expected
    assert _files(archive.path) == before


@pytest.mark.parametrize("mode", NEW_MODES)
def test_v2_preflight_retry_sees_mode_committed_only_to_wal(tmp_path, monkeypatch, mode):
    archive = RunDB(tmp_path / NAME)
    archive.initialize(RUN)
    SettlementStore(archive.path).start(RUN, Criteria())
    original_copy = run_db.copy_wal_snapshot
    snapshots = []
    with closing(sqlite3.connect(archive.path)) as peer:
        peer.execute("UPDATE archive SET started_at='peer'")
        peer.commit()

        def transition(path, wal, copy, **kwargs):
            if not snapshots:
                peer.execute("UPDATE runs SET version=?", (mode,))
                peer.commit()
                snapshots.append(_files(archive.path))
                raise TrafficStoreBusy("fixture contention")
            return original_copy(path, wal, copy, **kwargs)

        monkeypatch.setattr(run_db, "copy_wal_snapshot", transition)
        with pytest.raises(ValueError, match="^revision_schema_unsupported$"):
            archive.publish(RUN, 0, META, REPORT, MARKDOWN, previous=None)
        assert _files(archive.path) == snapshots[0]
        assert peer.execute("SELECT head FROM archive").fetchone() == (None,)


def test_v2_preflight_persistent_snapshot_busy_never_opens_writer(tmp_path, monkeypatch):
    archive = RunDB(tmp_path / NAME)
    archive.initialize(RUN)
    monkeypatch.setattr(run_db, "_SQLITE_WAIT_SECONDS", 0.045)
    real_connect = sqlite3.connect
    attempts = []
    writable = []
    with closing(real_connect(archive.path)) as peer:
        peer.execute("UPDATE archive SET started_at='peer'")
        peer.commit()
        before = _files(archive.path)

        def busy(*args, **kwargs):
            attempts.append(kwargs.get("deadline"))
            raise TrafficStoreBusy("persistent fixture contention")

        def observe_connect(database, *args, **kwargs):
            if str(database).endswith("?mode=rwc"):
                writable.append(database)
            return real_connect(database, *args, **kwargs)

        monkeypatch.setattr(run_db, "copy_wal_snapshot", busy)
        monkeypatch.setattr(sqlite3, "connect", observe_connect)
        with pytest.raises(TrafficStoreBusy, match="persistent fixture contention"):
            archive.publish(RUN, 0, META, REPORT, MARKDOWN, previous=None)
        assert len(attempts) >= 2 and len(set(attempts)) == 1
        assert writable == []
        assert _files(archive.path) == before


def test_v2_preflight_preserves_nonempty_rollback_journal(tmp_path):
    archive = RunDB(tmp_path / NAME)
    _seed(archive.path, "csv-summary-v2", False)
    with closing(sqlite3.connect(archive.path)) as writer:
        writer.execute("UPDATE runs SET current='pending'")
        before = _files(archive.path)
        assert before[f"{NAME}-journal"]
        with pytest.raises(TrafficStoreBusy) as caught:
            archive.publish(RUN, 0, META, REPORT, MARKDOWN, previous=None)
        assert caught.value.reason is TrafficReadWait.ROLLBACK_JOURNAL_PRESENT
        assert _files(archive.path) == before


def test_v2_preflight_leaves_remaining_budget_to_sqlite_lock(tmp_path, monkeypatch):
    archive = RunDB(tmp_path / NAME)
    archive.initialize(RUN)
    monkeypatch.setattr(run_db, "_SQLITE_WAIT_SECONDS", 0.15)
    original_copy = run_db.copy_wal_snapshot
    real_connect = sqlite3.connect
    timeouts = []
    with closing(real_connect(archive.path)) as peer:
        peer.execute("UPDATE archive SET started_at='peer'")
        peer.commit()
        peer.execute("BEGIN IMMEDIATE")
        before = _files(archive.path)

        def observe_connect(database, *args, **kwargs):
            if str(database).endswith("?mode=rwc"):
                timeouts.append(kwargs["timeout"])
            return real_connect(database, *args, **kwargs)

        def slow_copy(path, wal, copy, **kwargs):
            run_db.time.sleep(0.05)
            return original_copy(path, wal, copy, **kwargs)

        monkeypatch.setattr(sqlite3, "connect", observe_connect)
        monkeypatch.setattr(run_db, "copy_wal_snapshot", slow_copy)
        with pytest.raises(TrafficStoreBusy) as caught:
            archive.publish(RUN, 0, META, REPORT, MARKDOWN, previous=None)
        assert caught.value.__cause__.sqlite_errorcode == sqlite3.SQLITE_BUSY
        assert len(timeouts) == 1 and 0 < timeouts[0] < 0.125
        assert _files(archive.path) == before


def test_v2_preflight_does_not_retry_on_replacement_file(tmp_path, monkeypatch):
    archive = RunDB(tmp_path / NAME)
    archive.initialize(RUN)
    SettlementStore(archive.path).start(RUN, Criteria())
    _commit_mode_to_wal(archive.path, "approval-workflow-v1")
    replacement = tmp_path / "replacement.sqlite3"
    _seed(replacement, "csv-summary-v2", False)
    swapped = []

    def replace_during_snapshot(*args, **kwargs):
        assert not swapped
        archive.path.rename(tmp_path / "original.sqlite3")
        replacement.rename(archive.path)
        swapped.append(_files(archive.path))
        raise TrafficStoreBusy("fixture contention")

    monkeypatch.setattr(run_db, "copy_wal_snapshot", replace_during_snapshot)
    with pytest.raises(TrafficStoreBusy, match="archive replaced during write preflight"):
        archive.publish(RUN, 0, META, REPORT, MARKDOWN, previous=None)
    assert swapped == [_files(archive.path)]
