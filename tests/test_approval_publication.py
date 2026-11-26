import fcntl
import json
import os
import sqlite3
import subprocess
import sys
from concurrent.futures import ThreadPoolExecutor
from contextlib import closing
from dataclasses import replace
from threading import Barrier
from types import SimpleNamespace

import pytest
from test_approval_candidate import _entries, _fixture, _private_layout, _raw, _rewrite, _sha
from test_approval_publication_confirmation import _alter_blob, _publish, _put_decision, _put_report
from test_approval_publication_reservation import _EXPIRES, _NOW, _take_over

from base_harness import approval_initialization as initialization
from base_harness import approval_publication as publication
from base_harness.approval_candidate import ApprovalCandidateError
from base_harness.approval_candidate_store import store_initial_approval_candidate
from base_harness.approval_publication import (
    _initial_publication_transaction,
    _publish_initial_approval,
)
from base_harness.approval_publication_reservation import (
    InitialPublicationRequest,
    finalize_initial_approval_publication,
    reserve_initial_approval_publication,
)
from base_harness.errors import TrafficStoreBusy
from base_harness.run_db import RunDB

_META = "publication_metadata_invalid"
_PROJECTION = "publication_projection_mismatch"
_CONFLICT = "publication_conflict"


def _candidate_with_two_rows():
    candidate = _fixture()
    original, = candidate.traffic_rows
    record = b'{ "request": {"method":"POST"}, "response":{"status":201} }'
    second = replace(
        original, transaction_id="tx-2", intent_id="intent-2", method="POST",
        status_code=201, record_json=record,
    )
    doc = json.loads(candidate.json_blob)
    supply = doc["reviewed_evidence_supply"]
    supply["traffic"]["items"].append({
        "id": second.transaction_id, "worker_run_id": second.worker_run_id,
        "sha256": _sha(_raw(json.loads(record))),
    })
    return _rewrite(
        candidate, document=doc, frozen_supply=_raw(supply), traffic_rows=(second, original),
    )


def _layout(root, *, empty=False, reserve=True):
    candidate = _fixture(empty_supply=True) if empty else _candidate_with_two_rows()
    store, preparation, private, public = _private_layout(root, candidate)
    with store._transaction() as db:
        stored = store_initial_approval_candidate(db, preparation, candidate)
        request = InitialPublicationRequest(
            run=candidate.run, request_key="attempt-1", preparation_id=stored.preparation_id,
            decision_id=candidate.decision_id, process_id="process-1", boot_id="boot-1",
        )
        lease = (
            reserve_initial_approval_publication(db, request, clock_ns=lambda: _NOW).reservation
            if reserve else None
        )
    return store, request, lease, candidate, private, public


def _write(store, lease, *, clock=None, process=None, boot=None):
    with _initial_publication_transaction(store) as db:
        return _publish_initial_approval(
            store, db, lease, process_id=process or lease.process_id, boot_id=boot or lease.boot_id,
            clock_ns=clock or (lambda: lease.reserved_ns),
        )


def _assert_publication(path, candidate):
    run_db = RunDB(path)
    references = json.loads(candidate.frozen_supply)["traffic"]["items"]
    selected = {(row.transaction_id, row.worker_run_id): row for row in candidate.traffic_rows}
    ordered = [selected[ref["id"], ref["worker_run_id"]] for ref in references]
    assert run_db.report(candidate.run, "json", 0, validate_traffic=True) == candidate.json_blob
    assert run_db.report(candidate.run, "markdown", 0) == candidate.markdown_blob
    with run_db.connect() as db:
        assert db.execute("SELECT run,head FROM archive").fetchall() == [(candidate.run, 0)]
        assert db.execute("SELECT cutoff,current FROM runs").fetchall() == [
            (candidate.cutoff, candidate.decision_id),
        ]
        assert db.execute("SELECT id,run,parent,CAST(body AS BLOB) FROM decisions").fetchall() == [
            (candidate.decision_id, candidate.run, "", candidate.decision_body),
        ]
        assert db.execute("SELECT revision,CAST(meta AS BLOB) FROM public_reports").fetchall() == [
            (0, candidate.metadata),
        ]
        assert db.execute(
            "SELECT run_id,intent_id,transaction_id,worker_run_id,source,created_at,method,url,"
            "status_code,CAST(record_json AS BLOB) FROM traffic_entries ORDER BY seq",
        ).fetchall() == [
            (row.run_id, row.intent_id, row.transaction_id, row.worker_run_id, row.source,
             row.created_at, row.method, row.url, row.status_code, row.record_json)
            for row in ordered
        ]
        for table in ("alerts", "receipts", "public_events", "public_revalidation",
                      "capture_script_elements"):
            assert db.execute(f"SELECT 1 FROM {table}").fetchall() == []


@pytest.mark.parametrize("empty", [False, True])
def test_initial_publication_commits_and_restores_fixed_bytes(tmp_path, empty):
    store, _, lease, candidate, private, public = _layout(tmp_path, empty=empty)
    before = _entries(private.parent)
    written = _write(store, lease)
    assert (written.run, written.revision, written.decision_id) == (
        candidate.run, 0, candidate.decision_id,
    )
    assert (written.metadata, written.replayed) == (candidate.metadata, False)
    path = public / "run.sqlite3"
    sealed = _entries(public)
    assert _write(store, lease) == replace(written, replayed=True)
    assert _entries(public) == sealed
    assert _entries(private.parent) == before
    detached = tmp_path / "detached"
    detached.mkdir()
    restored = detached / path.name
    restored.write_bytes(path.read_bytes())
    public.rename(tmp_path / "parked-public")
    private.parent.rename(tmp_path / "parked-private")
    snapshot = _entries(detached)
    _assert_publication(restored, candidate)
    assert _entries(detached) == snapshot


@pytest.mark.parametrize(("case", "expected"), [
    ("valid-other", _CONFLICT), ("damaged-report", _META),
    ("orphan-rows", _META), ("orphan-decision", _PROJECTION),
    ("traffic", _PROJECTION), ("script-only", _PROJECTION),
])
def test_initial_publication_rejects_prior_public_rows_in_write_snapshot(tmp_path, case, expected):
    store, _, lease, candidate, private, public = _layout(tmp_path)
    with closing(sqlite3.connect(public / "run.sqlite3")) as db, db:
        if case == "valid-other":
            _publish(db, _fixture(cutoff=4))
        if case == "damaged-report":
            _publish(db, candidate)
            _alter_blob(db, "json", candidate.json_blob + b" ")
        if case == "orphan-rows":
            _put_report(db, candidate)
        if case in ("orphan-rows", "orphan-decision"):
            _put_decision(db, candidate)
        if case == "traffic":
            row = candidate.traffic_rows[0]
            db.execute(
                "INSERT INTO traffic_entries(run_id,transaction_id,worker_run_id,created_at,"
                "method,status_code,record_json) VALUES (?,?,?,?,?,?,?)",
                (row.run_id, row.transaction_id, row.worker_run_id, row.created_at,
                 row.method, row.status_code, row.record_json.decode()),
            )
        if case == "script-only":
            db.execute("INSERT INTO capture_script_elements VALUES (1,'[]')")
    before = _entries(private.parent), _entries(public)
    with pytest.raises(ApprovalCandidateError, match=f"^{expected}$"):
        _write(store, lease)
    assert (_entries(private.parent), _entries(public)) == before


def test_initial_publication_requires_prior_private_commit_and_current_owner(tmp_path):
    store, request, _, _, private, public = _layout(tmp_path, reserve=False)
    public_before = _entries(public)
    with _initial_publication_transaction(store) as db:
        lease = reserve_initial_approval_publication(db, request, clock_ns=lambda: _NOW).reservation
        with pytest.raises(ValueError, match="unchanged private write transaction"):
            _publish_initial_approval(
                store, db, lease, process_id=lease.process_id, boot_id=lease.boot_id,
                clock_ns=lambda: _NOW,
            )
    private_before = _entries(private.parent)
    with store._transaction() as db, pytest.raises(ValueError, match="private write transaction"):
        _publish_initial_approval(
            store, db, lease, process_id=lease.process_id, boot_id=lease.boot_id,
            clock_ns=lambda: _NOW,
        )
    for kwargs in ({"process": "different"}, {"boot": "different"}):
        with pytest.raises(ApprovalCandidateError, match=f"^{_CONFLICT}$"):
            _write(store, lease, **kwargs)
    with pytest.raises(TrafficStoreBusy, match="lease expired"):
        _write(store, lease, clock=lambda: lease.expires_ns)
    assert (_entries(private.parent), _entries(public)) == (private_before, public_before)
    assert not _write(store, lease).replayed


@pytest.mark.parametrize("next_state", ["empty", "prior-commit", "orphan"])
def test_initial_publication_rechecks_public_after_recovery(tmp_path, next_state):
    store, request, first, candidate, _, public = _layout(tmp_path)
    with store._transaction() as db:
        recovered = _take_over(db, first).reservation
    with pytest.raises(ApprovalCandidateError, match=f"^{_CONFLICT}$"):
        _write(store, first)
    with pytest.raises(ApprovalCandidateError, match=f"^{_CONFLICT}$"):
        _write(store, recovered)
    final = finalize_initial_approval_publication(
        store, recovered, process_id=recovered.process_id, boot_id=recovered.boot_id,
        clock_ns=lambda: _EXPIRES,
    )
    assert final.state == "unpublished" and final.reservation.state == "resolved"
    with store._transaction() as db:
        new = reserve_initial_approval_publication(
            db, replace(request, request_key="attempt-2"), clock_ns=lambda: _EXPIRES,
        ).reservation
    assert new.generation == recovered.generation + 1 and new.attempt_id != recovered.attempt_id
    with closing(sqlite3.connect(public / "run.sqlite3")) as db, db:
        if next_state == "prior-commit":
            _publish(db, replace(candidate, traffic_rows=candidate.traffic_rows[::-1]))
        if next_state == "orphan":
            _put_report(db, candidate)
    before = _entries(public)
    if next_state == "orphan":
        with pytest.raises(ApprovalCandidateError, match=f"^{_META}$"):
            _write(store, new)
        assert _entries(public) == before
    else:
        assert _write(store, new).replayed == (next_state == "prior-commit")
        _assert_publication(public / "run.sqlite3", candidate)


@pytest.mark.parametrize("fail_at", ["report", "last-check", "lease"])
def test_initial_publication_rolls_back_every_public_row(tmp_path, monkeypatch, fail_at):
    store, _, lease, candidate, private, public = _layout(tmp_path)
    before = _entries(private.parent), _entries(public)
    with monkeypatch.context() as patch:
        if fail_at == "lease":
            times = iter((_NOW, _NOW, _EXPIRES))
            with pytest.raises(TrafficStoreBusy, match="lease expired"):
                _write(store, lease, clock=times.__next__)
        elif fail_at == "report":
            insert = RunDB._stage_public_report

            def fail_after_report(*args, **kwargs):
                insert(*args, **kwargs)
                raise OSError("injected report write failure")

            patch.setattr(RunDB, "_stage_public_report", staticmethod(fail_after_report))
            with pytest.raises(OSError, match="injected report write failure"):
                _write(store, lease)
        else:
            stage = publication._stage_initial_publication

            def corrupt_staged_traffic(db, candidate):
                stage(db, candidate)
                db.execute("UPDATE traffic_entries SET method='unexpected'")

            patch.setattr(publication, "_stage_initial_publication", corrupt_staged_traffic)
            with pytest.raises(ApprovalCandidateError, match=f"^{_PROJECTION}$"):
                _write(store, lease)
    assert (_entries(private.parent), _entries(public)) == before
    assert not _write(store, lease).replayed
    _assert_publication(public / "run.sqlite3", candidate)


def test_initial_publication_concurrent_duplicate_commits_once(tmp_path):
    store, _, lease, candidate, private, public = _layout(tmp_path)
    before = _entries(private.parent)
    gate = Barrier(2)

    def publish(_):
        gate.wait(timeout=5)
        return _write(store, lease)

    with ThreadPoolExecutor(max_workers=2) as pool:
        results = list(pool.map(publish, range(2)))
    assert {result.replayed for result in results} == {True, False}
    assert results[0].metadata == results[1].metadata == candidate.metadata
    _assert_publication(public / "run.sqlite3", candidate)
    assert _entries(private.parent) == before


@pytest.mark.parametrize("lock", ["private", "public"])
def test_initial_publication_busy_leaves_original_and_retries(tmp_path, monkeypatch, lock):
    store, _, lease, candidate, private, public = _layout(tmp_path)
    path = public / "run.sqlite3"
    before = _entries(private.parent), _entries(public)
    monkeypatch.setattr(publication, "_LOCK_WAIT_SECONDS", 0.05)
    with closing(sqlite3.connect(private if lock == "private" else path)) as writer:
        writer.execute("BEGIN IMMEDIATE")
        with pytest.raises(TrafficStoreBusy, match="write lock is busy"):
            _write(store, lease)
        writer.rollback()
    assert (_entries(private.parent), _entries(public)) == before
    assert not _write(store, lease).replayed
    _assert_publication(path, candidate)


def test_initial_publication_spends_remaining_private_wait_on_public_lock(tmp_path, monkeypatch):
    store, _, lease, _, private, public = _layout(tmp_path)
    path = public / "run.sqlite3"
    now = [1.0]
    clock = SimpleNamespace(monotonic=lambda: now[0])
    monkeypatch.setattr(publication, "time", clock)
    monkeypatch.setattr(initialization, "time", clock)
    connect = sqlite3.connect
    waits = {"private": [], "public": []}

    class ObservedConnection(sqlite3.Connection):
        def execute(self, sql, parameters=()):
            if sql.startswith("PRAGMA busy_timeout="):
                waits[self.database].append(int(sql.partition("=")[2]))
            result = super().execute(sql, parameters)
            if self.database == "private" and sql == "BEGIN IMMEDIATE":
                now[0] += 0.75
            return result

    def observed_connect(database, *args, **kwargs):
        db = connect(database, *args, factory=ObservedConnection, **kwargs)
        db.database = "private" if private.name in str(database) else "public"
        return db

    with closing(connect(path)) as writer:
        writer.execute("BEGIN IMMEDIATE")
        monkeypatch.setattr(sqlite3, "connect", observed_connect)
        with pytest.raises(TrafficStoreBusy, match="write lock is busy"):
            _write(store, lease)
        assert waits == {"private": [1000, 1000], "public": [250, 250]}
        writer.rollback()
    assert not _write(store, lease).replayed


def test_initial_publication_waits_bounded_time_for_private_directory(tmp_path, monkeypatch):
    store, _, lease, candidate, private, public = _layout(tmp_path)
    before = _entries(private.parent), _entries(public)
    monkeypatch.setattr(publication, "_LOCK_WAIT_SECONDS", 0.03)
    directory = os.open(private.parent, os.O_RDONLY | os.O_DIRECTORY)
    try:
        fcntl.flock(directory, fcntl.LOCK_EX)
        with pytest.raises(TrafficStoreBusy, match="private publication write lock is busy"):
            _write(store, lease)
    finally:
        os.close(directory)
    assert (_entries(private.parent), _entries(public)) == before
    assert not _write(store, lease).replayed
    _assert_publication(public / "run.sqlite3", candidate)


@pytest.mark.parametrize("case", ["replacement", "symlink", "sidecar", "non-wal"])
def test_initial_publication_refuses_unsafe_public_destination(tmp_path, case):
    store, _, lease, _, private, public = _layout(tmp_path)
    path = public / "run.sqlite3"
    alternate = tmp_path / "original.sqlite3"
    if case == "sidecar":
        alternate.write_bytes(b"unowned sidecar bytes")
        (public / "run.sqlite3-wal").symlink_to(alternate)
    elif case == "non-wal":
        alternate.write_bytes(b"unrelated file")
        with closing(sqlite3.connect(path)) as db:
            assert db.execute("PRAGMA journal_mode=DELETE").fetchone() == ("delete",)
    else:
        path.rename(alternate)
        if case == "replacement":
            path.write_bytes(alternate.read_bytes())
        else:
            path.symlink_to(alternate)
    before = _entries(private.parent), _entries(public), alternate.read_bytes()
    with pytest.raises(ApprovalCandidateError, match=f"^{_PROJECTION}$"):
        _write(store, lease)
    assert (_entries(private.parent), _entries(public), alternate.read_bytes()) == before
    assert path.is_symlink() == (case == "symlink")
    if case == "sidecar":
        assert (public / "run.sqlite3-wal").is_symlink()


@pytest.mark.parametrize("committed", [False, True], ids=["before-commit", "after-commit"])
def test_initial_publication_exit_at_public_commit_and_retry(tmp_path, committed):
    store, _, lease, candidate, private, public = _layout(tmp_path)
    before = _entries(private.parent)
    program = """
import os, sqlite3, sys
from pathlib import Path
from base_harness.approval_initialization import ApprovalInitializationStore
from base_harness.approval_publication import (
    _initial_publication_transaction, _publish_initial_approval,
)
from base_harness.approval_publication_reservation import restore_initial_publication_reservation
store = ApprovalInitializationStore(Path(sys.argv[1]), Path(sys.argv[2]))

class Interrupted(sqlite3.Connection):
    def __exit__(self, kind, value, traceback):
        if kind is not None:
            return super().__exit__(kind, value, traceback)
        if sys.argv[4] == 'after':
            super().__exit__(kind, value, traceback)
        os._exit(86)

connect = sqlite3.connect
def connect_with_exit(database, *args, **kwargs):
    if 'run.sqlite3' in str(database):
        kwargs['factory'] = Interrupted
    return connect(database, *args, **kwargs)
sqlite3.connect = connect_with_exit
with _initial_publication_transaction(store) as db:
    lease = restore_initial_publication_reservation(db, sys.argv[3], 'attempt-1')
    _publish_initial_approval(
        store, db, lease, process_id=lease.process_id, boot_id=lease.boot_id,
        clock_ns=lambda: lease.reserved_ns,
    )
"""
    child = subprocess.run([
        sys.executable, "-c", program, os.fspath(private.parent), os.fspath(public),
        lease.run, "after" if committed else "before",
    ], check=False, timeout=10)
    assert child.returncode == 86
    with RunDB(public / "run.sqlite3").connect() as db:
        assert db.execute("SELECT head FROM archive").fetchall() == [(0 if committed else None,)]
        for table, count in (("decisions", 1), ("public_reports", 1), ("traffic_entries", 2)):
            assert db.execute(f"SELECT count(*) FROM {table}").fetchone() == (
                count if committed else 0,
            )
    assert _entries(private.parent) == before
    assert _write(store, lease).replayed is committed
    _assert_publication(public / "run.sqlite3", candidate)
