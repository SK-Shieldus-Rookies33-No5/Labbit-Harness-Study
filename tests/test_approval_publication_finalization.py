import os
import sqlite3
import subprocess
import sys
from concurrent.futures import ThreadPoolExecutor
from contextlib import closing
from dataclasses import replace
from threading import Barrier

import pytest
from test_approval_candidate import _entries, _fixture, _sha
from test_approval_publication_confirmation import (
    _META,
    _PROJECTION,
    _alter_blob,
    _confirm,
    _confirmation_layout,
    _publish,
)
from test_approval_publication_reservation import _EXPIRES, _take_over

from base_harness import approval_publication_reservation as reservations
from base_harness.approval_candidate import ApprovalCandidateError
from base_harness.approval_candidate_store import restore_initial_approval_candidate
from base_harness.approval_initialization import ApprovalInitializationStore
from base_harness.approval_publication_reservation import (
    InitialPublicationRequest,
    finalize_initial_approval_publication,
    reserve_initial_approval_publication,
    restore_initial_publication_reservation,
)
from base_harness.errors import TrafficStoreBusy


def _finalize(store, lease, clock=lambda: _EXPIRES):
    return finalize_initial_approval_publication(
        store, lease, process_id="process-2", boot_id="boot-1", clock_ns=clock,
    )


def _request(lease, *, key=None):
    return InitialPublicationRequest(
        run=lease.run, request_key=key or lease.request_key, preparation_id=lease.preparation_id,
        decision_id=lease.decision_id, process_id="new-process", boot_id="new-boot",
    )


def _protected_rows(db, run):
    return (
        restore_initial_approval_candidate(db, run),
        db.execute("SELECT * FROM approval_runs").fetchall(),
        db.execute("SELECT * FROM approval_audit").fetchall(),
        db.execute("SELECT * FROM approval_candidate_failures").fetchall(),
        db.execute("SELECT * FROM approval_db_operations").fetchall(),
    )


@pytest.mark.parametrize("corrected", [False, True])
def test_initial_finalization_replays_and_blocks_new_reservations(tmp_path, corrected):
    store, candidate, private, public, _, lease = _confirmation_layout(tmp_path)
    # Upgrade the genuine v7 schema without changing the existing recovered lease.
    with closing(sqlite3.connect(private)) as db, db:
        db.execute("DROP INDEX approval_one_published_initial")
        db.execute("ALTER TABLE approval_publication_reservations DROP COLUMN published")
        db.execute("PRAGMA user_version=7")
    with closing(sqlite3.connect(public / "run.sqlite3")) as db, db:
        _publish(db, candidate)
        if corrected:
            _publish(db, _fixture(corrected=True))
    with store._transaction() as db:
        registration_event, = db.execute(
            "SELECT registration_event_id FROM approval_runs",
        ).fetchone()
        db.execute("INSERT INTO approval_audit VALUES (?,?,'prior')", (
            lease.run, registration_event,
        ))
        db.execute("INSERT INTO approval_candidate_failures VALUES (?,?,?,?)", (
            lease.run, _sha(b"prior-preparation"), "prior-event", _META,
        ))
        before = _protected_rows(db, lease.run)
    raw_public = _entries(public)
    result = _finalize(store, lease)
    assert result.state == "published" and result.error_code is None
    assert result.reservation == replace(
        lease, state="resolved", requires_confirmation=False, published=True,
    )
    assert _finalize(store, lease, lambda: lease.expires_ns) == result
    assert _finalize(store, result.reservation, lambda: lease.expires_ns) == result
    with store._transaction() as db:
        assert db.execute("PRAGMA user_version").fetchone() == (8,)
        assert _protected_rows(db, lease.run) == before
        assert reserve_initial_approval_publication(
            db, _request(lease), clock_ns=lambda: lease.expires_ns,
        ).reservation == result.reservation
        with pytest.raises(ApprovalCandidateError, match="^publication_conflict$"):
            reserve_initial_approval_publication(
                db, _request(lease, key="new-reservation"), clock_ns=lambda: lease.expires_ns,
            )
        assert db.execute(
            "SELECT generation,state,published FROM approval_publication_reservations",
        ).fetchall() == [(lease.generation, "resolved", 1)]
    assert _entries(public) == raw_public


@pytest.mark.parametrize(("case", "state", "code"), [
    ("unpublished", "unpublished", None),
    ("metadata", "rejected", _META),
    ("other", "rejected", "publication_conflict"),
])
def test_initial_finalization_only_records_fresh_matching_publication(tmp_path, case, state, code):
    store, candidate, private, public, _, lease = _confirmation_layout(tmp_path)
    if case != "unpublished":
        with closing(sqlite3.connect(public / "run.sqlite3")) as db, db:
            _publish(db, _fixture(cutoff=4) if case == "other" else candidate)
        if case == "metadata":
            assert _confirm(store, lease).state == "matching_publication"
            with closing(sqlite3.connect(public / "run.sqlite3")) as db, db:
                _alter_blob(db, "json", candidate.json_blob + b" ")
    before = _entries(private.parent), _entries(public)
    result = _finalize(store, lease)
    assert (result.state, result.error_code, result.reservation) == (state, code, lease)
    assert (_entries(private.parent), _entries(public)) == before


def test_initial_finalization_checks_current_owner_and_expiry_before_commit(tmp_path):
    store, candidate, private, public, prior, lease = _confirmation_layout(tmp_path)
    with closing(sqlite3.connect(public / "run.sqlite3")) as db, db:
        _publish(db, candidate)
    before = _entries(private.parent), _entries(public)
    for stale, owner, boot in (
        (prior, "process-1", "boot-1"),
        (lease, "other-process", "boot-1"),
        (lease, "process-2", "other-boot"),
        (replace(lease, audit_event_id="other"), "process-2", "boot-1"),
    ):
        with pytest.raises(ApprovalCandidateError, match="^publication_conflict$"):
            finalize_initial_approval_publication(
                store, stale, process_id=owner, boot_id=boot, clock_ns=lambda: _EXPIRES,
            )
    times = iter((_EXPIRES, lease.expires_ns))
    with pytest.raises(TrafficStoreBusy, match="lease expired"):
        _finalize(store, lease, times.__next__)
    with pytest.raises(TrafficStoreBusy, match="lease expired"):
        _finalize(store, lease, lambda: lease.expires_ns)
    assert (_entries(private.parent), _entries(public)) == before
    with store._transaction() as db:
        renewed = _take_over(
            db, lease, key="next", process="process-3", now=lease.expires_ns,
        ).reservation
    resolved = finalize_initial_approval_publication(
        store, renewed, process_id="process-3", boot_id="boot-1",
        clock_ns=lambda: lease.expires_ns,
    )
    assert resolved.state == "published"
    assert resolved.reservation.generation == renewed.generation
    assert _entries(public) == before[1]


@pytest.mark.parametrize("change", ["wal", "inode"])
def test_initial_finalization_rolls_back_success_when_public_snapshot_changes(
    tmp_path, monkeypatch, change,
):
    store, candidate, private, public, _, lease = _confirmation_layout(tmp_path)
    path = public / "run.sqlite3"
    record = reservations._record_publication_success
    changed = []
    before = _entries(private.parent)
    with closing(sqlite3.connect(path)) as writer:
        writer.execute("PRAGMA wal_autocheckpoint=0")
        with writer:
            _publish(writer, candidate)
        if change == "inode":
            # Checkpoint the fixture so the new file is a coherent detached copy.
            writer.execute("PRAGMA wal_checkpoint(TRUNCATE)").fetchall()

        def stage_then_change(db, current):
            record(db, current)
            if change == "wal":
                with writer:
                    _alter_blob(writer, "json", candidate.json_blob + b" ")
            else:
                copy = path.read_bytes()
                path.rename(public / "replaced.sqlite3")
                path.write_bytes(copy)
            changed.append(_entries(public))

        monkeypatch.setattr(reservations, "_record_publication_success", stage_then_change)
        if change == "wal":
            with pytest.raises(TrafficStoreBusy, match="public WAL changed"):
                _finalize(store, lease)
        else:
            result = _finalize(store, lease)
            assert (result.state, result.error_code) == ("rejected", _PROJECTION)
        assert _entries(public) == changed[0]
    assert _entries(private.parent) == before


def test_initial_finalization_serializes_and_replays_from_detached_private_db(tmp_path):
    store, candidate, private, public, _, lease = _confirmation_layout(tmp_path)
    with closing(sqlite3.connect(public / "run.sqlite3")) as db, db:
        _publish(db, candidate)
    before = _entries(public)
    gate = Barrier(2)

    def finalize(_):
        gate.wait(timeout=5)
        return _finalize(store, lease)

    with ThreadPoolExecutor(max_workers=2) as workers:
        outcomes = list(workers.map(finalize, range(2)))
    assert outcomes[0] == outcomes[1]
    assert outcomes[0].state == "published"
    assert _entries(public) == before

    detached = tmp_path / "restored-private"
    detached.mkdir(mode=0o700)
    restored = detached / private.name
    restored.touch(mode=0o600)
    restored.write_bytes(private.read_bytes())
    private.parent.rename(tmp_path / "parked-private")
    parked = tmp_path / "parked-public"
    public.rename(parked)
    restored_store = ApprovalInitializationStore(detached, public)
    frozen = _entries(detached)
    assert _finalize(restored_store, lease) == outcomes[0]
    with restored_store._transaction() as db:
        record = restore_initial_publication_reservation(db, lease.run, lease.request_key)
        assert record == outcomes[0].reservation
        assert restore_initial_approval_candidate(db, lease.run).candidate == candidate
        with pytest.raises(ApprovalCandidateError, match="^publication_conflict$"):
            reserve_initial_approval_publication(
                db, _request(lease, key="new-after-restore"), clock_ns=lambda: _EXPIRES,
            )
    assert _entries(detached) == frozen
    assert _entries(parked) == before


@pytest.mark.parametrize(
    "committed", [False, True], ids=["before-commit", "after-commit"],
)
def test_initial_finalization_process_exit_and_retry(tmp_path, committed):
    store, candidate, private, public, _, lease = _confirmation_layout(tmp_path)
    with closing(sqlite3.connect(public / "run.sqlite3")) as db, db:
        _publish(db, candidate)
    before = _entries(public)
    with store._transaction() as db:
        protected = _protected_rows(db, lease.run)
    program = """
import os, sqlite3, sys
from pathlib import Path
from base_harness.approval_initialization import ApprovalInitializationStore
from base_harness.approval_publication_reservation import (
    finalize_initial_approval_publication, restore_initial_publication_reservation,
)
store = ApprovalInitializationStore(Path(sys.argv[1]), Path(sys.argv[2]))
with store._transaction() as db:
    expected = restore_initial_publication_reservation(db, sys.argv[3], 'request-1')

class Interrupted(sqlite3.Connection):
    def __exit__(self, kind, value, traceback):
        if kind is not None:
            return super().__exit__(kind, value, traceback)
        if sys.argv[4] == 'after':
            super().__exit__(kind, value, traceback)
        os._exit(86)

connect = sqlite3.connect
sqlite3.connect = lambda *args, **kwargs: connect(*args, factory=Interrupted, **kwargs)
finalize_initial_approval_publication(
    store, expected, process_id=expected.process_id, boot_id=expected.boot_id,
    clock_ns=lambda: expected.reserved_ns,
)
"""
    child = subprocess.run([
        sys.executable, "-c", program, os.fspath(private.parent), os.fspath(public), lease.run,
        "after" if committed else "before",
    ], check=False, timeout=10)
    assert child.returncode == 86
    with store._transaction() as db:
        recovered = restore_initial_publication_reservation(db, lease.run, lease.request_key)
        assert recovered.published == committed and recovered.requires_confirmation != committed
        assert _protected_rows(db, lease.run) == protected
    replay = _finalize(store, lease)
    assert replay.state == "published"
    if committed:
        assert replay.reservation == recovered
    with store._transaction() as db:
        assert db.execute("SELECT count(*) FROM approval_publication_reservations"
                          ).fetchone() == (1,)
        assert _protected_rows(db, lease.run) == protected
    assert _entries(public) == before
