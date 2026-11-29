import os
import sqlite3
import subprocess
import sys
from concurrent.futures import ThreadPoolExecutor
from contextlib import closing
from dataclasses import replace
from threading import Barrier

import pytest
from test_approval_candidate import _entries
from test_approval_publication import _assert_publication, _layout, _write
from test_approval_publication_confirmation import _alter_blob
from test_approval_publication_finalization import _attempt_audit, _protected_rows
from test_approval_publication_reservation import _take_over

from base_harness import approval_publication as publication
from base_harness import approval_publication_reservation as reservations
from base_harness.approval_candidate import ApprovalCandidateError
from base_harness.approval_initialization import ApprovalInitializationStore
from base_harness.approval_publication import (
    _finalize_current_initial_approval,
    _initial_publication_transaction,
)
from base_harness.approval_publication_reservation import (
    finalize_initial_approval_publication,
    reserve_initial_approval_publication,
    restore_initial_publication_reservation,
)
from base_harness.errors import TrafficStoreBusy

_CONFLICT = "publication_conflict"
_MISMATCH = "publication_projection_mismatch"
_META = "publication_metadata_invalid"


def _complete(store, lease, clock=None):
    return _finalize_current_initial_approval(
        store, lease, process_id=lease.process_id, boot_id=lease.boot_id,
        clock_ns=clock or (lambda: lease.reserved_ns),
    )


def _recover(store, lease):
    return finalize_initial_approval_publication(
        store, lease, process_id=lease.process_id, boot_id=lease.boot_id,
        clock_ns=lambda: lease.reserved_ns,
    )


@pytest.mark.parametrize("public_replay", [False, True])
def test_current_owner_completes_after_publication_then_serializes_replays(
    tmp_path, public_replay,
):
    store, request, lease, candidate, _, public = _layout(tmp_path)
    if public_replay:
        _write(store, lease)
    assert _write(store, lease).replayed is public_replay
    with _initial_publication_transaction(store) as db:
        registration, = db.execute("SELECT registration_event_id FROM approval_runs").fetchone()
        db.execute(
            "INSERT INTO approval_audit(run,event_id,code) VALUES (?,?,'existing')",
            (lease.run, registration),
        )
        private_before = _protected_rows(db, lease.run)
        with pytest.raises(ValueError, match="close the active private approval transaction"):
            _complete(store, lease)
    before = _entries(public)
    gate = Barrier(2)

    def complete(_):
        gate.wait(timeout=5)
        return _complete(store, lease)

    with ThreadPoolExecutor(max_workers=2) as pool:
        outcomes = list(pool.map(complete, range(2)))
    assert outcomes[0] == outcomes[1]
    outcome = outcomes[0]
    assert outcome.state == "published" and outcome.error_code is None
    assert outcome.reservation == replace(lease, state="resolved", published=True)
    assert _complete(store, lease, lambda: lease.expires_ns) == outcome
    with pytest.raises(ApprovalCandidateError, match=f"^{_CONFLICT}$"):
        _recover(store, lease)
    with store._transaction() as db:
        assert _protected_rows(db, lease.run) == private_before
        assert _attempt_audit(db) == []
        assert restore_initial_publication_reservation(db, lease.run, lease.request_key) == (
            outcome.reservation
        )
        assert reserve_initial_approval_publication(
            db, request, clock_ns=lambda: lease.expires_ns,
        ).status == "published"
        with pytest.raises(ApprovalCandidateError, match=f"^{_CONFLICT}$"):
            reserve_initial_approval_publication(
                db, replace(request, request_key="new"), clock_ns=lambda: lease.expires_ns,
            )
    _assert_publication(public / "run.sqlite3", candidate)
    assert _entries(public) == before


@pytest.mark.parametrize(("change", "state", "error"), [
    ("unpublished", "unpublished", None),
    ("metadata", "rejected", _META),
    ("replacement", "rejected", _MISMATCH),
])
def test_current_owner_needs_a_fresh_public_match(tmp_path, change, state, error):
    store, _, lease, candidate, private, public = _layout(tmp_path)
    path = public / "run.sqlite3"
    if change != "unpublished":
        assert not _write(store, lease).replayed
    if change == "metadata":
        with closing(sqlite3.connect(path)) as db, db:
            _alter_blob(db, "json", candidate.json_blob + b" ")
    if change == "replacement":
        path.rename(public / "parked")
        path.write_bytes((public / "parked").read_bytes())
    before = _entries(private.parent), _entries(public)
    for _ in range(2):
        result = _complete(store, lease)
        assert (result.reservation, result.state, result.error_code) == (lease, state, error)
    assert (_entries(private.parent), _entries(public)) == before
    if change == "metadata":
        with closing(sqlite3.connect(path)) as db, db:
            _alter_blob(db, "json", candidate.json_blob)
    if change == "replacement":
        (public / "parked").replace(path)
    if change == "unpublished":
        _write(store, lease)
    assert _complete(store, lease).state == "published"


def test_current_owner_cannot_finalize_after_expiry_or_takeover(tmp_path):
    store, _, lease, _, private, public = _layout(tmp_path)
    _write(store, lease)
    before = _entries(private.parent), _entries(public)
    for wrong in (
        replace(lease, process_id="other"), replace(lease, boot_id="other"),
        replace(lease, audit_event_id="other"), replace(lease, generation=lease.generation + 1),
    ):
        with pytest.raises(ApprovalCandidateError, match=f"^{_CONFLICT}$"):
            _complete(store, wrong)
    times = iter((lease.reserved_ns, lease.expires_ns))
    with pytest.raises(TrafficStoreBusy, match="lease expired"):
        _complete(store, lease, times.__next__)
    with pytest.raises(TrafficStoreBusy, match="lease expired"):
        _complete(store, lease, lambda: lease.expires_ns)
    assert (_entries(private.parent), _entries(public)) == before
    with store._transaction() as db:
        taken = _take_over(db, lease).reservation
    snapshot = _entries(private.parent)
    for wrong in (lease, taken, replace(taken, requires_confirmation=False)):
        with pytest.raises(ApprovalCandidateError, match=f"^{_CONFLICT}$"):
            _complete(store, wrong)
    assert _entries(private.parent) == snapshot
    result = _recover(store, taken)
    assert result.state == "published"
    assert result.reservation.generation == taken.generation
    with store._transaction() as db:
        assert _attempt_audit(db) == []
    assert _entries(public) == before[1]


def test_current_owner_private_contention_leaves_public_and_reservation_unchanged(
    tmp_path, monkeypatch,
):
    store, _, lease, _, private, public = _layout(tmp_path)
    _write(store, lease)
    before = _entries(private.parent), _entries(public)
    monkeypatch.setattr(publication, "_LOCK_WAIT_SECONDS", 0.02)
    with closing(sqlite3.connect(private)) as writer:
        writer.execute("BEGIN IMMEDIATE")
        with pytest.raises(TrafficStoreBusy, match="write lock is busy"):
            _complete(store, lease)
        writer.rollback()
    assert (_entries(private.parent), _entries(public)) == before
    assert _complete(store, lease).state == "published"


def test_current_owner_rolls_back_staged_success_when_public_wal_moves(tmp_path, monkeypatch):
    store, _, lease, candidate, private, public = _layout(tmp_path)
    path = public / "run.sqlite3"
    _write(store, lease)
    before = _entries(private.parent)
    record = reservations._record_publication_success
    with closing(sqlite3.connect(path)) as writer:
        writer.execute("PRAGMA wal_autocheckpoint=0")
        with writer:
            _alter_blob(writer, "json", candidate.json_blob)

        def commit_wal_after_staging(db, current):
            record(db, current)
            with writer:
                _alter_blob(writer, "json", candidate.json_blob + b" ")

        with monkeypatch.context() as patch:
            patch.setattr(reservations, "_record_publication_success", commit_wal_after_staging)
            with pytest.raises(TrafficStoreBusy, match="public WAL changed"):
                _complete(store, lease)
        assert _entries(private.parent) == before
        changed = _entries(public)
        result = _complete(store, lease)
        assert (result.reservation, result.state, result.error_code) == (lease, "rejected", _META)
        assert _entries(public) == changed
        with writer:
            _alter_blob(writer, "json", candidate.json_blob)
        fixed = _entries(public)
        assert _complete(store, lease).state == "published"
        assert _entries(public) == fixed
    with store._transaction() as db:
        assert _attempt_audit(db) == []


@pytest.mark.parametrize("phase", ["public-after", "private-before", "private-after"])
def test_current_owner_retries_after_lost_response_or_process_exit(tmp_path, phase):
    store, _, lease, candidate, private, public = _layout(tmp_path)
    with store._transaction() as db:
        protected = _protected_rows(db, lease.run)
    if phase != "public-after":
        _write(store, lease)
    program = """
import os, sqlite3, sys
from pathlib import Path
from base_harness.approval_initialization import ApprovalInitializationStore
from base_harness.approval_publication import (
    _finalize_current_initial_approval, _initial_publication_transaction, _publish_initial_approval,
)
from base_harness.approval_publication_reservation import restore_initial_publication_reservation
store = ApprovalInitializationStore(Path(sys.argv[1]), Path(sys.argv[2]))
with store._transaction() as db:
    lease = restore_initial_publication_reservation(db, sys.argv[3], 'attempt-1')

phase = sys.argv[4]
class Interrupted(sqlite3.Connection):
    def __exit__(self, kind, value, traceback):
        if kind is not None:
            return super().__exit__(kind, value, traceback)
        if not phase.endswith('-before'):
            super().__exit__(kind, value, traceback)
        os._exit(86)

connect = sqlite3.connect
def interrupted_connect(database, *args, **kwargs):
    target = 'run.sqlite3' if phase.startswith('public') else 'approval-workflow.sqlite3'
    if target in str(database):
        kwargs['factory'] = Interrupted
    return connect(database, *args, **kwargs)

sqlite3.connect = interrupted_connect
owner = dict(process_id=lease.process_id, boot_id=lease.boot_id, clock_ns=lambda: lease.reserved_ns)
if phase.startswith('public'):
    with _initial_publication_transaction(store) as db:
        _publish_initial_approval(store, db, lease, **owner)
else:
    _finalize_current_initial_approval(store, lease, **owner)
"""
    child = subprocess.run([
        sys.executable, "-c", program, os.fspath(private.parent), os.fspath(public),
        lease.run, phase,
    ], check=False, timeout=10)
    assert child.returncode == 86
    with store._transaction() as db:
        current = restore_initial_publication_reservation(db, lease.run, lease.request_key)
        assert current.published is (phase == "private-after")
        assert _protected_rows(db, lease.run) == protected
        assert _attempt_audit(db) == []
    public_before = _entries(public)
    result = _complete(store, lease)
    assert result.state == "published"
    assert _entries(public) == public_before
    _assert_publication(public / "run.sqlite3", candidate)
    restored = tmp_path / "restored-private"
    restored.mkdir(mode=0o700)
    (restored / private.name).touch(mode=0o600)
    (restored / private.name).write_bytes(private.read_bytes())
    private.parent.rename(tmp_path / "parked-private")
    public.rename(tmp_path / "parked-public")
    assert _complete(ApprovalInitializationStore(restored, public), lease) == result
