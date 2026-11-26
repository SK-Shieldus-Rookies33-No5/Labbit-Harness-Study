import os
import shutil
import sqlite3
import subprocess
import sys
from concurrent.futures import ThreadPoolExecutor
from contextlib import closing
from dataclasses import replace
from threading import Barrier

import pytest
from test_approval_candidate import _entries
from test_approval_correction_finalization import _audits, _finalize
from test_approval_correction_publication import _CHILD, _assert_correction, _original_rows, _write
from test_approval_correction_recovery import _pending, _protected, _take
from test_approval_correction_reservation import _prepare
from test_approval_correction_store import _correct
from test_approval_publication_confirmation import _publish

from base_harness import approval_correction_reservation as reservations
from base_harness import approval_publication as publication
from base_harness.approval_candidate import ApprovalCandidateError
from base_harness.approval_correction_publication import (
    _correction_publication_transaction,
    _finalize_current_approval_correction,
)
from base_harness.approval_correction_reservation import restore_approval_correction_reservation
from base_harness.approval_initialization import ApprovalInitializationStore
from base_harness.errors import TrafficStoreBusy

_CONFLICT = "publication_conflict"
_META = "publication_metadata_invalid"
_PROJECTION = "publication_projection_mismatch"


def _complete(store, lease, clock=None):
    return _finalize_current_approval_correction(
        store, lease, process_id=lease.process_id, boot_id=lease.boot_id,
        clock_ns=clock or (lambda: lease.reserved_ns),
    )


@pytest.mark.parametrize("replay", [False, True])
def test_current_correction_owner_confirms_commit_or_public_replay(tmp_path, replay):
    store, _, public, _, request, candidate, lease = _pending(tmp_path)
    path = public / "run.sqlite3"
    original = _original_rows(path)
    if replay:
        assert not _write(store, lease).replayed
    assert _write(store, lease).replayed is replay
    with _correction_publication_transaction(store) as db:
        registration, = db.execute("SELECT registration_event_id FROM approval_runs").fetchone()
        db.execute(
            "INSERT INTO approval_audit(run,event_id,code) VALUES (?,?,'existing')",
            (lease.run, registration),
        )
        protected = _protected(db)
        with pytest.raises(ValueError, match="close the active private approval transaction"):
            _complete(store, lease)
    before = _entries(public)
    gate = Barrier(2)

    def complete(_):
        gate.wait(timeout=5)
        return _complete(store, lease)

    with ThreadPoolExecutor(max_workers=2) as pool:
        first, second = pool.map(complete, range(2))
    assert first == second and first.state == "published"
    assert first.reservation == replace(lease, resolution="published")
    assert _complete(store, lease, lambda: lease.expires_ns) == first
    assert _complete(store, first.reservation) == first
    with pytest.raises(ApprovalCandidateError, match=f"^{_CONFLICT}$"):
        _finalize(store, lease)
    with store._transaction() as db:
        assert _protected(db) == protected
        assert _audits(db) == []
        assert _prepare(store, db, request, candidate).status == "published"
    _assert_correction(path, candidate, original)
    assert _entries(public) == before


@pytest.mark.parametrize(("case", "state", "code"), [
    ("parent-only", "unpublished", None),
    ("other", "rejected", _CONFLICT),
    ("damage", "rejected", _META),
    ("inode", "unconfirmed", _PROJECTION),
])
def test_current_correction_owner_cannot_confirm_from_stale_or_missing_public_result(
    tmp_path, case, state, code,
):
    store, private, public, initial, request, candidate, lease = _pending(tmp_path)
    path = public / "run.sqlite3"
    if case in ("damage", "inode"):
        _write(store, lease)
    if case == "other":
        with closing(sqlite3.connect(path)) as db, db:
            _publish(db, _correct(initial.candidate, replace(request, request_id="ad" * 16)))
    elif case == "damage":
        with closing(sqlite3.connect(path)) as db, db:
            db.execute("UPDATE public_reports SET meta=meta || ' ' WHERE revision=1")
    elif case == "inode":
        path.rename(public / "parked")
        path.write_bytes((public / "parked").read_bytes())
    before = _entries(private.parent), _entries(public)
    for _ in range(2):
        result = _complete(store, lease)
        assert (result.reservation, result.state, result.error_code) == (lease, state, code)
    assert (_entries(private.parent), _entries(public)) == before


def test_current_correction_owner_cannot_complete_expired_or_taken_reservation(tmp_path):
    store, private, public, _, _, _, lease = _pending(tmp_path)
    _write(store, lease)
    before = _entries(private.parent), _entries(public)
    for wrong in (
        replace(lease, process_id="other"), replace(lease, boot_id="other"),
        replace(lease, request_id="ad" * 16), replace(lease, audit_event_id="other"),
        replace(lease, generation=lease.generation + 1), replace(lease, parent_decision_id="other"),
    ):
        with pytest.raises(ApprovalCandidateError, match=f"^{_CONFLICT}$"):
            _complete(store, wrong)
    times = iter((lease.reserved_ns, lease.expires_ns))
    with pytest.raises(TrafficStoreBusy, match="lease expired"):
        _complete(store, lease, times.__next__)
    assert (_entries(private.parent), _entries(public)) == before
    with store._transaction() as db:
        taken = _take(db, lease).reservation
    private_before = _entries(private.parent)
    for wrong in (lease, taken, replace(taken, requires_confirmation=False)):
        with pytest.raises(ApprovalCandidateError, match=f"^{_CONFLICT}$"):
            _complete(store, wrong)
    assert (_entries(private.parent), _entries(public)) == (private_before, before[1])
    assert _finalize(store, taken).state == "published"
    with pytest.raises(ApprovalCandidateError, match=f"^{_CONFLICT}$"):
        _complete(store, taken)


def test_current_correction_owner_rolls_back_staged_success_on_wal_change(tmp_path, monkeypatch):
    store, private, public, _, _, _, lease = _pending(tmp_path)
    path = public / "run.sqlite3"
    _write(store, lease)
    start = _entries(private.parent)
    record = reservations._record_correction_resolution
    with closing(sqlite3.connect(path)) as writer:
        writer.execute("PRAGMA wal_autocheckpoint=0")
        with writer:
            writer.execute("UPDATE archive SET ended_at='warm'")

        def stage_then_compete(*args):
            record(*args)
            with writer:
                writer.execute("UPDATE archive SET ended_at='competing-commit'")

        with monkeypatch.context() as patch:
            patch.setattr(reservations, "_record_correction_resolution", stage_then_compete)
            with pytest.raises(TrafficStoreBusy, match="public WAL changed"):
                _complete(store, lease)
        assert _entries(private.parent) == start
        after_competitor = _entries(public)
        assert _complete(store, lease).state == "published"
        assert _entries(public) == after_competitor
    with store._transaction() as db:
        assert _audits(db) == []


def test_current_correction_completion_leaves_pending_state_when_private_writer_is_busy(
    tmp_path, monkeypatch,
):
    store, private, public, _, _, _, lease = _pending(tmp_path)
    _write(store, lease)
    before = _entries(private.parent), _entries(public)
    monkeypatch.setattr(publication, "_LOCK_WAIT_SECONDS", 0.03)
    with closing(sqlite3.connect(private)) as writer:
        writer.execute("BEGIN IMMEDIATE")
        with pytest.raises(ApprovalCandidateError, match="^publication_busy$"):
            _complete(store, lease)
        writer.rollback()
    assert (_entries(private.parent), _entries(public)) == before
    assert _complete(store, lease).state == "published"


_PRIVATE_EXIT = """
import os, sqlite3, sys
from pathlib import Path
sys.path.insert(0, "tests")
from test_approval_correction_completion import _complete
from base_harness.approval_correction_reservation import restore_approval_correction_reservation
from base_harness.approval_initialization import ApprovalInitializationStore
store = ApprovalInitializationStore(Path(sys.argv[1]), Path(sys.argv[2]))
with store._transaction() as db:
    lease = restore_approval_correction_reservation(db, sys.argv[3], sys.argv[4])

class Interrupted(sqlite3.Connection):
    def __exit__(self, kind, value, traceback):
        if kind is not None:
            return super().__exit__(kind, value, traceback)
        if sys.argv[5] == "after":
            super().__exit__(kind, value, traceback)
        os._exit(86)

connect = sqlite3.connect
def interrupted(database, *args, **kwargs):
    if "approval-workflow.sqlite3" in str(database):
        kwargs["factory"] = Interrupted
    return connect(database, *args, **kwargs)

sqlite3.connect = interrupted
_complete(store, lease)
"""


@pytest.mark.parametrize("phase", ["public-after", "private-before", "private-after"])
def test_current_correction_completion_recovers_lost_response_and_process_exit(tmp_path, phase):
    store, private, public, _, _, candidate, lease = _pending(tmp_path)
    path = public / "run.sqlite3"
    original = _original_rows(path)
    with store._transaction() as db:
        protected = _protected(db)
    if phase != "public-after":
        _write(store, lease)
    child = subprocess.run([
        sys.executable, "-c", _CHILD if phase == "public-after" else _PRIVATE_EXIT,
        os.fspath(private.parent), os.fspath(public),
        lease.run, lease.request_id, phase.split("-")[1],
    ], timeout=10, check=False)
    assert child.returncode == 86
    with store._transaction() as db:
        saved = restore_approval_correction_reservation(db, lease.run, lease.request_id)
        assert saved.resolution == ("published" if phase == "private-after" else None)
        assert _protected(db) == protected
    before = _entries(public)
    result = _complete(store, lease)
    assert result.state == "published"
    assert _entries(public) == before
    replay_copy = tmp_path / "reader-copy"
    shutil.copytree(public, replay_copy)
    _assert_correction(replay_copy / path.name, candidate, original)

    moved = tmp_path / "restored-private"
    moved.mkdir(mode=0o700)
    restored = moved / private.name
    restored.touch(mode=0o600)
    restored.write_bytes(private.read_bytes())
    private.parent.rename(tmp_path / "parked-private")
    public.rename(tmp_path / "parked-public")
    detached = ApprovalInitializationStore(moved, public)
    frozen = _entries(moved)
    assert _complete(detached, lease) == result
    assert _entries(moved) == frozen
    assert _entries(tmp_path / "parked-public") == before
