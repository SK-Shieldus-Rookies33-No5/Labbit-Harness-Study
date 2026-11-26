import os
import sqlite3
import subprocess
import sys
from concurrent.futures import ThreadPoolExecutor
from contextlib import closing, contextmanager
from dataclasses import replace
from threading import Barrier, local

import pytest
from test_approval_candidate import _entries
from test_approval_correction_completion import _complete
from test_approval_correction_finalization import _audits, _finalize
from test_approval_correction_publication import _original_rows, _write
from test_approval_correction_recovery import _pending, _protected, _take
from test_approval_correction_store import _correct
from test_approval_publication_confirmation import _publish

from base_harness import approval_correction_publication as corrections
from base_harness import approval_correction_reservation as reservations
from base_harness import approval_publication as publication
from base_harness.approval_candidate import ApprovalCandidateError
from base_harness.approval_correction_publication import (
    _publish_approval_correction_with_failure_audit,
)
from base_harness.approval_correction_reservation import restore_approval_correction_reservation
from base_harness.approval_initialization import ApprovalInitializationStore
from base_harness.errors import TrafficStoreBusy

_META = "publication_metadata_invalid"
_PROJECTION = "publication_projection_mismatch"
_CONFLICT = "publication_conflict"


def _attempt(store, lease, *, clock=None, check=lambda db: None):
    return _publish_approval_correction_with_failure_audit(
        store, lease, process_id=lease.process_id, boot_id=lease.boot_id,
        clock_ns=clock or (lambda: lease.reserved_ns), check_settlement=check,
    )


def _damage(path):
    with closing(sqlite3.connect(path)) as db, db:
        db.execute("UPDATE public_reports SET meta=meta || ' '")


def _audit(lease, code):
    return [(lease.run, lease.audit_event_id, lease.attempt_id, code)]


def test_staged_correction_rollback_is_audited_once_and_recovered_as_unpublished(
    tmp_path, monkeypatch,
):
    store, _, public, _, request, _, lease = _pending(tmp_path)
    path = public / "run.sqlite3"
    original = _original_rows(path)
    before = _entries(public)
    stage = corrections._stage_correction
    staged = []

    def change_staged_rows(db, candidate):
        stage(db, candidate)
        db.execute("UPDATE traffic_entries SET method='staged-fault'")
        staged.append(db.total_changes)

    monkeypatch.setattr(corrections, "_stage_correction", change_staged_rows)
    for _ in range(2):
        with pytest.raises(ApprovalCandidateError, match=f"^{_PROJECTION}$") as error:
            _attempt(store, lease)
        assert request.note not in str(error.value)
    assert len(staged) == 1 and staged[0] >= 4
    with store._transaction() as db:
        assert _audits(db) == _audit(lease, _PROJECTION)
        assert restore_approval_correction_reservation(db, lease.run, lease.request_id) == lease
        recovered = _take(db, lease).reservation
    assert _finalize(store, recovered).state == "unpublished"
    with store._transaction() as db:
        assert _audits(db) == _audit(lease, _PROJECTION)
    assert _original_rows(path) == original
    assert _entries(public) == before


@pytest.mark.parametrize("code", [_META, _CONFLICT])
def test_two_confirmed_rollbacks_share_the_reserved_audit(tmp_path, monkeypatch, code):
    store, _, public, initial, request, _, lease = _pending(tmp_path)
    path = public / "run.sqlite3"
    if code == _META:
        _damage(path)
    else:
        with closing(sqlite3.connect(path)) as db, db:
            _publish(db, _correct(initial.candidate, replace(request, request_id="ad" * 16)))
    before = _entries(public)
    gate = Barrier(2)
    calls = local()
    transaction = corrections._correction_publication_transaction

    @contextmanager
    def wait_for_both_rollbacks(*args, **kwargs):
        calls.count = getattr(calls, "count", 0) + 1
        with transaction(*args, **kwargs) as db:
            yield db
        if calls.count == 1:
            gate.wait(timeout=5)

    monkeypatch.setattr(corrections, "_correction_publication_transaction", wait_for_both_rollbacks)

    def run(_):
        with pytest.raises(ApprovalCandidateError, match=f"^{code}$"):
            _attempt(store, lease)

    with ThreadPoolExecutor(max_workers=2) as pool:
        list(pool.map(run, range(2)))
    with store._transaction() as db:
        assert _audits(db) == _audit(lease, code)
        taken = _take(db, lease).reservation
    assert _finalize(store, taken).error_code == code
    with store._transaction() as db:
        assert _audits(db) == _audit(lease, code)
    assert _entries(public) == before


@pytest.mark.parametrize("phase", ["commit", "rollback", "precondition"])
def test_ambiguous_responses_and_caller_errors_do_not_audit(tmp_path, monkeypatch, phase):
    store, _, public, _, _, _, lease = _pending(tmp_path)
    path = public / "run.sqlite3"
    if phase == "rollback":
        _damage(path)
    connect = sqlite3.connect

    class Interrupted(sqlite3.Connection):
        def __exit__(self, kind, value, traceback):
            result = super().__exit__(kind, value, traceback)
            if phase == "commit" and kind is None:
                raise OSError("commit response lost")
            return result

        def rollback(self):
            super().rollback()
            raise OSError("rollback response lost")

    def connect_public(database, *args, **kwargs):
        if "run.sqlite3" in str(database):
            kwargs["factory"] = Interrupted
        return connect(database, *args, **kwargs)

    def failed_precondition(db):
        raise ApprovalCandidateError(_META)

    if phase == "precondition":
        with pytest.raises(ApprovalCandidateError, match=f"^{_META}$"):
            _attempt(store, lease, check=failed_precondition)
    else:
        with monkeypatch.context() as patch:
            patch.setattr(sqlite3, "connect", connect_public)
            with pytest.raises(OSError, match=f"{phase} response lost"):
                _attempt(store, lease)
    with store._transaction() as db:
        assert _audits(db) == []
        assert restore_approval_correction_reservation(db, lease.run, lease.request_id) == lease
    if phase == "commit":
        assert _attempt(store, lease).replayed
        assert _complete(store, lease).state == "published"
        assert _attempt(store, lease).replayed
    elif phase == "rollback":
        with pytest.raises(ApprovalCandidateError, match=f"^{_META}$"):
            _attempt(store, lease)
        with store._transaction() as db:
            assert _audits(db) == _audit(lease, _META)


@pytest.mark.parametrize("change", ["published", "taken", "expired", "different-snapshot"])
def test_correction_failure_is_rechecked_before_audit(tmp_path, monkeypatch, change):
    store, _, public, initial, _, _, lease = _pending(tmp_path)
    path = public / "run.sqlite3"
    _damage(path)
    consume = corrections._correction_publication_transaction
    calls = []
    now = [lease.reserved_ns]

    @contextmanager
    def change_between_transactions(*args, **kwargs):
        calls.append(None)
        if len(calls) == 2:
            if change == "published":
                with closing(sqlite3.connect(path)) as db, db:
                    db.execute("UPDATE public_reports SET meta=?", (
                        initial.candidate.metadata.decode(),
                    ))
                assert not _write(store, lease).replayed
            elif change == "taken":
                with store._transaction() as db:
                    _take(db, lease)
            elif change == "expired":
                now[0] = lease.expires_ns
            else:
                with closing(sqlite3.connect(path)) as db, db:
                    db.execute("UPDATE public_reports SET meta=?", (
                        initial.candidate.metadata.decode(),
                    ))
        with consume(*args, **kwargs) as db:
            yield db

    monkeypatch.setattr(
        corrections, "_correction_publication_transaction", change_between_transactions,
    )
    if change == "published":
        assert _attempt(store, lease).replayed
    elif change == "expired":
        with pytest.raises(TrafficStoreBusy, match="lease expired"):
            _attempt(store, lease, clock=lambda: now[0])
    else:
        code = _CONFLICT if change == "taken" else _META
        with pytest.raises(ApprovalCandidateError, match=f"^{code}$"):
            _attempt(store, lease)
    with store._transaction() as db:
        assert _audits(db) == []
        current = restore_approval_correction_reservation(db, lease.run, lease.request_id)
        assert current.resolution == ("published" if change == "published" else None)


def test_audit_lock_preserves_original_correction_error(tmp_path, monkeypatch):
    store, private, public, _, _, _, lease = _pending(tmp_path)
    _damage(public / "run.sqlite3")
    before = _entries(private.parent), _entries(public)
    consume = corrections._correction_publication_transaction
    calls = []

    @contextmanager
    def block_audit(*args, **kwargs):
        calls.append(None)
        if len(calls) == 2:
            with closing(sqlite3.connect(private)) as writer:
                writer.execute("BEGIN IMMEDIATE")
                with consume(*args, **kwargs) as db:
                    yield db
        else:
            with consume(*args, **kwargs) as db:
                yield db

    with monkeypatch.context() as patch:
        patch.setattr(corrections, "_correction_publication_transaction", block_audit)
        patch.setattr(publication, "_LOCK_WAIT_SECONDS", 0.05)
        with pytest.raises(ApprovalCandidateError, match="^publication_busy$") as error:
            _attempt(store, lease)
    assert isinstance(error.value.__cause__, ApprovalCandidateError)
    assert error.value.__cause__.code == _META
    assert (_entries(private.parent), _entries(public)) == before
    with pytest.raises(ApprovalCandidateError, match=f"^{_META}$"):
        _attempt(store, lease)
    with store._transaction() as db:
        assert _audits(db) == _audit(lease, _META)
    assert _entries(public) == before[1]


def test_wal_change_after_audit_staging_of_correction_leaves_no_failure(tmp_path, monkeypatch):
    store, private, public, _, _, _, lease = _pending(tmp_path)
    before = _entries(private.parent)
    path = public / "run.sqlite3"
    record = reservations._record_publication_audit
    with closing(sqlite3.connect(path)) as writer:
        writer.execute("PRAGMA wal_autocheckpoint=0")
        with writer:
            writer.execute("UPDATE public_reports SET meta=meta || ' '")

        def record_then_compete(*args, **kwargs):
            record(*args, **kwargs)
            with writer:
                writer.execute("UPDATE archive SET ended_at='competing-commit'")

        with monkeypatch.context() as patch:
            patch.setattr(reservations, "_record_publication_audit", record_then_compete)
            with pytest.raises(TrafficStoreBusy, match="public WAL changed") as error:
                _attempt(store, lease)
        assert error.value.__cause__.code == _META
        assert _entries(private.parent) == before
        with pytest.raises(ApprovalCandidateError, match=f"^{_META}$"):
            _attempt(store, lease)
    with store._transaction() as db:
        assert _audits(db) == _audit(lease, _META)


@pytest.mark.parametrize("committed", [False, True], ids=["before-commit", "after-commit"])
def test_correction_failure_audit_survives_expected_commit_and_detached_replay(tmp_path, committed):
    store, private, public, _, request, _, lease = _pending(tmp_path)
    _damage(public / "run.sqlite3")
    public_before = _entries(public)
    with store._transaction() as db:
        protected = _protected(db)
    program = """
import os, sqlite3, sys
from pathlib import Path
sys.path.insert(0, "tests")
from test_approval_correction_failure_audit import _attempt
from base_harness.approval_correction_reservation import restore_approval_correction_reservation
from base_harness.approval_initialization import ApprovalInitializationStore
store = ApprovalInitializationStore(Path(sys.argv[1]), Path(sys.argv[2]))
with store._transaction() as db:
    lease = restore_approval_correction_reservation(db, sys.argv[3], sys.argv[4])

class Interrupted(sqlite3.Connection):
    def __exit__(self, kind, value, traceback):
        if kind is not None or not self.total_changes:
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
_attempt(store, lease)
"""
    child = subprocess.run([
        sys.executable, "-c", program, os.fspath(private.parent), os.fspath(public),
        lease.run, lease.request_id, "after" if committed else "before",
    ], timeout=10, check=False)
    assert child.returncode == 86
    with store._transaction() as db:
        assert _audits(db) == (_audit(lease, _META) if committed else [])
    with pytest.raises(ApprovalCandidateError, match=f"^{_META}$"):
        _attempt(store, lease)

    moved = tmp_path / "restored-private"
    moved.mkdir(mode=0o700)
    restored = moved / private.name
    restored.touch(mode=0o600)
    restored.write_bytes(private.read_bytes())
    private.parent.rename(tmp_path / "parked-private")
    public.rename(tmp_path / "parked-public")
    detached = ApprovalInitializationStore(moved, public)
    frozen = _entries(moved)
    with pytest.raises(ApprovalCandidateError, match=f"^{_META}$"):
        _attempt(detached, lease)
    with detached._transaction() as db:
        assert _audits(db) == _audit(lease, _META)
        after = _protected(db)
        for table, value in protected.items():
            if table != "approval_audit":
                assert after[table] == value
    assert _entries(moved) == frozen
    assert request.note.encode() not in public_before["run.sqlite3"]
    assert request.nonce not in public_before["run.sqlite3"]
    assert _entries(tmp_path / "parked-public") == public_before
