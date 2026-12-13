import os
import sqlite3
import subprocess
import sys
from concurrent.futures import ThreadPoolExecutor
from contextlib import closing, contextmanager
from dataclasses import replace
from threading import Barrier, local

import pytest
from test_approval_candidate import _entries, _fixture
from test_approval_publication import _assert_publication, _layout, _write
from test_approval_publication_completion import _complete, _recover
from test_approval_publication_confirmation import _publish, _put_report
from test_approval_publication_finalization import _attempt_audit, _protected_rows
from test_approval_publication_reservation import _take_over

from base_harness import approval_publication as publication
from base_harness.approval_candidate import ApprovalCandidateError
from base_harness.approval_publication import _publish_initial_approval_with_failure_audit
from base_harness.approval_publication_reservation import (
    reserve_initial_approval_publication,
    restore_initial_publication_reservation,
)
from base_harness.errors import TrafficStoreBusy

_META = "publication_metadata_invalid"
_PROJECTION = "publication_projection_mismatch"


def _attempt(store, lease, *, check=lambda db: None, clock=None):
    return _publish_initial_approval_with_failure_audit(
        store, lease, process_id=lease.process_id, boot_id=lease.boot_id,
        clock_ns=clock or (lambda: lease.reserved_ns), check_settlement=check,
    )


def _orphan(public, candidate):
    with closing(sqlite3.connect(public / "run.sqlite3")) as db, db:
        _put_report(db, candidate)


def _expected_audit(lease, code):
    return (lease.run, lease.audit_event_id, lease.attempt_id, code)


def test_dml_failure_rolls_back_and_reuses_audit_then_recovers_unpublished(tmp_path, monkeypatch):
    store, _, lease, _, _, public = _layout(tmp_path)
    before = _entries(public)
    with store._transaction() as db:
        protected = _protected_rows(db, lease.run)
    stage = publication._stage_initial_publication
    calls = []

    def damage_staged_rows(db, candidate):
        stage(db, candidate)
        db.execute("UPDATE main.traffic_entries SET method='unexpected'")
        calls.append(db.total_changes)

    monkeypatch.setattr(publication, "_stage_initial_publication", damage_staged_rows)
    for _ in range(2):
        with pytest.raises(ApprovalCandidateError, match=f"^{_PROJECTION}$"):
            _attempt(store, lease)
    assert len(calls) == 1 and calls[0] > 1
    assert _entries(public) == before
    audit = [_expected_audit(lease, _PROJECTION)]
    with store._transaction() as db:
        assert _attempt_audit(db) == audit
        assert _protected_rows(db, lease.run) == protected
        assert restore_initial_publication_reservation(db, lease.run, lease.request_key) == lease
        taken = _take_over(db, lease).reservation
    assert _recover(store, taken).state == "unpublished"
    with store._transaction() as db:
        assert _attempt_audit(db) == audit
    assert _entries(public) == before


@pytest.mark.parametrize("delta", [-1, 0, 1])
def test_audited_rollback_needs_fresh_owner_or_fenced_recovery(tmp_path, monkeypatch, delta):
    store, request, lease, candidate, _, public = _layout(tmp_path)
    before = _entries(public)
    stage = publication._stage_initial_publication

    def fail_batch(db, candidate):
        stage(db, candidate)
        raise ApprovalCandidateError(_PROJECTION)

    with monkeypatch.context() as patch:
        patch.setattr(publication, "_stage_initial_publication", fail_batch)
        with pytest.raises(ApprovalCandidateError, match=f"^{_PROJECTION}$"):
            _attempt(store, lease)
    assert _entries(public) == before
    now = lease.expires_ns + delta
    new = replace(request, request_key="next")
    with store._transaction() as db:
        assert _attempt_audit(db) == [_expected_audit(lease, _PROJECTION)]
        retry = reserve_initial_approval_publication(db, request, clock_ns=lambda: now)
        assert retry.reservation == lease
        assert retry.status == ("confirmation_required" if delta < 0 else "recovery_required")
        other = reserve_initial_approval_publication(db, new, clock_ns=lambda: now)
        assert other.reservation == lease
        for process in (lease.process_id, "process-2"):
            blocked = _take_over(db, lease, process=process, now=now, confirm=lambda _: False)
            assert blocked.status == ("pending" if delta < 0 else "owner_unconfirmed")
            assert blocked.reservation == lease
        assert restore_initial_publication_reservation(db, lease.run, lease.request_key) == lease
    if delta < 0:
        result = _complete(store, lease, lambda: now)
        assert _complete(store, lease, lambda: lease.expires_ns) == result
    else:
        with pytest.raises(TrafficStoreBusy, match="lease expired"):
            _complete(store, lease, lambda: now)
        with store._transaction() as db:
            taken = _take_over(db, lease, now=now)
            assert taken.status == "confirmation_required"
        result = _recover(store, taken.reservation)
    assert result.reservation.state == "resolved"
    assert result.reservation.resolution == "unpublished"
    assert _entries(public) == before
    with store._transaction() as db:
        assert _attempt_audit(db) == [_expected_audit(lease, _PROJECTION)]
        assert reserve_initial_approval_publication(
            db, request, clock_ns=lambda: now,
        ).status == "unpublished"
        fresh = reserve_initial_approval_publication(db, new, clock_ns=lambda: now)
        assert fresh.status == "recorded"
        assert fresh.reservation.generation == result.reservation.generation + 1
    assert not _attempt(store, fresh.reservation).replayed
    _assert_publication(public / "run.sqlite3", candidate)


def test_rollback_audit_alone_does_not_clear_changed_public_state(tmp_path, monkeypatch):
    store, request, lease, candidate, _, public = _layout(tmp_path)

    def fail_batch(db, candidate):
        raise ApprovalCandidateError(_PROJECTION)

    monkeypatch.setattr(publication, "_stage_initial_publication", fail_batch)
    with pytest.raises(ApprovalCandidateError, match=f"^{_PROJECTION}$"):
        _attempt(store, lease)
    _orphan(public, candidate)
    result = _complete(store, lease)
    assert result.state == "rejected" and result.reservation == lease
    with store._transaction() as db:
        assert _attempt_audit(db) == [_expected_audit(lease, _PROJECTION)]
        assert reserve_initial_approval_publication(
            db, replace(request, request_key="next"), clock_ns=lambda: lease.reserved_ns,
        ).reservation == lease


@pytest.mark.parametrize("code", [_META, "publication_conflict"])
def test_concurrent_stable_failure_and_recovery_share_one_audit(tmp_path, monkeypatch, code):
    store, _, lease, candidate, _, public = _layout(tmp_path)
    if code == _META:
        _orphan(public, candidate)
    else:
        with closing(sqlite3.connect(public / "run.sqlite3")) as db, db:
            _publish(db, _fixture(cutoff=4))
    before = _entries(public)
    gate = Barrier(2)
    scope = publication._initial_publication_transaction
    calls = local()

    @contextmanager
    def wait_for_both_rollbacks(*args, **kwargs):
        calls.count = getattr(calls, "count", 0) + 1
        with scope(*args, **kwargs) as db:
            yield db
        if calls.count == 1:
            gate.wait(timeout=5)

    monkeypatch.setattr(publication, "_initial_publication_transaction", wait_for_both_rollbacks)

    def fail(_):
        with pytest.raises(ApprovalCandidateError, match=f"^{code}$"):
            _attempt(store, lease)

    with ThreadPoolExecutor(max_workers=2) as pool:
        list(pool.map(fail, range(2)))
    with store._transaction() as db:
        assert _attempt_audit(db) == [_expected_audit(lease, code)]
        taken = _take_over(db, lease).reservation
    assert _recover(store, taken).error_code == code
    with store._transaction() as db:
        assert _attempt_audit(db) == [_expected_audit(lease, code)]
    assert _entries(public) == before


@pytest.mark.parametrize("recover", [False, True])
def test_ambiguous_public_commit_and_historical_success_do_not_audit(
    tmp_path, monkeypatch, recover,
):
    store, _, lease, candidate, _, public = _layout(tmp_path)
    connect = sqlite3.connect

    class LostResponse(sqlite3.Connection):
        def __exit__(self, kind, value, traceback):
            result = super().__exit__(kind, value, traceback)
            if kind is None:
                raise OSError("public commit response lost")
            return result

    def connect_public(database, *args, **kwargs):
        if "run.sqlite3" in str(database):
            kwargs["factory"] = LostResponse
        return connect(database, *args, **kwargs)

    with monkeypatch.context() as patch:
        patch.setattr(sqlite3, "connect", connect_public)
        with pytest.raises(OSError, match="public commit response lost"):
            _attempt(store, lease)
    before = _entries(public)
    with store._transaction() as db:
        assert restore_initial_publication_reservation(db, lease.run, lease.request_key) == lease
        assert _attempt_audit(db) == []
    assert _attempt(store, lease).replayed
    if recover:
        with store._transaction() as db:
            taken = _take_over(db, lease).reservation
        assert _recover(store, taken).state == "published"
    else:
        assert _complete(store, lease).state == "published"
        assert _attempt(store, lease).metadata == candidate.metadata
    with store._transaction() as db:
        assert _attempt_audit(db) == []
    assert _entries(public) == before
    _assert_publication(public / "run.sqlite3", candidate)


def test_unconfirmed_rollback_and_caller_failure_do_not_authorize_an_audit(tmp_path, monkeypatch):
    store, _, lease, candidate, private, public = _layout(tmp_path)
    assert _complete(store, lease).state == "unpublished"
    _orphan(public, candidate)
    before = _entries(private.parent), _entries(public)
    connect = sqlite3.connect

    def fail_precondition(db):
        raise ApprovalCandidateError(_META)

    with pytest.raises(ApprovalCandidateError, match=f"^{_META}$"):
        _attempt(store, lease, check=fail_precondition)
    assert (_entries(private.parent), _entries(public)) == before

    class LostRollbackResponse(sqlite3.Connection):
        def rollback(self):
            super().rollback()
            raise OSError("public rollback response lost")

    def connect_public(database, *args, **kwargs):
        if "run.sqlite3" in str(database):
            kwargs["factory"] = LostRollbackResponse
        return connect(database, *args, **kwargs)

    with monkeypatch.context() as patch:
        patch.setattr(sqlite3, "connect", connect_public)
        with pytest.raises(OSError, match="public rollback response lost"):
            _attempt(store, lease)
    assert (_entries(private.parent), _entries(public)) == before
    with pytest.raises(ApprovalCandidateError, match=f"^{_META}$"):
        _attempt(store, lease)
    with store._transaction() as db:
        assert _attempt_audit(db) == [_expected_audit(lease, _META)]


def test_initial_publication_lock_wait_is_not_a_fixed_failure(tmp_path, monkeypatch):
    store, _, lease, _, private, public = _layout(tmp_path)
    before = _entries(private.parent), _entries(public)
    monkeypatch.setattr(publication, "_LOCK_WAIT_SECONDS", 0.04)
    with closing(sqlite3.connect(public / "run.sqlite3")) as writer:
        writer.execute("BEGIN IMMEDIATE")
        with pytest.raises(TrafficStoreBusy, match="write lock is busy"):
            _attempt(store, lease)
        writer.rollback()
    assert (_entries(private.parent), _entries(public)) == before
    assert not _attempt(store, lease).replayed


@pytest.mark.parametrize("change", ["publish", "takeover", "replace-file", "changed-code"])
def test_actual_rollback_is_rechecked_before_failure_audit(tmp_path, monkeypatch, change):
    store, _, lease, candidate, _, public = _layout(tmp_path)
    _orphan(public, candidate)
    scope = publication._initial_publication_transaction
    calls = []

    @contextmanager
    def change_between_transactions(*args, **kwargs):
        if len(calls) == 1:
            calls.append("changed")
            path = public / "run.sqlite3"
            if change in ("publish", "changed-code"):
                with closing(sqlite3.connect(path)) as db, db:
                    db.execute("DELETE FROM public_reports")
                    if change == "changed-code":
                        db.execute("INSERT INTO capture_script_elements VALUES (7, '[]')")
                if change == "publish":
                    assert not _write(store, lease).replayed
            if change == "takeover":
                with store._transaction() as db:
                    _take_over(db, lease)
            if change == "replace-file":
                path.rename(public / "prior")
                path.write_bytes((public / "prior").read_bytes())
        else:
            calls.append("opened")
        with scope(*args, **kwargs) as db:
            yield db

    monkeypatch.setattr(
        publication, "_initial_publication_transaction", change_between_transactions,
    )
    if change == "publish":
        assert _attempt(store, lease).replayed
    else:
        error = "publication_conflict" if change == "takeover" else _META
        with pytest.raises(ApprovalCandidateError, match=f"^{error}$"):
            _attempt(store, lease)
    with store._transaction() as db:
        assert _attempt_audit(db) == []
        current = restore_initial_publication_reservation(db, lease.run, lease.request_key)
        assert current.published is (change == "publish")


def test_audit_busy_surfaces_original_failure_and_retries(tmp_path, monkeypatch):
    store, _, lease, candidate, private, public = _layout(tmp_path)
    _orphan(public, candidate)
    before = _entries(private.parent), _entries(public)
    scope = publication._initial_publication_transaction
    calls = []

    @contextmanager
    def block_audit(*args, **kwargs):
        calls.append(None)
        if len(calls) == 2:
            with closing(sqlite3.connect(private)) as writer:
                writer.execute("BEGIN IMMEDIATE")
                with scope(*args, **kwargs) as db:
                    yield db
        else:
            with scope(*args, **kwargs) as db:
                yield db

    with monkeypatch.context() as patch:
        patch.setattr(publication, "_initial_publication_transaction", block_audit)
        patch.setattr(publication, "_LOCK_WAIT_SECONDS", 0.05)
        with pytest.raises(TrafficStoreBusy) as busy:
            _attempt(store, lease)
    assert isinstance(busy.value.__cause__, ApprovalCandidateError)
    assert busy.value.__cause__.code == _META
    assert (_entries(private.parent), _entries(public)) == before
    with pytest.raises(ApprovalCandidateError, match=f"^{_META}$"):
        _attempt(store, lease)
    with store._transaction() as db:
        assert _attempt_audit(db) == [_expected_audit(lease, _META)]
    assert _entries(public) == before[1]


@pytest.mark.parametrize("committed", [False, True], ids=["before-commit", "after-commit"])
def test_failure_audit_process_exit_and_retry(tmp_path, committed):
    store, _, lease, candidate, private, public = _layout(tmp_path)
    _orphan(public, candidate)
    before = _entries(public)
    program = """
import os, sqlite3, sys
from pathlib import Path
from base_harness.approval_initialization import ApprovalInitializationStore
from base_harness.approval_publication import _publish_initial_approval_with_failure_audit
from base_harness.approval_publication_reservation import restore_initial_publication_reservation
store = ApprovalInitializationStore(Path(sys.argv[1]), Path(sys.argv[2]))
with store._transaction() as db:
    lease = restore_initial_publication_reservation(db, sys.argv[3], 'attempt-1')

class Interrupted(sqlite3.Connection):
    def __exit__(self, kind, value, traceback):
        if kind is not None or not self.total_changes:
            return super().__exit__(kind, value, traceback)
        if sys.argv[4] == 'after':
            super().__exit__(kind, value, traceback)
        os._exit(86)

connect = sqlite3.connect
def interrupted_connect(database, *args, **kwargs):
    if 'approval-workflow.sqlite3' in str(database):
        kwargs['factory'] = Interrupted
    return connect(database, *args, **kwargs)

sqlite3.connect = interrupted_connect
_publish_initial_approval_with_failure_audit(
    store, lease, process_id=lease.process_id, boot_id=lease.boot_id,
    clock_ns=lambda: lease.reserved_ns, check_settlement=lambda db: None,
)
"""
    child = subprocess.run([
        sys.executable, "-c", program, os.fspath(private.parent), os.fspath(public),
        lease.run, "after" if committed else "before",
    ], check=False, timeout=10)
    assert child.returncode == 86
    audit = [_expected_audit(lease, _META)]
    with store._transaction() as db:
        assert _attempt_audit(db) == (audit if committed else [])
    with pytest.raises(ApprovalCandidateError, match=f"^{_META}$"):
        _attempt(store, lease)
    with store._transaction() as db:
        assert _attempt_audit(db) == audit
    assert _entries(public) == before
