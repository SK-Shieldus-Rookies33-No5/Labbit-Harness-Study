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
from test_approval_correction_reservation import _counts, _prepare, _ready
from test_approval_correction_store import _correct
from test_approval_publication_reservation import _EXPIRES

from base_harness.approval_candidate import ApprovalCandidateError
from base_harness.approval_correction_reservation import (
    restore_approval_correction_reservation,
    take_over_approval_correction_reservation,
)
from base_harness.approval_initialization import ApprovalInitializationStore
from base_harness.errors import TrafficStoreBusy


def _pending(root):
    store, private, public, initial, request, candidate = _ready(root)
    with store._transaction() as db:
        old = _prepare(store, db, request, candidate).reservation
    return store, private, public, initial, request, candidate, old


def _take(db, old, *, key="recovery-1", process="successor", boot="boot-1", now=_EXPIRES,
          confirm=lambda previous: True):
    return take_over_approval_correction_reservation(
        db, old, recovery_key=key, process_id=process, boot_id=boot,
        clock_ns=lambda: now, confirm_previous_owner_cannot_write=confirm,
    )


def _protected(db):
    return {
        table: db.execute(f"SELECT * FROM {table}").fetchall()
        for table in ("approval_correction_request_audit", "approval_audit",
                      "approval_corrections", "approval_runs", "approval_candidates",
                      "approval_publication_reservations")
    }


@pytest.mark.parametrize(("boot", "now", "proof", "status", "checked"), [
    ("boot-1", _EXPIRES - 1, True, "pending", False),
    ("boot-1", _EXPIRES, False, "owner_unconfirmed", True),
    ("boot-2", 0, False, "owner_unconfirmed", True),
    ("boot-1", _EXPIRES, True, "confirmation_required", True),
    ("boot-2", 0, True, "confirmation_required", True),
])
def test_correction_takeover_checks_owner_and_preserves_request(
    tmp_path, boot, now, proof, status, checked,
):
    store, private, public, initial, request, candidate, old = _pending(tmp_path)
    before = _entries(private.parent), _entries(public)
    observed = []

    def confirm(previous):
        observed.append(previous)
        return proof

    with store._transaction() as db:
        protected = _protected(db)
        taken = _take(db, old, boot=boot, now=now, confirm=confirm)
        assert taken.status == status
        assert observed == ([old] if checked else [])
        assert _protected(db) == protected
        assert _counts(db) == (1, 1, 1)
        if status == "confirmation_required":
            new = replace(
                old, generation=old.generation + 1, process_id="successor", boot_id=boot,
                reserved_ns=now, expires_ns=now + 30_000_000_000, requires_confirmation=True,
            )
            assert taken.reservation == new
            assert restore_approval_correction_reservation(db, old.run, old.request_id) == new
            assert _take(db, old, boot=boot, now=now, confirm=confirm) == taken
            assert observed == [old]
            assert _prepare(
                store, db, request, candidate, process="successor", boot=boot, now=now,
            ).status == "confirmation_required"
            different = replace(request, request_id="ad" * 16)
            with pytest.raises(TrafficStoreBusy, match="publication reservation is pending"):
                _prepare(
                    store, db, different, _correct(initial.candidate, different),
                    boot=boot, now=new.expires_ns,
                )
            assert _counts(db) == (1, 1, 1)
        else:
            assert taken.reservation == old
            assert db.execute("SELECT count(*) FROM approval_correction_recoveries").fetchone() == (
                0,
            )
    if status != "confirmation_required":
        assert _entries(private.parent) == before[0]
    assert _entries(public) == before[1]


def test_stale_correction_generation_and_changed_recovery_inputs_conflict(tmp_path):
    store, _, public, _, _, _, old = _pending(tmp_path)
    before = _entries(public)
    with store._transaction() as db:
        assert _take(db, old, process=old.process_id).status == "owner_unconfirmed"
        first = _take(db, old).reservation
        for changed, process, key in (
            (replace(old, parent_decision_id="changed"), "successor", "recovery-1"),
            (old, "other", "recovery-1"), (old, "successor", "other"),
        ):
            with pytest.raises(ApprovalCandidateError, match="^publication_conflict$"):
                _take(db, changed, process=process, key=key)
        assert _take(db, old, now=first.expires_ns).status == "recovery_required"
        second = _take(
            db, first, key="recovery-2", process="third", now=first.expires_ns,
        ).reservation
        assert second.generation == first.generation + 1
        assert (second.attempt_id, second.audit_event_id) == (old.attempt_id, old.audit_event_id)
        with pytest.raises(ApprovalCandidateError, match="^publication_conflict$"):
            _take(db, old)
        generations = db.execute(
            "SELECT previous_generation,generation FROM approval_correction_recoveries "
            "ORDER BY generation",
        ).fetchall()
        assert generations == [
            (old.generation, first.generation), (first.generation, second.generation),
        ]
    assert _entries(public) == before


@pytest.mark.parametrize("same_key", [True, False])
def test_concurrent_correction_takeover_keeps_one_generation(tmp_path, same_key):
    store, _, public, _, _, _, old = _pending(tmp_path)
    before = _entries(public)
    gate = Barrier(2)
    checked = []

    def confirm(previous):
        checked.append(previous)
        return True

    def take(index):
        key = "one" if same_key or not index else "other"
        gate.wait(timeout=5)
        with store._transaction() as db:
            try:
                return _take(db, old, key=key, confirm=confirm)
            except ApprovalCandidateError as exc:
                assert exc.code == "publication_conflict"
                return None

    with ThreadPoolExecutor(max_workers=2) as pool:
        outcomes = list(pool.map(take, range(2)))
    assert checked == [old]
    with store._transaction() as db:
        actual = restore_approval_correction_reservation(db, old.run, old.request_id)
        assert actual.generation == old.generation + 1
        assert db.execute("SELECT count(*) FROM approval_correction_recoveries").fetchone() == (1,)
    if same_key:
        assert outcomes[0] == outcomes[1] and outcomes[0].reservation == actual
    else:
        assert sum(result is not None for result in outcomes) == 1
    assert _entries(public) == before


def test_correction_takeover_rolls_back_if_recovery_record_fails(tmp_path):
    store, _, public, _, _, _, old = _pending(tmp_path)
    before = _entries(public)
    with store._transaction() as db:
        protected = _protected(db)
        db.execute(
            "CREATE TEMP TRIGGER failed_recovery BEFORE INSERT ON approval_correction_recoveries "
            "BEGIN SELECT RAISE(ABORT,'injected'); END",
        )
        with pytest.raises(sqlite3.IntegrityError, match="injected"):
            _take(db, old)
        assert restore_approval_correction_reservation(db, old.run, old.request_id) == old
        assert _protected(db) == protected
    with store._transaction() as db:
        assert _take(db, old).status == "confirmation_required"
    assert _entries(public) == before


def test_correction_takeover_cannot_be_restored_without_matching_history(tmp_path):
    store, _, public, _, request, candidate, old = _pending(tmp_path)
    before = _entries(public)
    with store._transaction() as db:
        _take(db, old)
        db.execute("DELETE FROM approval_correction_recoveries")
        with pytest.raises(ApprovalCandidateError, match="^publication_projection_mismatch$"):
            restore_approval_correction_reservation(db, old.run, old.request_id)
        with pytest.raises(ApprovalCandidateError, match="^publication_projection_mismatch$"):
            _prepare(store, db, request, candidate, process="successor", now=_EXPIRES)
        assert _counts(db) == (1, 1, 1)
    assert _entries(public) == before


@pytest.mark.parametrize("committed", [False, True], ids=["before-commit", "after-commit"])
def test_correction_takeover_migrates_and_restores_after_interruption(tmp_path, committed):
    store, private, public, _, _, _, old = _pending(tmp_path)
    before = _entries(public)
    with closing(sqlite3.connect(private)) as db, db:
        db.execute("DROP TABLE approval_correction_recoveries")
        db.execute("DROP INDEX approval_one_pending_correction")
        db.execute("ALTER TABLE approval_correction_reservations DROP COLUMN requires_confirmation")
        db.execute("PRAGMA user_version=12")
    program = """
import os, sys
from pathlib import Path
sys.path.insert(0, "tests")
from test_approval_correction_recovery import _take
from base_harness.approval_correction_reservation import restore_approval_correction_reservation
from base_harness.approval_initialization import ApprovalInitializationStore
store = ApprovalInitializationStore(Path(sys.argv[1]), Path(sys.argv[2]))
with store._transaction() as db:
    old = restore_approval_correction_reservation(db, sys.argv[3], sys.argv[4])
    _take(db, old)
    if sys.argv[5] == "before":
        os._exit(86)
os._exit(86)
"""
    child = subprocess.run([
        sys.executable, "-c", program, os.fspath(private.parent), os.fspath(public),
        old.run, old.request_id, "after" if committed else "before",
    ], timeout=10, check=False)
    assert child.returncode == 86
    with store._transaction() as db:
        assert db.execute("PRAGMA user_version").fetchone() == (14,)
        previous = restore_approval_correction_reservation(db, old.run, old.request_id)
        assert previous.requires_confirmation is committed
        assert previous.generation == old.generation + int(committed)
        protected = _protected(db)
    moved = tmp_path / "restored"
    moved.mkdir(mode=0o700)
    restored = moved / private.name
    restored.touch(mode=0o600)
    restored.write_bytes(private.read_bytes())
    private.parent.rename(tmp_path / "old-private")
    public.rename(tmp_path / "old-public")
    detached = ApprovalInitializationStore(moved, public)
    with detached._transaction() as db:
        actual = _take(db, old)
        assert actual.status == "confirmation_required"
        assert actual.reservation.generation == old.generation + 1
        if committed:
            assert actual.reservation == previous
        assert _protected(db) == protected
        assert db.execute("SELECT count(*) FROM approval_correction_recoveries").fetchone() == (1,)
    assert _entries(tmp_path / "old-public") == before
