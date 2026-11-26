import os
import sqlite3
import subprocess
import sys
from concurrent.futures import ThreadPoolExecutor
from contextlib import closing
from dataclasses import replace
from pathlib import Path
from threading import Barrier

import pytest
from test_approval_candidate import _entries, _fixture, _private_layout

from base_harness.approval_candidate import ApprovalCandidateError
from base_harness.approval_candidate_store import (
    restore_initial_approval_candidate,
    store_initial_approval_candidate,
)
from base_harness.approval_publication_reservation import (
    InitialPublicationRequest,
    finalize_initial_approval_publication,
    reserve_initial_approval_publication,
    restore_initial_publication_reservation,
    take_over_initial_publication_reservation,
)

_NOW = 4_000_000_000
_EXPIRES = 34_000_000_000


def _reservation_layout(root, *, with_candidate=True):
    candidate = _fixture()
    store, preparation, private_path, public_dir = _private_layout(root, candidate)
    stored_id = "absent"
    if with_candidate:
        with store._transaction() as db:
            stored_id = store_initial_approval_candidate(db, preparation, candidate).preparation_id
    request = InitialPublicationRequest(
        run=candidate.run, request_key="request-1", preparation_id=stored_id,
        decision_id=candidate.decision_id, process_id="process-1", boot_id="boot-1",
    )
    return store, request, candidate, private_path, public_dir


def _assert_preserved(db, run, candidate):
    assert restore_initial_approval_candidate(db, run).candidate == candidate
    assert db.execute("SELECT state FROM approval_runs").fetchone() == ("registered",)
    assert db.execute("SELECT * FROM approval_audit").fetchall() == []
    assert db.execute("SELECT * FROM approval_candidate_failures").fetchall() == []


def test_initial_reservation_persists_then_restores_detached_private_snapshot(tmp_path):
    store, request, candidate, path, public = _reservation_layout(tmp_path)
    before = _entries(public)
    with closing(sqlite3.connect(path)) as db, pytest.raises(ValueError, match="active private"):
        reserve_initial_approval_publication(db, request, clock_ns=lambda: _NOW)
    with store._transaction() as db:
        assert restore_initial_publication_reservation(db, request.run, request.request_key) is None
        result = reserve_initial_approval_publication(db, request, clock_ns=lambda: _NOW)
        first = result.reservation
        assert result.status == "recorded"
        assert (first.kind, first.revision, first.generation, first.state) == (
            "initial", 0, 1, "pending",
        )
        assert (first.reserved_ns, first.expires_ns) == (_NOW, _EXPIRES)
        assert (first.process_id, first.boot_id) == (request.process_id, request.boot_id)
        assert first.attempt_id and first.audit_event_id
        assert first.attempt_id != first.audit_event_id
        _assert_preserved(db, request.run, candidate)
        with closing(sqlite3.connect(path)) as reader:
            assert reader.execute(
                "SELECT count(*) FROM approval_publication_reservations",
            ).fetchone() == (0,)
    assert _entries(public) == before
    copied = tmp_path / "restored"
    copied.mkdir()
    archive = copied / path.name
    archive.write_bytes(path.read_bytes())
    path.parent.rename(tmp_path / "parked-private")
    public.rename(tmp_path / "parked-public")
    copied_before = _entries(copied)
    with closing(sqlite3.connect(archive.as_uri() + "?mode=ro&immutable=1", uri=True)) as db:
        db.execute("BEGIN")
        saved = restore_initial_publication_reservation(db, request.run, request.request_key)
        assert saved == first
        _assert_preserved(db, request.run, candidate)
    assert _entries(copied) == copied_before


def test_initial_reservation_replay_or_wait_keeps_owner_and_expiration(tmp_path):
    store, request, candidate, path, public = _reservation_layout(tmp_path)
    before = _entries(public)
    with store._transaction() as db:
        first = reserve_initial_approval_publication(db, request, clock_ns=lambda: _NOW).reservation
    frozen = _entries(path.parent)
    other = replace(request, request_key="request-2", process_id="process-2")
    for retry, now, state in (
        (request, _EXPIRES - 1, "replayed"),
        (other, _EXPIRES - 1, "pending"),
        (replace(request, process_id="new-process"), _NOW, "pending"),
        (request, _EXPIRES, "recovery_required"),
        (other, _EXPIRES + 1, "recovery_required"),
        (replace(other, boot_id="boot-2"), 0, "recovery_required"),
    ):
        with store._transaction() as db:
            found = reserve_initial_approval_publication(db, retry, clock_ns=lambda now=now: now)
            assert (found.status, found.reservation) == (state, first)
            _assert_preserved(db, request.run, candidate)
    assert _entries(path.parent) == frozen
    assert _entries(public) == before


@pytest.mark.parametrize("case", [
    "no_candidate", "foreign_run", "decision", "preparation",
    "process", "boot", "clock", "overflow",
])
def test_initial_reservation_rejects_bad_input_without_writes(tmp_path, case):
    store, request, _, path, public = _reservation_layout(
        tmp_path, with_candidate=case != "no_candidate",
    )
    changes = {
        "foreign_run": {"run": "other-run"}, "decision": {"decision_id": "other"},
        "preparation": {"preparation_id": "other"}, "process": {"process_id": ""},
        "boot": {"boot_id": ""},
    }
    request = replace(request, **changes.get(case, {}))
    before = _entries(path.parent), _entries(public)
    clock = {"clock": True, "overflow": (1 << 63) - 1}.get(case, _NOW)
    if case in ("no_candidate", "foreign_run", "decision", "preparation"):
        expected = pytest.raises(ApprovalCandidateError, match="^publication_projection_mismatch$")
    else:
        expected = pytest.raises(ValueError)
    with store._transaction() as db:
        with expected:
            reserve_initial_approval_publication(db, request, clock_ns=lambda: clock)
        assert db.execute("SELECT * FROM approval_publication_reservations").fetchall() == []
    assert (_entries(path.parent), _entries(public)) == before


@pytest.mark.parametrize("same_request", [False, True])
def test_initial_reservation_serializes_competing_writers(tmp_path, same_request):
    store, request, candidate, _, public = _reservation_layout(tmp_path)
    before = _entries(public)
    other = request if same_request else replace(
        request, request_key="other", process_id="process-2",
    )
    gate = Barrier(2)

    def reserve(value):
        gate.wait(timeout=5)
        with store._transaction() as db:
            return reserve_initial_approval_publication(db, value, clock_ns=lambda: _NOW)

    with ThreadPoolExecutor(max_workers=2) as workers:
        results = list(workers.map(reserve, (request, other)))
    assert {result.status for result in results} == {
        "recorded", "replayed" if same_request else "pending",
    }
    assert results[0].reservation == results[1].reservation
    with store._transaction() as db:
        count = db.execute("SELECT count(*) FROM approval_publication_reservations").fetchone()
        assert count == (1,)
        _assert_preserved(db, request.run, candidate)
    assert _entries(public) == before


def test_initial_reservation_schema_migrates_and_retains_generation_history(tmp_path):
    store, request, candidate, path, public = _reservation_layout(tmp_path)
    with closing(sqlite3.connect(path)) as db, db:
        db.execute("DROP TABLE approval_publication_recoveries")
        db.execute("DROP TABLE approval_publication_reservations")
        db.execute("DROP TABLE approval_correction_request_audit")
        db.execute("DROP TABLE approval_correction_recoveries")
        db.execute("DROP TABLE approval_correction_reservations")
        db.execute("DROP TABLE approval_corrections")
        db.execute("PRAGMA user_version=5")
    before = _entries(public)
    with store._transaction() as db:
        assert db.execute("PRAGMA user_version").fetchone() == (13,)
        first = reserve_initial_approval_publication(db, request, clock_ns=lambda: _NOW).reservation
        with pytest.raises(sqlite3.IntegrityError):
            db.execute(
                "INSERT INTO approval_publication_reservations "
                "SELECT run,'other',preparation_id,decision_id,kind,revision,'a','b',2,"
                "process_id,boot_id,reserved_ns,expires_ns,state,published,resolution "
                "FROM approval_publication_reservations",
            )
        recovered = _take_over(db, first).reservation
    finished = finalize_initial_approval_publication(
        store, recovered, process_id=recovered.process_id, boot_id=recovered.boot_id,
        clock_ns=lambda: _EXPIRES,
    )
    assert finished.state == "unpublished"
    with store._transaction() as db:
        other = replace(request, request_key="other")
        newer = reserve_initial_approval_publication(db, other, clock_ns=lambda: _EXPIRES)
        assert (newer.status, newer.reservation.generation) == ("recorded", 3)
        assert newer.reservation.attempt_id != first.attempt_id
        assert newer.reservation.audit_event_id != first.audit_event_id
        old = reserve_initial_approval_publication(db, request, clock_ns=lambda: _EXPIRES)
        assert (old.status, old.reservation) == ("unpublished", finished.reservation)
        _assert_preserved(db, request.run, candidate)
    assert _entries(public) == before


@pytest.mark.parametrize("committed", [False, True], ids=["before-commit", "after-commit"])
def test_initial_reservation_interrupted_process_and_retry(tmp_path, committed):
    store, request, candidate, path, public = _reservation_layout(tmp_path)
    before = _entries(public)
    program = """
import os, sys
from pathlib import Path
from base_harness.approval_initialization import ApprovalInitializationStore
from base_harness.approval_publication_reservation import (
    InitialPublicationRequest, reserve_initial_approval_publication,
)
store = ApprovalInitializationStore(Path(sys.argv[1]), Path(sys.argv[2]))
request = InitialPublicationRequest(
    run=sys.argv[3], request_key='request-1', preparation_id=sys.argv[4],
    decision_id=sys.argv[5], process_id='process-1', boot_id='boot-1',
)
with store._transaction() as db:
    reserve_initial_approval_publication(db, request, clock_ns=lambda: 4_000_000_000)
    if sys.argv[6] == 'before':
        os._exit(86)
os._exit(86)
"""
    result = subprocess.run([
        sys.executable, "-c", program, os.fspath(path.parent), os.fspath(public),
        request.run, request.preparation_id, request.decision_id,
        "after" if committed else "before",
    ], check=False, timeout=10, cwd=Path(__file__).resolve().parents[1])
    assert result.returncode == 86
    with store._transaction() as db:
        prior = restore_initial_publication_reservation(db, request.run, request.request_key)
        assert (prior is not None) == committed
        repeated = reserve_initial_approval_publication(db, request, clock_ns=lambda: _NOW)
        assert repeated.status == ("replayed" if committed else "recorded")
        if committed:
            assert repeated.reservation == prior
        assert repeated.reservation.generation == 1
        count = db.execute("SELECT count(*) FROM approval_publication_reservations").fetchone()
        assert count == (1,)
        _assert_preserved(db, request.run, candidate)
    assert _entries(public) == before


@pytest.mark.parametrize("column,value", [
    ("preparation_id", "foreign"), ("expires_ns", _EXPIRES + 1),
])
def test_initial_reservation_rejects_corrupt_existing_record(tmp_path, column, value):
    store, request, candidate, path, public = _reservation_layout(tmp_path)
    with store._transaction() as db:
        reserve_initial_approval_publication(db, request, clock_ns=lambda: _NOW)
        db.execute(f"UPDATE approval_publication_reservations SET {column}=?", (value,))
    before = _entries(path.parent), _entries(public)
    with store._transaction() as db:
        with pytest.raises(ApprovalCandidateError, match="^publication_projection_mismatch$"):
            reserve_initial_approval_publication(db, request, clock_ns=lambda: _NOW)
        _assert_preserved(db, request.run, candidate)
    assert (_entries(path.parent), _entries(public)) == before


def _recovery_layout(root):
    store, request, candidate, path, public = _reservation_layout(root)
    with store._transaction() as db:
        first = reserve_initial_approval_publication(db, request, clock_ns=lambda: _NOW).reservation
    return store, request, candidate, path, public, first


def _take_over(db, first, *, key="recovery-1", process="process-2", boot="boot-1",
               now=_EXPIRES, confirm=None):
    return take_over_initial_publication_reservation(
        db, first, recovery_key=key, process_id=process, boot_id=boot, clock_ns=lambda: now,
        confirm_previous_owner_cannot_write=confirm or (lambda previous: True),
    )


@pytest.mark.parametrize(("boot", "now", "confirmed", "status"), [
    ("boot-1", _EXPIRES - 1, True, "pending"),
    ("boot-1", _EXPIRES, False, "owner_unconfirmed"),
    ("boot-2", 0, False, "owner_unconfirmed"),
    ("boot-1", _EXPIRES, True, "confirmation_required"),
    ("boot-2", 0, True, "confirmation_required"),
])
def test_reservation_takeover_requires_expiration_and_owner_evidence(
    tmp_path, boot, now, confirmed, status,
):
    store, request, candidate, path, public, first = _recovery_layout(tmp_path)
    before = _entries(path.parent), _entries(public)
    inspected = []

    def confirm(previous):
        inspected.append(previous)
        return confirmed

    with store._transaction() as db:
        result = _take_over(db, first, boot=boot, now=now, confirm=confirm)
        assert result.status == status
        if status == "confirmation_required":
            current = result.reservation
            assert current == replace(
                first, process_id="process-2", boot_id=boot, generation=2, reserved_ns=now,
                expires_ns=now + 30_000_000_000, requires_confirmation=True,
            )
            assert _take_over(db, first, boot=boot, now=now, confirm=confirm) == result
            restored = restore_initial_publication_reservation(db, first.run, first.request_key)
            assert restored == current
            recovered_request = replace(request, process_id="process-2", boot_id=boot)
            assert reserve_initial_approval_publication(
                db, recovered_request, clock_ns=lambda: now,
            ) == result
            assert db.execute("SELECT count(*) FROM approval_publication_recoveries"
                              ).fetchone() == (1,)
            for changed in ({"key": "other-key"}, {"process": "other-process"}):
                with pytest.raises(ApprovalCandidateError, match="^publication_conflict$"):
                    _take_over(db, first, boot=boot, now=now, **changed)
        else:
            assert result.reservation == first
            assert db.execute("SELECT * FROM approval_publication_recoveries").fetchall() == []
        _assert_preserved(db, request.run, candidate)
    assert inspected == ([] if status == "pending" else [first])
    if status != "confirmation_required":
        assert _entries(path.parent) == before[0]
    assert _entries(public) == before[1]


def test_reservation_takeover_never_reactivates_older_generation(tmp_path):
    store, request, candidate, _, public, first = _recovery_layout(tmp_path)
    before = _entries(public)
    with store._transaction() as db:
        second = _take_over(db, first).reservation
        third = _take_over(
            db, second, key="recovery-2", process="process-3", now=second.expires_ns,
        ).reservation
        assert (third.generation, third.attempt_id, third.audit_event_id) == (
            3, first.attempt_id, first.audit_event_id,
        )
        with pytest.raises(ApprovalCandidateError, match="^publication_conflict$"):
            _take_over(db, first)
        with pytest.raises(ApprovalCandidateError, match="^publication_conflict$"):
            _take_over(db, third, process="process-4", now=third.expires_ns)
        assert db.execute(
            "SELECT previous_generation,generation FROM approval_publication_recoveries "
            "ORDER BY generation",
        ).fetchall() == [(1, 2), (2, 3)]
        _assert_preserved(db, request.run, candidate)
    assert _entries(public) == before


def test_reservation_takeover_starts_lease_after_owner_confirmation(tmp_path):
    store, _, _, _, _, first = _recovery_layout(tmp_path)
    confirmed_at = _EXPIRES + 9_000_000_000
    readings = iter((_EXPIRES, confirmed_at))
    with store._transaction() as db:
        result = take_over_initial_publication_reservation(
            db, first, recovery_key="delayed-recovery", process_id="process-2", boot_id="boot-1",
            clock_ns=readings.__next__, confirm_previous_owner_cannot_write=lambda previous: True,
        )
        assert result.reservation.reserved_ns == confirmed_at
        assert result.reservation.expires_ns == confirmed_at + 30_000_000_000


@pytest.mark.parametrize("same_request", [False, True])
def test_reservation_takeover_serializes_competing_writers(tmp_path, same_request):
    store, request, candidate, _, public, first = _recovery_layout(tmp_path)
    before = _entries(public)
    gate = Barrier(2)

    def recover(key):
        gate.wait(timeout=5)
        with store._transaction() as db:
            try:
                return _take_over(db, first, key=key)
            except ApprovalCandidateError as exc:
                return exc.code

    keys = ("recovery-1", "recovery-1" if same_request else "recovery-2")
    with ThreadPoolExecutor(max_workers=2) as executor:
        outcomes = list(executor.map(recover, keys))
    if same_request:
        assert outcomes[0] == outcomes[1]
        assert outcomes[0].status == "confirmation_required"
    else:
        assert outcomes.count("publication_conflict") == 1
    with store._transaction() as db:
        row = restore_initial_publication_reservation(db, request.run, request.request_key)
        assert row.generation == 2 and row.requires_confirmation
        assert db.execute("SELECT count(*) FROM approval_publication_recoveries").fetchone() == (1,)
        _assert_preserved(db, request.run, candidate)
    assert _entries(public) == before


def test_reservation_takeover_rolls_back_partial_record(tmp_path):
    store, request, candidate, _, public, first = _recovery_layout(tmp_path)
    with store._transaction() as db:
        db.execute(
            "CREATE TRIGGER reject_recovery BEFORE INSERT ON approval_publication_recoveries "
            "BEGIN SELECT raise(ABORT,'synthetic recovery failure'); END",
        )
    before = _entries(public)
    with store._transaction() as db:
        with pytest.raises(sqlite3.IntegrityError, match="synthetic recovery failure"):
            _take_over(db, first)
        saved = restore_initial_publication_reservation(db, request.run, request.request_key)
        assert saved == first
        assert db.execute("SELECT * FROM approval_publication_recoveries").fetchall() == []
        _assert_preserved(db, request.run, candidate)
    assert _entries(public) == before


@pytest.mark.parametrize("committed", [False, True], ids=["before-commit", "after-commit"])
def test_reservation_takeover_interruption_then_detached_restore(tmp_path, committed):
    store, request, candidate, path, public, first = _recovery_layout(tmp_path)
    # A genuine v6 reservation has no takeover history table.
    with closing(sqlite3.connect(path)) as db, db:
        db.execute("DROP TABLE approval_publication_recoveries")
        db.execute("DROP INDEX approval_publication_audit_binding")
        db.execute("ALTER TABLE approval_publication_reservations DROP COLUMN resolution")
        db.execute("DROP INDEX approval_one_published_initial")
        db.execute("ALTER TABLE approval_publication_reservations DROP COLUMN published")
        db.execute("DROP TABLE approval_correction_request_audit")
        db.execute("DROP TABLE approval_correction_recoveries")
        db.execute("DROP TABLE approval_correction_reservations")
        db.execute("DROP TABLE approval_corrections")
        db.execute("PRAGMA user_version=6")
    before = _entries(public)
    program = """
import os, sys
from pathlib import Path
from base_harness.approval_initialization import ApprovalInitializationStore
from base_harness.approval_publication_reservation import (
    restore_initial_publication_reservation, take_over_initial_publication_reservation,
)
store = ApprovalInitializationStore(Path(sys.argv[1]), Path(sys.argv[2]))
with store._transaction() as db:
    old = restore_initial_publication_reservation(db, sys.argv[3], 'request-1')
    take_over_initial_publication_reservation(
        db, old, recovery_key='recovery-1', process_id='process-2', boot_id='boot-1',
        clock_ns=lambda: old.expires_ns, confirm_previous_owner_cannot_write=lambda previous: True,
    )
    if sys.argv[4] == 'before':
        os._exit(86)
os._exit(86)
"""
    result = subprocess.run([
        sys.executable, "-c", program, os.fspath(path.parent), os.fspath(public),
        request.run, "after" if committed else "before",
    ], check=False, timeout=10, cwd=Path(__file__).resolve().parents[1])
    assert result.returncode == 86
    with store._transaction() as db:
        assert db.execute("PRAGMA user_version").fetchone() == (13,)
        prior = restore_initial_publication_reservation(db, request.run, request.request_key)
        assert (prior.generation, prior.requires_confirmation) == ((2, True) if committed
                                                                   else (1, False))
        repeated = _take_over(db, first).reservation
        if committed:
            assert repeated == prior
        assert repeated.generation == 2 and repeated.requires_confirmation
        assert (repeated.attempt_id, repeated.audit_event_id) == (
            first.attempt_id, first.audit_event_id,
        )
        _assert_preserved(db, request.run, candidate)
    assert _entries(public) == before
    copied = tmp_path / "restored-takeover"
    copied.mkdir()
    restored_path = copied / path.name
    restored_path.write_bytes(path.read_bytes())
    path.parent.rename(tmp_path / "parked-private")
    public.rename(tmp_path / "parked-public")
    frozen = _entries(copied)
    with closing(sqlite3.connect(restored_path.as_uri() + "?mode=ro&immutable=1", uri=True)) as db:
        db.execute("BEGIN")
        saved = restore_initial_publication_reservation(db, request.run, request.request_key)
        assert saved == repeated
        _assert_preserved(db, request.run, candidate)
    assert _entries(copied) == frozen
