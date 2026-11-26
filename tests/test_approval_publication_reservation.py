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
    reserve_initial_approval_publication,
    restore_initial_publication_reservation,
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
        db.execute("DROP TABLE approval_publication_reservations")
        db.execute("PRAGMA user_version=5")
    before = _entries(public)
    with store._transaction() as db:
        assert db.execute("PRAGMA user_version").fetchone() == (6,)
        first = reserve_initial_approval_publication(db, request, clock_ns=lambda: _NOW).reservation
        with pytest.raises(sqlite3.IntegrityError):
            db.execute(
                "INSERT INTO approval_publication_reservations "
                "SELECT run,'other',preparation_id,decision_id,kind,revision,'a','b',2,"
                "process_id,boot_id,reserved_ns,expires_ns,state "
                "FROM approval_publication_reservations",
            )
        # Seed retained history to exercise allocation. The reservation API only inserts pending.
        db.execute("UPDATE approval_publication_reservations SET state='resolved'")
        other = replace(request, request_key="other")
        newer = reserve_initial_approval_publication(db, other, clock_ns=lambda: _EXPIRES)
        assert (newer.status, newer.reservation.generation) == ("recorded", 2)
        assert newer.reservation.attempt_id != first.attempt_id
        assert newer.reservation.audit_event_id != first.audit_event_id
        old = reserve_initial_approval_publication(db, request, clock_ns=lambda: _EXPIRES)
        assert (old.status, old.reservation) == ("resolved", replace(first, state="resolved"))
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
