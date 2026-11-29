import json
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
from test_approval_correction_projection import _leak, _model_legacy_row
from test_approval_correction_store import _correct, _prepared
from test_approval_publication_completion import _complete
from test_approval_publication_confirmation import _publish
from test_approval_publication_reservation import _NOW

from base_harness.approval_candidate import (
    ApprovalCandidateError,
    validate_approval_publication_candidate,
)
from base_harness.approval_correction_reservation import (
    _reserve_first_correction,
    prepare_approval_correction_publication,
    restore_approval_correction_reservation,
)
from base_harness.approval_correction_store import (
    restore_approval_correction_candidate,
    store_approval_correction_candidate,
)
from base_harness.approval_initialization import ApprovalInitializationStore
from base_harness.approval_publication_reservation import (
    InitialPublicationRequest,
    reserve_initial_approval_publication,
    restore_initial_publication_reservation,
)
from base_harness.errors import TrafficStoreBusy


def _ready(root):
    layout = _prepared(root)
    store, _, _, initial, _, _ = layout
    with store._transaction() as db:
        lease = restore_initial_publication_reservation(db, initial.candidate.run, "attempt-1")
    assert _complete(store, lease).state == "published"
    return layout


def _prepare(store, db, request, candidate, *, process="process-c", boot="boot-1", now=_NOW):
    return prepare_approval_correction_publication(
        store, db, request, candidate, process_id=process, boot_id=boot, clock_ns=lambda: now,
    )


def _counts(db):
    tables = ("approval_corrections", "approval_correction_reservations",
              "approval_correction_request_audit")
    return tuple(db.execute(f"SELECT count(*) FROM {table}").fetchone()[0] for table in tables)


def test_preparation_first_reservation_and_audit_restore_together(tmp_path):
    store, private, public, initial, request, candidate = _ready(tmp_path)
    before = _entries(public)
    with store._transaction() as db:
        result = _prepare(store, db, request, candidate)
        lease = result.reservation
        assert result.status == "recorded"
        assert (lease.generation, lease.revision, lease.parent_decision_id, lease.decision_id) == (
            2, 1, initial.candidate.decision_id, candidate.decision_id,
        )
        assert lease.expires_ns - lease.reserved_ns == 30_000_000_000
        assert len({lease.request_audit_event_id, lease.attempt_id, lease.audit_event_id}) == 3
        assert _counts(db) == (1, 1, 1)
        event, subject, body, request_hash, nonce = db.execute(
            "SELECT event_id,subject,request_body,request_sha256,nonce "
            "FROM approval_correction_request_audit "
            "JOIN approval_corrections USING(run,request_id)",
        ).fetchone()
        stored = restore_approval_correction_candidate(db, request.run, request.request_id)
        assert (event, subject, request_hash, nonce) == (
            lease.request_audit_event_id, request.subject, stored.request_sha256, request.nonce,
        )
        assert json.loads(body)["note"] == request.note
        assert _prepare(store, db, request, candidate).status == "replayed"
        assert _prepare(store, db, request, candidate, process="different").status == "pending"
        assert _prepare(store, db, request, candidate, boot="next").status == "recovery_required"
        assert _prepare(
            store, db, request, candidate, now=lease.expires_ns,
        ).status == "recovery_required"
        with pytest.raises(ApprovalCandidateError, match="^decision_conflict$"):
            _prepare(store, db, replace(request, subject="other"), candidate)
        assert _counts(db) == (1, 1, 1)
    assert _entries(public) == before
    assert request.note.encode() not in before["run.sqlite3"]
    assert request.nonce not in before["run.sqlite3"]
    assert request.subject.encode() not in before["run.sqlite3"]

    moved = tmp_path / "restored"
    moved.mkdir(mode=0o700)
    restored = moved / private.name
    restored.touch(mode=0o600)
    restored.write_bytes(private.read_bytes())
    private.parent.rename(tmp_path / "old-private")
    public.rename(tmp_path / "old-public")
    detached = ApprovalInitializationStore(moved, public)
    with detached._transaction() as db:
        assert restore_approval_correction_reservation(db, request.run, request.request_id) == lease
        assert restore_approval_correction_candidate(db, request.run, request.request_id) == stored
        assert _prepare(detached, db, request, candidate).reservation == lease
    assert _entries(tmp_path / "old-public") == before


@pytest.mark.parametrize("same_request", [True, False])
def test_concurrent_correction_requests_do_not_leave_unreserved_candidates(tmp_path, same_request):
    store, _, public, initial, request, candidate = _ready(tmp_path)
    before = _entries(public)
    gate = Barrier(2)

    def prepare(index):
        current = request if same_request or not index else replace(request, request_id="ad" * 16)
        fixed = candidate if current == request else _correct(initial.candidate, current)
        gate.wait(timeout=5)
        with store._transaction() as db:
            try:
                return _prepare(store, db, current, fixed).status
            except TrafficStoreBusy:
                return "busy"

    with ThreadPoolExecutor(max_workers=2) as pool:
        results = list(pool.map(prepare, range(2)))
    assert set(results) == {"recorded", "replayed" if same_request else "busy"}
    with store._transaction() as db:
        assert _counts(db) == (1, 1, 1)
    assert _entries(public) == before


@pytest.mark.parametrize("phase", ["reservation", "audit", "caller"])
def test_correction_prepare_rolls_back_even_when_caller_handles_storage_failure(tmp_path, phase):
    store, private, public, _, request, candidate = _ready(tmp_path)
    before = _entries(private.parent), _entries(public)
    if phase == "caller":
        with pytest.raises(RuntimeError, match="caller abort"), store._transaction() as db:
            _prepare(store, db, request, candidate)
            raise RuntimeError("caller abort")
    else:
        table = ("approval_correction_reservations" if phase == "reservation"
                 else "approval_correction_request_audit")
        with store._transaction() as db:
            db.execute(
                f"CREATE TEMP TRIGGER fail_{phase} BEFORE INSERT ON {table} "
                "BEGIN SELECT RAISE(ABORT,'injected'); END",
            )
            with pytest.raises(sqlite3.IntegrityError, match="injected"):
                _prepare(store, db, request, candidate)
            assert _counts(db) == (0, 0, 0)
    if phase == "caller":
        assert _entries(private.parent) == before[0]
    assert _entries(public) == before[1]
    with store._transaction() as db:
        assert _counts(db) == (0, 0, 0)
        assert _prepare(store, db, request, candidate).status == "recorded"


def test_correction_first_reservation_requires_explicit_initial_resolution(tmp_path):
    store, _, public, _, request, candidate = _prepared(tmp_path)
    before = _entries(public)
    with store._transaction() as db:
        with pytest.raises(TrafficStoreBusy, match="publication reservation is pending"):
            _prepare(store, db, request, candidate, now=_NOW + 90_000_000_000)
        assert _counts(db) == (0, 0, 0)
    assert _entries(public) == before


def test_pending_correction_fences_new_initial_reservation(tmp_path):
    store, _, public, initial, request, candidate = _ready(tmp_path)
    before = _entries(public)
    with store._transaction() as db:
        # Model a validated published parent whose initial attempt history is absent.
        db.execute("DELETE FROM approval_publication_reservations")
        assert _prepare(store, db, request, candidate).status == "recorded"
        new = InitialPublicationRequest(
            run=request.run, request_key="new-initial", preparation_id=initial.preparation_id,
            decision_id=initial.candidate.decision_id, process_id="p", boot_id="boot-1",
        )
        with pytest.raises(TrafficStoreBusy, match="correction publication reservation is pending"):
            reserve_initial_approval_publication(db, new, clock_ns=lambda: _NOW)
        assert db.execute("SELECT count(*) FROM approval_publication_reservations").fetchone() == (
            0,
        )
    assert _entries(public) == before


def test_first_reservation_rechecks_the_current_head_of_existing_candidate(tmp_path):
    store, _, public, _, request, candidate = _ready(tmp_path)
    with store._transaction() as db:
        stored = store_approval_correction_candidate(store, db, request, candidate)
    with closing(sqlite3.connect(public / "run.sqlite3")) as db, db:
        _publish(db, candidate)
    before = _entries(public)
    with store._transaction() as db:
        with pytest.raises(ApprovalCandidateError, match="^publication_conflict$"):
            _prepare(store, db, request, candidate)
        assert _counts(db) == (1, 0, 0)
        assert restore_approval_correction_candidate(db, request.run, request.request_id) == stored
    assert _entries(public) == before


def test_common_validator_and_legacy_record_cannot_bypass_correction_reservation(tmp_path):
    store, private, public, _, request, candidate = _ready(tmp_path)
    leak = _leak(candidate, request.note, "json-ascii")
    validate_approval_publication_candidate(leak)
    with store._transaction() as db:
        with pytest.raises(ApprovalCandidateError, match="^publication_projection_mismatch$"):
            _reserve_first_correction(
                store, db, request.run, request.request_id, "process-c", "boot-1", lambda: _NOW,
            )
        store_approval_correction_candidate(store, db, request, candidate)
    _model_legacy_row(private, leak)
    with store._transaction() as db:
        assert _counts(db) == (1, 0, 0)
    before = _entries(private.parent), _entries(public)
    with store._transaction() as db:
        with pytest.raises(ApprovalCandidateError, match="^publication_projection_mismatch$"):
            _reserve_first_correction(
                store, db, request.run, request.request_id, "process-c", "boot-1", lambda: _NOW,
            )
        with pytest.raises(ApprovalCandidateError, match="^publication_projection_mismatch$"):
            _prepare(store, db, request, leak)
        assert _counts(db) == (1, 0, 0)
    assert (_entries(private.parent), _entries(public)) == before


@pytest.mark.parametrize("committed", [False, True])
def test_correction_prepare_process_exit_before_or_after_private_commit(tmp_path, committed):
    store, private, public, _, request, candidate = _ready(tmp_path)
    before = _entries(public)
    program = """
import os, sys
from pathlib import Path
sys.path.insert(0, "tests")
from test_approval_correction_store import _NOTE, _NONCE, _REQUEST_ID, _correct
from test_approval_correction_reservation import _prepare
from base_harness.approval_candidate_store import restore_initial_approval_candidate
from base_harness.approval_correction_store import ApprovalCorrectionRequest
from base_harness.approval_initialization import ApprovalInitializationStore
store = ApprovalInitializationStore(Path(sys.argv[1]), Path(sys.argv[2]))
with store._transaction() as db:
    initial = restore_initial_approval_candidate(db, sys.argv[3])
    p = initial.preparation
    request = ApprovalCorrectionRequest(
        run=p.run, registration_event_id=p.registration_event_id,
        registration_generation=p.registration_generation, subject="synthetic-operator",
        request_id=_REQUEST_ID, parent_decision_id=initial.candidate.decision_id,
        kind="operator_downgrade", note=_NOTE, nonce=_NONCE,
    )
    _prepare(store, db, request, _correct(initial.candidate, request))
    if sys.argv[4] == "before":
        os._exit(86)
os._exit(86)
"""
    child = subprocess.run([
        sys.executable, "-c", program, os.fspath(private.parent), os.fspath(public),
        request.run, "after" if committed else "before",
    ], timeout=10, check=False)
    assert child.returncode == 86
    with store._transaction() as db:
        assert _counts(db) == ((1, 1, 1) if committed else (0, 0, 0))
        old = restore_approval_correction_reservation(db, request.run, request.request_id)
        actual = _prepare(store, db, request, candidate)
        assert actual.status == ("replayed" if committed else "recorded")
        if committed:
            assert actual.reservation == old
    assert _entries(public) == before
