"""Prepare the request, audit and first reservation in one private transaction."""

from collections.abc import Callable
from dataclasses import dataclass
from typing import Literal

from base_harness.approval_candidate import ApprovalCandidateError, ApprovalPublicationCandidate
from base_harness.approval_candidate_store import _require_private_transaction
from base_harness.approval_correction_store import (
    ApprovalCorrectionRequest,
    _read_parent,
    restore_approval_correction_candidate,
    store_approval_correction_candidate,
)
from base_harness.approval_initialization import ApprovalInitializationStore
from base_harness.approval_publication_reservation import (
    _LEASE_NS,
    _clock_value,
    _expires_at,
    _has_text,
    _new_attempt_ids,
    _next_generation,
)
from base_harness.errors import TrafficStoreBusy
from base_harness.settlement import identity
from base_harness.traffic.store import APPROVAL_WORKFLOW_VERSION

_MISMATCH = "publication_projection_mismatch"
_COLUMNS = (
    "run", "request_id", "candidate_sha256", "parent_decision_id", "decision_id", "revision",
    "attempt_id", "audit_event_id", "generation", "process_id", "boot_id",
    "reserved_ns", "expires_ns",
)


@dataclass(frozen=True, slots=True)
class CorrectionPublicationReservation:
    run: str
    request_id: str
    candidate_sha256: str
    parent_decision_id: str
    decision_id: str
    revision: int
    attempt_id: str
    audit_event_id: str
    generation: int
    process_id: str
    boot_id: str
    reserved_ns: int
    expires_ns: int
    request_audit_event_id: str


@dataclass(frozen=True, slots=True)
class CorrectionPublicationReservationResult:
    reservation: CorrectionPublicationReservation
    status: Literal["recorded", "replayed", "pending", "recovery_required"]


def _request_audit_event(run, request_id):
    return identity([APPROVAL_WORKFLOW_VERSION, "correction-request", run, request_id])


def _binding(db, run, request_id):
    stored = restore_approval_correction_candidate(db, run, request_id)
    if stored is None:
        raise ApprovalCandidateError(_MISMATCH)
    fingerprint, metadata, markdown = db.execute(
        "SELECT payload_sha256,parent_metadata,parent_markdown FROM main.approval_corrections "
        "WHERE run=? AND request_id=?",
        (run, request_id),
    ).fetchone()
    return stored, fingerprint, (metadata, stored.parent_json, markdown)


def _stored_reservation(db, run, request_id):
    columns = ", ".join(f"r.{column}" for column in _COLUMNS)
    return db.execute(
        f"SELECT {columns}, a.event_id FROM main.approval_correction_reservations AS r "
        "LEFT JOIN main.approval_correction_request_audit AS a USING (run,request_id) "
        "WHERE r.run=? AND r.request_id=?", (run, request_id),
    ).fetchone()


def _decode_reservation(row, stored, fingerprint):
    reservation = CorrectionPublicationReservation(*row)
    candidate = stored.candidate
    if (
        reservation.candidate_sha256 != fingerprint
        or (reservation.parent_decision_id, reservation.decision_id, reservation.revision)
        != (candidate.parent_id, candidate.decision_id, candidate.revision)
        or reservation.request_audit_event_id != _request_audit_event(
            reservation.run, reservation.request_id,
        )
        or not _has_text(reservation.process_id, reservation.boot_id,
                         reservation.attempt_id, reservation.audit_event_id)
        or reservation.attempt_id == reservation.audit_event_id
        or reservation.expires_ns - reservation.reserved_ns != _LEASE_NS
    ):
        raise ApprovalCandidateError(_MISMATCH)
    return reservation


def restore_approval_correction_reservation(db, run, request_id):
    """Restore a pending reservation and its verified candidate/request audit binding."""
    _require_private_transaction(db)
    row = _stored_reservation(db, run, request_id)
    if row is None:
        return None
    stored, fingerprint, _ = _binding(db, run, request_id)
    return _decode_reservation(row, stored, fingerprint)


def _reserve_first_correction(store, db, run, request_id, process_id, boot_id, clock_ns):
    stored, fingerprint, expected_parent = _binding(db, run, request_id)
    row = _stored_reservation(db, run, request_id)
    if row is not None:
        reservation = _decode_reservation(row, stored, fingerprint)
        if boot_id != reservation.boot_id:
            return CorrectionPublicationReservationResult(reservation, "recovery_required")
        now = _clock_value(clock_ns)
        if now < reservation.reserved_ns:
            raise ValueError("publication reservation clock went backwards on the same boot")
        if now >= reservation.expires_ns:
            status = "recovery_required"
        else:
            status = "replayed" if process_id == reservation.process_id else "pending"
        return CorrectionPublicationReservationResult(reservation, status)

    if db.execute(
        "SELECT 1 FROM main.approval_publication_reservations WHERE run=? AND state='pending' "
        "UNION ALL SELECT 1 FROM main.approval_correction_reservations WHERE run=?", (run, run),
    ).fetchone() is not None:
        raise TrafficStoreBusy("approval publication reservation is pending")
    candidate = stored.candidate
    if _read_parent(store, db, candidate) != expected_parent:
        raise ApprovalCandidateError("publication_conflict")
    now = _clock_value(clock_ns)
    values = (
        run, request_id, fingerprint, candidate.parent_id, candidate.decision_id,
        candidate.revision,
        *_new_attempt_ids(), _next_generation(db, run), process_id, boot_id, now, _expires_at(now),
    )
    db.execute(
        f"INSERT INTO main.approval_correction_reservations ({', '.join(_COLUMNS)}) "
        f"VALUES ({', '.join('?' for _ in _COLUMNS)})", values,
    )
    event = _request_audit_event(run, request_id)
    db.execute(
        "INSERT INTO main.approval_correction_request_audit(run,request_id,event_id) "
        "VALUES (?,?,?)",
        (run, request_id, event),
    )
    return CorrectionPublicationReservationResult(
        CorrectionPublicationReservation(*values, event), "recorded",
    )


def prepare_approval_correction_publication(
    store: ApprovalInitializationStore, db, request: ApprovalCorrectionRequest,
    candidate: ApprovalPublicationCandidate,
    *, process_id: str, boot_id: str, clock_ns: Callable[[], int],
) -> CorrectionPublicationReservationResult:
    """Join the caller's private writer after it checks the actor and settlement state.

    The current role and real process/boot identity are caller obligations.
    This records the accepted request and first reservation, without granting
    public write access or performing reservation recovery.
    """
    _require_private_transaction(db)
    if not _has_text(process_id, boot_id):
        raise ValueError("publication reservation requires all fixed identifiers")
    db.execute("SAVEPOINT approval_prepare_correction")
    try:
        store_approval_correction_candidate(store, db, request, candidate)
        result = _reserve_first_correction(
            store, db, request.run, request.request_id, process_id, boot_id, clock_ns,
        )
    except BaseException:
        if db.in_transaction:
            db.execute("ROLLBACK TO approval_prepare_correction")
            db.execute("RELEASE approval_prepare_correction")
        raise
    db.execute("RELEASE approval_prepare_correction")
    return result
