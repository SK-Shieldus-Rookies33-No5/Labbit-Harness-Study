"""Prepare the request, audit and first reservation in one private transaction."""

from collections.abc import Callable
from dataclasses import astuple, dataclass, replace
from typing import Literal

from base_harness.approval_candidate import ApprovalCandidateError, ApprovalPublicationCandidate
from base_harness.approval_candidate_store import _require_private_transaction
from base_harness.approval_correction_store import (
    ApprovalCorrectionRequest,
    _read_parent,
    restore_approval_correction_candidate,
    store_approval_correction_candidate,
)
from base_harness.approval_initialization import (
    ApprovalInitializationStore,
    _decode_publication,
    _publication_blobs,
    _PublicPathMismatch,
    _PublicPublicationConflict,
    _PublicRevisionMismatch,
    _validate_candidate_projection,
    _validate_candidate_traffic,
)
from base_harness.approval_publication_reservation import (
    _FAILURE_CODES,
    _LEASE_NS,
    _check_confirmation_clock,
    _clock_value,
    _expires_at,
    _has_text,
    _inspect_reserved_public,
    _matches_rolled_back_state,
    _new_attempt_ids,
    _next_generation,
    _pending_reservation_status,
    _record_publication_audit,
    _renew_pending_reservation,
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
    requires_confirmation: bool = False
    resolution: Literal["published", "unpublished", "rejected"] | None = None
    failure_code: str | None = None


@dataclass(frozen=True, slots=True)
class CorrectionPublicationReservationResult:
    reservation: CorrectionPublicationReservation
    status: Literal[
        "recorded", "replayed", "pending", "recovery_required",
        "owner_unconfirmed", "confirmation_required", "published", "unpublished", "rejected",
    ]


@dataclass(frozen=True, slots=True)
class CorrectionPublicationConfirmation:
    reservation: CorrectionPublicationReservation
    state: Literal["matching_publication", "unpublished", "rejected", "unconfirmed"]
    error_code: str | None = None


@dataclass(frozen=True, slots=True)
class CorrectionPublicationFinalization:
    reservation: CorrectionPublicationReservation
    state: Literal["published", "unpublished", "rejected", "unconfirmed"]
    error_code: str | None = None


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
        f"SELECT {columns}, a.event_id, r.requires_confirmation, "
        "EXISTS(SELECT 1 FROM main.approval_correction_recoveries AS h "
        "WHERE h.run=r.run AND h.request_id=r.request_id AND h.attempt_id=r.attempt_id "
        "AND h.generation=r.generation AND h.process_id=r.process_id AND h.boot_id=r.boot_id), "
        "r.resolution, (SELECT b.code FROM main.approval_audit AS b WHERE b.run=r.run "
        "AND b.event_id=r.audit_event_id AND b.attempt_id=r.attempt_id AND b.correction=1) "
        "FROM main.approval_correction_reservations AS r "
        "LEFT JOIN main.approval_correction_request_audit AS a USING (run,request_id) "
        "WHERE r.run=? AND r.request_id=? ORDER BY r.generation DESC LIMIT 1", (run, request_id),
    ).fetchone()


def _decode_reservation(row, stored, fingerprint):
    marker, recorded, resolution, audit_code = row[-4:]
    reservation = CorrectionPublicationReservation(
        *row[:-4], requires_confirmation=bool(marker) and resolution is None,
        resolution=resolution, failure_code=audit_code if resolution == "rejected" else None,
    )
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
        or marker != recorded
        or (resolution in ("unpublished", "rejected") and not marker)
        or (resolution == "rejected" and audit_code not in _FAILURE_CODES)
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


def _reserve_first_correction(
    store, db, run, request_id, process_id, boot_id, clock_ns, *, retry_unpublished=False,
):
    stored, fingerprint, expected_parent = _binding(db, run, request_id)
    row = _stored_reservation(db, run, request_id)
    if row is None and retry_unpublished:
        raise ApprovalCandidateError("publication_conflict")
    if row is not None:
        reservation = _decode_reservation(row, stored, fingerprint)
        if reservation.resolution is None:
            status = _pending_reservation_status(reservation, process_id, boot_id, clock_ns)
            return CorrectionPublicationReservationResult(reservation, status)
        if reservation.resolution != "unpublished" or not retry_unpublished:
            return CorrectionPublicationReservationResult(reservation, reservation.resolution)

    if db.execute(
        "SELECT 1 FROM main.approval_publication_reservations WHERE run=? AND state='pending' "
        "UNION ALL SELECT 1 FROM main.approval_correction_reservations "
        "WHERE run=? AND resolution IS NULL", (run, run),
    ).fetchone() is not None:
        raise TrafficStoreBusy("approval publication reservation is pending")
    candidate = stored.candidate
    if _read_parent(store, db, candidate) != expected_parent:
        raise ApprovalCandidateError("publication_conflict")
    _check_previously_rejected_parent(db, candidate, expected_parent)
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
    if row is None:
        db.execute(
            "INSERT INTO main.approval_correction_request_audit(run,request_id,event_id) "
            "VALUES (?,?,?)", (run, request_id, event),
        )
    return CorrectionPublicationReservationResult(
        CorrectionPublicationReservation(*values, event), "recorded",
    )


def _check_previously_rejected_parent(db, candidate, parent):
    rejected = db.execute(
        "SELECT request_id,candidate_sha256 FROM main.approval_correction_reservations "
        "WHERE run=? AND parent_decision_id=? AND resolution='rejected' "
        "ORDER BY generation DESC LIMIT 1", (candidate.run, candidate.parent_id),
    ).fetchone()
    if rejected is None:
        return
    request_id, fingerprint = rejected
    previous, actual, original_parent = _binding(db, candidate.run, request_id)
    if actual != fingerprint:
        raise ApprovalCandidateError(_MISMATCH)
    if parent != original_parent:
        raise ApprovalCandidateError("publication_metadata_invalid")
    if set(candidate.traffic_rows) != set(previous.candidate.traffic_rows):
        raise ApprovalCandidateError(_MISMATCH)


def prepare_approval_correction_publication(
    store: ApprovalInitializationStore, db, request: ApprovalCorrectionRequest,
    candidate: ApprovalPublicationCandidate,
    *, process_id: str, boot_id: str, clock_ns: Callable[[], int], retry_unpublished: bool = False,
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
            retry_unpublished=retry_unpublished,
        )
    except BaseException:
        if db.in_transaction:
            db.execute("ROLLBACK TO approval_prepare_correction")
            db.execute("RELEASE approval_prepare_correction")
        raise
    db.execute("RELEASE approval_prepare_correction")
    return result


def take_over_approval_correction_reservation(
    db, expected: CorrectionPublicationReservation, *, recovery_key: str, process_id: str,
    boot_id: str, clock_ns: Callable[[], int],
    confirm_previous_owner_cannot_write: Callable[[CorrectionPublicationReservation], bool],
) -> CorrectionPublicationReservationResult:
    """Fence a previous owner and retain the attempt for public confirmation.

    The caller holds the private write lock and verifies the old owner cannot
    write, including source-host quiescence on a different host. The returned
    reservation still requires confirmation and carries no public write access.
    """
    _require_private_transaction(db)
    if not _has_text(recovery_key, process_id, boot_id):
        raise ValueError("publication recovery requires fixed identifiers")
    current = restore_approval_correction_reservation(db, expected.run, expected.request_id)
    if (
        current is None or current.resolution is not None
        or expected.resolution is not None or expected.failure_code is not None
        or (current.candidate_sha256, current.attempt_id, current.audit_event_id)
        != (expected.candidate_sha256, expected.attempt_id, expected.audit_event_id)
    ):
        raise ApprovalCandidateError("publication_conflict")

    # Preserve the v13 recovery key fingerprint, which predates terminal fields.
    previous_sha256 = identity(astuple(expected)[:-2])
    prior = db.execute(
        "SELECT request_id,previous_generation,generation,process_id,boot_id,expected_sha256 "
        "FROM main.approval_correction_recoveries WHERE run=? AND recovery_key=?",
        (expected.run, recovery_key),
    ).fetchone()
    if prior is not None:
        if prior != (expected.request_id, expected.generation, current.generation, process_id,
                     boot_id, previous_sha256):
            raise ApprovalCandidateError("publication_conflict")
        return CorrectionPublicationReservationResult(
            current, _pending_reservation_status(current, process_id, boot_id, clock_ns),
        )
    if current != expected:
        raise ApprovalCandidateError("publication_conflict")
    updated, status = _renew_pending_reservation(
        db, current, process_id, boot_id, clock_ns, confirm_previous_owner_cannot_write,
    )
    if status == "confirmation_required":
        _record_correction_takeover(db, current, updated, recovery_key, previous_sha256)
    return CorrectionPublicationReservationResult(updated, status)


def _record_correction_takeover(db, current, updated, recovery_key, previous_sha256):
    db.execute("SAVEPOINT approval_correction_takeover")
    try:
        change = db.execute(
            "UPDATE main.approval_correction_reservations SET generation=?,process_id=?,boot_id=?,"
            "reserved_ns=?,expires_ns=?,requires_confirmation=1 "
            "WHERE run=? AND request_id=? AND generation=? AND process_id=? AND boot_id=? "
            "AND attempt_id=? AND resolution IS NULL",
            (updated.generation, updated.process_id, updated.boot_id, updated.reserved_ns,
             updated.expires_ns, current.run, current.request_id, current.generation,
             current.process_id, current.boot_id, current.attempt_id),
        )
        if change.rowcount != 1:
            raise ApprovalCandidateError("publication_conflict")
        db.execute(
            "INSERT INTO main.approval_correction_recoveries "
            "(run,recovery_key,request_id,previous_generation,generation,process_id,boot_id,"
            "expected_sha256,attempt_id) VALUES (?,?,?,?,?,?,?,?,?)",
            (current.run, recovery_key, current.request_id, current.generation, updated.generation,
             updated.process_id, updated.boot_id, previous_sha256, current.attempt_id),
        )
    except BaseException:
        if db.in_transaction:
            db.execute("ROLLBACK TO approval_correction_takeover")
            db.execute("RELEASE approval_correction_takeover")
        raise
    db.execute("RELEASE approval_correction_takeover")


def confirm_approval_correction_publication(
    store: ApprovalInitializationStore, expected: CorrectionPublicationReservation,
    *, process_id: str, boot_id: str, clock_ns: Callable[[], int],
) -> CorrectionPublicationConfirmation:
    """Compare a recovered correction against the owned public snapshot without resolving it."""
    with store._transaction(create=False) as db:
        current, candidate, parent, _ = _confirmation_inputs(db, expected, process_id, boot_id)
        if current != expected or not current.requires_confirmation:
            raise ApprovalCandidateError("publication_conflict")
        return _confirm_correction_locked(store, db, current, candidate, parent, clock_ns)


def finalize_approval_correction_publication(
    store: ApprovalInitializationStore, expected: CorrectionPublicationReservation,
    *, process_id: str, boot_id: str, clock_ns: Callable[[], int],
) -> CorrectionPublicationFinalization:
    """Confirm a recovered attempt again and commit only a stable result."""
    with store._transaction(create=False) as db:
        return _finalize_correction_under_lock(
            store, db, expected, process_id, boot_id, clock_ns, recovery=True,
        )


def _finalize_correction_under_lock(
    store, db, expected, process_id, boot_id, clock_ns, *, recovery,
):
    current, candidate, parent, recovered = _confirmation_inputs(db, expected, process_id, boot_id)
    if recovered != recovery:
        raise ApprovalCandidateError("publication_conflict")
    if current.resolution is not None:
        if not _matches_finalized_correction(current, expected, recovered):
            raise ApprovalCandidateError("publication_conflict")
        return CorrectionPublicationFinalization(
            current, current.resolution, current.failure_code,
        )
    if current != expected:
        raise ApprovalCandidateError("publication_conflict")
    observed = _confirm_correction_locked(
        store, db, current, candidate, parent, clock_ns,
        mode="recovery" if recovery else "success",
    )
    state = "published" if observed.state == "matching_publication" else observed.state
    return CorrectionPublicationFinalization(observed.reservation, state, observed.error_code)


def _matches_finalized_correction(current, expected, recovered):
    pending = replace(
        current, resolution=None, failure_code=None, requires_confirmation=recovered,
    )
    return expected in (current, pending)


def _confirmation_inputs(db, expected, process_id, boot_id):
    row = _stored_reservation(db, expected.run, expected.request_id)
    if row is None:
        raise ApprovalCandidateError("publication_conflict")
    stored, fingerprint, parent = _binding(db, expected.run, expected.request_id)
    current = _decode_reservation(row, stored, fingerprint)
    if (current.process_id, current.boot_id) != (process_id, boot_id):
        raise ApprovalCandidateError("publication_conflict")
    return current, stored.candidate, parent, bool(row[-4])


def _confirm_correction_locked(
    store, db, current, candidate, parent, clock_ns,
    *, mode: Literal["observe", "success", "recovery"] = "observe",
    rolled_back: tuple[str, bool] | None = None,
):
    started = _clock_value(clock_ns)
    _check_confirmation_clock(current, started, current.reserved_ns)

    def read(public_db):
        return _observe_corrected_revision(public_db, candidate, parent)

    staged = False
    try:
        with _inspect_reserved_public(
            store, db, candidate, capture_mismatch=True, read_published=read,
        ) as observed:
            if isinstance(observed, _PublicPathMismatch):
                state, code = "rejected", observed.code
            elif observed in ("matching_publication", "unpublished"):
                state, code = observed, None
            else:
                state, code = "rejected", _MISMATCH
            updated = current
            if mode == "recovery" or (mode == "success" and state == "matching_publication"):
                resolution = "published" if state == "matching_publication" else state
                _record_correction_resolution(db, current, resolution, code)
                staged = True
                updated = replace(
                    current, requires_confirmation=False, resolution=resolution, failure_code=code,
                )
            elif rolled_back is not None and _matches_rolled_back_state(state, code, rolled_back):
                _record_publication_audit(db, current, rolled_back[0], correction=True)
                staged = True
            result = CorrectionPublicationConfirmation(updated, state, code)
    except (_PublicPathMismatch, FileNotFoundError, NotADirectoryError) as exc:
        if staged:
            db.rollback()
        result = CorrectionPublicationConfirmation(
            current, "unconfirmed", getattr(exc, "code", _MISMATCH),
        )
    _check_confirmation_clock(current, _clock_value(clock_ns), started)
    return result


def _record_correction_resolution(db, current, resolution, code):
    if resolution == "rejected":
        _record_publication_audit(db, current, code, correction=True)
    changed = db.execute(
        "UPDATE main.approval_correction_reservations SET resolution=? "
        "WHERE run=? AND request_id=? AND attempt_id=? AND audit_event_id=? AND generation=? "
        "AND process_id=? AND boot_id=? AND requires_confirmation=? AND resolution IS NULL",
        (resolution, current.run, current.request_id, current.attempt_id, current.audit_event_id,
         current.generation, current.process_id, current.boot_id,
         int(current.requires_confirmation)),
    )
    if changed.rowcount != 1:
        raise ApprovalCandidateError("publication_conflict")


def _observe_corrected_revision(db, candidate, parent):
    head, cutoff = db.execute(
        "SELECT archive.head,runs.cutoff FROM main.archive JOIN main.runs USING (run)",
    ).fetchone()
    previous = candidate.previous_revision
    if head < previous or _publication_blobs(db, previous) != parent:
        raise _PublicRevisionMismatch
    if head == previous:
        _validate_candidate_traffic(db, candidate)
        return "unpublished"

    artifacts = _publication_blobs(db, candidate.revision)
    meta, _ = _decode_publication(candidate.run, candidate.revision, *artifacts)
    if meta["decision_id"] != candidate.decision_id:
        _validate_candidate_traffic(db, candidate)
        raise _PublicPublicationConflict
    if artifacts != (candidate.metadata, candidate.json_blob, candidate.markdown_blob):
        raise _PublicRevisionMismatch
    _validate_candidate_projection(db, candidate, cutoff)
    return "matching_publication"
