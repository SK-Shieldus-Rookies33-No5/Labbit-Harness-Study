"""Private reservation records for an approval run's initial publication."""

from collections.abc import Callable
from contextlib import contextmanager
from dataclasses import dataclass, replace
from pathlib import Path
from typing import Literal
from uuid import uuid4

from base_harness.approval_candidate import ApprovalCandidateError
from base_harness.approval_candidate_store import (
    _require_private_transaction,
    restore_initial_approval_candidate,
)
from base_harness.approval_initialization import (
    ApprovalInitializationStore,
    _absolute,
    _directory,
    _inspect_owned_public,
    _owned_public_file,
    _PublicPathMismatch,
    _sidecars,
)
from base_harness.errors import TrafficStoreBusy

_MISMATCH = "publication_projection_mismatch"
_FAILURE_CODES = frozenset((
    _MISMATCH, "publication_conflict",
    "publication_metadata_invalid", "publication_markdown_invalid",
))
_LEASE_NS = 30_000_000_000
_MAX_SQLITE_INTEGER = (1 << 63) - 1
_COLUMNS = (
    "run,request_key,preparation_id,decision_id,kind,revision,attempt_id,audit_event_id,"
    "generation,process_id,boot_id,reserved_ns,expires_ns,state"
)
_SELECT = (
    f"SELECT {_COLUMNS},r.published,r.resolution,"
    "EXISTS(SELECT 1 FROM main.approval_publication_recoveries AS h "
    "WHERE h.run=r.run AND h.generation=r.generation AND h.request_key=r.request_key),"
    "(SELECT a.code FROM main.approval_audit AS a "
    "WHERE a.run=r.run AND a.event_id=r.audit_event_id AND a.attempt_id=r.attempt_id "
    "AND a.correction=0) "
    "FROM main.approval_publication_reservations AS r WHERE run=?"
)


@dataclass(frozen=True, slots=True, kw_only=True)
class InitialPublicationRequest:
    run: str
    request_key: str
    preparation_id: str
    decision_id: str
    process_id: str
    boot_id: str


@dataclass(frozen=True, slots=True)
class InitialPublicationReservation:
    run: str
    request_key: str
    preparation_id: str
    decision_id: str
    kind: Literal["initial"]
    revision: int
    attempt_id: str
    audit_event_id: str
    generation: int
    process_id: str
    boot_id: str
    reserved_ns: int
    expires_ns: int
    state: Literal["pending", "resolved"]
    requires_confirmation: bool = False
    published: bool = False
    resolution: Literal["unpublished", "rejected"] | None = None
    failure_code: str | None = None


@dataclass(frozen=True, slots=True)
class InitialPublicationReservationResult:
    reservation: InitialPublicationReservation
    status: Literal[
        "recorded", "replayed", "pending", "recovery_required", "resolved",
        "confirmation_required", "owner_unconfirmed", "published", "unpublished", "rejected",
    ]


@dataclass(frozen=True, slots=True)
class InitialPublicationConfirmation:
    reservation: InitialPublicationReservation
    state: Literal["matching_publication", "unpublished", "rejected"]
    error_code: str | None = None


@dataclass(frozen=True, slots=True)
class InitialPublicationFinalization:
    reservation: InitialPublicationReservation
    state: Literal["published", "unpublished", "rejected"]
    error_code: str | None = None


def _has_text(*values):
    return all(isinstance(value, str) and value for value in values)


def _candidate_binding(db, run):
    stored = restore_initial_approval_candidate(db, run)
    if stored is None:
        raise ApprovalCandidateError(_MISMATCH)
    return stored.preparation_id, stored.candidate.decision_id


def _decode_reservation(row, binding):
    published, resolution, recovered, audit_code = row[-4:]
    value = InitialPublicationReservation(
        *row[:-4], requires_confirmation=bool(recovered) and row[-5] == "pending",
        published=bool(published), resolution=resolution,
        failure_code=audit_code if resolution == "rejected" else None,
    )
    if (
        (value.preparation_id, value.decision_id) != binding
        or not _has_text(value.request_key, value.process_id, value.boot_id,
                         value.attempt_id, value.audit_event_id)
        or value.kind != "initial" or value.revision != 0
        or value.generation < 1 or value.attempt_id == value.audit_event_id
        or value.reserved_ns < 0 or value.expires_ns - value.reserved_ns != _LEASE_NS
        or value.state not in ("pending", "resolved")
        or (value.published and value.state != "resolved")
        or (resolution is not None and (
            resolution not in ("unpublished", "rejected")
            or value.state != "resolved" or value.published
            or (not recovered and (resolution != "unpublished" or audit_code not in _FAILURE_CODES))
        ))
        or (resolution == "rejected" and audit_code not in _FAILURE_CODES)
    ):
        raise ApprovalCandidateError(_MISMATCH)
    return value


def restore_initial_publication_reservation(db, run, request_key):
    """Read the durable record in the caller's private SQLite snapshot."""
    _require_private_transaction(db)
    row = db.execute(f"{_SELECT} AND request_key=?", (run, request_key)).fetchone()
    return None if row is None else _decode_reservation(row, _candidate_binding(db, run))


def _clock_value(clock_ns):
    now = clock_ns()
    if type(now) is not int or not 0 <= now <= _MAX_SQLITE_INTEGER:
        raise ValueError("publication reservation requires a valid monotonic clock")
    return now


def _existing_result(db, existing, request, clock_ns):
    if existing.published:
        return InitialPublicationReservationResult(existing, "published")
    if existing.state == "resolved":
        return InitialPublicationReservationResult(existing, existing.resolution or "resolved")
    status = _pending_reservation_status(
        existing, request.process_id, request.boot_id, clock_ns,
        same_request=existing.request_key == request.request_key,
    )
    if status == "replayed" and _publication_audit_code(db, existing) is not None:
        status = "confirmation_required"
    return InitialPublicationReservationResult(existing, status)


def _pending_reservation_status(existing, process_id, boot_id, clock_ns, *, same_request=True):
    if existing.boot_id != boot_id:
        return "recovery_required"
    now = _clock_value(clock_ns)
    if now < existing.reserved_ns:
        raise ValueError("publication reservation clock went backwards on the same boot")
    if now >= existing.expires_ns:
        return "recovery_required"
    if same_request and existing.process_id == process_id:
        return "confirmation_required" if existing.requires_confirmation else "replayed"
    return "pending"


def _next_generation(db, run):
    last, = db.execute(
        "SELECT coalesce(max(generation),0) FROM ("
        "SELECT max(generation) AS generation FROM main.approval_publication_reservations "
        "WHERE run=? UNION ALL SELECT max(generation) FROM main.approval_correction_reservations "
        "WHERE run=?)", (run, run),
    ).fetchone()
    if last >= _MAX_SQLITE_INTEGER:
        raise ApprovalCandidateError(_MISMATCH)
    return last + 1


def _expires_at(now):
    if now > _MAX_SQLITE_INTEGER - _LEASE_NS:
        raise ValueError("publication reservation expiration exceeds SQLite integer range")
    return now + _LEASE_NS


def _new_attempt_ids():
    return f"attempt-{uuid4().hex}", f"audit-{uuid4().hex}"


def reserve_initial_approval_publication(
    db, request: InitialPublicationRequest, *, clock_ns: Callable[[], int],
) -> InitialPublicationReservationResult:
    """Join the caller's private write transaction after it verifies settlement.

    The caller holds the write lock and checks authoritative settlement state.
    Request keys remain stable across retries. The clock is shared on the
    recorded host boot. A returned record carries neither a public write
    capability nor a verdict about whether publication completed.
    For confirmation_required, the original owner finalizes its audited
    attempt with _finalize_current_initial_approval. A takeover owner uses
    finalize_initial_approval_publication. Expiry still requires fenced takeover.
    """
    _require_private_transaction(db)
    if not _has_text(
        request.run, request.request_key, request.preparation_id, request.decision_id,
        request.process_id, request.boot_id,
    ):
        raise ValueError("publication reservation requires all fixed identifiers")
    binding = _candidate_binding(db, request.run)
    if binding != (request.preparation_id, request.decision_id):
        raise ApprovalCandidateError(_MISMATCH)
    row = db.execute(f"{_SELECT} AND request_key=?", (request.run, request.request_key)).fetchone()
    if row is None:
        if db.execute(f"{_SELECT} AND published=1", (request.run,)).fetchone() is not None:
            raise ApprovalCandidateError("publication_conflict")
        row = db.execute(f"{_SELECT} AND state='pending'", (request.run,)).fetchone()
    if row is not None:
        return _existing_result(db, _decode_reservation(row, binding), request, clock_ns)

    if db.execute(
        "SELECT 1 FROM main.approval_correction_reservations WHERE run=? AND resolution IS NULL",
        (request.run,),
    ).fetchone() is not None:
        raise TrafficStoreBusy("correction publication reservation is pending")
    previous = db.execute(
        f"{_SELECT} ORDER BY generation DESC LIMIT 1", (request.run,),
    ).fetchone()
    # A legacy resolution does not establish that the previous attempt never committed.
    if previous is not None and _decode_reservation(previous, binding).resolution != "unpublished":
        raise ApprovalCandidateError("publication_conflict")

    now = _clock_value(clock_ns)
    values = (
        request.run, request.request_key, request.preparation_id, request.decision_id,
        "initial", 0, *_new_attempt_ids(),
        _next_generation(db, request.run), request.process_id, request.boot_id,
        now, _expires_at(now), "pending",
    )
    db.execute(
        f"INSERT INTO main.approval_publication_reservations ({_COLUMNS}) "
        "VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?,?)", values,
    )
    return InitialPublicationReservationResult(InitialPublicationReservation(*values), "recorded")


def take_over_initial_publication_reservation(
    db, expected: InitialPublicationReservation, *, recovery_key: str, process_id: str,
    boot_id: str, clock_ns: Callable[[], int],
    confirm_previous_owner_cannot_write: Callable[[InitialPublicationReservation], bool],
) -> InitialPublicationReservationResult:
    """Fence an expired owner and retain the attempt for public confirmation.

    The caller holds the private write lock. The confirmation callback verifies
    that the identified prior owner cannot write, including source-host
    quiescence for restores on a different host. This operation neither checks
    the public archive nor grants permission to write it.
    """
    _require_private_transaction(db)
    if not _has_text(recovery_key, process_id, boot_id):
        raise ValueError("publication recovery requires fixed identifiers")
    current = restore_initial_publication_reservation(db, expected.run, expected.request_key)
    if current is None or current.state != "pending":
        raise ApprovalCandidateError("publication_conflict")
    if (
        current.attempt_id != expected.attempt_id
        or current.audit_event_id != expected.audit_event_id
        or current.preparation_id != expected.preparation_id
        or current.decision_id != expected.decision_id
    ):
        raise ApprovalCandidateError("publication_conflict")
    prior = db.execute(
        "SELECT request_key,previous_generation,process_id,boot_id,generation "
        "FROM main.approval_publication_recoveries WHERE run=? AND recovery_key=?",
        (expected.run, recovery_key),
    ).fetchone()
    request = InitialPublicationRequest(
        run=expected.run, request_key=expected.request_key, preparation_id=expected.preparation_id,
        decision_id=expected.decision_id, process_id=process_id, boot_id=boot_id,
    )
    if prior is not None:
        if prior != (expected.request_key, expected.generation, process_id, boot_id,
                     current.generation):
            raise ApprovalCandidateError("publication_conflict")
        return _existing_result(db, current, request, clock_ns)
    if current != expected:
        raise ApprovalCandidateError("publication_conflict")

    updated, status = _renew_pending_reservation(
        db, current, process_id, boot_id, clock_ns, confirm_previous_owner_cannot_write,
    )
    if status == "confirmation_required":
        _record_takeover(db, current, updated, recovery_key)
    return InitialPublicationReservationResult(updated, status)


def _renew_pending_reservation(db, current, process_id, boot_id, clock_ns, confirm_previous):
    now = _clock_value(clock_ns)
    if boot_id == current.boot_id and now < current.expires_ns:
        return current, "pending"
    if (
        (process_id, boot_id) == (current.process_id, current.boot_id)
        or confirm_previous(current) is not True
    ):
        return current, "owner_unconfirmed"
    _require_private_transaction(db)
    reserved_at = _clock_value(clock_ns)
    if reserved_at < now:
        raise ValueError("publication recovery clock went backwards")
    updated = replace(
        current, generation=_next_generation(db, current.run), process_id=process_id,
        boot_id=boot_id, reserved_ns=reserved_at, expires_ns=_expires_at(reserved_at),
        requires_confirmation=True,
    )
    return updated, "confirmation_required"


def _record_takeover(db, current, updated, recovery_key):
    db.execute("SAVEPOINT approval_reservation_takeover")
    try:
        change = db.execute(
            "UPDATE main.approval_publication_reservations SET generation=?,process_id=?,"
            "boot_id=?,reserved_ns=?,expires_ns=? "
            "WHERE run=? AND request_key=? AND generation=? AND state='pending'",
            (updated.generation, updated.process_id, updated.boot_id, updated.reserved_ns,
             updated.expires_ns, current.run, current.request_key, current.generation),
        )
        if change.rowcount != 1:
            raise ApprovalCandidateError("publication_conflict")
        db.execute(
            "INSERT INTO main.approval_publication_recoveries "
            "(run,recovery_key,request_key,previous_generation,generation,process_id,boot_id) "
            "VALUES (?,?,?,?,?,?,?)",
            (current.run, recovery_key, current.request_key, current.generation, updated.generation,
             updated.process_id, updated.boot_id),
        )
    except BaseException:
        db.execute("ROLLBACK TO approval_reservation_takeover")
        db.execute("RELEASE approval_reservation_takeover")
        raise
    db.execute("RELEASE approval_reservation_takeover")


def _check_confirmation_clock(reservation, now, earliest):
    if now < earliest:
        raise ValueError("publication confirmation clock went backwards")
    if now >= reservation.expires_ns:
        raise TrafficStoreBusy("publication confirmation lease expired")


def confirm_initial_approval_publication(
    store: ApprovalInitializationStore, expected: InitialPublicationReservation,
    *, process_id: str, boot_id: str, clock_ns: Callable[[], int],
) -> InitialPublicationConfirmation:
    """Observe a recovered attempt's public result without resolving its reservation.

    The caller supplies its actual process and boot identity. An expired lease
    needs a takeover with a new generation before another confirmation.
    """
    with store._transaction(create=False) as db:
        current, candidate, _ = _confirmation_inputs(db, expected, process_id, boot_id)
        if current != expected or not current.requires_confirmation:
            raise ApprovalCandidateError("publication_conflict")
        return _confirm_under_lock(store, db, current, candidate, clock_ns)


def _confirmation_inputs(db, expected, process_id, boot_id):
    row = db.execute(
        f"{_SELECT} AND request_key=?", (expected.run, expected.request_key),
    ).fetchone()
    stored = restore_initial_approval_candidate(db, expected.run)
    if row is None or stored is None:
        raise ApprovalCandidateError(_MISMATCH)
    current = _decode_reservation(row, (stored.preparation_id, stored.candidate.decision_id))
    if (current.process_id, current.boot_id) != (process_id, boot_id):
        raise ApprovalCandidateError("publication_conflict")
    return current, stored.candidate, bool(row[-2])


def _confirm_under_lock(
    store, db, current, candidate, clock_ns,
    *, mode: Literal["observe", "audit", "owner", "recovery"] = "observe",
    rolled_back: tuple[str, bool] | None = None,
):
    started = _clock_value(clock_ns)
    _check_confirmation_clock(current, started, current.reserved_ns)
    staged = False
    try:
        with _observe_publication(store, db, candidate) as observed:
            if isinstance(observed, _PublicPathMismatch):
                state, code = "rejected", observed.code
            elif observed == "published_validation_required":
                state, code = "matching_publication", None
            else:
                state, code = "unpublished", None
            updated = current
            if state == "matching_publication" and mode != "observe":
                _record_publication_success(db, current)
                updated = replace(current, published=True)
            elif mode == "recovery" or (
                mode == "owner" and state == "unpublished"
                and _publication_audit_code(db, current) is not None
            ):
                _record_publication_resolution(db, current, state, code)
                updated = replace(current, resolution=state, failure_code=code)
            elif (
                mode == "audit" and rolled_back is not None
                and _matches_rolled_back_state(state, code, rolled_back)
            ):
                _record_publication_audit(db, current, rolled_back[0])
                staged = True
            if updated is not current:
                staged = True
                updated = replace(updated, state="resolved", requires_confirmation=False)
            result = InitialPublicationConfirmation(updated, state, code)
    except _PublicPathMismatch as exc:
        # The public snapshot's final file checks also run after yielding.
        if staged:
            db.rollback()
        result = InitialPublicationConfirmation(current, "rejected", exc.code)
    _check_confirmation_clock(current, _clock_value(clock_ns), started)
    return result


def _matches_rolled_back_state(state, code, rolled_back):
    failure, during_staging = rolled_back
    if during_staging:
        return state == "unpublished"
    return state == "rejected" and code == failure


def finalize_initial_approval_publication(
    store: ApprovalInitializationStore, expected: InitialPublicationReservation,
    *, process_id: str, boot_id: str, clock_ns: Callable[[], int],
) -> InitialPublicationFinalization:
    """Verify and resolve a recovered attempt under its private write lock.

    An identical terminal replay returns the historical record. An expired
    pending lease requires another takeover before it can be finalized.
    A rejected result with a pending reservation is still unconfirmed.
    """
    with store._transaction(create=False) as db:
        return _finalize_initial_under_lock(
            store, db, expected, process_id, boot_id, clock_ns, recovery=True,
        )


def _finalize_initial_under_lock(store, db, expected, process_id, boot_id, clock_ns, *, recovery):
    current, candidate, recovered = _confirmation_inputs(db, expected, process_id, boot_id)
    if recovered != recovery:
        raise ApprovalCandidateError("publication_conflict")
    if current.published or current.resolution is not None:
        if not _matches_finalized_reservation(current, expected, recovered):
            raise ApprovalCandidateError("publication_conflict")
        return InitialPublicationFinalization(
            current, "published" if current.published else current.resolution,
            current.failure_code,
        )
    if current != expected or current.state != "pending":
        raise ApprovalCandidateError("publication_conflict")
    observed = _confirm_under_lock(
        store, db, current, candidate, clock_ns, mode="recovery" if recovery else "owner",
    )
    state = "published" if observed.state == "matching_publication" else observed.state
    return InitialPublicationFinalization(observed.reservation, state, observed.error_code)


def _matches_finalized_reservation(current, expected, recovered):
    prior = replace(
        current, state="pending", requires_confirmation=recovered, published=False,
        resolution=None, failure_code=None,
    )
    return expected in (current, prior)


def _record_publication_success(db, current):
    _resolve_reservation(db, current, published=True)


def _record_publication_resolution(db, current, state, code):
    if state == "rejected":
        _record_publication_audit(db, current, code)
    _resolve_reservation(db, current, resolution=state)


def _publication_audit_code(db, current, *, correction=False):
    row = db.execute(
        "SELECT attempt_id,code,correction FROM main.approval_audit WHERE run=? AND event_id=?",
        (current.run, current.audit_event_id),
    ).fetchone()
    if row is None:
        return None
    attempt, code, kind = row
    if attempt != current.attempt_id or kind != int(correction) or code not in _FAILURE_CODES:
        raise ApprovalCandidateError("publication_conflict")
    return code


def _record_publication_audit(db, current, code, *, correction=False):
    if code not in _FAILURE_CODES:
        raise ApprovalCandidateError(_MISMATCH)
    prior = _publication_audit_code(db, current, correction=correction)
    if prior is None:
        db.execute(
            "INSERT INTO main.approval_audit(run,event_id,attempt_id,code,correction) "
            "VALUES (?,?,?,?,?)", (current.run, current.audit_event_id, current.attempt_id, code,
                                  int(correction)),
        )
    elif prior != code:
        raise ApprovalCandidateError("publication_conflict")


def _resolve_reservation(db, current, *, published=False, resolution=None):
    changed = db.execute(
        "UPDATE main.approval_publication_reservations "
        "SET state='resolved',published=?,resolution=? "
        "WHERE run=? AND request_key=? AND generation=? AND process_id=? AND boot_id=? "
        "AND attempt_id=? AND audit_event_id=? AND state='pending' AND published=0",
        (int(published), resolution, current.run, current.request_key, current.generation,
         current.process_id, current.boot_id, current.attempt_id, current.audit_event_id),
    )
    if changed.rowcount != 1:
        raise ApprovalCandidateError("publication_conflict")


def _public_file_binding(store, db, run):
    raw_path, device, inode, token = db.execute(
        "SELECT public_path,device,inode,owner_token FROM main.approval_runs WHERE run=?",
        (run,),
    ).fetchone()
    try:
        path = _absolute(Path(raw_path))
    except ValueError as exc:
        raise _PublicPathMismatch from exc
    if path.parent != store._public:
        raise _PublicPathMismatch
    return path, (device, inode), token


@contextmanager
def _inspect_reserved_public(
    store, db, candidate, *, match_initial_candidate=False, capture_mismatch=False,
    read_published=None,
):
    path, file_id, token = _public_file_binding(store, db, candidate.run)
    with (
        _directory(path.parent, public=True) as directory,
        _owned_public_file(directory, path, file_id, token) as fd,
        _inspect_owned_public(
            directory, path, fd, token, _sidecars(directory, path.name),
            candidate.run, candidate.criteria, candidate.criteria_hash,
            defer_published=True, candidate=candidate if match_initial_candidate else None,
            capture_mismatch=capture_mismatch, read_published=read_published,
        ) as (state, _, _),
    ):
        yield state


@contextmanager
def _observe_publication(store, db, candidate):
    with _inspect_reserved_public(
        store, db, candidate, match_initial_candidate=True, capture_mismatch=True,
    ) as state:
        if isinstance(state, _PublicPathMismatch) or state in (
            "resume_validation_required", "published_validation_required",
        ):
            yield state
        else:
            yield _PublicPathMismatch()
