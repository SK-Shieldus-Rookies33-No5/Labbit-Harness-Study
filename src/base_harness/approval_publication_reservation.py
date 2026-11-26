"""Private reservation records for an approval run's initial publication."""

from collections.abc import Callable
from dataclasses import dataclass
from typing import Literal
from uuid import uuid4

from base_harness.approval_candidate import ApprovalCandidateError
from base_harness.approval_candidate_store import (
    _require_private_transaction,
    restore_initial_approval_candidate,
)

_MISMATCH = "publication_projection_mismatch"
_LEASE_NS = 30_000_000_000
_MAX_SQLITE_INTEGER = (1 << 63) - 1
_COLUMNS = (
    "run,request_key,preparation_id,decision_id,kind,revision,attempt_id,audit_event_id,"
    "generation,process_id,boot_id,reserved_ns,expires_ns,state"
)
_SELECT = f"SELECT {_COLUMNS} FROM main.approval_publication_reservations WHERE run=?"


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


@dataclass(frozen=True, slots=True)
class InitialPublicationReservationResult:
    reservation: InitialPublicationReservation
    status: Literal["recorded", "replayed", "pending", "recovery_required", "resolved"]


def _has_text(*values):
    return all(isinstance(value, str) and value for value in values)


def _candidate_binding(db, run):
    stored = restore_initial_approval_candidate(db, run)
    if stored is None:
        raise ApprovalCandidateError(_MISMATCH)
    return stored.preparation_id, stored.candidate.decision_id


def _decode_reservation(row, binding):
    value = InitialPublicationReservation(*row)
    if (
        (value.preparation_id, value.decision_id) != binding
        or not _has_text(value.request_key, value.process_id, value.boot_id,
                         value.attempt_id, value.audit_event_id)
        or value.kind != "initial" or value.revision != 0
        or value.generation < 1 or value.attempt_id == value.audit_event_id
        or value.reserved_ns < 0 or value.expires_ns - value.reserved_ns != _LEASE_NS
        or value.state not in ("pending", "resolved")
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


def _existing_result(existing, request, clock_ns):
    if existing.state == "resolved":
        return InitialPublicationReservationResult(existing, "resolved")
    if existing.boot_id != request.boot_id:
        return InitialPublicationReservationResult(existing, "recovery_required")
    now = _clock_value(clock_ns)
    if now < existing.reserved_ns:
        raise ValueError("publication reservation clock went backwards on the same boot")
    if now >= existing.expires_ns:
        return InitialPublicationReservationResult(existing, "recovery_required")
    if existing.request_key == request.request_key and existing.process_id == request.process_id:
        return InitialPublicationReservationResult(existing, "replayed")
    return InitialPublicationReservationResult(existing, "pending")


def reserve_initial_approval_publication(
    db, request: InitialPublicationRequest, *, clock_ns: Callable[[], int],
) -> InitialPublicationReservationResult:
    """Join the caller's private write transaction after it verifies settlement.

    The caller holds the write lock and checks authoritative settlement state.
    Request keys remain stable across retries. The clock is shared on the
    recorded host boot. A returned record carries neither a public write
    capability nor a verdict about whether publication completed.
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
        row = db.execute(f"{_SELECT} AND state='pending'", (request.run,)).fetchone()
    if row is not None:
        return _existing_result(_decode_reservation(row, binding), request, clock_ns)

    last, = db.execute(
        "SELECT coalesce(max(generation),0) "
        "FROM main.approval_publication_reservations WHERE run=?",
        (request.run,),
    ).fetchone()
    if last >= _MAX_SQLITE_INTEGER:
        raise ApprovalCandidateError(_MISMATCH)
    now = _clock_value(clock_ns)
    if now > _MAX_SQLITE_INTEGER - _LEASE_NS:
        raise ValueError("publication reservation expiration exceeds SQLite integer range")
    values = (
        request.run, request.request_key, request.preparation_id, request.decision_id,
        "initial", 0, f"attempt-{uuid4().hex}", f"audit-{uuid4().hex}",
        last + 1, request.process_id, request.boot_id, now, now + _LEASE_NS, "pending",
    )
    db.execute(
        f"INSERT INTO main.approval_publication_reservations ({_COLUMNS}) "
        "VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?,?)", values,
    )
    return InitialPublicationReservationResult(InitialPublicationReservation(*values), "recorded")
