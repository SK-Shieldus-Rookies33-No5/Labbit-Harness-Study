"""Internal SQLite writer for a previously reserved approval publication."""

import os
import sqlite3
import time
from collections.abc import Callable
from contextlib import closing, contextmanager
from contextvars import ContextVar
from dataclasses import dataclass

from base_harness.approval_candidate import ApprovalCandidateError
from base_harness.approval_initialization import (
    ApprovalInitializationStore,
    _check_owner_token,
    _check_public_entry,
    _directory,
    _owned_public_file,
    _PublicPathMismatch,
    _remaining_write_wait,
    _sidecars,
    _validate_public_snapshot,
    _wal_version,
)
from base_harness.approval_publication_reservation import (
    _FAILURE_CODES,
    InitialPublicationFinalization,
    InitialPublicationReservation,
    _check_confirmation_clock,
    _clock_value,
    _confirm_under_lock,
    _confirmation_inputs,
    _finalize_initial_under_lock,
    _matches_finalized_reservation,
    _public_file_binding,
    _publication_audit_code,
)
from base_harness.errors import TrafficStoreBusy
from base_harness.run_db import RunDB
from base_harness.sqlite_snapshot import check_rollback_journal

_LOCK_WAIT_SECONDS = 1.0
_MISMATCH = "publication_projection_mismatch"
_PRIVATE_WRITE = ContextVar("approval_initial_publication_private_write", default=None)


@dataclass(frozen=True, slots=True)
class _ApprovalPublication:
    run: str
    revision: int
    decision_id: str
    metadata: bytes
    replayed: bool


class _RolledBackPublication(ApprovalCandidateError):
    def __init__(self, code, during_staging):
        super().__init__(code)
        self.during_staging = during_staging


@contextmanager
def _publication_busy():
    try:
        yield
    except sqlite3.Error as exc:
        if getattr(exc, "sqlite_errorcode", 0) & 0xFF in (
            sqlite3.SQLITE_BUSY, sqlite3.SQLITE_LOCKED,
        ):
            raise TrafficStoreBusy("initial publication write lock is busy") from exc
        raise


@contextmanager
def _initial_publication_transaction(store: ApprovalInitializationStore):
    """Hold the private writer while the caller verifies authoritative settlement."""
    deadline = time.monotonic() + _LOCK_WAIT_SECONDS
    with _publication_busy(), store._transaction(create=False, deadline=deadline) as db:
        token = _PRIVATE_WRITE.set((store, db, deadline, db.total_changes))
        try:
            yield db
        finally:
            _PRIVATE_WRITE.reset(token)


def _publication_deadline(store, db, kind):
    active = _PRIVATE_WRITE.get()
    if (
        active is None or active[:2] != (store, db)
        or not db.in_transaction or active[3] != db.total_changes
    ):
        raise ValueError(f"{kind} publication requires an unchanged private write transaction")
    return active[2]


def _publish_initial_approval(
    store: ApprovalInitializationStore, db, expected: InitialPublicationReservation,
    *, process_id: str, boot_id: str, clock_ns: Callable[[], int],
) -> _ApprovalPublication:
    """Commit only the public archive, with the caller holding the private write lock.

    The caller checks authoritative settlement in this private transaction and
    supplies its actual process, boot and monotonic clock. The reservation and
    candidate must already be durable. After leaving this scope the caller
    can confirm success with _finalize_current_initial_approval. The caller
    owns failure handling. A candidate/reservation is data only.
    """
    deadline = _publication_deadline(store, db, "initial")
    current, candidate, recovered = _confirmation_inputs(db, expected, process_id, boot_id)
    if current.published and not recovered and _matches_finalized_reservation(
        current, expected, recovered,
    ):
        return _publication_result(candidate, replayed=True)
    if current != expected or current.state != "pending":
        raise ApprovalCandidateError("publication_conflict")
    started = _clock_value(clock_ns)
    _check_confirmation_clock(current, started, current.reserved_ns)
    if (prior_failure := _publication_audit_code(db, current)) is not None:
        raise ApprovalCandidateError(prior_failure)
    with _reserved_publication_writer(store, db, current, started, clock_ns, deadline) as public_db:
        with _confirm_public_rollback(public_db, during_staging=False):
            state = _publication_state(public_db, candidate)
            if state not in ("published_validation_required", "resume_validation_required"):
                raise _PublicPathMismatch
        replayed = state == "published_validation_required"
        if not replayed:
            if current.requires_confirmation:
                raise ApprovalCandidateError("publication_conflict")
            with _confirm_public_rollback(public_db, during_staging=True):
                _stage_initial_publication(public_db, candidate)
                if _publication_state(public_db, candidate) != "published_validation_required":
                    raise _PublicPathMismatch
    return _publication_result(candidate, replayed=replayed)


def _publish_initial_approval_with_failure_audit(
    store: ApprovalInitializationStore, expected: InitialPublicationReservation,
    *, process_id: str, boot_id: str, clock_ns: Callable[[], int],
    check_settlement: Callable[[sqlite3.Connection], None],
) -> _ApprovalPublication:
    """Audit a confirmed rollback and leave its reservation pending.

    Before lease expiry the original owner can request a fresh observation
    with _finalize_current_initial_approval instead of replaying a failed write.
    """
    with _initial_publication_transaction(store) as db:
        check_settlement(db)
        try:
            return _publish_initial_approval(
                store, db, expected, process_id=process_id, boot_id=boot_id, clock_ns=clock_ns,
            )
        except _RolledBackPublication as error:
            failure = error

    try:
        with _initial_publication_transaction(store) as db:
            current, candidate, recovered = _confirmation_inputs(db, expected, process_id, boot_id)
            if recovered:
                raise ApprovalCandidateError("publication_conflict")
            if current.published and _matches_finalized_reservation(current, expected, recovered):
                return _publication_result(candidate, replayed=True)
            if current != expected or current.state != "pending":
                raise ApprovalCandidateError("publication_conflict")
            observed = _confirm_under_lock(
                store, db, current, candidate, clock_ns, mode="audit",
                rolled_back=(failure.code, failure.during_staging),
            )
            if observed.state == "matching_publication":
                return _publication_result(candidate, replayed=True)
    except Exception as audit_error:
        raise audit_error from failure
    raise failure


def _publication_result(candidate, *, replayed):
    return _ApprovalPublication(
        candidate.run, candidate.revision, candidate.decision_id, candidate.metadata, replayed,
    )


def _finalize_current_initial_approval(
    store: ApprovalInitializationStore, expected: InitialPublicationReservation,
    *, process_id: str, boot_id: str, clock_ns: Callable[[], int],
) -> InitialPublicationFinalization:
    """Finalize the original owner's attempt after leaving the publication scope.

    Call after publication or replay, including when its response was lost.
    A fresh match confirms success. Only a durable rollback audit followed by
    a fresh unpublished snapshot permits a new request. Other non-matches stay
    pending for recovery. A completed replay returns the historical result.
    """
    with _initial_publication_transaction(store) as db:
        return _finalize_initial_under_lock(
            store, db, expected, process_id, boot_id, clock_ns, recovery=False,
        )


@contextmanager
def _reserved_publication_writer(
    store, private_db, lease, started, clock_ns, deadline, *, guard_wal=False,
):
    try:
        path, file_id, owner = _public_file_binding(store, private_db, lease.run)
        with (
            _publication_busy(),
            _directory(path.parent, public=True) as directory,
            _owned_public_file(directory, path, file_id, owner) as fd,
            _owned_publication_transaction(
                directory, path, fd, owner, lease, started, clock_ns, deadline, guard_wal=guard_wal,
            ) as public_db,
        ):
            yield public_db
    except _PublicPathMismatch as exc:
        raise ApprovalCandidateError(exc.code) from exc


@contextmanager
def _owned_publication_transaction(
    directory, path, fd, owner, lease, started, clock_ns, deadline, *, guard_wal,
):
    info = os.fstat(fd)
    sidecars = _sidecars(directory, path.name)
    check_rollback_journal(path)
    if "-journal" in sidecars or os.pread(fd, 20, 0)[18:20] != b"\x02\x02":
        raise _PublicPathMismatch
    _check_public_entry(directory, path, info, sidecars)
    with closing(sqlite3.connect(path.as_uri() + "?mode=rw", uri=True, timeout=0)) as db:
        db.execute(f"PRAGMA busy_timeout={int(_remaining_write_wait(deadline) * 1000)}")
        db.execute("PRAGMA trusted_schema=OFF")
        db.execute("PRAGMA main.synchronous=FULL")
        if guard_wal:
            # Keep this transaction's uncommitted pages out of the WAL so an
            # unexpected WAL change can be distinguished before commit.
            db.execute("PRAGMA main.cache_spill=OFF")
        if db.execute("PRAGMA main.journal_mode").fetchone() != ("wal",):
            raise _PublicPathMismatch
        db.execute(f"PRAGMA busy_timeout={int(_remaining_write_wait(deadline) * 1000)}")
        db.execute("BEGIN IMMEDIATE")
        with db:
            active_sidecars = _sidecars(directory, path.name)
            if "-journal" in active_sidecars or any(
                active_sidecars.get(suffix) != identifier for suffix, identifier in sidecars.items()
            ):
                raise TrafficStoreBusy("public sidecars changed before publication")
            _check_owner_token(fd, owner)
            _check_public_entry(directory, path, info, active_sidecars)
            _check_confirmation_clock(lease, _clock_value(clock_ns), started)
            wal = _wal_version(directory, path.name) if guard_wal else None
            yield db
            db.execute(f"PRAGMA busy_timeout={int(_remaining_write_wait(deadline) * 1000)}")
            _check_confirmation_clock(lease, _clock_value(clock_ns), started)
            _check_owner_token(fd, owner)
            _check_public_entry(directory, path, info, active_sidecars)
            if guard_wal and _wal_version(directory, path.name) != wal:
                raise TrafficStoreBusy("public WAL changed during correction publication")


@contextmanager
def _confirm_public_rollback(db, *, during_staging):
    try:
        yield
    except (ApprovalCandidateError, _PublicPathMismatch) as exc:
        if exc.code not in _FAILURE_CODES or not db.in_transaction:
            raise
        db.rollback()
        if db.in_transaction:
            raise RuntimeError("initial public rollback did not complete") from exc
        raise _RolledBackPublication(exc.code, during_staging) from exc


def _publication_state(db, candidate, *, match_initial_candidate=True):
    try:
        return _validate_public_snapshot(
            db, candidate.run, candidate.criteria, candidate.criteria_hash, True,
            defer_published=True, candidate=candidate if match_initial_candidate else None,
        )
    except ValueError as exc:
        raise _PublicPathMismatch from exc
    except sqlite3.Error as exc:
        if getattr(exc, "sqlite_errorcode", 0) & 0xFF in (
            sqlite3.SQLITE_ERROR, sqlite3.SQLITE_CORRUPT, sqlite3.SQLITE_NOTADB,
        ):
            raise _PublicPathMismatch from exc
        raise


def _stage_initial_publication(db, candidate):
    traffic = sorted(
        candidate.traffic_rows, key=lambda row: (row.transaction_id, row.worker_run_id),
    )
    db.executemany(
        "INSERT INTO main.traffic_entries "
        "(run_id,intent_id,transaction_id,worker_run_id,source,created_at,method,url,"
        "status_code,record_json) VALUES (?,?,?,?,?,?,?,?,?,?)",
        (
            (row.run_id, row.intent_id, row.transaction_id, row.worker_run_id, row.source,
             row.created_at, row.method, row.url, row.status_code, row.record_json.decode("utf-8"))
            for row in traffic
        ),
    )
    _stage_decision(db, candidate)
    updated = db.execute(
        "UPDATE main.runs SET current=?,cutoff=? "
        "WHERE run=? AND current IS NULL AND cutoff IS NULL",
        (candidate.decision_id, candidate.cutoff, candidate.run),
    )
    if updated.rowcount != 1:
        raise ApprovalCandidateError(_MISMATCH)
    RunDB._stage_public_report(
        db, candidate.run, candidate.revision, candidate.metadata,
        candidate.json_blob, candidate.markdown_blob, previous=None,
    )


def _stage_decision(db, candidate):
    db.execute(
        "INSERT INTO main.decisions(id,run,parent,body) VALUES (?,?,?,?)",
        (candidate.decision_id, candidate.run, candidate.parent_id,
         candidate.decision_body.decode("utf-8")),
    )
