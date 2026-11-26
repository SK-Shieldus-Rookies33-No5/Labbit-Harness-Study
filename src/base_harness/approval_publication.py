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
)
from base_harness.approval_publication_reservation import (
    InitialPublicationFinalization,
    InitialPublicationReservation,
    _check_confirmation_clock,
    _clock_value,
    _confirmation_inputs,
    _finalize_initial_under_lock,
    _public_file_binding,
)
from base_harness.errors import TrafficStoreBusy
from base_harness.run_db import RunDB
from base_harness.sqlite_snapshot import check_rollback_journal

_LOCK_WAIT_SECONDS = 1.0
_MISMATCH = "publication_projection_mismatch"
_PRIVATE_WRITE = ContextVar("approval_initial_publication_private_write", default=None)


@dataclass(frozen=True, slots=True)
class _InitialPublication:
    run: str
    revision: int
    decision_id: str
    metadata: bytes
    replayed: bool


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


def _publish_initial_approval(
    store: ApprovalInitializationStore, db, expected: InitialPublicationReservation,
    *, process_id: str, boot_id: str, clock_ns: Callable[[], int],
) -> _InitialPublication:
    """Commit only the public archive, with the caller holding the private write lock.

    The caller checks authoritative settlement in this private transaction and
    supplies its actual process, boot and monotonic clock. The reservation and
    candidate must already be durable. After leaving this scope the caller
    can confirm success with _finalize_current_initial_approval. The caller
    owns failure handling. A candidate/reservation is data only.
    """
    active = _PRIVATE_WRITE.get()
    if (
        active is None or active[:2] != (store, db)
        or not db.in_transaction or active[3] != db.total_changes
    ):
        raise ValueError("initial publication requires an unchanged private write transaction")
    _, _, deadline, _ = active
    current, candidate, _ = _confirmation_inputs(db, expected, process_id, boot_id)
    if current != expected or current.state != "pending":
        raise ApprovalCandidateError("publication_conflict")
    started = _clock_value(clock_ns)
    _check_confirmation_clock(current, started, current.reserved_ns)
    try:
        path, file_id, owner = _public_file_binding(store, db, candidate.run)
        with (
            _publication_busy(),
            _directory(path.parent, public=True) as directory,
            _owned_public_file(directory, path, file_id, owner) as fd,
        ):
            replayed = _commit_initial_publication(
                directory, path, fd, owner, candidate, current, started, clock_ns, deadline,
            )
    except _PublicPathMismatch as exc:
        raise ApprovalCandidateError(exc.code) from exc
    return _InitialPublication(
        candidate.run, candidate.revision, candidate.decision_id, candidate.metadata, replayed,
    )


def _finalize_current_initial_approval(
    store: ApprovalInitializationStore, expected: InitialPublicationReservation,
    *, process_id: str, boot_id: str, clock_ns: Callable[[], int],
) -> InitialPublicationFinalization:
    """Confirm the original owner's public commit after leaving the publication scope.

    Call after publication or replay, including when its response was lost.
    Only a fresh match can resolve a pending reservation. A non-match leaves
    it pending for recovery. A completed replay returns the historical result.
    """
    with _initial_publication_transaction(store) as db:
        return _finalize_initial_under_lock(
            store, db, expected, process_id, boot_id, clock_ns, recovery=False,
        )


def _commit_initial_publication(
    directory, path, fd, owner, candidate, lease, started, clock_ns, deadline,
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
            state = _publication_state(db, candidate)
            replayed = state == "published_validation_required"
            if not replayed:
                if state != "resume_validation_required":
                    raise _PublicPathMismatch
                if lease.requires_confirmation:
                    raise ApprovalCandidateError("publication_conflict")
                _stage_initial_publication(db, candidate)
                if _publication_state(db, candidate) != "published_validation_required":
                    raise _PublicPathMismatch
            db.execute(f"PRAGMA busy_timeout={int(_remaining_write_wait(deadline) * 1000)}")
            _check_confirmation_clock(lease, _clock_value(clock_ns), started)
            _check_owner_token(fd, owner)
            _check_public_entry(directory, path, info, active_sidecars)
        return replayed


def _publication_state(db, candidate):
    try:
        return _validate_public_snapshot(
            db, candidate.run, candidate.criteria, candidate.criteria_hash, True,
            defer_published=True, candidate=candidate,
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
    db.execute(
        "INSERT INTO main.decisions(id,run,parent,body) VALUES (?,?,?,?)",
        (candidate.decision_id, candidate.run, candidate.parent_id,
         candidate.decision_body.decode("utf-8")),
    )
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
