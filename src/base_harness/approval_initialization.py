"""Private initialization records and ownership of an approval run's public file."""

from __future__ import annotations

import errno
import fcntl
import os
import re
import sqlite3
import stat
import tempfile
import time
from contextlib import closing, contextmanager
from contextvars import ContextVar
from dataclasses import dataclass
from functools import cache
from pathlib import Path
from typing import Literal

from base_harness.errors import RevisionReadError, TrafficStoreBusy
from base_harness.run_db import MAX_EVENT, MAX_REPORT, RunDB
from base_harness.run_db import VERSION as ARCHIVE_VERSION
from base_harness.settlement import canonical, digest, identity
from base_harness.sqlite_snapshot import check_rollback_journal, copy_wal_snapshot
from base_harness.traffic.store import (
    APPROVAL_WORKFLOW_VERSION,
    prepare_traffic_schema,
    validate_approval_traffic_schema,
)
from base_harness.types import EngineStopReason

APPROVAL_REPORT_SCHEMA = "base-harness-approval-workflow-rev-1"

_APPROVAL_STOPS = frozenset(reason.value for reason in EngineStopReason)
_APPROVAL_FAILURE_STOPS = frozenset({
    "planner_error", "planner_aborted", "worker_failed", "model_exchange_capture_failed",
    "permission_denied",
})
_MISMATCH = "publication_projection_mismatch"
_PRIVATE_DB = "approval-workflow.sqlite3"
_APPLICATION_ID = 0x42484150
_PRIVATE_VERSION = 14
_ACTIVE_PRIVATE_WRITES: ContextVar[frozenset[Path]] = ContextVar(
    "active_approval_private_writes", default=frozenset(),
)
_REGISTRATION_COLUMN = "ALTER TABLE approval_runs ADD COLUMN registration_event_id TEXT"
_RESUME_COLUMNS = (
    "ALTER TABLE approval_db_operations ADD COLUMN resume_registration_event_id TEXT",
    "ALTER TABLE approval_db_operations ADD COLUMN resume_result TEXT "
    "CHECK (resume_result IN ('unpublished_validated', 'published_validation_required'))",
)
_CANDIDATE_SCHEMA = """CREATE TABLE approval_candidates (
    run TEXT PRIMARY KEY REFERENCES approval_runs(run),
    registration_event_id TEXT NOT NULL, registration_generation INTEGER NOT NULL,
    preparation_id TEXT NOT NULL, event_id TEXT NOT NULL, state_version INTEGER NOT NULL,
    input_sha256 TEXT NOT NULL, renderer_version TEXT NOT NULL, cutoff INTEGER NOT NULL,
    decision_id TEXT NOT NULL, criteria BLOB NOT NULL, criteria_hash TEXT NOT NULL,
    frozen_supply BLOB NOT NULL, traffic_rows BLOB NOT NULL, decision_body BLOB NOT NULL,
    metadata BLOB NOT NULL, json_blob BLOB NOT NULL, markdown_blob BLOB NOT NULL,
    payload_sha256 TEXT NOT NULL,
    FOREIGN KEY (run, registration_event_id) REFERENCES approval_db_operations(run, event_id)
) STRICT"""
_CANDIDATE_FAILURE_SCHEMA = """CREATE TABLE approval_candidate_failures (
    run TEXT NOT NULL REFERENCES approval_runs(run), preparation_id TEXT NOT NULL,
    event_id TEXT NOT NULL, code TEXT NOT NULL,
    PRIMARY KEY (run, preparation_id, code)
) STRICT"""
_CORRECTION_SCHEMA = """CREATE TABLE approval_corrections (
    run TEXT NOT NULL REFERENCES approval_runs(run), request_id TEXT NOT NULL,
    registration_event_id TEXT NOT NULL, registration_generation INTEGER NOT NULL,
    subject TEXT NOT NULL, request_body BLOB NOT NULL, request_sha256 TEXT NOT NULL,
    nonce BLOB NOT NULL CHECK (length(nonce)=32),
    parent_revision INTEGER NOT NULL CHECK (parent_revision BETWEEN 0 AND 9998),
    parent_json BLOB NOT NULL, cutoff INTEGER NOT NULL, decision_id TEXT NOT NULL,
    criteria BLOB NOT NULL, criteria_hash TEXT NOT NULL, frozen_supply BLOB NOT NULL,
    decision_body BLOB NOT NULL, metadata BLOB NOT NULL, json_blob BLOB NOT NULL,
    markdown_blob BLOB NOT NULL, traffic_rows BLOB NOT NULL, payload_sha256 TEXT NOT NULL,
    PRIMARY KEY (run, request_id),
    FOREIGN KEY (run, registration_event_id) REFERENCES approval_db_operations(run, event_id)
) STRICT"""
_CORRECTION_PARENT_ARTIFACTS = (
    "ALTER TABLE approval_corrections ADD COLUMN parent_metadata BLOB",
    "ALTER TABLE approval_corrections ADD COLUMN parent_markdown BLOB",
)
_CORRECTION_RESERVATION_SCHEMA = (
    """CREATE TABLE approval_correction_reservations (
        run TEXT NOT NULL, request_id TEXT NOT NULL, candidate_sha256 TEXT NOT NULL,
        parent_decision_id TEXT NOT NULL, decision_id TEXT NOT NULL,
        revision INTEGER NOT NULL CHECK (revision BETWEEN 1 AND 9999),
        attempt_id TEXT NOT NULL, audit_event_id TEXT NOT NULL CHECK (audit_event_id <> attempt_id),
        generation INTEGER NOT NULL CHECK (generation > 0),
        process_id TEXT NOT NULL, boot_id TEXT NOT NULL, reserved_ns INTEGER NOT NULL,
        expires_ns INTEGER NOT NULL CHECK (reserved_ns >= 0 AND expires_ns > reserved_ns),
        PRIMARY KEY (run, request_id), UNIQUE (run), UNIQUE (run, generation),
        UNIQUE (run, attempt_id), UNIQUE (run, audit_event_id),
        FOREIGN KEY (run, request_id) REFERENCES approval_corrections(run, request_id)
    ) STRICT""",
    """CREATE TABLE approval_correction_request_audit (
        run TEXT NOT NULL, request_id TEXT NOT NULL, event_id TEXT NOT NULL,
        PRIMARY KEY (run, request_id), UNIQUE (run, event_id),
        FOREIGN KEY (run, request_id) REFERENCES approval_correction_reservations(run, request_id)
    ) STRICT""",
)
_CORRECTION_RECOVERY_SCHEMA = (
    "ALTER TABLE approval_correction_reservations ADD COLUMN requires_confirmation "
    "INTEGER NOT NULL DEFAULT 0 CHECK (requires_confirmation IN (0,1))",
    """CREATE TABLE approval_correction_recoveries (
        run TEXT NOT NULL, recovery_key TEXT NOT NULL, request_id TEXT NOT NULL,
        previous_generation INTEGER NOT NULL CHECK (previous_generation > 0),
        generation INTEGER NOT NULL CHECK (generation > previous_generation),
        process_id TEXT NOT NULL, boot_id TEXT NOT NULL, expected_sha256 TEXT NOT NULL,
        PRIMARY KEY (run, recovery_key), UNIQUE (run, previous_generation),
        UNIQUE (run, generation),
        FOREIGN KEY (run, request_id) REFERENCES approval_correction_reservations(run, request_id)
    ) STRICT""",
)
_PUBLICATION_RESERVATION_SCHEMA = (
    """CREATE TABLE approval_publication_reservations (
        run TEXT NOT NULL REFERENCES approval_candidates(run), request_key TEXT NOT NULL,
        preparation_id TEXT NOT NULL, decision_id TEXT NOT NULL,
        kind TEXT NOT NULL CHECK (kind = 'initial'),
        revision INTEGER NOT NULL CHECK (revision = 0),
        attempt_id TEXT NOT NULL, audit_event_id TEXT NOT NULL CHECK (audit_event_id <> attempt_id),
        generation INTEGER NOT NULL CHECK (generation > 0),
        process_id TEXT NOT NULL, boot_id TEXT NOT NULL, reserved_ns INTEGER NOT NULL,
        expires_ns INTEGER NOT NULL CHECK (reserved_ns >= 0 AND expires_ns > reserved_ns),
        state TEXT NOT NULL CHECK (state IN ('pending', 'resolved')),
        PRIMARY KEY (run, request_key),
        UNIQUE (run, generation), UNIQUE (run, attempt_id), UNIQUE (run, audit_event_id)
    ) STRICT""",
    """CREATE UNIQUE INDEX approval_one_pending_publication
        ON approval_publication_reservations(run) WHERE state='pending'""",
)
_PUBLICATION_RECOVERY_SCHEMA = """CREATE TABLE approval_publication_recoveries (
    run TEXT NOT NULL, recovery_key TEXT NOT NULL, request_key TEXT NOT NULL,
    previous_generation INTEGER NOT NULL CHECK (previous_generation > 0),
    generation INTEGER NOT NULL CHECK (generation > previous_generation),
    process_id TEXT NOT NULL, boot_id TEXT NOT NULL,
    PRIMARY KEY (run, recovery_key),
    UNIQUE (run, previous_generation), UNIQUE (run, generation),
    FOREIGN KEY (run, request_key) REFERENCES approval_publication_reservations(run, request_key)
) STRICT"""
_PUBLICATION_SUCCESS_SCHEMA = (
    "ALTER TABLE approval_publication_reservations ADD COLUMN published INTEGER NOT NULL DEFAULT 0 "
    "CHECK (published IN (0,1) AND (published=0 OR state='resolved'))",
    "CREATE UNIQUE INDEX approval_one_published_initial "
    "ON approval_publication_reservations(run) WHERE published=1",
)
_PUBLICATION_FAILURE_SCHEMA = (
    "ALTER TABLE approval_publication_reservations ADD COLUMN resolution TEXT "
    "CHECK (resolution IS NULL OR (state='resolved' AND published=0 "
    "AND resolution IN ('unpublished','rejected')))",
    "CREATE UNIQUE INDEX approval_publication_audit_binding "
    "ON approval_publication_reservations(run,audit_event_id,attempt_id)",
    "ALTER TABLE approval_audit RENAME TO approval_previous_audit",
    # An audit row belongs to either an initialization/resume event or a reserved attempt.
    """CREATE TABLE approval_audit (
        run TEXT NOT NULL, event_id TEXT NOT NULL, code TEXT NOT NULL, attempt_id TEXT,
        operation_event_id TEXT GENERATED ALWAYS AS
            (CASE WHEN attempt_id IS NULL THEN event_id END) VIRTUAL,
        PRIMARY KEY (run, event_id),
        FOREIGN KEY (run, operation_event_id) REFERENCES approval_db_operations(run, event_id),
        FOREIGN KEY (run, event_id, attempt_id)
            REFERENCES approval_publication_reservations(run, audit_event_id, attempt_id)
    ) STRICT""",
    "INSERT INTO approval_audit(run,event_id,code) "
    "SELECT run,event_id,code FROM approval_previous_audit ORDER BY rowid",
    "DROP TABLE approval_previous_audit",
)
_CORRECTION_FINALIZATION_SCHEMA = (
    "ALTER TABLE approval_correction_request_audit RENAME TO approval_correction_requests_v13",
    "ALTER TABLE approval_correction_recoveries RENAME TO approval_correction_recoveries_v13",
    "ALTER TABLE approval_correction_reservations RENAME TO approval_correction_reservations_v13",
    "ALTER TABLE approval_audit RENAME TO approval_audit_v13",
    """CREATE TABLE approval_correction_reservations (
        run TEXT NOT NULL, request_id TEXT NOT NULL, candidate_sha256 TEXT NOT NULL,
        parent_decision_id TEXT NOT NULL, decision_id TEXT NOT NULL,
        revision INTEGER NOT NULL CHECK (revision BETWEEN 1 AND 9999),
        attempt_id TEXT NOT NULL, audit_event_id TEXT NOT NULL CHECK (audit_event_id <> attempt_id),
        generation INTEGER NOT NULL CHECK (generation > 0),
        process_id TEXT NOT NULL, boot_id TEXT NOT NULL, reserved_ns INTEGER NOT NULL,
        expires_ns INTEGER NOT NULL CHECK (reserved_ns >= 0 AND expires_ns > reserved_ns),
        requires_confirmation INTEGER NOT NULL DEFAULT 0 CHECK (requires_confirmation IN (0,1)),
        resolution TEXT CHECK (resolution IN ('published','unpublished','rejected')),
        PRIMARY KEY (run, attempt_id), UNIQUE (run, generation), UNIQUE (run, audit_event_id),
        UNIQUE (run, audit_event_id, attempt_id),
        FOREIGN KEY (run, request_id) REFERENCES approval_corrections(run, request_id)
    ) STRICT""",
    "CREATE UNIQUE INDEX approval_one_pending_correction "
    "ON approval_correction_reservations(run) WHERE resolution IS NULL",
    """CREATE TABLE approval_correction_request_audit (
        run TEXT NOT NULL, request_id TEXT NOT NULL, event_id TEXT NOT NULL,
        PRIMARY KEY (run, request_id), UNIQUE (run, event_id),
        FOREIGN KEY (run, request_id) REFERENCES approval_corrections(run, request_id)
    ) STRICT""",
    """CREATE TABLE approval_correction_recoveries (
        run TEXT NOT NULL, recovery_key TEXT NOT NULL, request_id TEXT NOT NULL,
        previous_generation INTEGER NOT NULL CHECK (previous_generation > 0),
        generation INTEGER NOT NULL CHECK (generation > previous_generation),
        process_id TEXT NOT NULL, boot_id TEXT NOT NULL, expected_sha256 TEXT NOT NULL,
        attempt_id TEXT NOT NULL,
        PRIMARY KEY (run, recovery_key), UNIQUE (run, previous_generation),
        UNIQUE (run, generation),
        FOREIGN KEY (run, attempt_id) REFERENCES approval_correction_reservations(run, attempt_id)
    ) STRICT""",
    """CREATE TABLE approval_audit (
        run TEXT NOT NULL, event_id TEXT NOT NULL, code TEXT NOT NULL, attempt_id TEXT,
        correction INTEGER NOT NULL DEFAULT 0
            CHECK (correction=0 OR (correction=1 AND attempt_id IS NOT NULL)),
        operation_event_id TEXT GENERATED ALWAYS AS
            (CASE WHEN attempt_id IS NULL THEN event_id END) VIRTUAL,
        initial_attempt_id TEXT GENERATED ALWAYS AS
            (CASE WHEN correction=0 THEN attempt_id END) VIRTUAL,
        correction_attempt_id TEXT GENERATED ALWAYS AS
            (CASE WHEN correction=1 THEN attempt_id END) VIRTUAL,
        PRIMARY KEY (run, event_id),
        FOREIGN KEY (run, operation_event_id) REFERENCES approval_db_operations(run, event_id),
        FOREIGN KEY (run, event_id, initial_attempt_id)
            REFERENCES approval_publication_reservations(run, audit_event_id, attempt_id),
        FOREIGN KEY (run, event_id, correction_attempt_id)
            REFERENCES approval_correction_reservations(run, audit_event_id, attempt_id)
    ) STRICT""",
    """INSERT INTO approval_correction_reservations
        SELECT run,request_id,candidate_sha256,parent_decision_id,decision_id,revision,
               attempt_id,audit_event_id,generation,process_id,boot_id,reserved_ns,expires_ns,
               requires_confirmation,NULL FROM approval_correction_reservations_v13""",
    "INSERT INTO approval_correction_request_audit SELECT * FROM approval_correction_requests_v13",
    """INSERT INTO approval_correction_recoveries
        SELECT h.run,h.recovery_key,h.request_id,h.previous_generation,h.generation,h.process_id,
               h.boot_id,h.expected_sha256,r.attempt_id
        FROM approval_correction_recoveries_v13 AS h
        JOIN approval_correction_reservations AS r USING (run,request_id)""",
    "INSERT INTO approval_audit(run,event_id,code,attempt_id) "
    "SELECT run,event_id,code,attempt_id FROM approval_audit_v13 ORDER BY rowid",
    "DROP TABLE approval_audit_v13",
    "DROP TABLE approval_correction_requests_v13",
    "DROP TABLE approval_correction_recoveries_v13",
    "DROP TABLE approval_correction_reservations_v13",
)
_OWNER_ATTRIBUTE = "user.base_harness_approval_owner"
_SIDECARS = ("-journal", "-wal", "-shm")
_DIRECTORY_FLAGS = os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW
_READ_FLAGS = os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK
_CREATE_FLAGS = os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW
_TRAFFIC_SUPPLY_LIMIT = 256
_TRAFFIC_RECORD_LIMIT = 16 << 10

_SCHEMA = (
    """CREATE TABLE approval_runs (
        run TEXT PRIMARY KEY, version TEXT NOT NULL, private_criteria BLOB NOT NULL,
        policy_snapshot BLOB NOT NULL, public_criteria BLOB NOT NULL,
        public_criteria_hash TEXT NOT NULL, public_path TEXT NOT NULL,
        state TEXT NOT NULL, initialization_event_id TEXT NOT NULL,
        owner_event_id TEXT, device INTEGER, inode INTEGER, owner_token BLOB,
        CHECK ((owner_event_id IS NULL AND device IS NULL AND inode IS NULL
                AND owner_token IS NULL)
            OR (owner_event_id IS NOT NULL AND device IS NOT NULL AND inode IS NOT NULL
                AND owner_token IS NOT NULL))
    ) STRICT""",
    """CREATE TABLE approval_db_operations (
        run TEXT NOT NULL REFERENCES approval_runs(run), kind TEXT NOT NULL,
        operation_key TEXT NOT NULL, generation INTEGER NOT NULL, event_id TEXT NOT NULL,
        error_code TEXT, owner_event_id TEXT,
        PRIMARY KEY (run, kind, operation_key),
        UNIQUE (run, kind, generation), UNIQUE (run, event_id),
        FOREIGN KEY (run, owner_event_id) REFERENCES approval_db_operations(run, event_id)
    ) STRICT""",
    """CREATE TABLE approval_audit (
        run TEXT NOT NULL, event_id TEXT NOT NULL, code TEXT NOT NULL,
        PRIMARY KEY (run, event_id),
        FOREIGN KEY (run, event_id) REFERENCES approval_db_operations(run, event_id)
    ) STRICT""",
)


@dataclass(frozen=True)
class InitializationResult:
    event_id: str
    generation: int
    state: Literal["empty", "resume_validation_required", "registered", "rejected"]
    error_code: str | None = None


@dataclass(frozen=True)
class ResumeResult:
    event_id: str
    generation: int
    state: Literal["unpublished_validated", "published_validation_required", "rejected"]
    error_code: str | None = None


def _public_db_event_id(run, kind, generation):
    return identity([APPROVAL_WORKFLOW_VERSION, "public-db-operation", run, kind, generation])


class _PublicPathMismatch(Exception):
    """An existing path or file cannot be used by this initialization event."""

    code = _MISMATCH


class _PublicRevisionMismatch(_PublicPathMismatch):
    code = "publication_metadata_invalid"


class _PublicMarkdownMismatch(_PublicPathMismatch):
    code = "publication_markdown_invalid"


class _PublicPublicationConflict(_PublicPathMismatch):
    code = "publication_conflict"


def _absolute(path: Path) -> Path:
    path = Path(path).absolute()
    if ".." in path.parts or path.anchor != "/":
        raise ValueError("expected a canonical local path")
    return path


@contextmanager
def _private_transaction_scope(path):
    active = _ACTIVE_PRIVATE_WRITES.get()
    if path in active:
        raise ValueError("close the active private approval transaction first")
    token = _ACTIVE_PRIVATE_WRITES.set(active | {path})
    try:
        yield
    finally:
        _ACTIVE_PRIVATE_WRITES.reset(token)


def _remaining_write_wait(deadline):
    return max(0.0, deadline - time.monotonic())


def _lock_private_directory(directory, deadline):
    if deadline is None:
        fcntl.flock(directory, fcntl.LOCK_EX)
        return
    while True:
        try:
            fcntl.flock(directory, fcntl.LOCK_EX | fcntl.LOCK_NB)
            return
        except BlockingIOError as exc:
            remaining = _remaining_write_wait(deadline)
            if not remaining:
                raise TrafficStoreBusy("private publication write lock is busy") from exc
            time.sleep(min(remaining, 0.01))


@contextmanager
def _directory(path: Path, *, public: bool = False):
    # Walk from the root so an intermediate symlink cannot redirect the operation.
    fd = os.open(path.anchor, _DIRECTORY_FLAGS)
    try:
        for part in path.parts[1:]:
            try:
                next_fd = os.open(part, _DIRECTORY_FLAGS, dir_fd=fd)
            except OSError as exc:
                if public and exc.errno in (errno.ELOOP, errno.ENOTDIR):
                    # Linux can report ENOTDIR for both a symlink and an ordinary
                    # file. Only an observed symlink is an unsafe path.
                    entry = _entry(fd, part)
                    if entry is not None and stat.S_ISLNK(entry.st_mode):
                        raise _PublicPathMismatch from exc
                raise
            os.close(fd)
            fd = next_fd
        yield fd
    finally:
        os.close(fd)


def _file_id(info: os.stat_result) -> tuple[int, int]:
    return info.st_dev, info.st_ino


def _entry(directory: int, name: str) -> os.stat_result | None:
    try:
        return os.stat(name, dir_fd=directory, follow_symlinks=False)
    except FileNotFoundError:
        return None


def _regular(info: os.stat_result) -> bool:
    return stat.S_ISREG(info.st_mode) and info.st_nlink == 1


def _sidecars(directory: int, name: str) -> dict[str, tuple[int, int]]:
    found = {}
    for suffix in _SIDECARS:
        info = _entry(directory, name + suffix)
        if info is not None:
            if not _regular(info):
                raise _PublicPathMismatch
            found[suffix] = _file_id(info)
    return found


class ApprovalInitializationStore:
    """Reserve a public file for a pending initialization in a separate private DB.

    New reservations require Linux with user xattrs, O_TMPFILE and /proc/self/fd.
    """

    def __init__(self, private_directory: Path, public_directory: Path) -> None:
        self._private = _absolute(private_directory)
        self._public = _absolute(public_directory)
        if self._private.is_relative_to(self._public):
            raise ValueError("private storage must be outside the public directory")

    def _install(self, directory: int, path: Path) -> None:
        # Publish the completed private schema atomically. A crash before the link
        # cannot leave a blank file at the configured private DB name.
        with tempfile.TemporaryDirectory(prefix=".approval-", dir=self._private) as staging:
            source = Path(staging) / _PRIVATE_DB
            fd = os.open(source, _CREATE_FLAGS, 0o600)
            os.close(fd)
            with closing(sqlite3.connect(source)) as db, db:
                db.execute("PRAGMA synchronous=FULL")
                db.execute("BEGIN IMMEDIATE")
                statements = (
                    *_SCHEMA, _REGISTRATION_COLUMN, *_RESUME_COLUMNS,
                    _CANDIDATE_SCHEMA, _CANDIDATE_FAILURE_SCHEMA, *_PUBLICATION_RESERVATION_SCHEMA,
                    _PUBLICATION_RECOVERY_SCHEMA,
                    *_PUBLICATION_SUCCESS_SCHEMA,
                    *_PUBLICATION_FAILURE_SCHEMA,
                    _CORRECTION_SCHEMA,
                    *_CORRECTION_PARENT_ARTIFACTS,
                    *_CORRECTION_RESERVATION_SCHEMA,
                    *_CORRECTION_RECOVERY_SCHEMA,
                    *_CORRECTION_FINALIZATION_SCHEMA,
                )
                for statement in statements:
                    db.execute(statement)
                db.execute(f"PRAGMA application_id={_APPLICATION_ID}")
                db.execute(f"PRAGMA user_version={_PRIVATE_VERSION}")
            os.link(source, path)
            source.unlink()
            os.fsync(directory)

    @contextmanager
    def _transaction(self, *, create=True, deadline=None):
        path = self._private / _PRIVATE_DB
        with _private_transaction_scope(path), _directory(self._private) as directory:
            info = os.fstat(directory)
            if info.st_uid != os.geteuid() or info.st_mode & 0o077:
                raise ValueError("private approval directory must be access restricted")
            # Keep the raw header check outside the lifetime of any other store
            # connection. Closing a file descriptor can release process SQLite locks.
            _lock_private_directory(directory, deadline)
            self._check_private_sidecars(directory)
            if _entry(directory, _PRIVATE_DB) is None:
                if any(_entry(directory, _PRIVATE_DB + s) for s in _SIDECARS):
                    raise ValueError("orphan private approval database sidecar")
                if not create:
                    raise FileNotFoundError(path)
                self._install(directory, path)
            self._check_private_file(directory)
            with closing(sqlite3.connect(path.as_uri() + "?mode=rw", uri=True)) as db, db:
                if deadline is not None:
                    db.execute(f"PRAGMA busy_timeout={int(_remaining_write_wait(deadline) * 1000)}")
                db.execute("PRAGMA trusted_schema=OFF")
                db.execute("PRAGMA foreign_keys=ON")
                db.execute("PRAGMA synchronous=FULL")
                if deadline is not None:
                    db.execute(f"PRAGMA busy_timeout={int(_remaining_write_wait(deadline) * 1000)}")
                db.execute("BEGIN IMMEDIATE")
                (version,) = db.execute("PRAGMA user_version").fetchone()
                if version == 1:
                    db.execute(_REGISTRATION_COLUMN)
                if version < 3:
                    for statement in _RESUME_COLUMNS:
                        db.execute(statement)
                if version < 4:
                    db.execute(_CANDIDATE_SCHEMA)
                if version < 5:
                    db.execute(_CANDIDATE_FAILURE_SCHEMA)
                if version < 6:
                    for statement in _PUBLICATION_RESERVATION_SCHEMA:
                        db.execute(statement)
                if version < 7:
                    db.execute(_PUBLICATION_RECOVERY_SCHEMA)
                if version < 8:
                    for statement in _PUBLICATION_SUCCESS_SCHEMA:
                        db.execute(statement)
                if version < 9:
                    for statement in _PUBLICATION_FAILURE_SCHEMA:
                        db.execute(statement)
                if version < 10:
                    db.execute(_CORRECTION_SCHEMA)
                if version < 11:
                    for statement in _CORRECTION_PARENT_ARTIFACTS:
                        db.execute(statement)
                if version < 12:
                    for statement in _CORRECTION_RESERVATION_SCHEMA:
                        db.execute(statement)
                if version < 13:
                    for statement in _CORRECTION_RECOVERY_SCHEMA:
                        db.execute(statement)
                if version < 14:
                    for statement in _CORRECTION_FINALIZATION_SCHEMA:
                        db.execute(statement)
                if version < _PRIVATE_VERSION:
                    db.execute(f"PRAGMA user_version={_PRIVATE_VERSION}")
                yield db

    @staticmethod
    def _check_private_sidecars(directory: int) -> None:
        for suffix in _SIDECARS:
            info = _entry(directory, _PRIVATE_DB + suffix)
            if info is not None and (
                not _regular(info) or info.st_uid != os.geteuid() or info.st_mode & 0o077
            ):
                raise ValueError("unsafe private approval database sidecar")

    @staticmethod
    def _check_private_file(directory: int) -> None:
        entry = _entry(directory, _PRIVATE_DB)
        if entry is None or not stat.S_ISREG(entry.st_mode) or entry.st_uid != os.geteuid():
            raise ValueError("unsafe private approval database file")
        with os.fdopen(os.open(_PRIVATE_DB, _READ_FLAGS, dir_fd=directory), "rb") as file:
            info = os.fstat(file.fileno())
            if _file_id(info) != _file_id(entry) or info.st_mode & 0o077:
                raise ValueError("unsafe private approval database file")
            header = file.read(100)
        if (
            not header.startswith(b"SQLite format 3\0")
            or int.from_bytes(header[68:72], "big") != _APPLICATION_ID
            or not 1 <= int.from_bytes(header[60:64], "big") <= _PRIVATE_VERSION
        ):
            raise ValueError("unrecognized private approval database file")

    def acquire(
        self,
        *,
        run: str,
        operation_key: str,
        public_path: Path,
        private_criteria: object,
        policy_snapshot: object,
        public_objective: object,
    ) -> InitializationResult:
        """Create or recover the file reservation behind a durable initialization event."""
        path, frozen = self._frozen_inputs(
            run, operation_key, public_path, private_criteria, policy_snapshot, public_objective,
        )
        generation, event_id = self._register(run, operation_key, frozen)
        with self._transaction() as db:
            state, registration_event, error, owner, operation_owner = db.execute(
                "SELECT r.state,r.registration_event_id,o.error_code, "
                "r.owner_event_id,o.owner_event_id "
                "FROM approval_runs AS r JOIN approval_db_operations AS o USING (run) "
                "WHERE r.run=? AND o.event_id=?",
                (run, event_id),
            ).fetchone()
            if state == "registered" and error is None and (
                owner is None or owner != operation_owner
            ):
                raise ValueError("inconsistent initialization ownership")
            replay = self._recorded_result(state, registration_event, event_id, generation, error)
            if replay is not None:
                return replay
            try:
                with _directory(path.parent, public=True) as directory:
                    state, owner_event = self._acquire_file(
                        db, directory, path, run, event_id, *frozen[3:5],
                    )
            except _PublicPathMismatch as exc:
                return self._reject(db, run, event_id, generation, exc.code)
            db.execute(
                "UPDATE approval_db_operations SET owner_event_id=? "
                "WHERE run=? AND event_id=? AND owner_event_id IS NULL",
                (owner_event, run, event_id),
            )
            return InitializationResult(event_id, generation, state)

    def _initialize_public(
        self,
        *,
        run: str,
        operation_key: str,
        public_path: Path,
        private_criteria: object,
        policy_snapshot: object,
        public_objective: object,
    ) -> InitializationResult:
        """Commit the public baseline for a reservation within the storage boundary.

        A replay validates the committed baseline without reopening it for
        writes. The caller keeps the path private until registration completes.
        """
        return self._use_owned_reservation(
            run, operation_key, public_path, private_criteria, policy_snapshot, public_objective,
            complete=False,
        )

    def complete_registration(
        self,
        *,
        run: str,
        operation_key: str,
        public_path: Path,
        private_criteria: object,
        policy_snapshot: object,
        public_objective: object,
    ) -> InitializationResult:
        """Complete an owned initialization after verifying its public commit."""
        return self._use_owned_reservation(
            run, operation_key, public_path, private_criteria, policy_snapshot, public_objective,
            complete=True,
        )

    def resume_before_publication(
        self,
        *,
        run: str,
        operation_key: str,
        registration_event_id: str,
        registration_generation: int,
        public_path: Path,
        private_criteria: object,
        policy_snapshot: object,
        public_objective: object,
    ) -> ResumeResult:
        """Verify a registered run for an independent pre-publication resume event."""
        path, frozen = self._frozen_inputs(
            run, operation_key, public_path, private_criteria, policy_snapshot, public_objective,
        )
        if (
            type(registration_generation) is not int
            or registration_generation < 1
            or registration_event_id != _public_db_event_id(
                run, "initialize", registration_generation,
            )
        ):
            raise ValueError("invalid registration event or generation")
        generation, event_id = self._register_resume(
            run, operation_key, frozen, registration_event_id, registration_generation,
        )
        with self._transaction() as db:
            owner, device, inode, token = self._registered_owner(
                db, run, frozen, registration_event_id, registration_generation,
            )
            operation = self._resume_operation(db, run, operation_key, registration_event_id, owner)
            if operation is None or operation[:2] != (generation, event_id):
                raise ValueError("resume event changed after reservation")
            _, _, error, result = operation
            if error is not None:
                return ResumeResult(event_id, generation, "rejected", error)
            if result is not None:
                return ResumeResult(event_id, generation, result)
            try:
                with (
                    _directory(path.parent, public=True) as directory,
                    _owned_public_file(directory, path, (device, inode), token) as fd,
                    _inspect_owned_public(
                        directory, path, fd, token, _sidecars(directory, path.name),
                        run, *frozen[3:5], defer_published=True,
                    ) as (state, _, _),
                ):
                    if state == "empty":
                        raise _PublicPathMismatch
            except _PublicPathMismatch as exc:
                self._record_rejection(db, run, event_id, exc.code)
                return ResumeResult(event_id, generation, "rejected", exc.code)
            result = (
                "unpublished_validated" if state == "resume_validation_required" else state
            )
            updated = db.execute(
                "UPDATE approval_db_operations SET resume_result=? WHERE run=? AND event_id=? "
                "AND error_code IS NULL AND resume_result IS NULL",
                (result, run, event_id),
            )
            if updated.rowcount != 1:
                raise ValueError("resume result changed before commit")
            return ResumeResult(event_id, generation, result)

    @staticmethod
    def _registered_owner(db, run, frozen, registration_event, registration_generation):
        stored = db.execute(
            "SELECT version, private_criteria, policy_snapshot, public_criteria, "
            "public_criteria_hash, public_path, state, registration_event_id, "
            "owner_event_id, device, inode, owner_token FROM approval_runs WHERE run=?", (run,),
        ).fetchone()
        if stored is None or stored[:6] != frozen:
            raise ValueError("initialization inputs differ from the recorded run")
        if stored[6:8] != ("registered", registration_event):
            raise ValueError("pre-publication resume requires the current completed registration")
        owner = stored[8]
        ApprovalInitializationStore._check_registration_event(
            db, run, registration_event, registration_generation, owner,
        )
        return stored[8:]

    @staticmethod
    def _check_registration_event(db, run, registration_event, registration_generation, owner):
        operations = db.execute(
            "SELECT r.generation,r.error_code,r.owner_event_id,o.generation "
            "FROM approval_db_operations AS r JOIN approval_db_operations AS o "
            "ON o.run=r.run AND o.event_id=r.owner_event_id AND o.owner_event_id=o.event_id "
            "WHERE r.run=? AND r.event_id=? AND r.kind='initialize' AND o.kind='initialize'",
            (run, registration_event),
        ).fetchone()
        if (
            operations is None
            or operations[:3] != (registration_generation, None, owner)
            or owner != _public_db_event_id(run, "initialize", operations[3])
        ):
            raise ValueError("registered initialization event or owner is inconsistent")

    @staticmethod
    def _resume_operation(db, run, key, registration_event, owner):
        row = db.execute(
            "SELECT generation,event_id,error_code,resume_result,resume_registration_event_id, "
            "owner_event_id FROM approval_db_operations "
            "WHERE run=? AND kind='resume' AND operation_key=?", (run, key),
        ).fetchone()
        if row is None:
            return None
        if (
            row[4:] != (registration_event, owner)
            or row[1] != _public_db_event_id(run, "resume", row[0])
            or (row[2] is not None and row[3] is not None)
        ):
            raise ValueError("resume event does not match the current registration")
        return row[:4]

    def _register_resume(self, run, key, frozen, registration_event, registration_generation):
        with self._transaction() as db:
            owner, _, _, _ = self._registered_owner(
                db, run, frozen, registration_event, registration_generation,
            )
            existing = self._resume_operation(db, run, key, registration_event, owner)
            if existing is not None:
                return existing[:2]
            generation, pending = db.execute(
                "SELECT coalesce(max(generation), 0)+1, "
                "count(*) FILTER (WHERE error_code IS NULL AND resume_result IS NULL) "
                "FROM approval_db_operations WHERE run=? AND kind='resume'", (run,),
            ).fetchone()
            if pending:
                raise ValueError("retry the pending resume with its original operation key")
            event_id = _public_db_event_id(run, "resume", generation)
            db.execute(
                "INSERT INTO approval_db_operations (run,kind,operation_key,generation,event_id, "
                "owner_event_id,resume_registration_event_id) VALUES (?,'resume',?,?,?,?,?)",
                (run, key, generation, event_id, owner, registration_event),
            )
            return generation, event_id

    def _use_owned_reservation(
        self, run, operation_key, public_path, private_criteria, policy_snapshot, public_objective,
        *, complete,
    ):
        path, frozen = self._frozen_inputs(
            run, operation_key, public_path, private_criteria, policy_snapshot, public_objective,
        )
        with self._transaction() as db:
            stored = db.execute(
                "SELECT version, private_criteria, policy_snapshot, public_criteria, "
                "public_criteria_hash, public_path, state, owner_event_id, device, inode, "
                "owner_token, registration_event_id FROM approval_runs WHERE run=?", (run,),
            ).fetchone()
            if stored is None or stored[:6] != frozen:
                raise ValueError("initialization inputs differ from the recorded run")
            operation = db.execute(
                "SELECT generation, event_id, error_code, owner_event_id "
                "FROM approval_db_operations WHERE run=? AND kind='initialize' AND operation_key=?",
                (run, operation_key),
            ).fetchone()
            if operation is None:
                raise ValueError("initialization requires a recorded reservation")
            generation, event_id, error, operation_owner = operation
            state, owner_event, device, inode, token, registration_event = stored[6:]
            if error is None and (owner_event is None or owner_event != operation_owner):
                raise ValueError("initialization requires a pending owned reservation")
            replay = self._recorded_result(state, registration_event, event_id, generation, error)
            if replay is not None:
                return replay
            version, _, _, criteria, criteria_hash, _ = stored[:6]
            try:
                with (
                    _directory(path.parent, public=True) as directory,
                    _owned_public_file(directory, path, (device, inode), token) as fd,
                ):
                    if complete:
                        result_state = _complete_owned_registration(
                            db, directory, path, fd, token, run, criteria, criteria_hash,
                            event_id, owner_event,
                        )
                        # Keep the verified file descriptor open through the
                        # private commit. The private lock serializes the store.
                        db.commit()
                        return InitializationResult(event_id, generation, result_state)
                    _initialize_owned_public(
                        directory, path, fd, token, run, version, criteria, criteria_hash,
                    )
            except _PublicPathMismatch as exc:
                return self._reject(db, run, event_id, generation, exc.code)
            return InitializationResult(event_id, generation, "resume_validation_required")

    @staticmethod
    def _recorded_result(state, registration_event, event_id, generation, error):
        if error is not None:
            return InitializationResult(event_id, generation, "rejected", error)
        if state == "registered" and registration_event == event_id:
            return InitializationResult(event_id, generation, "registered")
        if state != "pre_registration" or registration_event is not None:
            raise ValueError("inconsistent initialization registration")
        return None

    def _frozen_inputs(
        self, run, operation_key, public_path, private_criteria, policy_snapshot, public_objective,
    ):
        if not isinstance(run, str) or not run:
            raise ValueError("run and operation key are required")
        if not isinstance(operation_key, str) or not operation_key:
            raise ValueError("run and operation key are required")
        path = _absolute(public_path)
        if path.parent != self._public or path.name.endswith(_SIDECARS) or "\0" in path.name:
            raise ValueError("expected a public database directly inside the configured directory")
        criteria = canonical(public_objective).encode()
        return path, (
            APPROVAL_WORKFLOW_VERSION, canonical(private_criteria).encode(),
            canonical(policy_snapshot).encode(), criteria, digest(criteria), str(path),
        )

    @staticmethod
    def _record_rejection(db, run, event_id, code):
        db.execute(
            "INSERT INTO approval_audit(run,event_id,code) VALUES (?,?,?)", (run, event_id, code),
        )
        db.execute(
            "UPDATE approval_db_operations SET error_code=? WHERE run=? AND event_id=?",
            (code, run, event_id),
        )

    def _reject(self, db, run, event_id, generation, code):
        self._record_rejection(db, run, event_id, code)
        return InitializationResult(event_id, generation, "rejected", code)

    def _register(self, run: str, key: str, frozen: tuple) -> tuple[int, str]:
        with self._transaction() as db:
            stored = db.execute(
                "SELECT version, private_criteria, policy_snapshot, public_criteria, "
                "public_criteria_hash, public_path, state, registration_event_id "
                "FROM approval_runs WHERE run=?", (run,),
            ).fetchone()
            if stored is not None and stored[:6] != frozen:
                raise ValueError("initialization inputs differ from the recorded run")
            existing = db.execute(
                "SELECT generation, event_id FROM approval_db_operations "
                "WHERE run=? AND kind='initialize' AND operation_key=?", (run, key),
            ).fetchone()
            if existing is not None:
                return existing
            if stored is not None and stored[6:] != ("pre_registration", None):
                raise ValueError("run is already registered")
            generation, pending = db.execute(
                "SELECT coalesce(max(generation), 0)+1, count(*) FILTER (WHERE error_code IS NULL) "
                "FROM approval_db_operations WHERE run=? AND kind='initialize'", (run,),
            ).fetchone()
            if pending:
                raise ValueError("retry the pending initialization with its original operation key")
            event_id = _public_db_event_id(run, "initialize", generation)
            if stored is None:
                db.execute(
                    "INSERT INTO approval_runs (run, version, private_criteria, policy_snapshot, "
                    "public_criteria, public_criteria_hash, public_path, state, "
                    "initialization_event_id) VALUES (?, ?, ?, ?, ?, ?, ?, 'pre_registration', ?)",
                    (run, *frozen, event_id),
                )
            db.execute(
                "INSERT INTO approval_db_operations "
                "(run, kind, operation_key, generation, event_id) "
                "VALUES (?, 'initialize', ?, ?, ?)", (run, key, generation, event_id),
            )
            return generation, event_id

    @staticmethod
    def _acquire_file(db, directory, path, run, event_id, criteria, criteria_hash):
        ownership = db.execute(
            "SELECT owner_event_id, device, inode, owner_token FROM approval_runs WHERE run=?",
            (run,),
        ).fetchone()
        owner_event, device, inode, token = ownership
        entry = _entry(directory, path.name)
        sidecars = _sidecars(directory, path.name)
        if entry is None:
            if owner_event is not None or sidecars:
                raise _PublicPathMismatch
            tmpfile = getattr(os, "O_TMPFILE", 0)
            if not tmpfile or not hasattr(os, "setxattr"):
                raise OSError(
                    errno.ENOTSUP, "public reservation requires Linux O_TMPFILE and user xattrs",
                )
            # Prepare and sync the actual inode before making a directory entry.
            # A failure here drops the unnamed inode when its fd closes.
            fd = os.open(".", os.O_WRONLY | tmpfile, 0o600, dir_fd=directory)
            try:
                token = os.urandom(16)
                os.setxattr(fd, _OWNER_ATTRIBUTE, token, os.XATTR_CREATE)
                os.fsync(fd)
                try:
                    os.link(
                        f"/proc/self/fd/{fd}", path.name,
                        dst_dir_fd=directory, follow_symlinks=True,
                    )
                except FileExistsError as exc:
                    raise _PublicPathMismatch from exc
                os.fsync(directory)
                info = os.fstat(fd)
                _check_public_entry(directory, path, info, sidecars)
                db.execute(
                    "UPDATE approval_runs SET owner_event_id=?, device=?, inode=?, owner_token=? "
                    "WHERE run=?", (event_id, *_file_id(info), token, run),
                )
            finally:
                os.close(fd)
            return "empty", event_id

        if owner_event is None:
            raise _PublicPathMismatch
        with (
            _owned_public_file(directory, path, (device, inode), token) as fd,
            _inspect_owned_public(
                directory, path, fd, token, sidecars, run, criteria, criteria_hash,
            ) as (state, _, _),
        ):
            return state, owner_event


@contextmanager
def _owned_public_file(directory, path, expected_id, token):
    entry = _entry(directory, path.name)
    if entry is None or not _regular(entry) or _file_id(entry) != expected_id:
        raise _PublicPathMismatch
    try:
        fd = os.open(path.name, _READ_FLAGS, dir_fd=directory)
    except OSError as exc:
        if exc.errno in (errno.ELOOP, errno.ENOENT):
            raise _PublicPathMismatch from exc
        raise
    try:
        info = os.fstat(fd)
        if not _regular(info) or _file_id(info) != expected_id:
            raise _PublicPathMismatch
        _check_owner_token(fd, token)
        yield fd
    finally:
        os.close(fd)


def _check_owner_token(fd, token):
    if not hasattr(os, "getxattr"):
        raise OSError(errno.ENOTSUP, "public reservation requires Linux user xattrs")
    try:
        actual_token = os.getxattr(fd, _OWNER_ATTRIBUTE)
    except OSError as exc:
        if exc.errno == errno.ENODATA:
            raise _PublicPathMismatch from exc
        raise
    if actual_token != token:
        raise _PublicPathMismatch


def _wal_version(directory, name):
    info = _entry(directory, name + "-wal")
    return None if info is None else (_file_id(info), info.st_size, info.st_ctime_ns)


@contextmanager
def _inspect_owned_public(
    directory, path, fd, token, sidecars, run, criteria, criteria_hash, *, defer_published=False,
    candidate=None, capture_mismatch=False, read_published=None,
):
    info = os.fstat(fd)
    wal = _wal_version(directory, path.name)
    _check_public_entry(directory, path, info, sidecars)
    try:
        # Read the original inode's header, not the copy or immutable connection.
        wal_header = os.pread(fd, 20, 0)[18:20] == b"\x02\x02"
        check_rollback_journal(path)
        if info.st_size == 0:
            if sidecars:
                raise _PublicPathMismatch
            state = "empty"
        else:
            try:
                state = _inspect_public(
                    path, run, criteria, criteria_hash, wal_header, wal,
                    defer_published=defer_published, candidate=candidate,
                    read_published=read_published,
                )
            except _PublicPathMismatch as exc:
                if not capture_mismatch:
                    raise
                state = exc
        yield state, info, wal_header
    finally:
        # A change during inspection invalidates even an apparent mismatch. In
        # particular a writer can append committed WAL frames to the same inode.
        try:
            _check_owner_token(fd, token)
            check_rollback_journal(path)
            if _wal_version(directory, path.name) != wal:
                raise TrafficStoreBusy("public WAL changed during initialization inspection")
        finally:
            _check_public_entry(directory, path, info, sidecars)


def _complete_owned_registration(
    db, directory, path, fd, token, run, criteria, criteria_hash, event_id, owner_event,
):
    sidecars = _sidecars(directory, path.name)
    db.execute("SAVEPOINT approval_registration")
    try:
        with _inspect_owned_public(
            directory, path, fd, token, sidecars, run, criteria, criteria_hash,
        ) as (state, _, _):
            if state == "resume_validation_required":
                updated = db.execute(
                    "UPDATE approval_runs SET state='registered', registration_event_id=? "
                    "WHERE run=? AND state='pre_registration' AND registration_event_id IS NULL "
                    "AND owner_event_id=?", (event_id, run, owner_event),
                )
                if updated.rowcount != 1:
                    raise ValueError("initialization registration changed")
                state = "registered"
    except _PublicPathMismatch:
        # A final ownership check can fail after the private update. Restore
        # the pending state before the caller records a definitive rejection.
        db.execute("ROLLBACK TO approval_registration")
        db.execute("RELEASE approval_registration")
        raise
    db.execute("RELEASE approval_registration")
    return state


def _initialize_owned_public(directory, path, fd, token, run, version, criteria, criteria_hash):
    sidecars = _sidecars(directory, path.name)
    with _inspect_owned_public(
        directory, path, fd, token, sidecars, run, criteria, criteria_hash,
    ) as (state, info, wal_header):
        if state == "resume_validation_required":
            return
        if "-journal" in sidecars or (sidecars and not wal_header):
            raise _PublicPathMismatch

    # SQLite opens by name. Keep the verified fd until SQLite closes and check
    # that the name still matches before journal changes and before committing.
    with closing(sqlite3.connect(path.as_uri() + "?mode=rw", uri=True)) as db, db:
        _check_public_entry(directory, path, info, sidecars)
        db.execute("PRAGMA trusted_schema=OFF")
        mode = db.execute("PRAGMA main.journal_mode").fetchone()
        if mode != ("wal",):
            _check_owner_token(fd, token)
            _check_public_entry(directory, path, info, sidecars)
            if info.st_size == 0:
                # A reserved zero-byte file has no pages to roll back. Use a
                # connection-local journal for the WAL transition, so process
                # death before the first page cannot strand a disk journal.
                if db.execute("PRAGMA main.journal_mode=MEMORY").fetchone() != ("memory",):
                    raise sqlite3.OperationalError("public initialization requires memory journal")
                _check_owner_token(fd, token)
                _check_public_entry(directory, path, info, sidecars)
            if db.execute("PRAGMA main.journal_mode=WAL").fetchone() != ("wal",):
                raise sqlite3.OperationalError("public initialization requires WAL")
        db.execute("PRAGMA main.synchronous=FULL")
        db.execute("BEGIN IMMEDIATE")
        if db.execute("PRAGMA main.journal_mode").fetchone() != ("wal",):
            raise sqlite3.OperationalError("public initialization requires WAL")
        active_sidecars = _sidecars(directory, path.name)
        if "-journal" in active_sidecars or any(
            active_sidecars.get(suffix) != identifier for suffix, identifier in sidecars.items()
        ):
            raise TrafficStoreBusy("public initialization sidecars changed before schema DDL")
        _check_owner_token(fd, token)
        _check_public_entry(directory, path, os.fstat(fd), active_sidecars)
        try:
            RunDB.prepare_public_schema(db)
        except ValueError as exc:
            raise _PublicPathMismatch from exc
        prepare_traffic_schema(db)
        db.execute(
            "INSERT INTO main.archive(singleton,run,version,head) VALUES(1,?,?,NULL)",
            (run, ARCHIVE_VERSION),
        )
        db.execute(
            "INSERT INTO main.runs(run,criteria,criteria_hash,version,cutoff,current) "
            "VALUES(?,?,?,?,NULL,NULL)", (run, criteria.decode(), criteria_hash, version),
        )
        _check_owner_token(fd, token)
        _check_public_entry(directory, path, os.fstat(fd), active_sidecars)


def _check_public_entry(directory, path, info, sidecars):
    current_sidecars = _sidecars(directory, path.name)
    with _directory(path.parent, public=True) as current:
        if _file_id(os.fstat(current)) != _file_id(os.fstat(directory)):
            raise _PublicPathMismatch
    entry = _entry(directory, path.name)
    if entry is None or not _regular(entry) or _file_id(entry) != _file_id(info):
        raise _PublicPathMismatch
    if (entry.st_ctime_ns, entry.st_size, current_sidecars) != (
        info.st_ctime_ns, info.st_size, sidecars,
    ):
        raise TrafficStoreBusy("public initialization file changed during inspection")


@cache
def _baseline_tables():
    # Derive the archive and settlement table definitions from their writer.
    with closing(sqlite3.connect(":memory:")) as db:
        db.execute("BEGIN IMMEDIATE")
        RunDB.prepare_public_schema(db)
        return frozenset(db.execute(
            "SELECT type,name,sql FROM main.sqlite_schema WHERE type='table'",
        ))


def _validate_public_schema(db, catalog):
    RunDB._check_tables(db)
    if not _baseline_tables().issubset(catalog) or any(
        kind in ("trigger", "view") for kind, _, _ in catalog
    ):
        raise _PublicPathMismatch
    if not validate_approval_traffic_schema(db):
        raise _PublicPathMismatch


def _sha256_text(value):
    return isinstance(value, str) and re.fullmatch(r"[0-9a-f]{64}", value) is not None


def _published_revision(db, run, revision):
    raw_meta, json_blob, markdown_blob = _publication_blobs(db, revision)
    meta, document = _decode_publication(run, revision, raw_meta, json_blob, markdown_blob)
    return meta["decision_id"], document, markdown_blob


def _publication_blobs(db, revision):
    if type(revision) is not int or not 0 <= revision <= 9999:
        raise _PublicRevisionMismatch
    row = db.execute(
        "SELECT CASE WHEN length(CAST(meta AS BLOB))<=? THEN CAST(meta AS BLOB) END, "
        "CASE WHEN typeof(json)='blob' AND length(json)<=? THEN json END, "
        "CASE WHEN typeof(markdown)='blob' AND length(markdown)<=? THEN markdown END "
        "FROM main.public_reports WHERE revision=?", (MAX_EVENT, MAX_REPORT, MAX_REPORT, revision),
    ).fetchone()
    if row is None or None in row:
        raise _PublicRevisionMismatch
    return row


def _decode_publication(run, revision, raw_meta, json_blob, markdown_blob):
    from base_harness.report.revision_view import _decode_json

    try:
        meta = _decode_json(raw_meta)
        document = _decode_json(json_blob)
    except RevisionReadError as exc:
        raise _PublicRevisionMismatch from exc
    _validate_publication_documents(run, revision, meta, document, json_blob, markdown_blob)
    return meta, document


def _validate_publication_documents(run, revision, meta, document, json_blob, markdown_blob):
    decision_id = meta.get("decision_id")
    embedded = document.get("settlement")
    if (
        any(record.get("run_id") != run or type(record.get("revision")) is not int
            or record["revision"] != revision for record in (meta, document))
        or not isinstance(decision_id, str) or not decision_id
        or digest(json_blob) != meta.get("json_sha256")
        or digest(markdown_blob) != meta.get("markdown_sha256")
        or document.get("schema_version") != APPROVAL_REPORT_SCHEMA
        or not isinstance(embedded, dict) or embedded.get("id") != decision_id
    ):
        raise _PublicRevisionMismatch


def _read_decision(db, run, decision_id):
    from base_harness.report.revision_view import _decode_json

    row = db.execute(
        "SELECT parent, CASE WHEN typeof(body) IN ('text','blob') "
        "AND length(CAST(body AS BLOB))<=? THEN CAST(body AS BLOB) END "
        "FROM main.decisions WHERE id=? COLLATE BINARY AND run=? COLLATE BINARY",
        (MAX_REPORT, decision_id, run),
    ).fetchone()
    if row is None or row[1] is None:
        raise _PublicPathMismatch
    try:
        return row[0], _decode_json(row[1])
    except RevisionReadError as exc:
        raise _PublicPathMismatch from exc


def _validate_decision_outcome(decision, corrected):
    status = decision.get("status")
    stop = decision.get("stop_reason")
    phase = decision.get("deadline_phase")
    outcome = decision.get("objective_outcome")
    if "deadline_phase" not in decision or not isinstance(stop, str) or stop not in _APPROVAL_STOPS:
        raise _PublicPathMismatch
    if stop == "deadline_exceeded":
        valid = (status, outcome) == ("completed", "incomplete") and phase in (
            "run", "assessment", "review",
        )
    elif phase is not None:
        valid = False
    elif stop == "planner_completed":
        valid = status == "completed" and outcome in ("achieved", "incomplete")
    elif stop == "cancelled":
        valid = (status, outcome) == ("cancelled", "cancelled")
    elif stop in _APPROVAL_FAILURE_STOPS:
        valid = (status, outcome) == ("failed", "failed")
    else:
        valid = (status, outcome) == ("completed", "incomplete")
    assessment = "complete" if outcome == "achieved" else "incomplete"
    if not valid or decision.get("assessment") != assessment or (
        corrected and (stop, outcome) != ("planner_completed", "incomplete")
    ):
        raise _PublicPathMismatch


def _validate_published_decision(db, run, revision, criteria_hash, cutoff, decision_id, embedded):
    parent, decision = _read_decision(db, run, decision_id)
    _validate_decision_projection(
        run, revision, criteria_hash, cutoff, decision_id, parent, decision, embedded,
    )
    return parent


def _validate_decision_projection(
    run, revision, criteria_hash, cutoff, decision_id, parent, decision, embedded,
):
    from base_harness.report.revision_view import _json_equal

    try:
        matches = _json_equal(decision, embedded)
    except RecursionError as exc:
        raise _PublicPathMismatch from exc
    if (
        not matches or decision.get("run") != run
        or decision.get("version") != APPROVAL_WORKFLOW_VERSION
        or decision.get("criteria_hash") != criteria_hash
        or type(decision.get("cutoff")) is not int or decision["cutoff"] != cutoff
        or decision.get("parent", parent) != parent
    ):
        raise _PublicPathMismatch

    corrected = revision != 0
    _validate_decision_outcome(decision, corrected)
    if corrected:
        correction = decision.get("correction")
        if (
            not isinstance(parent, str) or not parent or parent == decision_id
            or not isinstance(correction, dict) or correction.get("kind") != "operator_downgrade"
            or correction.keys() != {"kind", "request_id", "note_sha256"}
            or not isinstance(request_id := correction.get("request_id"), str)
            or re.fullmatch(r"[0-9a-f]{32}", request_id) is None
            or not _sha256_text(correction.get("note_sha256"))
        ):
            raise _PublicPathMismatch
        inputs = ["correction", run, parent, request_id]
    else:
        if parent != "" or decision.get("correction") is not None:
            raise _PublicPathMismatch
        inputs = [
            "initial", run, criteria_hash, cutoff, decision["status"], decision["stop_reason"],
            decision["deadline_phase"],
        ]
    if identity([APPROVAL_WORKFLOW_VERSION, *inputs]) != decision_id:
        raise _PublicPathMismatch


def _validate_correction_link(parent_id, parent_document, child_document):
    from base_harness.report.revision_view import _json_equal

    parent = parent_document["settlement"]
    child = child_document["settlement"]
    if parent["id"] != parent_id or parent["objective_outcome"] != "achieved":
        raise _PublicPathMismatch
    # The revision checks bind these fields to the operator downgrade.
    changed_fields = {"id", "parent", "assessment", "objective_outcome", "correction"}
    before = {key: value for key, value in parent.items() if key not in changed_fields}
    after = {key: value for key, value in child.items() if key not in changed_fields}
    try:
        matches = _json_equal(before, after) and _json_equal(
            parent_document.get("reviewed_evidence_supply"),
            child_document.get("reviewed_evidence_supply"),
        )
    except RecursionError as exc:
        raise _PublicPathMismatch from exc
    if not matches:
        raise _PublicPathMismatch


def _validate_published_history(db, run, head, criteria, criteria_hash, current, cutoff, published):
    bounds = db.execute(
        "SELECT count(*),min(revision),max(revision) FROM main.public_reports",
    ).fetchone()
    if bounds != (head + 1, 0, head):
        raise _PublicRevisionMismatch

    decision_id, document, markdown = published
    # Report errors precede the projections of either decision in this link.
    previous = _published_revision(db, run, head - 1) if head else None
    if current != decision_id or type(cutoff) is not int or cutoff < 0:
        raise _PublicPathMismatch
    parent_id = _validate_published_decision(
        db, run, head, criteria_hash, cutoff, decision_id, document["settlement"],
    )
    _validate_work_projection(document, criteria, run, head)
    for revision in range(head - 1, -1, -1):
        decision_id, parent_document, parent_markdown = previous
        next_parent_id = _validate_published_decision(
            db, run, revision, criteria_hash, cutoff, decision_id, parent_document["settlement"],
        )
        _validate_work_projection(parent_document, criteria, run, revision)
        _validate_correction_link(parent_id, parent_document, document)
        document, parent_id = parent_document, next_parent_id
        markdown = parent_markdown
        previous = _published_revision(db, run, revision - 1) if revision else None

    if db.execute("SELECT count(*) FROM main.decisions").fetchone() != (head + 1,):
        raise _PublicPathMismatch
    return document["settlement"], markdown


def _validate_work_projection(document, criteria, run, revision):
    from base_harness.report.approval_work_projection import validate_approval_work_projection

    try:
        validate_approval_work_projection(document, criteria, run, revision)
    except (ValueError, RecursionError) as exc:
        raise _PublicPathMismatch from exc


def _validate_published_auxiliary(db, run, first_decision, head_decision):
    from base_harness.report.revision_view import _decode_json, _json_equal

    for table in ("alerts", "receipts", "public_revalidation"):
        if db.execute(f"SELECT 1 FROM main.{table} LIMIT 1").fetchone():
            raise _PublicPathMismatch
    rows = db.execute(
        "SELECT seq,intent,event,CASE WHEN length(CAST(body AS BLOB))<=? "
        "THEN CAST(body AS BLOB) END FROM main.public_events LIMIT 2", (MAX_EVENT,),
    ).fetchall()
    if not rows:
        return
    if len(rows) != 1:
        raise _PublicPathMismatch
    sequence, intent, kind, body = rows[0]
    if sequence <= 0 or kind != "engine_run_finished" or body is None:
        raise _PublicPathMismatch
    try:
        event = _decode_json(body)
        data = event.get("data")
        if (
            event.get("run_id") != run or event.get("event") != kind
            or type(event.get("seq")) is not int or event["seq"] != sequence
            or event.get("intent_id", "") != intent or not isinstance(event.get("ts"), str)
            or not isinstance(data, dict)
        ):
            raise _PublicPathMismatch
        decision = data.get("settlement")
        if (
            not isinstance(decision, dict)
            or not any(_json_equal(decision, saved) for saved in (first_decision, head_decision))
            or any(data.get(key) != decision[key]
                   for key in ("status", "stop_reason", "objective_outcome"))
        ):
            raise _PublicPathMismatch
    except (RevisionReadError, RecursionError) as exc:
        raise _PublicPathMismatch from exc


def _validate_published_markdown(markdown, decision, revision):
    from base_harness.report.publication_markdown import validate_approval_markdown

    try:
        validate_approval_markdown(markdown, decision, revision)
    except ValueError as exc:
        raise _PublicMarkdownMismatch from exc


def _traffic_references(supply):
    traffic = supply.get("traffic") if isinstance(supply, dict) else None
    items = traffic.get("items") if isinstance(traffic, dict) else None
    if (
        not isinstance(items, list) or len(items) > _TRAFFIC_SUPPLY_LIMIT
        or traffic.get("status") not in ("complete", "partial", "unavailable")
        or (traffic["status"] == "unavailable" and items)
    ):
        raise _PublicPathMismatch
    references = {}
    for item in items:
        if not isinstance(item, dict) or item.keys() != {"id", "worker_run_id", "sha256"}:
            raise _PublicPathMismatch
        key = (item["id"], item["worker_run_id"])
        if any(not isinstance(value, str) or not value for value in key) or (
            key in references or not _sha256_text(item["sha256"])
        ):
            raise _PublicPathMismatch
        references[key] = item["sha256"]
    if list(references) != sorted(references):
        raise _PublicPathMismatch
    return references


def _validate_published_references(db, run, document):
    if db.execute("SELECT 1 FROM main.capture_script_elements LIMIT 1").fetchone():
        raise _PublicPathMismatch
    references = _traffic_references(document.get("reviewed_evidence_supply"))
    rows = db.execute(
        "SELECT run_id,transaction_id,worker_run_id, CASE WHEN length(CAST(record_json AS BLOB)) "
        "<=? THEN CAST(record_json AS BLOB) END FROM main.traffic_entries LIMIT ?",
        (_TRAFFIC_RECORD_LIMIT, len(references) + 1),
    ).fetchall()
    _validate_traffic_rows(run, references, rows)


def _validate_traffic_rows(run, references, rows, *, check_record_identity=False):
    from base_harness.report.revision_view import _decode_json

    if len(rows) != len(references):
        raise _PublicPathMismatch
    remaining = references.copy()
    for owner, transaction, worker, data in rows:
        expected = remaining.pop((transaction, worker), None)
        if owner != run or expected is None or data is None or len(data) > _TRAFFIC_RECORD_LIMIT:
            raise _PublicPathMismatch
        try:
            record = _decode_json(data)
        except RevisionReadError as exc:
            raise _PublicPathMismatch from exc
        if identity(record) != expected or (check_record_identity and any(
            record.get(key, value) != value for key, value in (
                ("run_id", run), ("transaction_id", transaction), ("worker_run_id", worker),
            )
        )):
            raise _PublicPathMismatch


def _initial_candidate_matches_metadata(db, run, candidate):
    blobs = _publication_blobs(db, 0)
    meta, _ = _decode_publication(run, 0, *blobs)
    if meta["decision_id"] != candidate.decision_id:
        return False
    if blobs != (candidate.metadata, candidate.json_blob, candidate.markdown_blob):
        raise _PublicRevisionMismatch
    return True


def _validate_candidate_projection(db, candidate, cutoff):
    decision = db.execute(
        "SELECT CASE WHEN length(CAST(body AS BLOB))<=? THEN CAST(body AS BLOB) END "
        "FROM main.decisions WHERE run=? AND id=? AND parent=?",
        (MAX_REPORT, candidate.run, candidate.decision_id, candidate.parent_id),
    ).fetchone()
    if cutoff != candidate.cutoff or decision != (candidate.decision_body,):
        raise _PublicPathMismatch
    _validate_candidate_traffic(db, candidate)


def _validate_candidate_traffic(db, candidate):
    expected = sorted(
        (row.transaction_id, row.worker_run_id, row.run_id, row.intent_id, row.source,
         row.created_at, row.method, row.url, row.status_code, row.record_json)
        for row in candidate.traffic_rows
    )
    rows = db.execute(
        "SELECT transaction_id,worker_run_id,run_id,intent_id,source,created_at,method,url,"
        "status_code,CASE WHEN length(CAST(record_json AS BLOB))<=? "
        "THEN CAST(record_json AS BLOB) END FROM main.traffic_entries "
        "ORDER BY transaction_id COLLATE BINARY,worker_run_id COLLATE BINARY LIMIT ?",
        (_TRAFFIC_RECORD_LIMIT, len(expected) + 1),
    ).fetchall()
    if rows != expected:
        raise _PublicPathMismatch


def _validate_committed_baseline(
    db, catalog, run, criteria, criteria_hash, *, defer_published, candidate=None,
):
    RunDB.identity(db, run)
    archive = db.execute("SELECT singleton,head,started_at,ended_at FROM main.archive").fetchall()
    published = None
    if len(archive) == 1:
        head = archive[0][1]
        if head is None:
            if db.execute("SELECT 1 FROM main.public_reports LIMIT 1").fetchone():
                raise _PublicRevisionMismatch
        elif defer_published:
            published = _published_revision(db, run, head)
        elif db.execute(
            "SELECT 1 FROM main.public_reports WHERE revision=?", (head,),
        ).fetchone() is None:
            raise _PublicRevisionMismatch
    if published is None and archive != [(1, None, "", "")]:
        raise _PublicPathMismatch
    matches_candidate = (
        candidate is not None and published is not None
        and _initial_candidate_matches_metadata(db, run, candidate)
    )
    rows = db.execute(
        "SELECT run,version,CAST(criteria AS BLOB),criteria_hash,current,cutoff FROM main.runs",
    ).fetchall()
    if len(rows) != 1 or rows[0][:4] != (run, APPROVAL_WORKFLOW_VERSION, criteria, criteria_hash):
        raise _PublicPathMismatch
    _validate_public_schema(db, catalog)
    if published is not None:
        current, cutoff = rows[0][4:]
        first_decision, first_markdown = _validate_published_history(
            db, run, head, criteria, criteria_hash, current, cutoff, published,
        )
        _, document, markdown = published
        decision = document["settlement"]
        _validate_published_references(db, run, document)
        if matches_candidate:
            _validate_candidate_projection(db, candidate, cutoff)
        _validate_published_auxiliary(db, run, first_decision, decision)
        _validate_published_markdown(markdown, decision, head)
        if head:
            _validate_published_markdown(first_markdown, first_decision, 0)
        if candidate is not None and not matches_candidate:
            raise _PublicPublicationConflict
        return "published_validation_required"
    if rows[0][4:] != (None, None):
        raise _PublicPathMismatch
    for table in (
        "decisions", "receipts", "alerts", "public_events", "public_revalidation",
        "traffic_entries", "capture_script_elements",
    ):
        if db.execute(f"SELECT 1 FROM main.{table} LIMIT 1").fetchone():
            raise _PublicPathMismatch
    return "resume_validation_required"


def _inspect_public(
    path, run, criteria, criteria_hash, wal_header, wal, *, defer_published, candidate=None,
    read_published=None,
):
    with tempfile.TemporaryDirectory(prefix="approval-public-") as directory:
        if wal is not None and wal[1]:
            uri = copy_wal_snapshot(path, Path(f"{path}-wal"), Path(directory) / path.name)
        else:
            uri = path.as_uri() + "?mode=ro&immutable=1"
        try:
            with closing(sqlite3.connect(uri, uri=True)) as db:
                db.execute("PRAGMA trusted_schema=OFF")
                db.execute("PRAGMA query_only=ON")
                db.execute("BEGIN")
                state = _validate_public_snapshot(
                    db, run, criteria, criteria_hash, wal_header,
                    defer_published=defer_published, candidate=candidate,
                )
                return (
                    read_published(db)
                    if state == "published_validation_required" and read_published is not None
                    else state
                )
        except ValueError as exc:
            raise _PublicPathMismatch from exc
        except sqlite3.Error as exc:
            code = getattr(exc, "sqlite_errorcode", 0) & 0xFF
            if code in (sqlite3.SQLITE_NOTADB, sqlite3.SQLITE_CORRUPT, sqlite3.SQLITE_ERROR):
                raise _PublicPathMismatch from exc
            if code in (sqlite3.SQLITE_BUSY, sqlite3.SQLITE_LOCKED):
                raise TrafficStoreBusy("public initialization snapshot is locked") from exc
            raise


def _validate_public_snapshot(
    db, run, criteria, criteria_hash, wal_header, *, defer_published, candidate,
):
    catalog = set(db.execute("SELECT type,name,sql FROM main.sqlite_schema"))
    if not catalog and db.execute("PRAGMA main.user_version").fetchone() == (0,):
        return "empty"
    if not wal_header:
        raise _PublicPathMismatch
    return _validate_committed_baseline(
        db, catalog, run, criteria, criteria_hash, defer_published=defer_published,
        candidate=candidate,
    )
