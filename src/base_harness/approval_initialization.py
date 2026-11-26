"""Private initialization records and ownership of an approval run's public file."""

from __future__ import annotations

import errno
import fcntl
import os
import sqlite3
import stat
import tempfile
from contextlib import closing, contextmanager
from dataclasses import dataclass
from functools import cache
from pathlib import Path
from typing import Literal

from base_harness.errors import TrafficStoreBusy
from base_harness.run_db import VERSION as ARCHIVE_VERSION
from base_harness.run_db import RunDB
from base_harness.settlement import canonical, digest, identity
from base_harness.sqlite_snapshot import check_rollback_journal, copy_wal_snapshot
from base_harness.traffic.store import (
    APPROVAL_WORKFLOW_VERSION,
    prepare_traffic_schema,
    validate_approval_traffic_schema,
)

_MISMATCH = "publication_projection_mismatch"
_PRIVATE_DB = "approval-workflow.sqlite3"
_APPLICATION_ID = 0x42484150
_OWNER_ATTRIBUTE = "user.base_harness_approval_owner"
_SIDECARS = ("-journal", "-wal", "-shm")
_DIRECTORY_FLAGS = os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW
_READ_FLAGS = os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK
_CREATE_FLAGS = os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW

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
    state: Literal["empty", "resume_validation_required", "rejected"]
    error_code: str | None = None


class _PublicPathMismatch(Exception):
    """An existing path or file cannot be used by this initialization event."""

    code = _MISMATCH


class _PublicRevisionMismatch(_PublicPathMismatch):
    code = "publication_metadata_invalid"


def _absolute(path: Path) -> Path:
    path = Path(path).absolute()
    if ".." in path.parts or path.anchor != "/":
        raise ValueError("expected a canonical local path")
    return path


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
                for statement in _SCHEMA:
                    db.execute(statement)
                db.execute(f"PRAGMA application_id={_APPLICATION_ID}")
                db.execute("PRAGMA user_version=1")
            os.link(source, path)
            source.unlink()
            os.fsync(directory)

    @contextmanager
    def _transaction(self):
        path = self._private / _PRIVATE_DB
        with _directory(self._private) as directory:
            info = os.fstat(directory)
            if info.st_uid != os.geteuid() or info.st_mode & 0o077:
                raise ValueError("private approval directory must be access restricted")
            # Keep the raw header check outside the lifetime of any other store
            # connection. Closing a file descriptor can release process SQLite locks.
            fcntl.flock(directory, fcntl.LOCK_EX)
            self._check_private_sidecars(directory)
            if _entry(directory, _PRIVATE_DB) is None:
                if any(_entry(directory, _PRIVATE_DB + s) for s in _SIDECARS):
                    raise ValueError("orphan private approval database sidecar")
                self._install(directory, path)
            self._check_private_file(directory)
            with closing(sqlite3.connect(path.as_uri() + "?mode=rw", uri=True)) as db, db:
                db.execute("PRAGMA trusted_schema=OFF")
                db.execute("PRAGMA foreign_keys=ON")
                db.execute("PRAGMA synchronous=FULL")
                db.execute("BEGIN IMMEDIATE")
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
            or int.from_bytes(header[60:64], "big") != 1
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
            error = db.execute(
                "SELECT error_code FROM approval_db_operations WHERE run=? AND event_id=?",
                (run, event_id),
            ).fetchone()[0]
            if error is not None:
                return InitializationResult(event_id, generation, "rejected", error)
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
        path, frozen = self._frozen_inputs(
            run, operation_key, public_path, private_criteria, policy_snapshot, public_objective,
        )
        with self._transaction() as db:
            stored = db.execute(
                "SELECT version, private_criteria, policy_snapshot, public_criteria, "
                "public_criteria_hash, public_path, state, owner_event_id, device, inode, "
                "owner_token FROM approval_runs WHERE run=?", (run,),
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
            if error is not None:
                return InitializationResult(event_id, generation, "rejected", error)
            state, owner_event, device, inode, token = stored[6:]
            if state != "pre_registration" or owner_event is None or owner_event != operation_owner:
                raise ValueError("initialization requires a pending owned reservation")
            version, _, _, criteria, criteria_hash, _ = stored[:6]
            try:
                with (
                    _directory(path.parent, public=True) as directory,
                    _owned_public_file(directory, path, (device, inode), token) as fd,
                ):
                    _initialize_owned_public(
                        directory, path, fd, token, run, version, criteria, criteria_hash,
                    )
            except _PublicPathMismatch as exc:
                return self._reject(db, run, event_id, generation, exc.code)
            return InitializationResult(event_id, generation, "resume_validation_required")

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
    def _reject(db, run, event_id, generation, code):
        db.execute("INSERT INTO approval_audit VALUES (?, ?, ?)", (run, event_id, code))
        db.execute(
            "UPDATE approval_db_operations SET error_code=? WHERE run=? AND event_id=?",
            (code, run, event_id),
        )
        return InitializationResult(event_id, generation, "rejected", code)

    def _register(self, run: str, key: str, frozen: tuple) -> tuple[int, str]:
        with self._transaction() as db:
            stored = db.execute(
                "SELECT version, private_criteria, policy_snapshot, public_criteria, "
                "public_criteria_hash, public_path FROM approval_runs WHERE run=?", (run,),
            ).fetchone()
            if stored is not None and stored != frozen:
                raise ValueError("initialization inputs differ from the recorded run")
            existing = db.execute(
                "SELECT generation, event_id FROM approval_db_operations "
                "WHERE run=? AND kind='initialize' AND operation_key=?", (run, key),
            ).fetchone()
            if existing is not None:
                return existing
            generation, pending = db.execute(
                "SELECT coalesce(max(generation), 0)+1, count(*) FILTER (WHERE error_code IS NULL) "
                "FROM approval_db_operations WHERE run=? AND kind='initialize'", (run,),
            ).fetchone()
            if pending:
                raise ValueError("retry the pending initialization with its original operation key")
            event_id = identity([APPROVAL_WORKFLOW_VERSION, "public-db-operation",
                                 run, "initialize", generation])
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
        with _owned_public_file(directory, path, (device, inode), token) as fd:
            state, _, _ = _inspect_owned_public(
                directory, path, fd, token, sidecars, run, criteria, criteria_hash,
            )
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


def _inspect_owned_public(directory, path, fd, token, sidecars, run, criteria, criteria_hash):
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
            state = _inspect_public(path, run, criteria, criteria_hash, wal_header, wal)
    finally:
        # A change during inspection invalidates even an apparent mismatch. In
        # particular a writer can append committed WAL frames to the same inode.
        _check_public_entry(directory, path, info, sidecars)
        if _wal_version(directory, path.name) != wal:
            raise TrafficStoreBusy("public WAL changed during initialization inspection")
        _check_owner_token(fd, token)
        check_rollback_journal(path)
    return state, info, wal_header


def _initialize_owned_public(directory, path, fd, token, run, version, criteria, criteria_hash):
    sidecars = _sidecars(directory, path.name)
    state, info, wal_header = _inspect_owned_public(
        directory, path, fd, token, sidecars, run, criteria, criteria_hash,
    )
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
    with _directory(path.parent, public=True) as current:
        if _file_id(os.fstat(current)) != _file_id(os.fstat(directory)):
            raise _PublicPathMismatch
    entry = _entry(directory, path.name)
    if entry is None or not _regular(entry) or _file_id(entry) != _file_id(info):
        raise _PublicPathMismatch
    if (entry.st_ctime_ns, entry.st_size, _sidecars(directory, path.name)) != (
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


def _validate_committed_baseline(db, catalog, run, criteria, criteria_hash):
    RunDB.identity(db, run)
    archive = db.execute("SELECT singleton,head,started_at,ended_at FROM main.archive").fetchall()
    if len(archive) == 1:
        head = archive[0][1]
        if head is None:
            if db.execute("SELECT 1 FROM main.public_reports LIMIT 1").fetchone():
                raise _PublicRevisionMismatch
        elif db.execute(
            "SELECT 1 FROM main.public_reports WHERE revision=?", (head,),
        ).fetchone() is None:
            raise _PublicRevisionMismatch
    if archive != [(1, None, "", "")]:
        raise _PublicPathMismatch
    RunDB._check_tables(db)
    if not _baseline_tables().issubset(catalog) or any(
        kind in ("trigger", "view") for kind, _, _ in catalog
    ):
        raise _PublicPathMismatch
    rows = db.execute(
        "SELECT run,version,CAST(criteria AS BLOB),criteria_hash,current,cutoff FROM main.runs",
    ).fetchall()
    if rows != [(run, APPROVAL_WORKFLOW_VERSION, criteria, criteria_hash, None, None)]:
        raise _PublicPathMismatch
    if not validate_approval_traffic_schema(db):
        raise _PublicPathMismatch
    for table in (
        "decisions", "receipts", "alerts", "public_events", "public_revalidation",
        "traffic_entries", "capture_script_elements",
    ):
        if db.execute(f"SELECT 1 FROM main.{table} LIMIT 1").fetchone():
            raise _PublicPathMismatch


def _inspect_public(path, run, criteria, criteria_hash, wal_header, wal):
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
                catalog = set(db.execute("SELECT type,name,sql FROM main.sqlite_schema"))
                if not catalog and db.execute("PRAGMA main.user_version").fetchone() == (0,):
                    return "empty"
                if not wal_header:
                    raise _PublicPathMismatch
                _validate_committed_baseline(db, catalog, run, criteria, criteria_hash)
                return "resume_validation_required"
        except ValueError as exc:
            raise _PublicPathMismatch from exc
        except sqlite3.Error as exc:
            code = getattr(exc, "sqlite_errorcode", 0) & 0xFF
            if code in (sqlite3.SQLITE_NOTADB, sqlite3.SQLITE_CORRUPT, sqlite3.SQLITE_ERROR):
                raise _PublicPathMismatch from exc
            if code in (sqlite3.SQLITE_BUSY, sqlite3.SQLITE_LOCKED):
                raise TrafficStoreBusy("public initialization snapshot is locked") from exc
            raise
