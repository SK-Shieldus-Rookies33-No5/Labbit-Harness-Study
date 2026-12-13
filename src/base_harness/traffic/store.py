"""SQLite-backed durable HTTP traffic store with pre-persistence redaction."""

from __future__ import annotations

import hashlib
import json
import re
import sqlite3
import stat
import tempfile
from collections.abc import Callable, Mapping, Sequence
from contextlib import closing, contextmanager, suppress
from contextvars import ContextVar
from dataclasses import dataclass
from datetime import UTC, datetime
from pathlib import Path
from threading import RLock
from typing import Any
from uuid import uuid4

from base_harness.capture_generation import record_capture
from base_harness.errors import TrafficError, TrafficSchemaError, TrafficStoreBusy
from base_harness.redaction import (
    DEFAULT_MAX_BODY_BYTES,
    MASK,
    public_transaction,
    redact_traffic_record,
    resolve_context_scope,
    run_credential_pattern,
)
from base_harness.sqlite_snapshot import (
    check_rollback_journal,
    copy_snapshot_file,
    copy_wal_snapshot,
)
from base_harness.traffic.document_structure import script_elements
from base_harness.traffic_schema import (
    _EXPECTED_COLUMNS,
    APPROVAL_WORKFLOW_VERSION,
    TRAFFIC_DB_SCHEMA_VERSION,
    TRAFFIC_DB_USER_VERSION,
    _verify_traffic_schema,
    archive_uses_ruleset,
    validate_approval_traffic_schema,
)
from base_harness.traffic_schema import (
    _TRAFFIC_KEY as _TRAFFIC_KEY,
)
from base_harness.traffic_schema import (
    _has_seq_primary_key as _has_seq_primary_key,
)
from base_harness.traffic_schema import (
    _is_approval_archive as _is_approval_archive,
)
from base_harness.types import freeze_mapping

RECORD_SCHEMA_VERSION = "base-harness-tx-1"
TIMING_DEFINITION = (
    "요청 전송 시작부터 응답 본문 수신 완료(또는 수신 상한 도달)까지의 클라이언트 측 시간. "
    "서버 처리 시간이나 네트워크 RTT가 아니다."
)

_DEFAULT_MAX_SEARCH_LIMIT = 500


class TrafficNotConfigured(FileNotFoundError):
    """A valid public run archive has no traffic component."""


class TrafficStoreClosedError(TrafficError, RuntimeError):
    """Raised when attempting to access a closed TrafficStore."""


class _DuplicateTransaction(ValueError):
    """The final run, worker and transaction key is already in use."""


@dataclass(slots=True)
class _Reservation:
    key: str
    owner: str
    wire_started: bool = False
    committed: bool = False


def _reservation_key(run_id, worker_run_id, transaction_id):
    # Keep unredacted client identifiers out of the public metadata table.
    raw = json.dumps([run_id, worker_run_id, transaction_id], separators=(",", ":"))
    return "proxy-pending:" + hashlib.sha256(raw.encode()).hexdigest()


_proxy_reservation: ContextVar[_Reservation | None] = ContextVar("proxy_reservation", default=None)


class _TrafficWriteDenied(TrafficSchemaError):
    """The stored ruleset prohibits writes through the general traffic store."""


@dataclass(frozen=True, slots=True)
class TrafficEntry:
    """Immutable durable HTTP traffic entry with correlation metadata and masked record."""

    seq: int
    run_id: str
    intent_id: str
    worker_run_id: str
    transaction_id: str
    source: str
    created_at: str
    method: str
    url: str
    status_code: int | None
    record: Mapping[str, Any]

    def __post_init__(self) -> None:
        object.__setattr__(self, "record", freeze_mapping(self.record))

    @property
    def call_id(self) -> str:
        return self.transaction_id

    @property
    def masked_record(self) -> Mapping[str, Any]:
        return self.record

    @property
    def masked_transaction(self) -> Mapping[str, Any]:
        return self.record

    @property
    def status(self) -> int | None:
        return self.status_code


def prepare_traffic_schema(db: sqlite3.Connection) -> None:
    """Prepare traffic tables and versions in main within the caller's write transaction.

    The caller acquires the write lock (e.g. BEGIN IMMEDIATE) and owns the
    connection, journal configuration, commit, and rollback.
    """
    if not db.in_transaction:
        raise RuntimeError("traffic schema preparation requires an active write transaction")

    user_version_row = db.execute("PRAGMA main.user_version").fetchone()
    user_version = int(user_version_row[0]) if user_version_row else 0
    if user_version not in (0, TRAFFIC_DB_USER_VERSION):
        raise TrafficSchemaError(
            f"unsupported SQLite user_version {user_version}; "
            f"expected {TRAFFIC_DB_USER_VERSION}"
        )

    tables = {
        row[0]
        for row in db.execute(
            "SELECT name FROM main.sqlite_schema WHERE type = 'table'"
        ).fetchall()
    }
    has_meta = "traffic_meta" in tables
    has_entries = "traffic_entries" in tables

    if has_entries and not has_meta:
        raise TrafficSchemaError(
            "existing traffic_entries table is missing traffic_meta schema version"
        )

    if has_meta:
        version_row = db.execute(
            "SELECT value FROM main.traffic_meta WHERE key = 'schema_version'"
        ).fetchone()
        if version_row is None:
            if has_entries:
                raise TrafficSchemaError(
                    "existing traffic_meta table is missing 'schema_version'"
                )
        elif version_row[0] != TRAFFIC_DB_SCHEMA_VERSION:
            raise TrafficSchemaError(
                f"unsupported traffic schema version {version_row[0]!r}; "
                f"expected {TRAFFIC_DB_SCHEMA_VERSION!r}"
            )

    db.execute(
        """
        CREATE TABLE IF NOT EXISTS main.traffic_meta (
            key TEXT PRIMARY KEY,
            value TEXT NOT NULL
        )
        """
    )
    db.execute(
        """
        CREATE TABLE IF NOT EXISTS main.traffic_entries (
            seq INTEGER PRIMARY KEY AUTOINCREMENT,
            run_id TEXT NOT NULL,
            intent_id TEXT NOT NULL DEFAULT '',
            worker_run_id TEXT NOT NULL DEFAULT '',
            transaction_id TEXT NOT NULL,
            source TEXT NOT NULL DEFAULT 'tool',
            created_at TEXT NOT NULL,
            method TEXT NOT NULL DEFAULT '',
            url TEXT NOT NULL DEFAULT '',
            status_code INTEGER,
            record_json TEXT NOT NULL,
            UNIQUE (run_id, worker_run_id, transaction_id)
        )
        """
    )
    db.execute(
        "CREATE TABLE IF NOT EXISTS main.capture_script_elements "
        "(seq INTEGER PRIMARY KEY, nodes TEXT NOT NULL)"
    )
    columns = {r[1]: r for r in db.execute("PRAGMA main.table_info(traffic_entries)")}
    indexes = db.execute("PRAGMA main.index_list(traffic_entries)").fetchall()
    if not _EXPECTED_COLUMNS.issubset(columns):
        missing = sorted(_EXPECTED_COLUMNS - columns.keys())
        raise TrafficSchemaError(f"traffic_entries table is missing required columns: {missing}")
    if not _has_seq_primary_key(columns, indexes):
        raise TrafficSchemaError("incompatible traffic sequence key")
    if not all(columns[key][3] for key in _TRAFFIC_KEY) or not any(
        tuple(row[0] for row in db.execute(
            "SELECT name FROM pragma_index_info(?, 'main') ORDER BY seqno", (index[1],),
        )) == _TRAFFIC_KEY
        for index in indexes if index[2] and not index[4]
    ):
        raise TrafficSchemaError("incompatible traffic composite key")
    scripts = {r[1]: r for r in db.execute("PRAGMA main.table_xinfo(capture_script_elements)")}
    if (
        tuple(scripts) != ("seq", "nodes")
        or not _has_seq_primary_key(
            scripts, db.execute("PRAGMA main.index_list(capture_script_elements)").fetchall(),
        )
        or scripts["nodes"][2].upper() != "TEXT"
        or not scripts["nodes"][3]
        or scripts["nodes"][6]
    ):
        raise TrafficSchemaError("incompatible capture_script_elements schema")
    # SQLite resolves the indexed table in the schema named on the index.
    db.execute(
        "CREATE INDEX IF NOT EXISTS main.idx_traffic_run_seq "
        "ON traffic_entries (run_id, seq)"
    )
    db.execute(
        "CREATE INDEX IF NOT EXISTS main.idx_traffic_run_intent_seq "
        "ON traffic_entries (run_id, intent_id, seq)"
    )
    db.execute(
        "CREATE INDEX IF NOT EXISTS main.idx_traffic_run_worker_seq "
        "ON traffic_entries (run_id, worker_run_id, seq)"
    )
    db.execute(
        "CREATE INDEX IF NOT EXISTS main.idx_traffic_run_tx "
        "ON traffic_entries (run_id, transaction_id, seq)"
    )
    db.execute(
        "CREATE INDEX IF NOT EXISTS main.idx_traffic_run_source_seq "
        "ON traffic_entries (run_id, source, seq)"
    )
    db.execute(
        """
        INSERT OR IGNORE INTO main.traffic_meta (key, value)
        VALUES ('schema_version', ?)
        """,
        (TRAFFIC_DB_SCHEMA_VERSION,),
    )
    db.execute(f"PRAGMA main.user_version = {TRAFFIC_DB_USER_VERSION}")


def _require_general_traffic_write(db: sqlite3.Connection) -> None:
    if archive_uses_ruleset(db, APPROVAL_WORKFLOW_VERSION, "reviewed-evidence-v1"):
        raise _TrafficWriteDenied("revision_schema_unsupported")


def _is_sqlite_busy(error: BaseException | None) -> bool:
    return isinstance(error, sqlite3.Error) and getattr(error, "sqlite_errorcode", 0) & 0xFF in (
        sqlite3.SQLITE_BUSY, sqlite3.SQLITE_LOCKED,
    )


def _mask_credentials(record: dict[str, Any], pattern: re.Pattern[str]) -> None:
    """Mask registered credentials in URLs, header and query names and values, body text,
    transport errors and redirects in place before serialization."""

    def sub(value: Any) -> Any:
        return pattern.sub(MASK, value) if isinstance(value, str) else value

    for name in ("request", "response"):
        section = record.get(name)
        if not isinstance(section, dict):
            continue
        if "url" in section:
            section["url"] = sub(section["url"])
        for key in ("headers", "query"):
            items = section.get(key)
            if isinstance(items, list):
                for item in items:
                    if isinstance(item, dict):
                        for field in ("name", "value"):
                            if field in item:
                                item[field] = sub(item[field])
        body = section.get("body")
        if isinstance(body, dict) and isinstance(body.get("text"), str):
            text = sub(body["text"])
            if text != body["text"]:
                body["text"] = text
                if isinstance(body.get("bytes"), int):
                    body["bytes"] = len(text.encode("utf-8"))
    execution = record.get("execution")
    if isinstance(execution, dict):
        if "error" in execution:
            execution["error"] = sub(execution["error"])
        if isinstance(execution.get("redirects"), list):
            execution["redirects"] = [sub(item) for item in execution["redirects"]]


class TrafficStore:
    """Thread-safe SQLite durable store for masked, correlated, bounded HTTP traffic."""

    def __init__(
        self,
        path: Path | str,
        *,
        max_body_bytes: int = DEFAULT_MAX_BODY_BYTES,
        max_search_limit: int = _DEFAULT_MAX_SEARCH_LIMIT,
        read_only: bool = False,
        open_on_append: bool = False,
        extra_secrets: Callable[[], Sequence[str]] | Sequence[str] = (),
    ) -> None:
        if type(max_body_bytes) is not int or max_body_bytes < 1:
            raise ValueError("max_body_bytes must be a positive integer")
        if type(max_search_limit) is not int or max_search_limit < 1:
            raise ValueError("max_search_limit must be a positive integer")

        if read_only and str(path) == ":memory:":
            raise ValueError("read_only requires an existing disk database")
        raw_path = str(path)
        if not raw_path.strip():
            raise ValueError("path must not be blank")
        self._is_memory = raw_path == ":memory:"
        self._path: Path | str = ":memory:" if self._is_memory else Path(path)
        self._max_body_bytes = max_body_bytes
        self._max_search_limit = max_search_limit
        self._lock = RLock()
        self._closed = False

        self._audit_dir: tempfile.TemporaryDirectory | None = None
        self._snapshot_stat = None
        self._pending_write = open_on_append
        self._read_only = read_only
        self._extra_secrets = extra_secrets
        # Declared test-account credentials (short PINs included) masked with token boundaries
        # in every row written after registration (register_credentials).
        self._credentials: tuple[str, ...] = ()
        self._credential_pattern: re.Pattern[str] | None = None
        if open_on_append and (read_only or self._is_memory):
            raise ValueError("open_on_append requires a writable disk destination")
        try:
            self._open_connection(read_only=read_only or open_on_append)
        except BaseException:
            self._discard_private_snapshot()
            raise

    @property
    def extra_secrets(self) -> tuple[str, ...]:
        raw = self._extra_secrets() if callable(self._extra_secrets) else self._extra_secrets
        return tuple(raw)

    def _open_connection(self, *, read_only: bool) -> None:
        memory = self._is_memory
        destination = str(self._path)
        if not memory:
            path = Path(self._path)
            if read_only:
                if path.is_symlink() or path.parent.is_symlink():
                    raise TrafficSchemaError("unsafe traffic store path")
                if not path.exists():
                    if not self._pending_write:
                        raise FileNotFoundError(path)
                    # An empty transient view supports duplicate lookups before the first write.
                    memory, destination = True, ":memory:"
                else:
                    destination = self._read_destination(path)
            else:
                self._check_write_destination(path.resolve())
                path.parent.mkdir(parents=True, exist_ok=True)
        self._connect(destination, read_only=read_only, memory=memory)

    def _read_destination(self, path: Path) -> str:
        wal = Path(f"{path}-wal")
        shm = Path(f"{path}-shm")
        if wal.is_symlink() or shm.is_symlink():
            raise TrafficSchemaError("unsafe traffic journal path")
        destination = path.resolve().as_uri() + "?mode=ro"
        initial_stat = path.stat()
        if not stat.S_ISREG(initial_stat.st_mode):
            raise TrafficSchemaError("invalid traffic store file")
        self._check_rollback_journal(path)
        if initial_stat.st_size == 0:
            raise TrafficSchemaError("empty traffic store file")
        try:
            wal_stat = wal.stat()
        except FileNotFoundError:
            wal_stat = None
        if wal_stat and not stat.S_ISREG(wal_stat.st_mode):
            raise TrafficSchemaError("invalid traffic journal file")
        if wal_stat is None or wal_stat.st_size == 0:
            # Opening a checkpointed WAL database normally creates empty sidecars.
            self._snapshot_stat = initial_stat
            return destination + "&immutable=1"
        return self._private_wal_snapshot(path, wal)

    def _check_write_destination(self, path: Path) -> None:
        # Inspect an existing archive before SQLite can recover or create its sidecars.
        try:
            if path.stat().st_size == 0:
                return
        except FileNotFoundError:
            return
        try:
            destination = self._read_destination(path)
            with closing(sqlite3.connect(destination, uri=True, isolation_level=None)) as db:
                db.execute("BEGIN")
                _require_general_traffic_write(db)
            self.verify_snapshot()
        except sqlite3.DatabaseError as exc:
            if _is_sqlite_busy(exc):
                raise TrafficStoreBusy("traffic store is busy") from exc
            raise TrafficSchemaError(f"invalid or corrupted traffic database: {exc}") from exc
        finally:
            self._discard_private_snapshot()
            self._snapshot_stat = None

    def _connect(self, destination: str, *, read_only: bool, memory: bool) -> None:
        def connect() -> sqlite3.Connection:
            db = sqlite3.connect(
                destination,
                uri=read_only and not memory,
                timeout=0 if read_only and not memory else 5.0,
                check_same_thread=False,
                isolation_level=None,
            )
            if not read_only and not memory:
                # A peer can commit a protected ruleset at any point before close.
                db.setconfig(sqlite3.SQLITE_DBCONFIG_NO_CKPT_ON_CLOSE, True)
            return db

        try:
            self._conn = connect()
        except sqlite3.Error as exc:
            if _is_sqlite_busy(exc):
                raise TrafficStoreBusy("traffic store is busy") from exc
            raise
        wal_ready = False
        try:
            if read_only and not memory:
                self._conn.execute("BEGIN")
                if validate_approval_traffic_schema(self._conn):
                    return
                version = self._conn.execute("PRAGMA user_version").fetchone()[0]
                if version == 0 and self._conn.execute(
                    "SELECT 1 FROM sqlite_schema WHERE name='archive'"
                ).fetchone() and not self._conn.execute(
                    "SELECT 1 FROM sqlite_schema WHERE name IN ('traffic_meta','traffic_entries')"
                ).fetchone():
                    if not self._pending_write:
                        raise TrafficNotConfigured("no public traffic component")
                    # A report-only run database has no traffic yet. Reads stay empty until
                    # the first append initializes traffic in the shared file.
                    self._conn.close()
                    self._discard_private_snapshot()
                    self._snapshot_stat = None
                    self._connect(":memory:",read_only=False,memory=True)
                    return
                _verify_traffic_schema(self._conn, version)
            else:
                if not memory and self._enable_wal():
                    # Release the exclusive lock before operating in normal WAL mode.
                    self._conn.close()
                    self._conn = connect()
                wal_ready = not memory
                self._init_and_verify_schema()
        except Exception as exc:
            if wal_ready and _is_sqlite_busy(exc):
                self._close_writer()
            else:
                self._conn.close()
            if read_only and not memory:
                self._check_snapshot_error(exc)
            if _is_sqlite_busy(exc):
                raise TrafficStoreBusy("traffic store is busy") from exc
            if not read_only and isinstance(exc, sqlite3.DatabaseError):
                raise TrafficSchemaError(f"invalid or corrupted traffic database: {exc}") from exc
            raise

    _check_rollback_journal = staticmethod(check_rollback_journal)
    _copy_snapshot_file = staticmethod(copy_snapshot_file)

    def _private_wal_snapshot(self, path: Path, wal: Path) -> str:
        """Read pending committed WAL frames without writing SQLite read marks to the source."""
        self._audit_dir = tempfile.TemporaryDirectory(prefix="traffic-audit-")
        copy = Path(self._audit_dir.name) / "traffic.sqlite3"
        return copy_wal_snapshot(
            path,
            wal,
            copy,
            copy_file=self._copy_snapshot_file,
            check_journal=TrafficStore._check_rollback_journal,
        )

    def register_credentials(self, *values: str) -> None:
        """Mask these declared credentials in every row appended from now on.

        `extra_secrets` reaches persistence through `expand_literal_secrets`, which drops values
        shorter than LITERAL_SECRET_MIN_LENGTH (every PIN), and `pin` is not a sensitive key.
        A host tool that is about to send a read whose response may echo a declared password
        or PIN registers it here first. Values are matched as `run_credential_pattern` matches
        them (the report redactor's rule): a short value only as a whole token, so a number that
        merely contains a PIN is left intact. Rows written before registration are unchanged."""
        if any(not isinstance(value, str) or not value for value in values):
            raise ValueError("credential must be a nonempty string")
        with self._lock:
            merged = tuple(dict.fromkeys([*self._credentials, *values]))
            if merged != self._credentials:
                self._credentials = merged
                self._credential_pattern = run_credential_pattern(merged)

    def private_snapshot_info(self) -> tuple[Path, int] | None:
        """Bound the private DB, WAL and SQLite-created index retained between pages."""
        if self._audit_dir is None:
            return None
        try:
            directory = Path(self._audit_dir.name)
            return directory / "traffic.sqlite3", sum(p.stat().st_size for p in directory.iterdir())
        except OSError:
            return None

    def private_reader(self) -> TrafficStore:
        """Open an independent read transaction on this store's verified private WAL pair."""
        if self._audit_dir is None:
            raise TrafficError("no private snapshot")
        return _PrivateTrafficReader(Path(self._audit_dir.name) / "traffic.sqlite3", read_only=True)

    def _discard_private_snapshot(self) -> None:
        if self._audit_dir is not None:
            self._audit_dir.cleanup()
            self._audit_dir = None

    @property
    def path(self) -> Path | str:
        return self._path

    @property
    def closed(self) -> bool:
        with self._lock:
            return self._closed

    def __enter__(self) -> TrafficStore:
        return self

    def __exit__(self, _type: object, error: object, _traceback: object) -> None:
        try:
            # A failed deferred write restores its reader. That reader's snapshot
            # status must not replace the writer's confirmed ruleset denial.
            if isinstance(error, (sqlite3.Error, TrafficSchemaError)) and not isinstance(
                error, _TrafficWriteDenied
            ):
                self._check_snapshot_error(error)
        finally:
            self.close()

    def close(self) -> None:
        """Close the SQLite connection cleanly (idempotent)."""
        with self._lock:
            if not self._closed:
                if self._read_only or self._pending_write or self._is_memory:
                    self._conn.close()
                else:
                    self._close_writer()
                self._discard_private_snapshot()
                self._closed = True

    def _close_writer(self) -> None:
        db = self._conn
        try:
            # Keep the exclusive lock through close once the latest ruleset
            # permits the checkpoint. If the lock is busy, close without one.
            with suppress(sqlite3.Error, _TrafficWriteDenied):
                db.execute("PRAGMA busy_timeout=0")
                db.execute("PRAGMA locking_mode=EXCLUSIVE")
                db.execute("BEGIN EXCLUSIVE")
                _require_general_traffic_write(db)
                db.setconfig(sqlite3.SQLITE_DBCONFIG_NO_CKPT_ON_CLOSE, False)
        finally:
            db.close()

    def _check_snapshot_error(self, error: BaseException) -> None:
        self.verify_snapshot()
        if self._read_only and _is_sqlite_busy(error):
            raise TrafficStoreBusy("traffic store is busy") from error

    def verify_snapshot(self) -> None:
        """Detect a concurrent checkpoint/replacement during a sidecar-free audit read."""
        initial = self._snapshot_stat
        if initial is not None:
            self._check_rollback_journal(Path(self._path))
            try:
                current = Path(self._path).stat()
            except FileNotFoundError as exc:
                raise TrafficStoreBusy("traffic snapshot is no longer available") from exc
            if (current.st_ino, current.st_size, current.st_ctime_ns) != (
                initial.st_ino,
                initial.st_size,
                initial.st_ctime_ns,
            ):
                raise TrafficStoreBusy("traffic snapshot changed during audit")

    def _require_open(self) -> None:
        if self._closed:
            raise TrafficStoreClosedError("TrafficStore is closed")

    def _enable_wal(self) -> bool:
        """Set WAL mode if needed and indicate whether the connection must be reopened."""
        db = self._conn
        if db.execute("PRAGMA main.journal_mode").fetchone() == ("wal",):
            return False
        # SQLite changes journal mode outside a transaction. Exclusive locking
        # keeps the file locked across COMMIT and the mode change.
        db.execute("PRAGMA locking_mode=EXCLUSIVE")
        db.execute("BEGIN EXCLUSIVE")
        _require_general_traffic_write(db)
        db.execute("COMMIT")
        db.execute("PRAGMA main.journal_mode=WAL")
        return True

    def _init_and_verify_schema(self) -> None:
        self._conn.execute("PRAGMA synchronous = NORMAL")
        self._conn.execute("BEGIN IMMEDIATE")
        try:
            _require_general_traffic_write(self._conn)
            prepare_traffic_schema(self._conn)
            self._conn.execute("COMMIT")
        except Exception:
            with suppress(sqlite3.Error):
                self._conn.execute("ROLLBACK")
            raise

    @contextmanager
    def _write(self, run_id: str):
        with self._lock:
            self._require_open()
            if self._read_only:
                raise TrafficError("traffic store is read-only")
            if self._pending_write:
                reader, snapshot, initial_stat = self._conn, self._audit_dir, self._snapshot_stat
                self._audit_dir = None
                self._snapshot_stat = None
                try:
                    self._open_connection(read_only=False)
                except Exception:
                    self._conn = reader
                    self._audit_dir = snapshot
                    self._snapshot_stat = initial_stat
                    raise
                self._pending_write = False
                reader.close()
                if snapshot is not None:
                    snapshot.cleanup()
            try:
                self._conn.execute("BEGIN IMMEDIATE")
                _require_general_traffic_write(self._conn)
                if self._conn.execute(
                    "SELECT 1 FROM sqlite_schema WHERE type='table' AND name='archive'"
                ).fetchone() and self._conn.execute(
                    "SELECT run FROM archive WHERE singleton=1"
                ).fetchone() != (run_id,):
                    raise TrafficSchemaError("traffic record belongs to another archive")
                yield self._conn
                self._conn.execute("COMMIT")
            except BaseException as exc:
                if self._conn.in_transaction:
                    with suppress(sqlite3.Error):
                        self._conn.execute("ROLLBACK")
                if _is_sqlite_busy(exc):
                    raise TrafficStoreBusy("traffic store is busy") from exc
                raise

    @contextmanager
    def _reserve_proxy(self, run_id, worker_run_id, transaction_id):
        """Fence the key across writers without holding a write lock over network I/O."""
        key = _reservation_key(run_id, worker_run_id, transaction_id)
        reservation = _Reservation(key, uuid4().hex)
        with self._write(run_id) as db:
            if db.execute(
                "SELECT 1 FROM traffic_entries WHERE run_id=? AND worker_run_id=? "
                "AND transaction_id=?", (run_id, worker_run_id, transaction_id),
            ).fetchone() or not db.execute(
                "INSERT INTO traffic_meta(key,value) VALUES(?,?) ON CONFLICT(key) DO NOTHING",
                (key, reservation.owner),
            ).rowcount:
                raise _DuplicateTransaction("duplicate transaction_id for this run and worker")
        token = _proxy_reservation.set(reservation)
        try:
            yield reservation
        finally:
            _proxy_reservation.reset(token)
            # Once any bytes might have left the process, only a committed capture
            # may retire the reservation. A failed append must survive a restart.
            if not reservation.wire_started and not reservation.committed:
                with self._write(run_id) as db:
                    db.execute("DELETE FROM traffic_meta WHERE key=? AND value=?",
                               (key, reservation.owner))

    def append(
        self,
        *,
        run_id: str,
        intent_id: str = "",
        worker_run_id: str = "",
        record: Mapping[str, Any],
        source: str = "tool",
        context_scope: str | None = None,
    ) -> TrafficEntry:
        """Mask, bound, and atomically persist one HTTP transaction record."""
        scope = resolve_context_scope(run_id, worker_run_id, context_scope)
        if not isinstance(intent_id, str):
            raise ValueError("intent_id must be a string")
        if not isinstance(source, str) or not source.strip():
            raise ValueError("source must be a nonempty string")

        masked = public_transaction(
            record, scope,
            max_body_bytes=self._max_body_bytes, reference_copy=source == "reference",
            extra_secrets=self.extra_secrets,
        )
        with self._lock:
            credential_pattern = getattr(self, "_credential_pattern", None)
        if credential_pattern is not None:
            _mask_credentials(masked, credential_pattern)
        raw_tx = masked.get("transaction_id") or masked.get("call_id")
        if not isinstance(raw_tx, str) or not raw_tx.strip():
            raise ValueError("record must contain a nonempty 'transaction_id'")
        transaction_id = raw_tx
        masked["transaction_id"] = transaction_id

        req = masked.get("request") if isinstance(masked.get("request"), Mapping) else {}
        resp = masked.get("response") if isinstance(masked.get("response"), Mapping) else None
        execution = masked.get("execution") if isinstance(masked.get("execution"), Mapping) else {}

        method = str(req.get("method", "")).upper() if req else ""
        url = str(req.get("url", "")) if req else ""
        raw_status = resp.get("status") if resp is not None else None
        status_code = (
            raw_status
            if isinstance(raw_status, int) and not isinstance(raw_status, bool)
            else None
        )
        raw_sent_at = execution.get("sent_at") if execution else None
        created_at = (
            raw_sent_at
            if isinstance(raw_sent_at, str) and raw_sent_at.strip()
            else datetime.now(UTC).isoformat()
        )
        record_json = json.dumps(masked, ensure_ascii=False, separators=(",", ":"))
        elements = script_elements(resp) if source == "proxy" else []

        key = _reservation_key(run_id, worker_run_id, transaction_id)
        reservation = _proxy_reservation.get() if source == "proxy" else None
        with self._write(run_id) as db:
            if reservation is not None:
                if key != reservation.key or not db.execute(
                    "DELETE FROM traffic_meta WHERE key=? AND value=?", (key, reservation.owner),
                ).rowcount:
                    raise TrafficError("proxy transaction reservation changed")
            elif db.execute("SELECT 1 FROM traffic_meta WHERE key=?", (key,)).fetchone():
                raise _DuplicateTransaction("duplicate traffic entry: transaction reserved")
            cursor = db.execute(
                """
                INSERT INTO traffic_entries (
                    run_id,
                    intent_id,
                    worker_run_id,
                    transaction_id,
                    source,
                    created_at,
                    method,
                    url,
                    status_code,
                    record_json
                ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                ON CONFLICT(run_id, worker_run_id, transaction_id) DO NOTHING
                """,
                (
                    run_id,
                    intent_id,
                    worker_run_id,
                    transaction_id,
                    source,
                    created_at,
                    method,
                    url,
                    status_code,
                    record_json,
                ),
            )
            if not cursor.rowcount:
                raise _DuplicateTransaction(
                    f"duplicate traffic entry for run_id={run_id!r}, "
                    f"worker_run_id={worker_run_id!r}, transaction_id={transaction_id!r}"
                )
            seq = int(cursor.lastrowid or 0)
            if elements:
                db.execute(
                    "INSERT INTO capture_script_elements (seq,nodes) VALUES (?,?)",
                    (seq, json.dumps(elements)),
                )
        if reservation is not None:
            reservation.committed = True
        if not self._is_memory and source == "proxy" and status_code is not None:
            record_capture(self._path)

        return TrafficEntry(
            seq=seq,
            run_id=run_id,
            intent_id=intent_id,
            worker_run_id=worker_run_id,
            transaction_id=transaction_id,
            source=source,
            created_at=created_at,
            method=method,
            url=url,
            status_code=status_code,
            record=masked,
        )

    @staticmethod
    def _where(
        *,
        run_id: str,
        intent_id: str | None = None,
        worker_run_id: str | None = None,
        transaction_id: str | None = None,
        call_id: str | None = None,
        source: str | None = None,
        method: str | None = None,
        url_prefix: str | None = None,
        target: str | None = None,
        status_code: int | None = None,
        as_of_seq: int | None = None,
    ) -> tuple[str, list[Any]]:
        if not isinstance(run_id, str) or not run_id.strip():
            raise ValueError("run_id must be a nonempty string")
        if transaction_id is not None and call_id is not None and transaction_id != call_id:
            raise ValueError("transaction_id and call_id conflict")
        tx_filter = transaction_id if transaction_id is not None else call_id

        clauses = ["run_id = ?"]
        params: list[Any] = [run_id]
        if intent_id is not None:
            clauses.append("intent_id = ?")
            params.append(intent_id)
        if worker_run_id is not None:
            clauses.append("worker_run_id = ?")
            params.append(worker_run_id)
        if tx_filter is not None:
            clauses.append("transaction_id = ?")
            params.append(tx_filter)
        if source is not None:
            clauses.append("source = ?")
            params.append(source)
        if method is not None:
            clauses.append("method = ?")
            params.append(method.upper())
        if status_code is not None:
            if type(status_code) is not int:
                raise ValueError("status_code must be an integer")
            clauses.append("status_code = ?")
            params.append(status_code)
        if url_prefix is not None:
            escaped = url_prefix.replace("\\", "\\\\").replace("%", "\\%").replace("_", "\\_")
            clauses.append("url LIKE ? ESCAPE '\\'")
            params.append(f"{escaped}%")
        if target is not None and target.strip():
            escaped_target = (
                target.strip().replace("\\", "\\\\").replace("%", "\\%").replace("_", "\\_")
            )
            clauses.append("url LIKE ? ESCAPE '\\'")
            params.append(f"%{escaped_target}%")

        if as_of_seq is not None:
            if type(as_of_seq) is not int or not 0 <= as_of_seq <= 2**63 - 1:
                raise ValueError("invalid as_of_seq")
            clauses.append("seq <= ?")
            params.append(as_of_seq)
        return " AND ".join(clauses), params

    def search(
        self,
        *,
        run_id: str,
        intent_id: str | None = None,
        worker_run_id: str | None = None,
        transaction_id: str | None = None,
        call_id: str | None = None,
        source: str | None = None,
        method: str | None = None,
        url_prefix: str | None = None,
        target: str | None = None,
        status_code: int | None = None,
        limit: int | None = None,
        offset: int = 0,
        as_of_seq: int | None = None,
    ) -> tuple[TrafficEntry, ...]:
        """Run an indexed, run-scoped, bounded query returning immutable TrafficEntry items."""
        if not isinstance(run_id, str) or not run_id.strip():
            raise ValueError("run_id must be a nonempty string")
        effective_limit = min(100, self._max_search_limit) if limit is None else limit
        if (
            type(effective_limit) is not int
            or effective_limit < 1
            or effective_limit > self._max_search_limit
        ):
            raise ValueError(f"limit must be an integer between 1 and {self._max_search_limit}")
        if type(offset) is not int or offset < 0:
            raise ValueError("offset must be a non-negative integer")
        where, params = self._where(
            run_id=run_id,
            intent_id=intent_id,
            worker_run_id=worker_run_id,
            transaction_id=transaction_id,
            call_id=call_id,
            source=source,
            method=method,
            url_prefix=url_prefix,
            target=target,
            status_code=status_code,
            as_of_seq=as_of_seq,
        )
        sql = (
            "SELECT seq, run_id, intent_id, worker_run_id, transaction_id, "
            "source, created_at, method, url, status_code, record_json "
            f"FROM traffic_entries WHERE {where} "
            "ORDER BY seq ASC LIMIT ? OFFSET ?"
        )
        params.extend([effective_limit, offset])

        with self._lock:
            self._require_open()
            rows = self._conn.execute(sql, params).fetchall()
        return tuple(self._row_to_entry(row) for row in rows)

    def get(
        self,
        run_id: str,
        worker_run_id: str | None = None,
        transaction_id: str | None = None,
        *,
        call_id: str | None = None,
    ) -> TrafficEntry | None:
        """Fetch a single entry by `(run_id, worker_run_id, transaction_id)`."""
        if not isinstance(run_id, str) or not run_id.strip():
            raise ValueError("run_id must be a nonempty string")
        if transaction_id is not None and call_id is not None and transaction_id != call_id:
            raise ValueError("transaction_id and call_id conflict")
        tx = transaction_id if transaction_id is not None else call_id
        if not isinstance(tx, str) or not tx.strip():
            raise ValueError("transaction_id must be a nonempty string")

        with self._lock:
            self._require_open()
            if worker_run_id is not None:
                if not isinstance(worker_run_id, str):
                    raise ValueError("worker_run_id must be a string")
                row = self._conn.execute(
                    """
                    SELECT seq, run_id, intent_id, worker_run_id, transaction_id,
                           source, created_at, method, url, status_code, record_json
                    FROM traffic_entries
                    WHERE run_id = ? AND worker_run_id = ? AND transaction_id = ?
                    """,
                    (run_id, worker_run_id, tx),
                ).fetchone()
                return self._row_to_entry(row) if row is not None else None

            rows = self._conn.execute(
                """
                SELECT seq, run_id, intent_id, worker_run_id, transaction_id,
                       source, created_at, method, url, status_code, record_json
                FROM traffic_entries
                WHERE run_id = ? AND transaction_id = ?
                ORDER BY seq ASC
                LIMIT 2
                """,
                (run_id, tx),
            ).fetchall()

        if not rows:
            return None
        if len(rows) > 1:
            raise ValueError(
                f"transaction_id {tx!r} exists across multiple workers in run {run_id!r}; "
                "specify worker_run_id"
            )
        return self._row_to_entry(rows[0])

    def last_seq(self, run_id: str) -> int:
        with self._lock:
            self._require_open()
            return self._conn.execute(
                "SELECT COALESCE(MAX(seq), 0) FROM traffic_entries WHERE run_id=?", (run_id,)
            ).fetchone()[0]

    def has_after(self, *, after_seq: int, **scope: Any) -> bool:
        """Probe the index without loading or decoding the next record."""
        where, params = self._where(**scope)
        with self._lock:
            self._require_open()
            return (
                self._conn.execute(
                    f"SELECT 1 FROM traffic_entries WHERE {where} AND seq > ? LIMIT 1",
                    [*params, after_seq],
                ).fetchone()
                is not None
            )

    def count(self, *, run_id: str, **filters: Any) -> int:
        """Count entries using the same scope and high-water mark as search."""
        where, params = self._where(run_id=run_id, **filters)
        with self._lock:
            self._require_open()
            return self._conn.execute(
                f"SELECT COUNT(*) FROM traffic_entries WHERE {where}", params
            ).fetchone()[0]

    @staticmethod
    def _row_to_entry(row: tuple[Any, ...]) -> TrafficEntry:
        (
            seq,
            run_id,
            intent_id,
            worker_run_id,
            transaction_id,
            source,
            created_at,
            method,
            url,
            status_code,
            record_json,
        ) = row
        try:
            record = json.loads(record_json)
            if not isinstance(record, dict):
                raise ValueError("expected a traffic record")
        except (TypeError, ValueError) as exc:
            raise TrafficSchemaError("invalid stored traffic record") from exc
        return TrafficEntry(
            seq=int(seq),
            run_id=str(run_id),
            intent_id=str(intent_id),
            worker_run_id=str(worker_run_id),
            transaction_id=str(transaction_id),
            source=str(source),
            created_at=str(created_at),
            method=str(method),
            url=str(url),
            status_code=int(status_code) if status_code is not None else None,
            record=record,
        )


class _PrivateTrafficReader(TrafficStore):
    @property
    def extra_secrets(self) -> tuple[str, ...]:
        raw = self._extra_secrets() if callable(self._extra_secrets) else self._extra_secrets
        return tuple(raw)

    def _open_connection(self, *, read_only: bool) -> None:
        # Only the cache owner supplies this path in its mode-0700 temporary directory.
        self._connect(Path(self.path).as_uri() + "?mode=ro", read_only=True, memory=False)


__all__ = [
    "MASK",
    "RECORD_SCHEMA_VERSION",
    "TIMING_DEFINITION",
    "TRAFFIC_DB_SCHEMA_VERSION",
    "TRAFFIC_DB_USER_VERSION",
    "TrafficEntry",
    "TrafficError",
    "TrafficSchemaError",
    "TrafficStore",
    "TrafficStoreClosedError",
    "redact_traffic_record",
]
