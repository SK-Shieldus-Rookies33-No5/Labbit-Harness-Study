"""Internal private audit storage for assessment setup and fixed inputs."""

import os
import re
import sqlite3
import stat
import tempfile
import time
from collections.abc import Callable
from contextlib import ExitStack, closing, contextmanager
from dataclasses import asdict, dataclass
from datetime import UTC, datetime
from pathlib import Path
from secrets import token_hex

from base_harness.errors import RevisionReadError
from base_harness.run_db import _sqlite_timeout
from base_harness.settlement import canonical

from .assessment_source import AssessmentSourceError, _fingerprint, _require, _sha256_text, _text
from .assessment_source_store import (
    _ARCHIVE,
    _BINDING,
    _CREATE,
    _DIRECTORY,
    _locked_private_directory,
    _private_directory,
    _replay_copy,
    _same_directory,
    _source_binding,
)
from .retrospective_accounting import _offline_fingerprint
from .revision_view import _decode_json

_AUDIT_DIR = "assessment-input-audit"
_DB = "audit.sqlite3"
_APP_ID = 0x42484149
_SCHEMA_VERSION = 1
_SETUP_SCHEMA_VERSION = 2
_INITIALIZATION_SCHEMA_VERSION = 3
_CANCELLATION_SCHEMA_VERSION = 4
_CANCELLATION_TRANSITION_VERSION = 5
_AUDIT_WAIT_SECONDS = _sqlite_timeout(None)
_PHASES = ("source_fixed", "before_envelope")
_SCHEMA = """CREATE TABLE input_audit (
    input_key TEXT NOT NULL,
    phase TEXT NOT NULL CHECK(phase IN ('source_fixed','before_envelope')),
    binding TEXT NOT NULL,
    observed_sha256 TEXT NOT NULL,
    decision_id TEXT NOT NULL,
    recorded_at TEXT NOT NULL,
    PRIMARY KEY (input_key, phase)
) WITHOUT ROWID"""
_SELECT = (
    "SELECT binding,observed_sha256,decision_id,recorded_at "
    "FROM main.input_audit WHERE input_key=? AND phase=?"
)
_SETUP_FAILURES = (
    "assessment_config_conflict",
    "assessment_capture_disabled",
    "assessment_source_invalid",
    "assessment_secret_registry_invalid",
    "assessment_budget_invalid",
    "plan_unavailable",
)
_SETUP_SCHEMA = f"""CREATE TABLE setup_audit (
    event_id TEXT PRIMARY KEY,
    outcome TEXT NOT NULL,
    reason TEXT,
    recorded_at TEXT NOT NULL,
    CHECK ((outcome='cancelled' AND reason IS NULL) OR
           (outcome='assessment_setup_failed' AND reason IS NOT NULL
            AND reason IN ({", ".join(repr(reason) for reason in _SETUP_FAILURES)})))
) WITHOUT ROWID"""
_SELECT_SETUP = "SELECT outcome,reason,recorded_at FROM main.setup_audit WHERE event_id=?"
_INITIALIZATION_SCHEMA = """CREATE TABLE initialization_audit (
    input_key TEXT NOT NULL,
    operation_key TEXT NOT NULL,
    setup_event_id TEXT NOT NULL UNIQUE,
    run TEXT NOT NULL UNIQUE,
    destination TEXT NOT NULL UNIQUE,
    criteria TEXT NOT NULL,
    criteria_hash TEXT NOT NULL,
    plan_audit_ref TEXT NOT NULL,
    request_sha256 TEXT NOT NULL,
    manifest_sha256 TEXT NOT NULL,
    attempt TEXT NOT NULL UNIQUE,
    PRIMARY KEY (input_key, operation_key)
) WITHOUT ROWID"""
_INITIALIZATION_FAILURE_SCHEMA = """CREATE TABLE initialization_failures (
    input_key TEXT NOT NULL,
    operation_key TEXT NOT NULL,
    code TEXT NOT NULL,
    PRIMARY KEY (input_key, operation_key, code)
) WITHOUT ROWID"""
_CANCELLATION_SCHEMA = """CREATE TABLE cancellation_audit (
    event_id TEXT NOT NULL,
    attempt INTEGER NOT NULL CHECK(attempt > 0),
    run TEXT NOT NULL,
    request_sha256 TEXT NOT NULL,
    result TEXT NOT NULL CHECK(result IN (
        'pending','unapplied','cancelled','late_failed','already_cancelled','late'
    )),
    revision INTEGER,
    CHECK ((result='late') = (revision IS NOT NULL)),
    PRIMARY KEY (event_id, attempt)
) WITHOUT ROWID"""
_CANCELLATION_PENDING = """CREATE UNIQUE INDEX cancellation_pending
ON cancellation_audit (run) WHERE result='pending'"""
_CANCELLATION_TRANSITION = """CREATE TABLE cancellation_transition (
    event_id TEXT NOT NULL,
    attempt INTEGER NOT NULL,
    run TEXT NOT NULL,
    request_sha256 TEXT NOT NULL,
    start_status TEXT CHECK(start_status IS NULL OR start_status='completed'),
    PRIMARY KEY (event_id, attempt)
) WITHOUT ROWID"""
_AFTER_END_SCHEMA = """CREATE TABLE assessment_after_end (
    run TEXT NOT NULL,
    attempt TEXT NOT NULL,
    phase TEXT NOT NULL,
    submission_sha256 TEXT NOT NULL,
    code TEXT NOT NULL CHECK(code='receipt_after_evaluation_end'),
    PRIMARY KEY (run, attempt)
) WITHOUT ROWID"""


class AssessmentInputAuditUnavailable(RuntimeError):
    code = "plan_unavailable"

    def __init__(self):
        super().__init__(self.code)


class _SetupAlreadyReserved(AssessmentSourceError):
    pass


@dataclass(frozen=True, slots=True)
class AssessmentInputBinding:
    key: str
    run_id: str
    revision: int
    expected_sha256: str
    operator_subject: str
    authority_ref: str
    scope_sha256: str


@dataclass(frozen=True, slots=True)
class AssessmentInputAudit:
    binding: AssessmentInputBinding
    phase: str
    observed_sha256: str
    decision_id: str
    recorded_at: str


@dataclass(frozen=True, slots=True)
class AssessmentSetupEvent:
    event_id: str
    outcome: str
    reason: str | None


@dataclass(frozen=True, slots=True)
class AssessmentSetupAudit:
    event: AssessmentSetupEvent
    recorded_at: str


def _require_store(condition):
    if not condition:
        raise AssessmentInputAuditUnavailable()


def _install(private, root, deadline):
    # The canonical directory is exposed only after the SQLite schema commits.
    with tempfile.TemporaryDirectory(prefix=".assessment-audit-", dir=private) as tmp:
        staging = Path(tmp)
        fd = os.open(staging / _DB, _CREATE, 0o600)
        os.close(fd)
        with closing(sqlite3.connect(staging / _DB, timeout=_sqlite_timeout(deadline))) as db, db:
            db.execute("PRAGMA synchronous=FULL")
            _limit_sqlite_wait(db, deadline)
            db.execute("BEGIN IMMEDIATE")
            db.execute(_SCHEMA)
            db.execute(f"PRAGMA application_id={_APP_ID}")
            db.execute(f"PRAGMA user_version={_SCHEMA_VERSION}")
            _limit_sqlite_wait(db, deadline)
        folder = os.open(staging, _DIRECTORY)
        try:
            os.fsync(folder)
            _check_audit_directory(private, root)
            if _exists(root, _AUDIT_DIR):
                raise AssessmentInputAuditUnavailable()
            os.rename(staging.name, _AUDIT_DIR, src_dir_fd=root, dst_dir_fd=root)
            os.fsync(root)
        finally:
            os.close(folder)


def _exists(folder, name):
    try:
        os.stat(name, dir_fd=folder, follow_symlinks=False)
    except FileNotFoundError:
        return False
    return True


def _audit_file(folder, name):
    info = os.stat(name, dir_fd=folder, follow_symlinks=False)
    _require_store(
        stat.S_ISREG(info.st_mode) and info.st_uid == os.geteuid() and info.st_nlink == 1
        and stat.S_IMODE(info.st_mode) == 0o600
    )
    return info


@contextmanager
def _audit_root(private, deadline):
    with ExitStack() as stack:
        try:
            root = stack.enter_context(_locked_private_directory(private, deadline=deadline))
        except (AssessmentSourceError, RevisionReadError, OSError) as exc:
            raise AssessmentInputAuditUnavailable() from exc
        yield root


def _check_audit_directory(path, folder):
    try:
        _same_directory(path, folder)
        _private_directory(folder)
    except (AssessmentSourceError, RevisionReadError, OSError) as exc:
        raise AssessmentInputAuditUnavailable() from exc


def _limit_sqlite_wait(db, deadline):
    db.execute(f"PRAGMA busy_timeout={int(_sqlite_timeout(deadline) * 1000)}")


def _schema_version(db):
    return db.execute("PRAGMA user_version").fetchone()[0]


@contextmanager
def _connection(private, root, deadline, *, write=False, create=False):
    if not _exists(root, _AUDIT_DIR):
        if not create:
            yield None
            return
        _install(private, root, deadline)
    directory = private / _AUDIT_DIR
    folder = os.open(_AUDIT_DIR, _DIRECTORY, dir_fd=root)
    try:
        _check_audit_directory(directory, folder)
        before = _audit_file(folder, _DB)
        _require_store(not any(_exists(folder, _DB + s) for s in ("-wal", "-shm")))
        if _exists(folder, _DB + "-journal"):
            _require_store(write)
            _audit_file(folder, _DB + "-journal")
        path = directory / _DB
        uri = path.as_uri() + ("?mode=rw" if write else "?mode=ro")
        with closing(sqlite3.connect(uri, uri=True, timeout=_sqlite_timeout(deadline))) as db, db:
            db.execute("PRAGMA trusted_schema=OFF")
            if write:
                db.execute("PRAGMA synchronous=FULL")
            _limit_sqlite_wait(db, deadline)
            if write:
                db.execute("BEGIN IMMEDIATE")
            else:
                db.execute("PRAGMA query_only=ON")
                db.execute("BEGIN")
            _require_store(db.execute("PRAGMA journal_mode").fetchone() == ("delete",))
            _require_store(db.execute("PRAGMA application_id").fetchone() == (_APP_ID,))
            version = _schema_version(db)
            _require_store(_SCHEMA_VERSION <= version <= _CANCELLATION_TRANSITION_VERSION)
            schema = [("table", "input_audit", _SCHEMA)]
            if version >= _SETUP_SCHEMA_VERSION:
                schema.append(("table", "setup_audit", _SETUP_SCHEMA))
            if version >= _INITIALIZATION_SCHEMA_VERSION:
                schema.append(("table", "initialization_audit", _INITIALIZATION_SCHEMA))
                schema.append(("table", "initialization_failures", _INITIALIZATION_FAILURE_SCHEMA))
            if version >= _CANCELLATION_SCHEMA_VERSION:
                schema.extend((
                    ("table", "cancellation_audit", _CANCELLATION_SCHEMA),
                    ("index", "cancellation_pending", _CANCELLATION_PENDING),
                    ("table", "assessment_after_end", _AFTER_END_SCHEMA),
                ))
            if version >= _CANCELLATION_TRANSITION_VERSION:
                schema.append(("table", "cancellation_transition", _CANCELLATION_TRANSITION))
            _require_store(db.execute(
                "SELECT type,name,sql FROM main.sqlite_schema "
                "WHERE sql IS NOT NULL ORDER BY type,name",
            ).fetchall() == sorted(schema))
            yield db
            _check_audit_directory(directory, folder)
            _check_audit_directory(private, root)
            _require_store(os.path.samestat(_audit_file(folder, _DB), before))
            _limit_sqlite_wait(db, deadline)
    finally:
        os.close(folder)


def _verified_copy(private, root, binding):
    name, encoded, args = _source_binding(
        binding.key, binding.run_id, binding.revision, binding.expected_sha256,
    )
    try:
        path = private / name / _ARCHIVE
        before = _source_fingerprints(path)
        fixed = _replay_copy(private, root, name, encoded, args)
        _require(_source_fingerprints(path) == before)
        return fixed, before
    except (OSError, RevisionReadError, ValueError, TypeError):
        raise AssessmentSourceError() from None


def _source_fingerprints(path):
    return _offline_fingerprint(path), _fingerprint(path.with_name(_BINDING).lstat())


def _check_source(path, fingerprint):
    try:
        _require(_source_fingerprints(path) == fingerprint)
    except (OSError, RevisionReadError):
        raise AssessmentSourceError() from None


def _row(db, key, phase):
    return db.execute(_SELECT, (key, phase)).fetchone()


def _record(db, binding, phase, source):
    encoded = canonical(asdict(binding))
    facts = (encoded, source.snapshot_sha256, source.decision_id)
    if phase == "before_envelope":
        prior = _row(db, binding.key, "source_fixed")
        _require(prior is not None and prior[:3] == facts)
    existing = _row(db, binding.key, phase)
    if existing is not None:
        _require(existing[:3] == facts)
        return AssessmentInputAudit(binding, phase, *existing[1:])
    when = datetime.now(UTC).isoformat()
    db.execute(
        "INSERT INTO main.input_audit VALUES (?,?,?,?,?,?)", (binding.key, phase, *facts, when),
    )
    return AssessmentInputAudit(binding, phase, *facts[1:], when)


def _verify_authority(value, verify):
    try:
        authorized = verify(value)
    except AssessmentSourceError:
        raise AssessmentSourceError() from None
    except Exception:
        raise AssessmentInputAuditUnavailable() from None
    _require(authorized is True)


def _record_assessment_input_audit(
    private_directory, binding: AssessmentInputBinding, *, phase: str,
    verify_operator_authority: Callable[[AssessmentInputBinding], bool],
):
    """Record one observation before evaluation creation.

    Only an internal caller with an independently authenticated operator grant
    may supply the authority check. It must check this exact binding, including
    scope, and hold that authority through commit. The record grants no approval.
    Call again at the envelope boundary to record the fresh hash.
    """
    _require(isinstance(binding, AssessmentInputBinding) and phase in _PHASES)
    _require(all(_text(value) for value in (binding.operator_subject, binding.authority_ref)))
    _require(_sha256_text(binding.scope_sha256) and callable(verify_operator_authority))
    try:
        private = Path(private_directory).absolute()
        deadline = time.monotonic() + _AUDIT_WAIT_SECONDS
        with _audit_root(private, deadline) as root:
            fixed, fingerprint = _verified_copy(private, root, binding)
            _verify_authority(binding, verify_operator_authority)
            with _connection(
                private, root, deadline, write=True, create=phase == "source_fixed",
            ) as db:
                _require(db is not None)
                result = _record(db, binding, phase, fixed.source)
                _check_source(fixed.path, fingerprint)
            return result
    except (OSError, sqlite3.Error, RevisionReadError) as exc:
        raise AssessmentInputAuditUnavailable() from exc


def _read_assessment_input_audit(private_directory, *, key, phase):
    """Read a prior observation in access-restricted storage."""
    _require(_text(key) and phase in _PHASES)
    try:
        private = Path(private_directory).absolute()
        deadline = time.monotonic() + _AUDIT_WAIT_SECONDS
        with _audit_root(private, deadline) as root, _connection(private, root, deadline) as db:
            row = _row(db, key, phase) if db is not None else None
            if row is None:
                return None
            _require_store(all(_text(value) for value in row))
            binding = AssessmentInputBinding(**_decode_json(row[0].encode()))
            _require_store(binding.key == key and binding.expected_sha256 == row[1])
            return AssessmentInputAudit(binding, phase, *row[1:])
    except (OSError, sqlite3.Error, RevisionReadError, TypeError) as exc:
        raise AssessmentInputAuditUnavailable() from exc


def _initialization_row(db, key, operation):
    if _schema_version(db) < _INITIALIZATION_SCHEMA_VERSION:
        return None
    row = db.execute(
        "SELECT run,destination,criteria,criteria_hash,plan_audit_ref,request_sha256,"
        "manifest_sha256,attempt FROM main.initialization_audit "
        "WHERE input_key=? AND operation_key=?",
        (key, operation),
    ).fetchone()
    if row is not None:
        _require_store(all(_text(value) for value in row))
        _require_store(all(_sha256_text(row[i]) for i in (3, 5, 6)))
        _require_store(all(re.fullmatch(r"[0-9a-f]{32}", row[i]) for i in (0, 7)))
    return row


def _reserve_initialization(db, key, operation, setup_event_id, facts):
    """Store the approved input and first manifest ID before any public write."""
    version = _schema_version(db)
    if version == _SCHEMA_VERSION:
        db.execute(_SETUP_SCHEMA)
    if version < _INITIALIZATION_SCHEMA_VERSION:
        db.execute(_INITIALIZATION_SCHEMA)
        db.execute(_INITIALIZATION_FAILURE_SCHEMA)
        db.execute(f"PRAGMA user_version={_INITIALIZATION_SCHEMA_VERSION}")
    if db.execute(
        "SELECT 1 FROM main.initialization_audit WHERE destination=? OR setup_event_id=?",
        (facts[1], setup_event_id),
    ).fetchone() is not None:
        return None
    attempt = token_hex(16)
    db.execute(
        "INSERT INTO main.initialization_audit VALUES (?,?,?,?,?,?,?,?,?,?,?)",
        (key, operation, setup_event_id, *facts, attempt),
    )
    return attempt


def _require_event_id(event_id):
    _require(isinstance(event_id, str) and re.fullmatch(r"[0-9a-f]{32}", event_id) is not None)


def _prepare_cancellation_audit(db):
    version = _schema_version(db)
    _require_store(version >= _INITIALIZATION_SCHEMA_VERSION)
    if version == _INITIALIZATION_SCHEMA_VERSION:
        db.execute(_CANCELLATION_SCHEMA)
        db.execute(_CANCELLATION_PENDING)
        db.execute(_AFTER_END_SCHEMA)
        db.execute(f"PRAGMA user_version={_CANCELLATION_SCHEMA_VERSION}")


def _setup_row(db, event_id):
    row = db.execute(_SELECT_SETUP, (event_id,)).fetchone()
    if row is None:
        return None
    outcome, reason, recorded_at = row
    _require_store(
        _text(recorded_at) and (
            (outcome == "cancelled" and reason is None)
            or (outcome == "assessment_setup_failed" and reason in _SETUP_FAILURES)
        )
    )
    return AssessmentSetupAudit(AssessmentSetupEvent(event_id, outcome, reason), recorded_at)


def _record_assessment_setup_audit(
    private_directory, *, event_id: str, confirmed_failures: tuple[str, ...] = (),
    cancelled: bool = False, verify_event_authority: Callable[[AssessmentSetupEvent], bool],
):
    """Record a terminal pre-freeze setup event from a trusted internal caller.

    The caller owns the stable random event ID and confirms the facts before
    calling. A transient dependency failure belongs in confirmed_failures only
    when the caller has finalized the attempt as plan_unavailable. The verifier
    checks the exact event and holds its audit authority through commit. It
    cannot reenter this store. No evaluation or source verification is created.
    """
    _require_event_id(event_id)
    _require(
        type(cancelled) is bool and type(confirmed_failures) is tuple
        and all(type(reason) is str and reason in _SETUP_FAILURES for reason in confirmed_failures)
        and cancelled != bool(confirmed_failures) and callable(verify_event_authority)
    )
    reason = next((code for code in _SETUP_FAILURES if code in confirmed_failures), None)
    event = AssessmentSetupEvent(
        event_id, "cancelled" if cancelled else "assessment_setup_failed", reason,
    )
    try:
        private = Path(private_directory).absolute()
        deadline = time.monotonic() + _AUDIT_WAIT_SECONDS
        with _audit_root(private, deadline) as root:
            _verify_authority(event, verify_event_authority)
            with _connection(private, root, deadline, write=True, create=True) as db:
                if _schema_version(db) == _SCHEMA_VERSION:
                    db.execute(_SETUP_SCHEMA)
                    db.execute(f"PRAGMA user_version={_SETUP_SCHEMA_VERSION}")
                existing = _setup_row(db, event_id)
                if existing is not None:
                    _require(existing.event == event)
                    return existing
                if _schema_version(db) >= _INITIALIZATION_SCHEMA_VERSION and db.execute(
                    "SELECT 1 FROM main.initialization_audit WHERE setup_event_id=?",
                    (event_id,),
                ).fetchone() is not None:
                    raise _SetupAlreadyReserved()
                when = datetime.now(UTC).isoformat()
                db.execute(
                    "INSERT INTO main.setup_audit VALUES (?,?,?,?)",
                    (event_id, event.outcome, reason, when),
                )
                return AssessmentSetupAudit(event, when)
    except (OSError, sqlite3.Error, RevisionReadError) as exc:
        raise AssessmentInputAuditUnavailable() from exc


def _read_assessment_setup_audit(private_directory, *, event_id: str):
    """Read a past event for an authorized internal auditor."""
    _require_event_id(event_id)
    try:
        private = Path(private_directory).absolute()
        deadline = time.monotonic() + _AUDIT_WAIT_SECONDS
        with _audit_root(private, deadline) as root, _connection(private, root, deadline) as db:
            if db is None or _schema_version(db) == _SCHEMA_VERSION:
                return None
            return _setup_row(db, event_id)
    except (OSError, sqlite3.Error, RevisionReadError) as exc:
        raise AssessmentInputAuditUnavailable() from exc
