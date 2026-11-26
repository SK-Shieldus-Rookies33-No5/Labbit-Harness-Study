"""Internal private audit storage for fixed assessment inputs."""

import os
import sqlite3
import stat
import tempfile
import time
from collections.abc import Callable
from contextlib import ExitStack, closing, contextmanager
from dataclasses import asdict, dataclass
from datetime import UTC, datetime
from pathlib import Path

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


class AssessmentInputAuditUnavailable(RuntimeError):
    code = "plan_unavailable"

    def __init__(self):
        super().__init__(self.code)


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
            _require_store(db.execute("PRAGMA user_version").fetchone() == (_SCHEMA_VERSION,))
            _require_store(db.execute(
                "SELECT type,name,sql FROM main.sqlite_schema",
            ).fetchall() == [("table", "input_audit", _SCHEMA)])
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
            try:
                authorized = verify_operator_authority(binding)
            except AssessmentSourceError:
                raise AssessmentSourceError() from None
            except Exception:
                raise AssessmentInputAuditUnavailable() from None
            _require(authorized is True)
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
