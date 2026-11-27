"""Recover and cancel an approved offline evaluation through its private reservation."""

import os
import sqlite3
import stat
import time
from contextlib import closing, contextmanager
from dataclasses import dataclass
from pathlib import Path

from base_harness.errors import RevisionReadError, TrafficSchemaError, TrafficStoreBusy
from base_harness.run_db import MAX_REPORT, RunDB, active_connection
from base_harness.settlement import IntegrityError, canonical, digest, identity
from base_harness.sqlite_snapshot import lock_private_directory

from .assessment_initialization import (
    ARCHIVE_VERSION,
    VERSION,
    ApprovedAssessmentInitialization,
    AssessmentInitialization,
    _check,
    _expected_schema,
    _initialize,
    _read_phases,
    _verify_snapshot,
)
from .report import assessment_input_audit as audit
from .report.assessment_source import _require, _sha256_text, _text
from .report.assessment_source_store import _private_directory, _same_directory
from .report.revision_view import _decode_json, open_directory

_PHASES = ("assessment", "review")


@dataclass(frozen=True, slots=True, repr=False)
class CancellationAuthority:
    request: ApprovedAssessmentInitialization
    event_id: str
    operator_subject: str
    run_id: str | None


@dataclass(frozen=True, slots=True)
class AssessmentCancellation:
    status: str
    exit_code: int
    initialization: AssessmentInitialization | None = None
    revision: int | None = None
    json_report: bytes | None = None
    markdown: bytes | None = None


@dataclass(frozen=True, slots=True)
class AssessmentPhaseStart:
    allowed: bool
    exit_code: int | None = None


@contextmanager
def _caller_lock(private, key, operation):
    """A separate file lock serializes cancel callers across both SQLite stores."""
    try:
        with open_directory(private) as root:
            _private_directory(root)
            name = ".assessment-cancel-" + identity([key, operation])
            fd = os.open(
                name,
                os.O_RDWR | os.O_CREAT | os.O_NOFOLLOW | os.O_NONBLOCK,
                0o600,
                dir_fd=root,
            )
            try:
                info = os.fstat(fd)
                audit._require_store(
                    stat.S_ISREG(info.st_mode)
                    and info.st_uid == os.geteuid()
                    and info.st_nlink == 1
                    and stat.S_IMODE(info.st_mode) == 0o600,
                )
                lock_private_directory(fd, time.monotonic() + audit._AUDIT_WAIT_SECONDS)
                _same_directory(private, root)
                audit._require_store(
                    os.path.samestat(
                        info,
                        os.stat(name, dir_fd=root, follow_symlinks=False),
                    )
                )
                yield
            finally:
                os.close(fd)
    except OSError:
        raise audit.AssessmentInputAuditUnavailable() from None


@contextmanager
def _audit_db(private, *, write=False):
    deadline = time.monotonic() + audit._AUDIT_WAIT_SECONDS
    try:
        with (
            audit._audit_root(private, deadline) as root,
            audit._connection(
                private,
                root,
                deadline,
                write=write,
            ) as db,
        ):
            yield db
    except (OSError, sqlite3.Error, RevisionReadError):
        raise audit.AssessmentInputAuditUnavailable() from None


def _load(load, key, operation):
    try:
        loaded = load(key, operation)
    except Exception:
        raise audit.AssessmentInputAuditUnavailable() from None
    _require(isinstance(loaded, tuple) and len(loaded) == 2)
    destination, request = loaded
    _require(
        isinstance(destination, (Path, str))
        and isinstance(request, ApprovedAssessmentInitialization)
        and isinstance(request.binding, audit.AssessmentInputBinding)
        and (request.binding.key, request.operation_key) == (key, operation),
    )
    destination = Path(destination)
    _require(destination.name not in ("", ".", "..") and "\x00" not in str(destination))
    return destination.parent.resolve() / destination.name, request


def _reservation(private, key, operation):
    with _audit_db(private) as db:
        return audit._initialization_row(db, key, operation) if db is not None else None


def _verify_cancel(request, event, subject, run, verify):
    audit._verify_authority(CancellationAuthority(request, event, subject, run), verify)


def _setup_cancel(private, request, event_id, operator, verify):
    def verify_setup(event):
        if event != audit.AssessmentSetupEvent(request.setup_event_id, "cancelled", None):
            return False
        _verify_cancel(request, event_id, operator, None, verify)
        return True

    audit._record_assessment_setup_audit(
        private,
        event_id=request.setup_event_id,
        cancelled=True,
        verify_event_authority=verify_setup,
    )


def _event_row(db, run, event_id, request_hash):
    event = db.execute(
        "SELECT run,request_sha256,attempt,result,revision FROM main.cancellation_audit "
        "WHERE event_id=? ORDER BY attempt DESC LIMIT 1",
        (event_id,),
    ).fetchone()
    _require(event is None or event[:2] == (run, request_hash))
    return event


def _audit_state(private, run, event_id, request_hash):
    with _audit_db(private) as db:
        audit._require_store(db is not None)
        version = audit._schema_version(db)
        if version < audit._CANCELLATION_SCHEMA_VERSION:
            return None, None, False
        event = _event_row(db, run, event_id, request_hash)
        pending = db.execute(
            "SELECT event_id,attempt,run,request_sha256 FROM main.cancellation_audit "
            "WHERE run=? AND result='pending'",
            (run,),
        ).fetchone()
        verified = False
        if pending is not None and version >= audit._CANCELLATION_TRANSITION_VERSION:
            transition = db.execute(
                "SELECT run,request_sha256,start_status FROM main.cancellation_transition "
                "WHERE event_id=? AND attempt=?", pending[:2],
            ).fetchone()
            _require(transition is None or (
                transition[:2] == pending[2:] and transition[2] in (None, "completed")
            ))
            verified = transition is not None
        winners = db.execute(
            "SELECT 1 FROM main.cancellation_audit WHERE run=? AND result='cancelled' LIMIT 2",
            (run,),
        ).fetchall()
        _require(len(winners) <= 1)
        return event, (pending[:2], verified) if pending else None, bool(winners)


def _begin_intent(private, run, event_id, request_hash, prior, start_status):
    with _audit_db(private, write=True) as db:
        audit._require_store(db is not None)
        audit._prepare_cancellation_audit(db)
        if audit._schema_version(db) < audit._CANCELLATION_TRANSITION_VERSION:
            db.execute(audit._CANCELLATION_TRANSITION)
            db.execute(f"PRAGMA user_version={audit._CANCELLATION_TRANSITION_VERSION}")
        _require(db.execute(
            "SELECT 1 FROM main.cancellation_audit WHERE run=? AND result='cancelled'", (run,),
        ).fetchone() is None)
        attempt = 1 if prior is None else prior[2] + 1
        db.execute(
            "INSERT INTO main.cancellation_audit VALUES (?,?,?,?, 'pending', NULL)",
            (event_id, attempt, run, request_hash),
        )
        db.execute(
            "INSERT INTO main.cancellation_transition VALUES (?,?,?,?,?)",
            (event_id, attempt, run, request_hash, start_status),
        )
        return event_id, attempt


def _finish_intent(private, run, intent, outcome, revision=None):
    with _audit_db(private, write=True) as db:
        audit._require_store(db is not None)
        if outcome == "cancelled":
            _require(audit._schema_version(db) >= audit._CANCELLATION_TRANSITION_VERSION)
            _require(db.execute(
                "SELECT 1 FROM main.cancellation_audit AS a JOIN main.cancellation_transition AS t "
                "USING(event_id,attempt,run,request_sha256) "
                "WHERE a.run=? AND a.event_id=? AND a.attempt=? AND a.result='pending' "
                "AND NOT EXISTS (SELECT 1 FROM main.cancellation_audit AS winner "
                "WHERE winner.run=a.run AND winner.result='cancelled')",
                (run, *intent),
            ).fetchone() is not None)
        changed = db.execute(
            "UPDATE main.cancellation_audit SET result=?, revision=? "
            "WHERE run=? AND event_id=? AND attempt=? AND result='pending'",
            (outcome, revision, run, *intent),
        ).rowcount
        audit._require_store(changed == 1)


def _record_outcome(private, run, event_id, request_hash, prior, outcome, revision):
    with _audit_db(private, write=True) as db:
        audit._require_store(db is not None)
        audit._prepare_cancellation_audit(db)
        db.execute(
            "INSERT INTO main.cancellation_audit VALUES (?,?,?,?,?,?)",
            (event_id, 1 if prior is None else prior[2] + 1, run, request_hash, outcome, revision),
        )


@contextmanager
def _write(path, info, *, checkpoint_on_noop=True):
    # mode=rw preserves an absent target. Keep the inode check ahead of SQLite writes.
    _check(active_connection(path) is None and stat.S_ISREG(info.st_mode))
    _check(os.path.samestat(info, path.lstat()), "publication_conflict")
    _check(
        not any(Path(str(path) + suffix).is_symlink() for suffix in ("-wal", "-shm", "-journal"))
    )
    wal, shm = (Path(str(path) + suffix) for suffix in ("-wal", "-shm"))
    clean_empty_sidecars = not checkpoint_on_noop and not (wal.exists() or shm.exists())
    with (
        closing(
            sqlite3.connect(
                path.as_uri() + "?mode=rw",
                uri=True,
                timeout=audit._AUDIT_WAIT_SECONDS,
            )
        ) as db,
        db,
    ):
        db.setconfig(sqlite3.SQLITE_DBCONFIG_NO_CKPT_ON_CLOSE, True)
        db.setlimit(sqlite3.SQLITE_LIMIT_LENGTH, 2 * MAX_REPORT + (2 << 20))
        db.execute("PRAGMA trusted_schema=OFF")
        db.execute("PRAGMA synchronous=FULL")
        db.execute("BEGIN IMMEDIATE")
        _check(os.path.samestat(info, path.lstat()), "publication_conflict")
        _check(db.execute("PRAGMA main.journal_mode").fetchone() == ("wal",))
        # Let SQLite remove sidecars created by an empty transaction, even
        # on rollback. Preserve a pre-existing WAL on a no-op.
        if clean_empty_sidecars and wal.stat().st_size == 0:
            db.setconfig(sqlite3.SQLITE_DBCONFIG_NO_CKPT_ON_CLOSE, False)
        try:
            yield db
            _check(os.path.samestat(info, path.lstat()), "publication_conflict")
        except BaseException:
            # Preserve ordinary rollback behavior for an actual write.
            if db.total_changes:
                db.setconfig(sqlite3.SQLITE_DBCONFIG_NO_CKPT_ON_CLOSE, True)
            raise
        if checkpoint_on_noop or db.total_changes:
            db.setconfig(sqlite3.SQLITE_DBCONFIG_NO_CKPT_ON_CLOSE, False)


def _published_response(db, initialization, revision):
    row = db.execute(
        "SELECT meta,json,markdown FROM main.public_reports WHERE revision=?",
        (revision,),
    ).fetchone()
    _check(row is not None, "publication_metadata_invalid")
    meta, report, markdown = row
    _check(
        type(meta) is str
        and all(type(blob) is bytes and len(blob) <= MAX_REPORT for blob in (report, markdown)),
        "publication_metadata_invalid",
    )
    metadata = _decode_json(meta.encode())
    document = _decode_json(report)
    _check(
        metadata.get("json_sha256") == digest(report)
        and metadata.get("markdown_sha256") == digest(markdown),
        "publication_metadata_invalid",
    )
    _check(
        document.get("run_id") == initialization.run_id
        and type(document.get("revision")) is int
        and document["revision"] == revision
        and type(document.get("exit_code")) is int
        and 0 <= document["exit_code"] <= 255,
    )
    return AssessmentCancellation(
        "published", document["exit_code"], initialization, revision, report, markdown
    )


def _resolved(db, initialization, head, outcome, revision):
    if outcome == "late":
        _check(type(head) is int and type(revision) is int and 0 <= revision <= head)
        return _published_response(db, initialization, revision)
    if outcome == "late_failed":
        return AssessmentCancellation("failed", 1, initialization)
    audit._require_store(outcome in ("cancelled", "already_cancelled"))
    return AssessmentCancellation("cancelled", 130, initialization)


def _outcome_without_transition(head, status):
    if head is not None:
        return "late"
    if status == "failed":
        return "late_failed"
    if status == "cancelled":
        return "already_cancelled"
    return None


def _cancel_phases(phases):
    if phases["assessment"] != "ok" or phases["review"] is None:
        phases["review"] = "cancelled"
    if phases["assessment"] is None:
        phases["assessment"] = "cancelled"
    return phases


def _commit_cancel(path, info, prepared):
    with _write(path, info, checkpoint_on_noop=False) as db:
        head, status, phases = _verify_snapshot(db, prepared, _expected_schema())
        _require(status != "cancelled")
        outcome = _outcome_without_transition(head, status)
        if outcome is not None:
            return outcome, _resolved(db, prepared.result, head, outcome, head)
        changed = db.execute(
            "UPDATE main.runs SET evaluation_status='cancelled', evaluation_phases=? "
            "WHERE run=? AND version=? AND evaluation_status IS ?",
            (canonical(_cancel_phases(phases)), prepared.result.run_id, VERSION, status),
        ).rowcount
        _check(changed == 1)
        return "cancelled", AssessmentCancellation("cancelled", 130, prepared.result)


def _cancel_installed(private, path, prepared, event_id, request_hash):
    run = prepared.result.run_id
    info = path.lstat()
    event, pending, winner = _audit_state(private, run, event_id, request_hash)
    finished = None
    with RunDB(path).connect(private_read=True) as db:
        db.execute("BEGIN")
        head, status, _ = _verify_snapshot(db, prepared, _expected_schema())
        _require(not winner or status == "cancelled")
        _require(status != "cancelled" or winner or (pending is not None and pending[1]))

        observed_outcome = _outcome_without_transition(head, status)
        if pending is not None:
            intent, verified = pending
            if status == "cancelled" and not winner and verified:
                pending_outcome = "cancelled"
            else:
                pending_outcome = observed_outcome or "unapplied"
            revision = head if pending_outcome == "late" else None
            if revision is not None:
                _published_response(db, prepared.result, revision)
            finished = intent, pending_outcome, revision
            if intent[0] == event_id:
                event = (run, request_hash, intent[1], pending_outcome, revision)

        replay = event is not None and event[3] != "unapplied"
        outcome, revision = (event[3], event[4]) if replay else (observed_outcome, head)
        response = (
            _resolved(db, prepared.result, head, outcome, revision) if outcome is not None else None
        )
    _check(os.path.samestat(info, path.lstat()), "publication_conflict")
    if finished is not None:
        _finish_intent(private, run, *finished)
    if response is not None:
        if not replay:
            _record_outcome(private, run, event_id, request_hash, event, outcome, response.revision)
        return response

    intent = _begin_intent(private, run, event_id, request_hash, event, status)
    outcome, response = _commit_cancel(path, info, prepared)
    _finish_intent(private, run, intent, outcome, response.revision)
    return response


def cancel_assessment(
    private_directory,
    input_key,
    operation_key,
    *,
    event_id,
    operator_subject,
    load_approved_input,
    verify_initialization_authority,
    verify_cancellation_authority,
) -> AssessmentCancellation:
    """Restore fixed inputs through the caller's durable private-keyed loader.

    The loader returns (destination, approved initialization request) or None
    for a confirmed absence. The caller saves it before reservation. Separate
    initialization and cancellation verifiers hold their respective exact
    authority through the relevant commits. No callback may reenter its lock.
    """
    _require(all(_text(value) for value in (input_key, operation_key, operator_subject)))
    audit._require_event_id(event_id)
    _require(
        all(
            callable(callback)
            for callback in (
                load_approved_input,
                verify_initialization_authority,
                verify_cancellation_authority,
            )
        )
    )
    private = Path(private_directory).absolute()
    with _caller_lock(private, input_key, operation_key):
        path, request = _load(load_approved_input, input_key, operation_key)
        reservation = _reservation(private, input_key, operation_key)
        if reservation is None:
            try:
                _setup_cancel(
                    private, request, event_id, operator_subject, verify_cancellation_authority
                )
            except audit._SetupAlreadyReserved:
                reservation = _reservation(private, input_key, operation_key)
                _require(reservation is not None)
            else:
                return AssessmentCancellation("cancelled", 130)
        run = reservation[0]
        _verify_cancel(request, event_id, operator_subject, run, verify_cancellation_authority)
        request_hash = identity([input_key, operation_key, run, event_id, operator_subject])
        with _audit_db(private) as db:
            audit._require_store(db is not None)
            if audit._schema_version(db) >= audit._CANCELLATION_SCHEMA_VERSION:
                _event_row(db, run, event_id, request_hash)
        prepared = _initialize(
            private,
            path,
            request,
            verify_initialization_authority,
            require_reserved=True,
        )
        try:
            return _cancel_installed(private, path, prepared, event_id, request_hash)
        except (RevisionReadError, TrafficSchemaError):
            raise IntegrityError("publication_projection_mismatch") from None
        except (OSError, sqlite3.Error, TrafficStoreBusy):
            raise audit.AssessmentInputAuditUnavailable() from None


def _phase_state(db, initialization):
    run = initialization.run_id
    owner = db.execute("SELECT run,version,head FROM main.archive WHERE singleton=1").fetchone()
    _check(owner is not None and owner[:2] == (run, ARCHIVE_VERSION), "publication_conflict")
    row = db.execute(
        "SELECT version,criteria_hash,evaluation_status,evaluation_phases "
        "FROM main.runs WHERE run=?",
        (run,),
    ).fetchone()
    _check(row is not None and row[:2] == (VERSION, initialization.criteria_sha256))
    receipt = db.execute(
        "SELECT attempt,claimed,origin,completed,"
        "CASE WHEN length(data)<=1048576 THEN data END FROM main.receipts "
        "WHERE run=? AND seq=1 AND artifact='reviewed_evidence_manifest' "
        "AND disposition='accepted'",
        (run,),
    ).fetchone()
    _check(
        receipt is not None
        and receipt[:4] == (initialization.attempt, initialization.manifest_sha256, run, 1)
        and isinstance(receipt[4], bytes)
        and digest(receipt[4]) == initialization.manifest_sha256
    )
    return owner[2], row[2], _read_phases(row[3], row[2])


def assessment_phase_start(path, initialization, phase) -> AssessmentPhaseStart:
    """Read committed state immediately before one evaluation or review call."""
    _require(phase in _PHASES)
    with RunDB(path).connect(private_read=True) as db:
        db.execute("BEGIN")
        head, status, phases = _phase_state(db, initialization)
    allowed = (
        head is None
        and status is None
        and phases[phase] is None
        and (phase == "assessment" or phases["assessment"] == "ok")
    )
    return AssessmentPhaseStart(allowed, 130 if status == "cancelled" else None)


def accept_assessment_phase_result(
    private_directory,
    path,
    initialization,
    *,
    phase,
    attempt,
    submission_sha256,
    receive,
):
    """Serialize result admission with cancellation before the receipt writer.

    The caller verifies the phase and submission authority. The supplied
    receipt writer owns validation and stages its writes in the active
    transaction without committing it. This adapter owns only the pre-cutoff
    cancellation/failed gate, and leaves ordinary and post-cutoff receipt
    handling to that writer.
    """
    _require(phase in _PHASES and _sha256_text(submission_sha256) and callable(receive))
    audit._require_event_id(attempt)
    private = Path(private_directory).absolute()
    path = Path(path).absolute()
    facts = (initialization.run_id, attempt, phase, submission_sha256)
    with _caller_lock(private, "assessment-result-" + initialization.run_id, attempt):
        with _audit_db(private) as db:
            audit._require_store(db is not None)
            if audit._schema_version(db) >= audit._CANCELLATION_SCHEMA_VERSION:
                existing = _after_end_row(db, facts)
                if existing is not None:
                    _require(existing == facts[2:])
                    return "receipt_after_evaluation_end"
        with _write(path, path.lstat()) as db:
            head, status, _ = _phase_state(db, initialization)
            submitted = db.execute(
                "SELECT 1 FROM main.receipts WHERE run=? AND attempt=?",
                facts[:2],
            ).fetchone()
            if submitted is not None or head is not None or status not in ("cancelled", "failed"):
                return receive(db)
        _record_after_end(private, facts)
        return "receipt_after_evaluation_end"


def _after_end_row(db, facts):
    return db.execute(
        "SELECT phase,submission_sha256 FROM main.assessment_after_end WHERE run=? AND attempt=?",
        facts[:2],
    ).fetchone()


def _record_after_end(private, facts):
    with _audit_db(private, write=True) as db:
        audit._require_store(db is not None)
        audit._prepare_cancellation_audit(db)
        db.execute(
            "INSERT OR IGNORE INTO main.assessment_after_end "
            "VALUES (?,?,?,?,'receipt_after_evaluation_end')",
            facts,
        )
        _require(_after_end_row(db, facts) == facts[2:])
