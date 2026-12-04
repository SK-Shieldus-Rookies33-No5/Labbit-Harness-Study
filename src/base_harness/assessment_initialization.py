"""Initialize one offline evaluation from independently approved private inputs."""

import os
import re
import sqlite3
import stat
import time
from collections.abc import Callable
from contextlib import closing
from dataclasses import asdict, dataclass
from pathlib import Path
from secrets import token_hex

from base_harness.errors import RevisionReadError, TrafficSchemaError, TrafficStoreBusy
from base_harness.run_db import VERSION as ARCHIVE_VERSION
from base_harness.run_db import RunDB, active_connection, review_identifier
from base_harness.settlement import REVIEWED_EVIDENCE_VERSION as VERSION
from base_harness.settlement import IntegrityError, canonical, digest, identity
from base_harness.sqlite_snapshot import lock_private_directory
from base_harness.traffic.store import _verify_traffic_schema, prepare_traffic_schema

from .report import assessment_input_audit as audit
from .report.assessment_projection import (
    AssessmentEvidenceProjection,
    AssessmentSecretRegistryError,
    _check_public_projection,
    _project_with_registry,
    _traffic_columns,
    _validate_declared_secrets,
)
from .report.assessment_scope import (
    AssessmentScopePoint,
    AssessmentSourceScope,
    select_assessment_source,
)
from .report.assessment_source import _KINDS, AssessmentSourceError, _require, _sha256_text, _text
from .report.assessment_source_store import _DIRECTORY
from .report.revision_view import _decode_json, _json_equal

_MANIFEST = "reviewed_evidence_manifest"
_ASSESSMENT = "reviewed_assessment"
_REVIEW = "reviewed_review"
_TERMINAL = "reviewed_terminal_facts"
_ARTIFACTS = (_MANIFEST, _ASSESSMENT, _REVIEW, _TERMINAL)
_CONFLICT = "publication_conflict"
_MISMATCH = "publication_projection_mismatch"
_METADATA = "publication_metadata_invalid"
_MAX_ENVELOPE = 1 << 20
_MAX_RECEIPTS = 4096
_PENDING_PHASES = canonical({"assessment": None, "review": None})
_SIDECARS = ("-journal", "-wal", "-shm")
_SCHEMA = (
    "CREATE TABLE main.reviewed_evidence_copies (run TEXT NOT NULL, kind TEXT NOT NULL, "
    "id TEXT NOT NULL, worker_run_id TEXT, sha256 TEXT NOT NULL, data BLOB NOT NULL)",
    "CREATE UNIQUE INDEX main.reviewed_copy_worker ON reviewed_evidence_copies "
    "(run,kind,id,worker_run_id) WHERE worker_run_id IS NOT NULL",
    "CREATE UNIQUE INDEX main.reviewed_copy_run ON reviewed_evidence_copies "
    "(run,kind,id) WHERE worker_run_id IS NULL",
    "CREATE UNIQUE INDEX main.reviewed_receipt_attempt ON receipts (run,attempt)",
    "CREATE UNIQUE INDEX main.reviewed_receipt_terminal ON receipts (run) "
    "WHERE artifact='reviewed_terminal_facts' AND disposition='accepted'",
)


@dataclass(frozen=True, slots=True, repr=False)
class ApprovedAssessmentInitialization:
    """Inputs held by an internal caller with independently verified private records."""

    binding: audit.AssessmentInputBinding
    operation_key: str
    setup_event_id: str
    plan_audit_ref: str
    criteria: bytes
    approved_scope: AssessmentSourceScope
    requested_scope: frozenset[AssessmentScopePoint]
    declared_secrets: tuple[str, ...]


@dataclass(frozen=True, slots=True)
class AssessmentInitialization:
    run_id: str
    criteria_sha256: str
    manifest_sha256: str
    attempt: str


class AssessmentSetupCancelled(RuntimeError):
    """An authenticated setup attempt was cancelled before approval."""

    exit_code = 130

    def __init__(self):
        super().__init__("cancelled")


class _ReservedProjectionMismatch(IntegrityError):
    def __init__(self):
        super().__init__(_MISMATCH)


@dataclass(frozen=True, slots=True, repr=False)
class _Prepared:
    result: AssessmentInitialization
    plan_id: str
    criteria: str
    terminal: str
    manifest: bytes
    projected: AssessmentEvidenceProjection
    fixed_path: Path
    source_fingerprint: tuple


def _check(condition, code=_MISMATCH):
    if not condition:
        raise IntegrityError(code)


def _criteria(request, source):
    raw = request.criteria
    try:
        _check(type(raw) is bytes and len(raw) <= _MAX_ENVELOPE)
        plan = _decode_json(raw)
        _check(
            canonical(plan).encode() == raw
            and set(plan)
            == {
                "mode",
                "source_run_id",
                "source_revision",
                "source_snapshot_sha256",
                "plan_id",
                "plan_sha256",
                "approved",
                "policy_version",
                "allowed_hosts",
                "allowed_paths",
                "steps",
                "private_commitment",
            }
        )
        _check(plan["mode"] == "reviewed_evidence_v1" and plan["approved"] is True)
        _check(type(plan["policy_version"]) is int and plan["policy_version"] == 1)
        _check(
            review_identifier(plan["plan_id"])
            and _sha256_text(plan["private_commitment"])
            and plan["source_run_id"] == source.run_id
            and type(plan["source_revision"]) is int
            and plan["source_revision"] == source.revision
            and plan["source_snapshot_sha256"] == source.snapshot_sha256
            and plan["plan_sha256"]
            == identity({k: v for k, v in plan.items() if k != "plan_sha256"})
        )
        for key, alphabet in (
            ("allowed_hosts", r"[A-Za-z0-9._*:\[\]{}$%-]{1,253}"),
            ("allowed_paths", r"[A-Za-z0-9._*/{}$%+~,:=()\[\]-]{1,2048}"),
        ):
            tokens = plan[key]
            _check(
                type(tokens) is list
                and all(type(token) is str and re.fullmatch(alphabet, token) for token in tokens)
                and len(tokens) == len(set(tokens))
            )
        steps = plan["steps"]
        _check(type(steps) is list and 1 <= len(steps) <= 64)
        required_work = set()
        has_required = False
        for index, step in enumerate(steps, 1):
            _check(
                type(step) is dict
                and set(step)
                == {
                    "step_id",
                    "required",
                    "evidence_kinds",
                    "required_work_ids",
                }
            )
            kinds, work = step["evidence_kinds"], step["required_work_ids"]
            _check(
                step["step_id"] == f"s{index}"
                and type(step["required"]) is bool
                and type(kinds) is list
                and all(kind in _KINDS for kind in kinds)
                and len(kinds) == len(set(kinds))
                and type(work) is list
                and all(job in source.required_work_ids for job in work)
                and len(work) == len(set(work))
            )
            if step["required"]:
                has_required = True
                required_work.update(work)
        _check(has_required and required_work == set(source.required_work_ids))
        return plan
    except (IntegrityError, RevisionReadError):
        raise IntegrityError("plan_rejected") from None


def _points(points):
    return sorted(([point.host, point.path] for point in points), key=lambda p: (p[0] or "", p[1]))


def _request_hash(request, source, terminal):
    scope = request.approved_scope
    attribution = sorted(
        (
            [row.kind, row.id, row.worker_run_id, row.sha256, _points(row.points)]
            for row in scope.evidence
        ),
        key=lambda row: (row[0], row[1], row[2] or ""),
    )
    return identity(
        [
            asdict(request.binding),
            request.setup_event_id,
            source.decision_id,
            terminal,
            _points(scope.points),
            attribution,
            _points(request.requested_scope),
            sorted(set(request.declared_secrets)),
        ]
    )


def _manifest_payload(projected, source_run):
    items = []
    keys = set()
    _check(
        len(projected.items) <= 256
        and len(set(projected.omitted_kinds)) == len(projected.omitted_kinds)
        and all(kind in _KINDS for kind in projected.omitted_kinds)
    )
    for copy in projected.items:
        key = (copy.kind, copy.id, copy.worker_run_id)
        _check(copy.kind in _KINDS and key not in keys and _text(copy.id))
        _check(
            _text(copy.worker_run_id) or (copy.kind == "snapshot" and copy.worker_run_id is None)
        )
        _check(len(copy.data) <= 16 * 1024 and digest(copy.data) == copy.sha256)
        if copy.kind == "traffic":
            record = _decode_json(copy.data)
            _check(
                copy.traffic == _traffic_columns(record)
                and canonical(record).encode() == copy.data
                and (
                    record.get("run_id"),
                    record.get("transaction_id"),
                    record.get("worker_run_id"),
                )
                == (source_run, copy.id, copy.worker_run_id)
            )
        else:
            _check(copy.traffic is None)
        keys.add(key)
        items.append(
            dict(kind=copy.kind, id=copy.id, worker_run_id=copy.worker_run_id, sha256=copy.sha256)
        )
    return {"items": items, "omitted_kinds": list(projected.omitted_kinds)}


def _public_check(value, encoded, variants, *, replay):
    try:
        _check_public_projection(value, encoded, variants)
    except (ValueError, RecursionError):
        if replay:
            raise _ReservedProjectionMismatch() from None
        raise AssessmentSecretRegistryError() from None


def _prepare(private, path, request, verify, *, require_reserved=False):
    binding = request.binding
    deadline = time.monotonic() + audit._AUDIT_WAIT_SECONDS
    try:
        with audit._audit_root(private, deadline) as root:
            audit._verify_authority(request, verify)
            with audit._connection(private, root, deadline, write=True) as db:
                _require(db is not None)
                if audit._schema_version(db) >= audit._SETUP_SCHEMA_VERSION:
                    ended = audit._setup_row(db, request.setup_event_id)
                    if ended is not None:
                        if ended.event.outcome == "cancelled":
                            raise AssessmentSetupCancelled()
                        if ended.event.reason == AssessmentSecretRegistryError.code:
                            raise AssessmentSecretRegistryError()
                        _require(False)
                fixed, fingerprint = audit._verified_copy(private, root, binding)
                observation = (
                    canonical(asdict(binding)),
                    fixed.source.snapshot_sha256,
                    fixed.source.decision_id,
                )
                for phase in ("source_fixed", "before_envelope"):
                    observed = audit._row(db, binding.key, phase)
                    _require(observed is not None and observed[:3] == observation)
                prior = audit._initialization_row(db, binding.key, request.operation_key)
                if require_reserved:
                    _check(prior is not None, _CONFLICT)
                scoped = select_assessment_source(
                    fixed.path,
                    run_id=binding.run_id,
                    revision=binding.revision,
                    expected_sha256=binding.expected_sha256,
                    approved_scope=request.approved_scope,
                    requested_scope=request.requested_scope,
                )
                source = scoped.source
                terminal = dict(
                    status=source.status,
                    stop_reason=source.stop_reason,
                    required_work=list(source.unfinished),
                )
                # Only coverage runs carry these keys: legacy terminal bytes stay unchanged.
                if source.coverage_unfinished:
                    terminal["coverage_unfinished"] = list(source.coverage_unfinished)
                if source.file_download_unfinished:
                    terminal["file_download_unfinished"] = list(source.file_download_unfinished)
                if source.contract_unfinished:
                    terminal["contract_unfinished"] = list(source.contract_unfinished)
                terminal_bytes = canonical(terminal).encode()
                if prior:
                    _check(
                        type(request.criteria) is bytes
                        and prior[1:5]
                        == (
                            os.fspath(path),
                            request.criteria.decode("ascii", errors="replace"),
                            digest(request.criteria),
                            request.plan_audit_ref,
                        ),
                        _CONFLICT,
                    )
                    try:
                        _validate_declared_secrets(request.declared_secrets)
                    except AssessmentSecretRegistryError:
                        raise IntegrityError(_CONFLICT) from None
                    _check(prior[5] == _request_hash(request, source, terminal), _CONFLICT)
                projected, variants = _project_with_registry(scoped, request.declared_secrets)
                if variants is None:
                    if prior is not None:
                        raise _ReservedProjectionMismatch()
                    raise AssessmentSecretRegistryError()
                plan = _criteria(request, source)
                replay = prior is not None
                _public_check(plan, request.criteria, variants, replay=replay)
                _public_check(terminal, terminal_bytes, variants, replay=replay)
                criteria_hash = digest(request.criteria)
                run = prior[0] if prior else token_hex(16)
                manifest = dict(
                    version=VERSION,
                    run_id=run,
                    plan_id=plan["plan_id"],
                    parent_sha256=criteria_hash,
                    payload=_manifest_payload(projected, source.run_id),
                )
                manifest_bytes = canonical(manifest).encode()
                _check(len(manifest_bytes) <= _MAX_ENVELOPE)
                _public_check(manifest, manifest_bytes, variants, replay=replay)
                manifest_hash = digest(manifest_bytes)
                facts = (
                    run,
                    os.fspath(path),
                    request.criteria.decode(),
                    criteria_hash,
                    request.plan_audit_ref,
                    _request_hash(request, source, terminal),
                    manifest_hash,
                )
                if prior:
                    if prior[:-1] != facts:
                        raise _ReservedProjectionMismatch()
                    attempt = prior[-1]
                else:
                    attempt = audit._reserve_initialization(
                        db, binding.key, request.operation_key, request.setup_event_id, facts
                    )
                    _check(attempt is not None, _CONFLICT)
                metadata = [attempt, manifest_hash, _MANIFEST, VERSION, "accepted", "assessment"]
                _public_check(metadata, canonical(metadata).encode(), variants, replay=replay)
                audit._check_source(fixed.path, fingerprint)
                return _Prepared(
                    AssessmentInitialization(run, criteria_hash, manifest_hash, attempt),
                    plan["plan_id"],
                    request.criteria.decode(),
                    terminal_bytes.decode(),
                    manifest_bytes,
                    projected,
                    fixed.path,
                    fingerprint,
                )
    except (OSError, sqlite3.Error):
        raise audit.AssessmentInputAuditUnavailable() from None


def _schema(db):
    RunDB.prepare_public_schema(db, reviewed_evidence=True)
    prepare_traffic_schema(db)
    for statement in _SCHEMA:
        db.execute(statement)


def _schema_objects(db):
    return db.execute("SELECT type,name,sql FROM main.sqlite_schema ORDER BY type,name").fetchall()


def _copy_rows(prepared):
    run = prepared.result.run_id
    return [
        (run, item.kind, item.id, item.worker_run_id, item.sha256, item.data)
        for item in prepared.projected.items
    ]


def _traffic_rows(prepared):
    return [
        (
            prepared.result.run_id,
            "",
            item.id,
            item.worker_run_id,
            "assessment",
            item.traffic.created_at,
            item.traffic.method,
            item.traffic.url,
            item.traffic.status_code,
            item.data.decode(),
        )
        for item in prepared.projected.items
        if item.traffic is not None
    ]


def _first_receipt(prepared):
    result = prepared.result
    return (
        1,
        result.run_id,
        _MANIFEST,
        result.run_id,
        result.attempt,
        result.manifest_sha256,
        1,
        prepared.manifest,
        "accepted",
    )


def _stage_rows(db, prepared):
    result = prepared.result
    db.execute(
        "INSERT INTO main.archive(singleton,run,version) VALUES(1,?,?)",
        (result.run_id, ARCHIVE_VERSION),
    )
    db.execute(
        "INSERT INTO main.runs(run,criteria,criteria_hash,version,"
        "source_terminal_facts,evaluation_phases) "
        "VALUES(?,?,?,?,?,?)",
        (
            result.run_id,
            prepared.criteria,
            result.criteria_sha256,
            VERSION,
            prepared.terminal,
            _PENDING_PHASES,
        ),
    )
    db.executemany(
        "INSERT INTO main.reviewed_evidence_copies VALUES (?,?,?,?,?,?)", _copy_rows(prepared)
    )
    db.executemany(
        "INSERT INTO main.traffic_entries (run_id,intent_id,transaction_id,worker_run_id,source,"
        "created_at,method,url,status_code,record_json) VALUES (?,?,?,?,?,?,?,?,?,?)",
        _traffic_rows(prepared),
    )
    db.execute("INSERT INTO main.receipts VALUES (?,?,?,?,?,?,?,?,?)", _first_receipt(prepared))


def _read_phases(encoded, status):
    _check(type(encoded) is str)
    phases = _decode_json(encoded.encode())
    _check(set(phases) == {"assessment", "review"} and canonical(phases) == encoded)
    assessment, review = phases["assessment"], phases["review"]
    _check(status in (None, "completed", "cancelled", "failed"))
    values = (None, "ok", "timeout", "unavailable", "cancelled")
    _check(assessment in values and review in values)
    _check(assessment == "ok" or review in (None, "unavailable", "cancelled"))
    _check(assessment is not None or review is None)
    if status is not None:
        _check(assessment is not None and review is not None)
    if status != "cancelled":
        _check("cancelled" not in (assessment, review))
    return phases


def _verify_receipts(db, prepared, cutoff, phases, status):
    result = prepared.result
    rows = db.execute(
        "SELECT seq,run,artifact,origin,attempt,claimed,completed,"
        "CASE WHEN length(data)<=? THEN data END,disposition "
        "FROM main.receipts ORDER BY seq LIMIT ?",
        (_MAX_ENVELOPE, _MAX_RECEIPTS + 1),
    )
    _check(rows.fetchone() == _first_receipt(prepared))
    accepted = {_MANIFEST}
    parent = result.manifest_sha256
    for seq, row in enumerate(rows, 2):
        observed, run, artifact, origin, attempt, sha, completed, data, disposition = row
        _check(seq == observed and seq <= _MAX_RECEIPTS and run == result.run_id and origin == run)
        _check(
            type(attempt) is str and re.fullmatch(r"[0-9a-f]{32}", attempt) and _sha256_text(sha)
        )
        if disposition != "accepted":
            expected = "late_receipt" if cutoff is not None and seq > cutoff else "rejected"
            _check(disposition == expected and data == b"" and artifact in (*_ARTIFACTS, ""))
            continue
        _check(
            artifact in _ARTIFACTS[1:]
            and artifact not in accepted
            and (cutoff is None or seq <= cutoff)
            and completed == 1
            and type(data) is bytes
            and len(data) <= _MAX_ENVELOPE
            and digest(data) == sha
        )
        receipt = _decode_json(data)
        _check(
            canonical(receipt).encode() == data
            and set(receipt)
            == {
                "version",
                "run_id",
                "plan_id",
                "parent_sha256",
                "payload",
            }
        )
        _check(
            (receipt["version"], receipt["run_id"], receipt["plan_id"], receipt["parent_sha256"])
            == (VERSION, run, prepared.plan_id, parent)
            and type(receipt["payload"]) is dict
        )
        if artifact == _TERMINAL:
            _check(seq == cutoff and status is not None)
            terminal = _decode_json(prepared.terminal.encode()) | {
                "phases": phases,
                "evaluation_status": status,
            }
            _check(_json_equal(receipt["payload"], terminal))
        elif artifact == _REVIEW:
            _check(
                _ASSESSMENT in accepted and receipt["payload"].get("assessment_sha256") == parent
            )
        else:
            _check(receipt["payload"].get("manifest_sha256") == result.manifest_sha256)
        accepted.add(artifact)
        parent = sha
    _check(
        (cutoff is not None) == (_TERMINAL in accepted)
        and (phases["assessment"] == "ok") == (_ASSESSMENT in accepted)
        and (phases["review"] == "ok") == (_REVIEW in accepted)
    )


def _verify_snapshot(db, prepared, expected_schema, *, initializing=False):
    run = prepared.result.run_id
    _check(_schema_objects(db) == expected_schema)
    _verify_traffic_schema(db, db.execute("PRAGMA main.user_version").fetchone()[0])
    _check(db.execute("SELECT count(*) FROM main.traffic_meta").fetchone() == (1,))
    archive = db.execute("SELECT singleton,run,version,head FROM main.archive").fetchall()
    _check(len(archive) == 1 and archive[0][0] == 1 and archive[0][2] == ARCHIVE_VERSION)
    _check(archive[0][1] == run, _CONFLICT)
    head = archive[0][3]
    rows = db.execute(
        "SELECT run,criteria,criteria_hash,version,source_terminal_facts,cutoff,current,"
        "evaluation_status,evaluation_phases FROM main.runs",
    ).fetchall()
    _check(
        len(rows) == 1
        and rows[0][:5]
        == (
            run,
            prepared.criteria,
            prepared.result.criteria_sha256,
            VERSION,
            prepared.terminal,
        )
    )
    cutoff, current, status, encoded = rows[0][5:]
    if head is None:
        _check(
            db.execute("SELECT 1 FROM main.public_reports LIMIT 1").fetchone() is None, _METADATA
        )
        _check(
            cutoff is None
            and current is None
            and db.execute("SELECT 1 FROM main.decisions LIMIT 1").fetchone() is None
        )
    else:
        _check(
            type(head) is int
            and 0 <= head <= 9999
            and all(
                db.execute("SELECT 1 FROM main.public_reports WHERE revision=?", (rev,)).fetchone()
                for rev in (0, head)
            ),
            _METADATA,
        )
        _check(
            type(cutoff) is int
            and 2 <= cutoff <= _MAX_RECEIPTS
            and _sha256_text(current)
            and db.execute(
                "SELECT 1 FROM main.decisions WHERE run=? AND id=?", (run, current)
            ).fetchone()
        )
    phases = _read_phases(encoded, status)
    _verify_receipts(db, prepared, cutoff, phases, status)
    copies = db.execute(
        "SELECT run,kind,id,worker_run_id,sha256,CASE WHEN length(data)<=16384 THEN data END "
        "FROM main.reviewed_evidence_copies "
        "ORDER BY kind,id,worker_run_id LIMIT 257",
    ).fetchall()
    _check(copies == sorted(_copy_rows(prepared), key=lambda row: (row[1], row[2], row[3] or "")))
    traffic = db.execute(
        "SELECT seq,run_id,intent_id,transaction_id,worker_run_id,source,"
        "created_at,method,url,status_code,"
        "CASE WHEN length(CAST(record_json AS BLOB))<=16384 THEN record_json END "
        "FROM main.traffic_entries ORDER BY seq LIMIT 257",
    ).fetchall()
    _check(traffic == [(seq, *row) for seq, row in enumerate(_traffic_rows(prepared), 1)])
    _check(db.execute("SELECT 1 FROM main.capture_script_elements LIMIT 1").fetchone() is None)
    for table in ("public_events", "public_revalidation"):
        _check(db.execute(f"SELECT 1 FROM main.{table} LIMIT 1").fetchone() is None)
    if initializing:
        _check(
            head is None
            and status is None
            and encoded == _PENDING_PHASES
            and db.execute("SELECT count(*) FROM main.receipts").fetchone() == (1,)
        )
    return head, status, phases


def _entry(directory, name):
    try:
        return os.stat(name, dir_fd=directory, follow_symlinks=False)
    except FileNotFoundError:
        return None


def _remove_stage(directory, name):
    info = _entry(directory, name)
    if info is not None:
        _check(
            stat.S_ISDIR(info.st_mode)
            and info.st_uid == os.geteuid()
            and stat.S_IMODE(info.st_mode) == 0o700,
            _CONFLICT,
        )
        stage = os.open(name, _DIRECTORY, dir_fd=directory)
        try:
            _check(os.path.samestat(info, os.fstat(stage)), _CONFLICT)
            entries = os.listdir(stage)
            for entry in entries:
                item = _entry(stage, entry)
                _check(
                    entry in {"run.sqlite3", *("run.sqlite3" + suffix for suffix in _SIDECARS)}
                    and item is not None
                    and stat.S_ISREG(item.st_mode)
                    and item.st_uid == os.geteuid(),
                    _CONFLICT,
                )
            for entry in entries:
                os.unlink(entry, dir_fd=stage)
        finally:
            os.close(stage)
        os.rmdir(name, dir_fd=directory)


def _build(staged, prepared):
    with closing(sqlite3.connect(staged)) as db, db:
        db.execute("PRAGMA trusted_schema=OFF")
        _check(db.execute("PRAGMA journal_mode=WAL").fetchone() == ("wal",))
        db.execute("PRAGMA synchronous=FULL")
        db.execute("BEGIN IMMEDIATE")
        _schema(db)
        expected_schema = _schema_objects(db)
        _stage_rows(db, prepared)
        _verify_snapshot(db, prepared, expected_schema, initializing=True)
        audit._check_source(prepared.fixed_path, prepared.source_fingerprint)


def _expected_schema():
    with closing(sqlite3.connect(":memory:")) as template:
        template.execute("BEGIN IMMEDIATE")
        _schema(template)
        return _schema_objects(template)


def _replay(path, prepared, info):
    _check(info is not None and stat.S_ISREG(info.st_mode) and info.st_size > 0, _CONFLICT)
    _check(active_connection(path) is None)
    try:
        with RunDB(path).connect(private_read=True) as db:
            db.execute("BEGIN")
            _verify_snapshot(db, prepared, _expected_schema())
    except IntegrityError:
        raise
    except (ValueError, RevisionReadError, TrafficSchemaError):
        raise IntegrityError(_MISMATCH) from None
    _check(os.path.samestat(info, path.lstat()), _CONFLICT)


def _publish(path, prepared):
    name = f".assessment-{prepared.result.run_id}-initializing"
    parent = os.open(path.parent, _DIRECTORY)
    try:
        lock_private_directory(parent, time.monotonic() + audit._AUDIT_WAIT_SECONDS)
        _check(os.path.samestat(os.fstat(parent), path.parent.lstat()), _CONFLICT)
        _remove_stage(parent, name)
        existing = _entry(parent, path.name)
        if existing is not None:
            _replay(path, prepared, existing)
        else:
            _check(not any(_entry(parent, path.name + suffix) for suffix in _SIDECARS), _CONFLICT)
            os.mkdir(name, 0o700, dir_fd=parent)
            try:
                staged = path.parent / name / "run.sqlite3"
                _build(staged, prepared)
                _check(
                    not any(_entry(parent, f"{name}/run.sqlite3{suffix}") for suffix in _SIDECARS)
                )
                with staged.open("rb") as file:
                    _check(file.read(20)[18:20] == b"\x02\x02")
                    os.fsync(file.fileno())
                audit._check_source(prepared.fixed_path, prepared.source_fingerprint)
                _check(os.path.samestat(os.fstat(parent), path.parent.lstat()), _CONFLICT)
                if _entry(parent, path.name) is None:
                    _check(
                        not any(_entry(parent, path.name + suffix) for suffix in _SIDECARS),
                        _CONFLICT,
                    )
                try:
                    os.link(f"{name}/run.sqlite3", path.name, src_dir_fd=parent, dst_dir_fd=parent)
                except FileExistsError:
                    _replay(path, prepared, _entry(parent, path.name))
            finally:
                _remove_stage(parent, name)
        os.fsync(parent)
        return prepared.result
    finally:
        os.close(parent)


def _failure(private, request, code):
    deadline = time.monotonic() + audit._AUDIT_WAIT_SECONDS
    try:
        with (
            audit._audit_root(private, deadline) as root,
            audit._connection(
                private,
                root,
                deadline,
                write=True,
            ) as db,
        ):
            key = request.binding.key
            audit._require_store(
                db is not None and audit._initialization_row(db, key, request.operation_key)
            )
            db.execute(
                "INSERT OR IGNORE INTO main.initialization_failures VALUES (?,?,?)",
                (key, request.operation_key, code),
            )
    except (OSError, sqlite3.Error):
        raise audit.AssessmentInputAuditUnavailable() from None


def initialize_assessment(
    private_directory: Path | str,
    destination: Path | str,
    request: ApprovedAssessmentInitialization,
    *,
    verify_initialization_authority: Callable[[ApprovedAssessmentInitialization], bool],
    verify_setup_event_authority: Callable[
        [ApprovedAssessmentInitialization, audit.AssessmentSetupEvent], bool
    ] | None = None,
) -> AssessmentInitialization:
    """Create or inspect one evaluation in a caller-managed local directory.

    The trusted caller holds operator and plan authority through installation.
    Its verifier checks the exact request against durable approval and audit
    records, including the commitment key reference, substitutions, scope token
    mapping, attribution, and prior setup checks. The verifier cannot reenter
    the input audit store. The caller preserves the operation key on retry and
    only exposes the evaluation path or ID after this call returns.

    C1 also requires an independent setup-event verifier. It authenticates
    the exact request and event under the audit lock and holds that authority
    through the audit commit. Omit it only when authorizing initialization alone.
    """
    return _initialize(
        private_directory, destination, request, verify_initialization_authority,
        verify_setup_event_authority=verify_setup_event_authority,
    ).result


def _initialize(
    private_directory, destination, request, verify_initialization_authority, *,
    verify_setup_event_authority=None, require_reserved=False,
):
    _require(
        isinstance(request, ApprovedAssessmentInitialization)
        and isinstance(request.binding, audit.AssessmentInputBinding)
        and _text(request.operation_key)
        and _text(request.plan_audit_ref)
        and callable(verify_initialization_authority)
        and (verify_setup_event_authority is None or callable(verify_setup_event_authority))
    )
    audit._require_event_id(request.setup_event_id)
    private = Path(private_directory).absolute()
    destination = Path(destination)
    _require(destination.name not in ("", ".", "..") and "\x00" not in str(destination))
    path = destination.parent.resolve() / destination.name
    # Security-sensitive result fields contain only fixed codes on failure.
    try:
        prepared = _prepare(
            private, path, request, verify_initialization_authority,
            require_reserved=require_reserved,
        )
    except _ReservedProjectionMismatch:
        _failure(private, request, _MISMATCH)
        raise
    except IntegrityError as exc:
        if require_reserved and str(exc) == _CONFLICT:
            raise AssessmentSourceError() from None
        raise
    except AssessmentSecretRegistryError:
        _require(verify_setup_event_authority is not None)
        audit._record_assessment_setup_audit(
            private,
            event_id=request.setup_event_id,
            confirmed_failures=("assessment_secret_registry_invalid",),
            verify_event_authority=lambda event: verify_setup_event_authority(request, event),
        )
        raise
    try:
        _publish(path, prepared)
        return prepared
    except IntegrityError as exc:
        _failure(private, request, str(exc))
        raise
    except AssessmentSourceError as exc:
        _failure(private, request, exc.code)
        raise
    except (RevisionReadError, TrafficSchemaError):
        _failure(private, request, _MISMATCH)
        raise IntegrityError(_MISMATCH) from None
    except sqlite3.DatabaseError as exc:
        code = getattr(exc, "sqlite_errorcode", 0) & 0xFF
        if code in (sqlite3.SQLITE_ERROR, sqlite3.SQLITE_NOTADB, sqlite3.SQLITE_CORRUPT):
            _failure(private, request, _MISMATCH)
            raise IntegrityError(_MISMATCH) from None
        _failure(private, request, audit.AssessmentInputAuditUnavailable.code)
        raise audit.AssessmentInputAuditUnavailable() from None
    except (OSError, TrafficStoreBusy):
        _failure(private, request, audit.AssessmentInputAuditUnavailable.code)
        raise audit.AssessmentInputAuditUnavailable() from None
