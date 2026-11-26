"""Read and validate a fixed public source archive for an offline assessment."""

import hashlib
import os
import sqlite3
from dataclasses import dataclass
from pathlib import Path

from base_harness.errors import RevisionReadError, TrafficStoreBusy
from base_harness.run_db import APPROVAL_WORKFLOW_VERSION, MAX_REPORT, VERSION, RunDB
from base_harness.settlement import VERSION as V2_RULESET
from base_harness.settlement import canonical, digest
from base_harness.types import EngineStopReason, ToolStatus, normalize_required_work

from .approval_revision_read import _selected_traffic_rows, read_verified_approval_revision
from .approval_validation import _PublicPathMismatch, _read_decision, _sha256_text
from .exporter import EXPORT_SCHEMA_VERSION
from .retrospective_accounting import _offline_fingerprint, _offline_snapshot, _read_report
from .revision_view import _decode_json, _json_equal

_KINDS = ("traffic", "snapshot", "worker_summary")
_TERMINAL = ("completed", "cancelled", "failed")
_STOPS = frozenset(reason.value for reason in EngineStopReason)
_ACTIVITY = frozenset(status.value for status in ToolStatus)


class AssessmentSourceError(ValueError):
    code = "assessment_source_invalid"

    def __init__(self):
        super().__init__(self.code)


@dataclass(frozen=True, slots=True)
class AssessmentSourceEvidence:
    """Canonical source bytes for later scope and masking checks."""

    kind: str
    id: str
    worker_run_id: str | None
    sha256: str
    data: bytes


@dataclass(frozen=True, slots=True)
class AssessmentSource:
    run_id: str
    revision: int
    snapshot_sha256: str
    version: str
    decision_id: str
    status: str
    stop_reason: str
    objective_outcome: str
    required_work_ids: tuple[str, ...]
    unfinished: tuple[str, ...]
    evidence: tuple[AssessmentSourceEvidence, ...]
    omitted_kinds: tuple[str, ...]


def _require(condition):
    if not condition:
        raise AssessmentSourceError()


def _text(value):
    return isinstance(value, str) and bool(value)


def _file_hash(file, size):
    file.seek(0)
    state = hashlib.sha256()
    while size:
        chunk = file.read(min(size, 1 << 20))
        _require(bool(chunk))
        state.update(chunk)
        size -= len(chunk)
    _require(not file.read(1))
    return state.hexdigest()


def _fingerprint(info):
    return info.st_dev, info.st_ino, info.st_size, info.st_mtime_ns, info.st_ctime_ns


def _terminal(document, decision):
    status, stop = decision.get("status"), decision.get("stop_reason")
    _require(status in _TERMINAL and _text(stop) and stop in _STOPS)
    for key in ("status", "stop_reason", "objective_outcome"):
        _require(key not in document or _json_equal(document[key], decision.get(key)))
    return status, stop


def _evidence(kind, identifier, worker, data):
    encoded = canonical(data).encode()
    return AssessmentSourceEvidence(kind, identifier, worker, digest(encoded), encoded)


def _approval(db, run, revision):
    _, document, _ = read_verified_approval_revision(db, run, revision)
    decision = document["settlement"]
    _terminal(document, decision)
    evidence = []
    omitted = []
    supply = document["reviewed_evidence_supply"]
    for kind in _KINDS:
        group = supply[kind]
        if group["status"] != "complete":
            omitted.append(kind)
        items = group["items"]
        if kind == "traffic":
            refs = [(item["id"], item["worker_run_id"]) for item in items]
            evidence.extend(
                _evidence(kind, identifier, worker, _decode_json(data))
                for _, identifier, worker, data in _selected_traffic_rows(db, run, refs)
            )
        else:
            evidence.extend(
                _evidence(kind, item["id"], item["worker_run_id"], item["data"]) for item in items
            )
    declarations = document["objective"]["required_work"]
    return decision, declarations, decision["unfinished"], evidence, omitted


def _v2_summary_receipt(report, run, revision):
    document = report.doc
    marked = report.meta.get("note") == "Terminal accounting summary"
    shape = (
        revision == 0 and document["schema_version"] == EXPORT_SCHEMA_VERSION
        and document["state"] == {"run_id": run}
        and "worker_summaries" not in document and "exports" not in document
        and document.get("vulnerabilities") == document.get("evidence_snapshots") == []
    )
    _require(marked == shape)
    return marked


def _v2_summaries(document, run):
    state = document["state"]
    _require(state.get("run_id") == run)
    rows = state.get("summaries")
    _require(isinstance(rows, list))
    by_intent = {}
    workers = set()
    for summary in rows:
        _require(isinstance(summary, dict) and summary.get("run_id", run) == run)
        intent, worker = summary.get("intent_id"), summary.get("worker_run_id")
        _require(
            _text(intent) and _text(worker) and intent not in by_intent and worker not in workers
        )
        by_intent[intent] = summary
        workers.add(worker)
    if document["schema_version"] == EXPORT_SCHEMA_VERSION:
        projections = document.get("worker_summaries")
        _require(isinstance(projections, dict) and projections.keys() == by_intent.keys())
        for intent, summary in by_intent.items():
            projection = projections[intent]
            _require(isinstance(projection, dict) and all(
                _json_equal(projection.get(key), summary.get(key))
                for key in ("intent_id", "worker_run_id", "stop_reason", "tool_calls")
            ))
    return by_intent


def _confirmed_complete(summary):
    activities = summary.get("tool_activities", [])
    calls = summary.get("tool_calls")
    errors = summary.get("tool_error_count")
    _require(type(calls) is int and calls >= 0 and isinstance(activities, list))
    _require(errors is None or (type(errors) is int and errors >= 0))
    _require(all(
        isinstance(row, dict) and _text(row.get("status")) and row["status"] in _ACTIVITY
        for row in activities
    ))
    return (
        summary.get("stop_reason") == "completed" and summary.get("error", "") == ""
        and type(errors) is int and errors == 0
        and calls == len(activities) and all(row["status"] == "ok" for row in activities)
    )


def _v2_unfinished(document, decision, declarations, summaries, abbreviated):
    explicitly_listed = "unfinished" in decision
    supplied = decision.get("unfinished", [])
    _require(
        isinstance(supplied, list) and all(_text(key) and key in declarations for key in supplied)
    )
    incomplete_intents = set()
    for block in (document, document["state"]):
        records = block.get("incomplete_work", [])
        _require(isinstance(records, list))
        for record in records:
            _require(isinstance(record, dict) and _text(record.get("intent_id")))
            incomplete_intents.add(record["intent_id"])
    declared_intents = {intent for alternatives in declarations.values() for intent in alternatives}
    completed = {
        intent for intent, summary in summaries.items()
        if intent in declared_intents and _confirmed_complete(summary)
        and intent not in incomplete_intents
    }
    unconfirmed = {
        key for key, alternatives in declarations.items() if completed.isdisjoint(alternatives)
    }
    if decision["status"] == "completed":
        _require(not (abbreviated and declarations))
        _require(set(supplied) == unconfirmed if explicitly_listed else not unconfirmed)
    return tuple(sorted(unconfirmed.union(supplied)))


def _v2_supply(db, run, document, summaries, historical):
    records = []
    refs = set()
    partial = historical
    for summary in summaries.values():
        worker = summary["worker_run_id"]
        records.append(_evidence("worker_summary", worker, worker, summary))
        transactions = summary.get("transaction_ids")
        if transactions is None:
            partial = True
        else:
            _require(isinstance(transactions, list) and all(_text(key) for key in transactions))
            refs.update((key, worker) for key in transactions)

    snapshots = document.get("evidence_snapshots")
    _require(isinstance(snapshots, list))
    seen = set()
    worker_intents = {row["worker_run_id"]: intent for intent, row in summaries.items()}
    for data in snapshots:
        _require(isinstance(data, dict) and data.get("run_id") == run and "worker_run_id" in data)
        identifier, worker = data.get("snapshot_id"), data["worker_run_id"]
        _require(_text(identifier) and (worker is None or _text(worker)))
        intent = data.get("intent_id")
        if worker is not None and _text(intent):
            _require(worker not in worker_intents or worker_intents[worker] == intent)
            _require(intent not in summaries or summaries[intent]["worker_run_id"] == worker)
        _require((identifier, worker) not in seen)
        seen.add((identifier, worker))
        records.append(_evidence("snapshot", identifier, worker, data))
        transaction_id = data.get("transaction_id", "")
        _require(isinstance(transaction_id, str))
        if transaction_id and worker is not None:
            refs.add((transaction_id, worker))
        elif transaction_id:
            partial = True

    if not db.execute(
        "SELECT 1 FROM main.sqlite_schema WHERE type='table' AND name='traffic_entries'",
    ).fetchone():
        return records, ("traffic",)
    for identifier, worker in sorted(refs):
        matching = db.execute(
            "SELECT CASE WHEN length(CAST(record_json AS BLOB))<=? THEN CAST(record_json AS BLOB) "
            "END FROM main.traffic_entries WHERE run_id=? COLLATE BINARY "
            "AND transaction_id=? COLLATE BINARY AND worker_run_id=? COLLATE BINARY LIMIT 2",
            (MAX_REPORT, run, identifier, worker),
        ).fetchall()
        if not matching:
            partial = True
            continue
        _require(len(matching) == 1 and matching[0][0] is not None)
        data = _decode_json(matching[0][0])
        _require(all(data.get(key, value) == value for key, value in (
            ("run_id", run), ("transaction_id", identifier), ("worker_run_id", worker),
        )))
        records.append(_evidence("traffic", identifier, worker, data))
    return records, ("traffic",) if partial else ()


def _v2(db, run, revision, head, current):
    report = _read_report(db, run, revision)
    _require(report is not None)
    doc = report.doc
    embedded = doc.get("settlement")
    _require(isinstance(embedded, dict) and _text(embedded.get("id")))
    identifier = embedded["id"]
    parent, decision = _read_decision(db, run, identifier)
    _require(
        (revision != head or current == identifier) and _json_equal(decision, embedded)
        and decision.get("id") == identifier and decision.get("run") == run
        and decision.get("parent", "") == parent
        and decision.get("version") == V2_RULESET
    )
    _require(all(key in doc for key in ("status", "stop_reason", "objective_outcome")))
    status, _ = _terminal(doc, decision)
    objective = doc.get("objective")
    _require(isinstance(objective, dict) and isinstance(doc.get("state"), dict))
    _require(_text(objective.get("objective")) and objective["objective"].strip())
    declared = normalize_required_work(objective.get("required_work", {}))
    abbreviated = _v2_summary_receipt(report, run, revision)
    summaries = {} if abbreviated else _v2_summaries(doc, run)
    unfinished = _v2_unfinished(doc, decision, declared, summaries, abbreviated)
    outcome = decision.get("objective_outcome")
    _require(decision.get("assessment") in ("complete", "incomplete"))
    _require(outcome in ("achieved", "incomplete") if status == "completed" else outcome == status)
    if outcome == "achieved":
        _require(not unfinished and decision["assessment"] == "complete")
    if abbreviated:
        return decision, declared, unfinished, (), _KINDS
    evidence, omitted = _v2_supply(db, run, doc, summaries, revision != head)
    return decision, declared, unfinished, evidence, omitted


def _read_source(db, run, revision, expected_hash):
    rows = db.execute("SELECT singleton,run,version,head FROM main.archive LIMIT 2").fetchall()
    _require(len(rows) == 1 and rows[0][:3] == (1, run, VERSION))
    head = rows[0][3]
    _require(type(head) is int and revision <= head <= 9999)
    rows = db.execute("SELECT run,version,current FROM main.runs LIMIT 2").fetchall()
    _require(len(rows) == 1 and rows[0][0] == run)
    _, version, current = rows[0]
    if version == APPROVAL_WORKFLOW_VERSION:
        decision, declared, unfinished, evidence, omitted = _approval(db, run, revision)
    else:
        _require(version == V2_RULESET)
        RunDB._check_tables(db)
        decision, declared, unfinished, evidence, omitted = _v2(db, run, revision, head, current)
    ordered = sorted(
        evidence, key=lambda copy: (_KINDS.index(copy.kind), copy.id, copy.worker_run_id or ""),
    )
    return AssessmentSource(
        run, revision, expected_hash, version, decision["id"], decision["status"],
        decision["stop_reason"], decision["objective_outcome"],
        tuple(sorted(declared)), tuple(unfinished), tuple(ordered),
        tuple(omitted),
    )


def read_assessment_source(path, *, run_id, revision, expected_sha256):
    """Check a caller-fixed public copy. The digest is a binding supplied by the caller."""
    try:
        _require(_text(run_id) and type(revision) is int and 0 <= revision <= 9999)
        _require(_sha256_text(expected_sha256))
        path = Path(path).absolute()
        before = _offline_fingerprint(path)
        with os.fdopen(os.open(path, os.O_RDONLY | os.O_NONBLOCK | os.O_NOFOLLOW), "rb") as file:
            _require(_fingerprint(os.fstat(file.fileno())) == before)
            _require(_file_hash(file, before[2]) == expected_sha256)
            _require(_offline_fingerprint(path) == before)
            with _offline_snapshot(path) as db:
                result = _read_source(db, run_id, revision, expected_sha256)
            _require(_file_hash(file, before[2]) == expected_sha256)
            _require(_fingerprint(os.fstat(file.fileno())) == _offline_fingerprint(path) == before)
        return result
    except (
        OSError, sqlite3.Error, RevisionReadError, TrafficStoreBusy, _PublicPathMismatch,
        ValueError, TypeError, KeyError, RecursionError,
    ):
        raise AssessmentSourceError() from None
