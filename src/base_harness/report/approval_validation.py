"""Evidence and report checks shared by approval publication and public revision reads."""

import re
import sqlite3
from contextlib import closing
from datetime import datetime, timedelta
from functools import cache

from base_harness.errors import RevisionReadError
from base_harness.run_db import (
    APPROVAL_WORKFLOW_VERSION,
    MAX_EVENT,
    MAX_REPORT,
    RunDB,
    validate_approval_traffic_schema,
)
from base_harness.settlement import canonical, digest, identity
from base_harness.types import EngineStopReason

from .approval_work_projection import validate_approval_work_projection
from .publication_markdown import validate_approval_markdown
from .revision_view import _decode_json, _json_equal

APPROVAL_REPORT_SCHEMA = "base-harness-approval-workflow-rev-1"

_APPROVAL_STOPS = frozenset(reason.value for reason in EngineStopReason)
_APPROVAL_FAILURE_STOPS = frozenset({
    "planner_error", "planner_aborted", "worker_failed", "model_exchange_capture_failed",
    "permission_denied",
})
_TRAFFIC_SUPPLY_LIMIT = 256
_TRAFFIC_RECORD_LIMIT = 16 << 10


class _PublicPathMismatch(Exception):
    """Public storage or the registered approval projection does not match."""

    code = "publication_projection_mismatch"


class _PublicRevisionMismatch(_PublicPathMismatch):
    code = "publication_metadata_invalid"


class _PublicMarkdownMismatch(_PublicPathMismatch):
    code = "publication_markdown_invalid"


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


def _publication_blobs(db, revision, *, structured_read=False, input_limit=None):
    if type(revision) is not int or not 0 <= revision <= 9999:
        raise _PublicRevisionMismatch
    json_limit = MAX_REPORT if input_limit is None else min(MAX_REPORT, input_limit)
    row = db.execute(
        "SELECT CASE WHEN length(CAST(meta AS BLOB))<=? THEN CAST(meta AS BLOB) END, "
        "CASE WHEN typeof(json)='blob' AND length(json)<=? THEN json END, "
        "CASE WHEN typeof(markdown)='blob' AND length(markdown)<=? THEN markdown END, "
        "CASE WHEN typeof(json)='blob' THEN length(json) END, "
        "CASE WHEN typeof(markdown)='blob' THEN length(markdown) END "
        "FROM main.public_reports WHERE revision=?", (MAX_EVENT, json_limit, MAX_REPORT, revision),
    ).fetchone()
    if row is None:
        raise _PublicRevisionMismatch
    meta, document, markdown, json_size, markdown_size = row
    if structured_read and (
        (json_size is not None and json_size > json_limit)
        or (markdown_size is not None and markdown_size > MAX_REPORT)
    ):
        raise RevisionReadError(413, "export_too_large")
    if None in (meta, document, markdown):
        raise _PublicRevisionMismatch
    return meta, document, markdown


def _decode_publication(run, revision, raw_meta, json_blob, markdown_blob):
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


def _validate_work_projection(document, criteria, run, revision):
    try:
        validate_approval_work_projection(document, criteria, run, revision)
    except (ValueError, RecursionError) as exc:
        raise _PublicPathMismatch from exc


def _validate_published_markdown(markdown, decision, revision):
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


def _validate_traffic_rows(run, references, rows, *, check_record_identity=False):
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


def _validate_report_timestamp(meta, document):
    generated_at = document.get("generated_at")
    if not isinstance(generated_at, str) or meta.get("created_at") != generated_at:
        raise _PublicRevisionMismatch
    try:
        if datetime.fromisoformat(generated_at).utcoffset() != timedelta(0):
            raise ValueError
    except ValueError as exc:
        raise _PublicRevisionMismatch from exc


def _validate_inline_supply(supply, kind, run):
    if (
        not isinstance(supply, dict) or supply.keys() != {"status", "items"}
        or supply["status"] not in ("complete", "partial", "unavailable")
        or not isinstance(items := supply["items"], list)
        or (supply["status"] == "unavailable" and items)
    ):
        raise _PublicPathMismatch
    keys = []
    for item in items:
        if not isinstance(item, dict) or item.keys() != {"id", "worker_run_id", "sha256", "data"}:
            raise _PublicPathMismatch
        identifier, worker, data = item["id"], item["worker_run_id"], item["data"]
        if (
            not isinstance(identifier, str) or not identifier
            or (worker is not None and (not isinstance(worker, str) or not worker))
            or not isinstance(data, dict)
            or "worker_run_id" not in data or data["worker_run_id"] != worker
            or data.get("run_id", run) != run
        ):
            raise _PublicPathMismatch
        if kind == "snapshot":
            if data.get("snapshot_id") != identifier:
                raise _PublicPathMismatch
        elif identifier != worker:
            raise _PublicPathMismatch
        encoded = canonical(data).encode()
        if len(encoded) > _TRAFFIC_RECORD_LIMIT or digest(encoded) != item["sha256"]:
            raise _PublicPathMismatch
        keys.append((identifier, worker or ""))
    if keys != sorted(set(keys)):
        raise _PublicPathMismatch
    return len(keys)


def _supply_references(supply, run):
    if (
        not isinstance(supply, dict)
        or supply.keys() != {"traffic", "snapshot", "worker_summary"}
        or len(canonical(supply).encode()) > 5 << 20
        or not isinstance(supply["traffic"], dict)
        or supply["traffic"].keys() != {"status", "items"}
    ):
        raise _PublicPathMismatch
    references = _traffic_references(supply)
    count = len(references) + sum(
        _validate_inline_supply(supply[kind], kind, run) for kind in ("snapshot", "worker_summary")
    )
    if count > _TRAFFIC_SUPPLY_LIMIT:
        raise _PublicPathMismatch
    return references
