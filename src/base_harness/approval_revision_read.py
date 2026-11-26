"""Read approval revisions from a single public SQLite snapshot."""

import sqlite3

from base_harness.approval_candidate import _supply_references, _validate_report_timestamp
from base_harness.approval_initialization import (
    _TRAFFIC_RECORD_LIMIT,
    APPROVAL_REPORT_SCHEMA,
    _publication_blobs,
    _PublicPathMismatch,
    _sha256_text,
    _validate_correction_link,
    _validate_public_schema,
    _validate_publication_documents,
    _validate_published_decision,
    _validate_published_markdown,
    _validate_traffic_rows,
    _validate_work_projection,
)
from base_harness.errors import RevisionReadError
from base_harness.redaction import sanitize_output
from base_harness.report.revision_view import _META_DEFAULTS, _decode_json, _invalid, _strings
from base_harness.run_db import MAX_EVENT, VERSION, validate_revision_traffic_schema
from base_harness.settlement import digest
from base_harness.traffic.store import APPROVAL_WORKFLOW_VERSION


def sqlite_revision_ruleset(db):
    """Resolve an explicit ruleset, preserving archives without the legacy column."""
    columns = {row[1] for row in db.execute("PRAGMA main.table_info(runs)")}
    if not {"run", "version"} <= columns:
        return None
    row = db.execute(
        "SELECT r.version FROM main.archive AS a JOIN main.runs AS r "
        "ON r.run=a.run COLLATE BINARY WHERE a.singleton=1",
    ).fetchone()
    if row is not None:
        return row[0]
    if db.execute("SELECT 1 FROM main.runs WHERE version=? LIMIT 1", (
        APPROVAL_WORKFLOW_VERSION,
    )).fetchone():
        raise _invalid()
    return None


def _check_identity(record, run, revision):
    owner, number = record.get("run_id"), record.get("revision")
    if not isinstance(owner, str) or type(number) is not int:
        raise _invalid()
    if owner != run or number != revision:
        raise RevisionReadError(409, "revision_identity_mismatch")


def _metadata(raw, run, revision):
    if raw is None or type(revision) is not int or not 0 <= revision <= 9999:
        raise _invalid()
    meta = _decode_json(raw)
    _check_identity(meta, run, revision)
    _strings(meta, "created_at", "note")
    if not all(_sha256_text(meta.get(key)) for key in (
        "decision_id", "json_sha256", "markdown_sha256",
    )):
        raise _invalid()
    return meta


def _history(db, run, head, loaded):
    rows = []
    decision_ids = set()
    for revision, raw in db.execute(
        "SELECT revision,CASE WHEN length(CAST(meta AS BLOB))<=? THEN CAST(meta AS BLOB) END "
        "FROM main.public_reports ORDER BY revision LIMIT 10001", (MAX_EVENT,),
    ):
        meta = _metadata(raw, run, revision)
        key = meta["decision_id"]
        if revision != len(rows) or key in decision_ids:
            raise _invalid()
        decision_ids.add(key)
        projected = {name: meta.get(name, default) for name, default in _META_DEFAULTS.items()}
        row = sanitize_output(projected)
        row.update(
            run_id=run, revision=revision, decision_id=key,
            json_sha256=meta["json_sha256"], markdown_sha256=meta["markdown_sha256"],
            registered=True, readable=None, unreadable_reason=None,
        )
        rows.append(row)
    if head != (len(rows) - 1 if rows else None):
        raise _invalid()
    return {"schema_version": 2, "run_id": run, "run_loaded": loaded, "revisions": rows}


def _report(db, run, revision, limit):
    raw_meta, json_blob, markdown_blob = _publication_blobs(db, revision)
    if limit and len(json_blob) > limit:
        raise RevisionReadError(413, "export_too_large")
    document = _decode_json(json_blob)
    if document.get("schema_version") != APPROVAL_REPORT_SCHEMA:
        raise RevisionReadError(422, "revision_schema_unsupported")
    _check_identity(document, run, revision)
    meta = _metadata(raw_meta, run, revision)
    _validate_publication_documents(run, revision, meta, document, json_blob, markdown_blob)
    _validate_report_timestamp(meta, document)
    if db.execute(
        "SELECT 1 FROM main.public_reports WHERE revision<>? AND "
        "CASE WHEN length(CAST(meta AS BLOB))<=? AND json_valid(meta) "
        "THEN json_extract(meta,'$.decision_id') END=? LIMIT 1",
        (revision, MAX_EVENT, meta["decision_id"]),
    ).fetchone():
        raise _invalid()
    return meta, document, markdown_blob


def _validate_selected_supply(db, run, document):
    references = _supply_references(document.get("reviewed_evidence_supply"), run)
    rows = []
    for transaction, worker in references:
        rows.extend(db.execute(
            "SELECT run_id,transaction_id,worker_run_id,CASE WHEN length(CAST(record_json AS BLOB))"
            "<=? THEN CAST(record_json AS BLOB) END FROM main.traffic_entries "
            "WHERE run_id=? AND transaction_id=? AND worker_run_id=?",
            (_TRAFFIC_RECORD_LIMIT, run, transaction, worker),
        ))
    _validate_traffic_rows(run, references, rows, check_record_identity=True)


def _validate_selected_decision(db, run, revision, criteria, criteria_hash, cutoff, publication):
    meta, document, markdown = publication
    decision = document["settlement"]
    parent = _validate_published_decision(
        db, run, revision, criteria_hash, cutoff, meta["decision_id"], decision,
    )
    _validate_work_projection(document, criteria, run, revision)
    _validate_published_markdown(markdown, decision, revision)
    return parent


def read_approval_revision_view(db, run, revision, item_id, loaded, limit):
    try:
        row = db.execute("SELECT run,version,head FROM main.archive WHERE singleton=1").fetchone()
        if row is None:
            raise _invalid()
        owner, version, head = row
        if owner != run:
            raise RevisionReadError(409, "revision_identity_mismatch")
        if version != VERSION:
            raise RevisionReadError(422, "revision_schema_unsupported")
        if head is not None and (type(head) is not int or not 0 <= head <= 9999):
            raise _invalid()
        if head is None:
            pointers = db.execute("SELECT current,cutoff FROM main.runs WHERE run=?", (run,))
            if pointers.fetchone() != (None, None) or any(
                db.execute(f"SELECT 1 FROM main.{table} LIMIT 1").fetchone()
                for table in ("public_reports", "decisions")
            ):
                raise _invalid()
        if revision is None:
            return _history(db, run, head, loaded)

        registered = db.execute(
            "SELECT 1 FROM main.public_reports WHERE revision=?", (revision,),
        ).fetchone()
        if not registered:
            if revision == head:
                raise _invalid()
            raise RevisionReadError(404, "revision_not_found")
        if type(revision) is not int or not 0 <= revision <= head:
            raise _invalid()
        validate_revision_traffic_schema(db)
        published = _report(db, run, revision, limit)
        runs = db.execute(
            "SELECT run,CASE WHEN typeof(criteria)='text' THEN CAST(criteria AS BLOB) END,"
            "criteria_hash,current,cutoff FROM main.runs LIMIT 2",
        ).fetchall()
        if len(runs) != 1 or runs[0][0] != run:
            raise _invalid()
        _, criteria, criteria_hash, current, cutoff = runs[0]
        if not isinstance(criteria, bytes) or digest(criteria) != criteria_hash or (
            type(cutoff) is not int or cutoff < 0
        ):
            raise _invalid()
        catalog = db.execute("SELECT type,name,sql FROM main.sqlite_schema").fetchall()
        _validate_public_schema(db, catalog)
        meta, document, _ = published
        # A later head does not change the registration of an older publication.
        if revision == head and current != meta["decision_id"]:
            raise _invalid()
        parent = _validate_selected_decision(
            db, run, revision, criteria, criteria_hash, cutoff, published,
        )
        _validate_selected_supply(db, run, document)
        for number in range(revision - 1, -1, -1):
            previous = _report(db, run, number, limit)
            next_parent = _validate_selected_decision(
                db, run, number, criteria, criteria_hash, cutoff, previous,
            )
            _validate_correction_link(parent, previous[1], document)
            parent, document = next_parent, previous[1]
    except (_PublicPathMismatch, sqlite3.DatabaseError) as exc:
        # The connection boundary owns classification of temporary SQLite lock errors.
        if isinstance(exc, sqlite3.Error) and getattr(exc, "sqlite_errorcode", 0) & 0xFF in (
            sqlite3.SQLITE_BUSY, sqlite3.SQLITE_LOCKED,
        ):
            raise
        raise _invalid() from exc

    meta, document, _ = published
    settlement = document["settlement"]
    items = settlement["work_items"]
    if item_id is not None:
        items = [item for item in items if item["id"] == item_id]
        if not items:
            raise RevisionReadError(404, "revision_item_not_found")
    return {
        "schema_version": APPROVAL_REPORT_SCHEMA,
        "run_id": run,
        "revision": revision,
        "decision_revision": revision,
        "run_loaded": loaded,
        "metadata": sanitize_output(meta),
        "settlement": sanitize_output(settlement),
        "items": sanitize_output(items),
    }
