"""Offline administrative view of a closed, already-published SQLite archive."""

from __future__ import annotations

import sqlite3
import stat
from collections import Counter
from contextlib import closing, contextmanager
from dataclasses import dataclass
from hashlib import sha256
from pathlib import Path

from base_harness.errors import RevisionReadError
from base_harness.redaction import sanitize_output, sanitize_output_text
from base_harness.run_db import (
    APPROVAL_WORKFLOW_VERSION,
    MAX_EVENT,
    MAX_REPORT,
    VERSION,
    validate_revision_traffic_schema,
)
from base_harness.settlement import VERSION as V2_RULESET
from base_harness.types import ObjectiveOutcome, ToolStatus, Verdict

from .approval_revision_read import read_verified_approval_revision, sqlite_revision_ruleset
from .exporter import EXPORT_SCHEMA_VERSION
from .retrospective_activity import derive_activity
from .retrospective_findings import derive_findings
from .revision_view import _decode_json, _json_equal, _validate_revision_identity

_INTEGRITY = "settlement_integrity_error"
_UNSPECIFIED = "incomplete_criteria_unspecified"
_INCOMPLETE = "incomplete_settlement_or_not_derivable_accounting"
_SETTLED = "settled_artifacts_complete_scope_negative_unestablished"
_CONFIRMED = "confirmed_vulnerability_present"
_REVIEW = "unconfirmed_review_findings_only"
_PASS = "candidate_scoped_pass_only"
_EMPTY = "no_findings_recorded"
_NOT_ARCHIVED = "findings_not_archived"
_FALLBACK = "worker_summary_fallback_without_tool_activities"
_CRITERIA_REASONS = {"criteria_unspecified", "no_required_artifacts"}

_NOT_NEGATIVE = "settlement_integrity_error_not_a_negative_result"
_UNKNOWN_CRITERIA = "criteria_unspecified_not_a_negative_result"
_UNRESOLVED = "incomplete_verification_or_unresolved_review"
_SCOPED = "candidate_scoped_pass_with_incomplete_or_unverified_scope"
_UNARCHIVED = "findings_not_archived_not_a_negative_result"
_POSITIVE_INCOMPLETE = "confirmed_vulnerability_present_with_incomplete_scope_or_accounting"
# Column order: integrity error, unspecified criteria, incomplete, settled.
_COMPLETENESS_ORDER = (_INTEGRITY, _UNSPECIFIED, _INCOMPLETE, _SETTLED)
_CONCLUSIONS = {
    _CONFIRMED: ("confirmed_vulnerability_present_with_settlement_integrity_error",
                 _POSITIVE_INCOMPLETE, _POSITIVE_INCOMPLETE, _CONFIRMED),
    _REVIEW: (_NOT_NEGATIVE, _UNKNOWN_CRITERIA, _UNRESOLVED, _UNRESOLVED),
    _PASS: (_NOT_NEGATIVE, _UNKNOWN_CRITERIA, _SCOPED, _SCOPED),
    _EMPTY: (_NOT_NEGATIVE, _UNKNOWN_CRITERIA, _UNRESOLVED,
             "no_confirmed_finding_scope_completion_unestablished"),
    _NOT_ARCHIVED: (_NOT_NEGATIVE, _UNARCHIVED, _UNARCHIVED, _UNARCHIVED),
}

_REPORT_FIELDS = {
    "state": dict, "summary": dict, "incomplete_work": list, "vulnerabilities": list,
    "evidence_snapshots": list, "skipped_intent_ids": list, "final_synthesis": str,
    "synthesis_status": str, "impact_scope": dict,
}
_STATE_FIELDS = {
    "summaries": list, "assets": list, "round_index": int,
    "intents_executed": int, "steps_used": int, "tool_calls_used": int,
}
_ACTIVITY_STATUSES = frozenset(ToolStatus)


@dataclass(frozen=True)
class _Report:
    data: bytes
    doc: dict
    meta: dict


@dataclass(frozen=True)
class _Shape:
    status: str
    reason: str | None = None
    trigger: str | None = None

    @property
    def findings_archived(self) -> bool:
        return self.reason is None or self.reason == _FALLBACK


def _query_error() -> RevisionReadError:
    return RevisionReadError(422, "revision_unreadable")


def _one(rows: sqlite3.Cursor) -> tuple | None:
    row = rows.fetchone()
    if rows.fetchone() is not None:
        raise _query_error()
    return row


def _read_report(
    db: sqlite3.Connection, run_id: str, revision: int, *, validate_traffic: bool = False,
) -> _Report | None:
    row = _one(db.execute(
        "SELECT length(CAST(json AS BLOB)), "
        "CASE WHEN length(CAST(json AS BLOB))<=? AND typeof(json)='blob' THEN json END, "
        "CASE WHEN length(CAST(meta AS BLOB))<=? THEN CAST(meta AS BLOB) END "
        "FROM main.public_reports WHERE revision=? LIMIT 2",
        (MAX_REPORT, MAX_EVENT, revision),
    ))
    if row is None:
        return None
    size, data, raw_meta = row
    if isinstance(size, int) and size > MAX_REPORT:
        raise RevisionReadError(413, "export_too_large")
    if not isinstance(data, bytes) or not isinstance(raw_meta, bytes):
        raise _query_error()
    if validate_traffic:
        validate_revision_traffic_schema(db)
    doc, meta = _decode_json(data), _decode_json(raw_meta)
    _validate_revision_identity(doc, run_id, revision)
    if (
        meta.get("run_id") != run_id
        or type(meta.get("revision")) is not int
        or meta["revision"] != revision
    ):
        raise RevisionReadError(409, "revision_identity_mismatch")
    if "note" in meta and not isinstance(meta["note"], str):
        raise _query_error()
    state = doc.get("state")
    if isinstance(state, dict) and state.get("run_id", run_id) != run_id:
        raise RevisionReadError(409, "revision_identity_mismatch")
    for key in ("vulnerabilities", "evidence_snapshots", "binding_outcomes"):
        records = doc.get(key)
        if isinstance(records, list) and any(
            isinstance(record, dict) and record.get("run_id") != run_id for record in records
        ):
            raise RevisionReadError(409, "revision_identity_mismatch")
    return _Report(data, doc, meta)


def _decision_provenance(
    db: sqlite3.Connection, tables: set[str], run_id: str, doc: dict
) -> tuple[dict, bool]:
    embedded = doc.get("settlement")
    embedded = embedded if isinstance(embedded, dict) else {}
    decision_id = embedded.get("id")
    if not isinstance(decision_id, str) or not decision_id:
        decision_id = None
    current = None
    if "runs" in tables:
        row = _one(db.execute(
            "SELECT CASE WHEN length(current)<=? THEN current END "
            "FROM main.runs WHERE run=? COLLATE BINARY LIMIT 2",
            (MAX_EVENT, run_id),
        ))
        if row and isinstance(row[0], str) and row[0]:
            current = row[0]
    body = None
    if decision_id is not None and "decisions" in tables:
        row = _one(db.execute(
            "SELECT CASE WHEN length(CAST(body AS BLOB))<=? AND typeof(body) IN ('text','blob') "
            "THEN CAST(body AS BLOB) END FROM main.decisions "
            "WHERE run=? COLLATE BINARY AND id=? COLLATE BINARY LIMIT 2",
            (MAX_REPORT, run_id, decision_id),
        ))
        if row:
            body = row[0]
    matches = False
    if isinstance(body, bytes):
        try:
            # Compare JSON representations: Python equates bool/number and int/float.
            actual = sanitize_output(_decode_json(body))
            matches = _json_equal(actual, embedded)
        except (RevisionReadError, ValueError, RecursionError):
            pass
    valid = (
        matches
        and embedded.get("run") == run_id
        and isinstance(embedded.get("reason"), str)
        and embedded.get("assessment") in ("complete", "incomplete")
        and embedded.get("objective_outcome") in tuple(ObjectiveOutcome)
        and embedded["objective_outcome"] == doc.get("objective_outcome")
        and (
            embedded["objective_outcome"] != ObjectiveOutcome.ACHIEVED
            or embedded["assessment"] == "complete"
        )
    )
    return {
        "settlement_reexecuted": False,
        "embedded_decision_id": sanitize_output_text(decision_id) if decision_id else None,
        "embedded_decision_body_sha256": sha256(body).hexdigest() if body is not None else None,
        "matches_embedded_settlement": matches,
        "run_head_current_decision_id": sanitize_output_text(current) if current else None,
        "superseded_by_later_decision": (
            current != decision_id if current is not None and decision_id is not None else None
        ),
    }, valid


def _offline_fingerprint(path: Path) -> tuple[int, ...]:
    info = path.lstat()
    if not stat.S_ISREG(info.st_mode):
        raise RevisionReadError(403, "unsafe_revision_path")
    for suffix in ("-wal", "-shm", "-journal"):
        try:
            path.with_name(path.name + suffix).lstat()
        except FileNotFoundError:
            continue
        raise RevisionReadError(409, "archive_not_offline")
    return info.st_dev, info.st_ino, info.st_size, info.st_mtime_ns, info.st_ctime_ns


@contextmanager
def _offline_snapshot(path: Path):
    try:
        path = path.absolute()
        before = _offline_fingerprint(path)
        uri = path.as_uri() + "?mode=ro&immutable=1"
        with closing(sqlite3.connect(uri, uri=True, timeout=0)) as db:
            db.execute("PRAGMA trusted_schema=OFF")
            db.execute("PRAGMA query_only=ON")
            db.setlimit(sqlite3.SQLITE_LIMIT_ATTACHED, 0)
            db.setlimit(sqlite3.SQLITE_LIMIT_LENGTH, 2 * MAX_REPORT + 2 * MAX_EVENT)
            db.execute("BEGIN")
            yield db
        if _offline_fingerprint(path) != before:
            raise RevisionReadError(409, "archive_changed_during_read")
    except FileNotFoundError as exc:
        raise RevisionReadError(404, "revision_not_found") from exc
    except (sqlite3.Error, OSError) as exc:
        raise _query_error() from exc


def _approval_retrospective(db, run_id, revision):
    meta, selected, baseline = read_verified_approval_revision(
        db, run_id, revision, require_baseline=True,
    )
    settlement = selected["settlement"]
    original = baseline["settlement"]
    return {"retrospective_accounting_view": {
        "schema_version": "retrospective_accounting_view.v5",
        "run_id": run_id,
        "revision": revision,
        "decision_revision": revision,
        "settlement": sanitize_output(settlement),
        "decision_provenance": {
            "decision_id": meta["decision_id"],
            "embedded_decision_id": settlement["id"],
            "matches_embedded_settlement": True,
            "json_sha256": meta["json_sha256"],
            "markdown_sha256": meta["markdown_sha256"],
        },
        "baseline": {
            "revision": 0,
            "decision_id": original["id"],
            "objective_outcome": original["objective_outcome"],
        },
    }}


def _retrospective_in_snapshot(db, run_id, revision):
    tables = {
        name for (name,) in db.execute(
            "SELECT name FROM pragma_table_list WHERE schema='main' AND type='table' "
            "AND name IN ('archive','public_reports','runs','decisions')"
        )
    }
    if not {"archive", "public_reports"} <= tables:
        raise _query_error()
    identity = _one(db.execute(
        "SELECT run, version FROM main.archive WHERE singleton=1 LIMIT 2"
    ))
    if identity is None or identity[0] != run_id:
        raise RevisionReadError(409, "revision_identity_mismatch")
    if type(identity[1]) is not int or identity[1] != VERSION:
        raise RevisionReadError(422, "revision_schema_unsupported")
    ruleset = sqlite_revision_ruleset(db)
    if ruleset == APPROVAL_WORKFLOW_VERSION:
        return _approval_retrospective(db, run_id, revision)
    if ruleset not in (None, V2_RULESET):
        raise RevisionReadError(422, "revision_schema_unsupported")
    evaluated = _read_report(db, run_id, revision, validate_traffic=True)
    if evaluated is None:
        raise RevisionReadError(404, "revision_not_found")
    baseline = _read_report(db, run_id, 0) if revision else evaluated
    provenance, valid = _decision_provenance(db, tables, run_id, evaluated.doc)
    return evaluated, baseline, provenance, valid


def _fields(value: dict, schema: dict) -> bool:
    return all(type(value.get(key)) is kind for key, kind in schema.items())


def _summaries(report: _Report) -> tuple[dict | None, bool]:
    by_intent = {}
    workers = set()
    fallback = False
    for summary in report.doc["state"]["summaries"]:
        if not isinstance(summary, dict) or not _fields(summary, {
            "intent_id": str, "worker_run_id": str, "tool_calls": int, "tool_activities": list,
        }):
            return None, False
        intent, worker = summary["intent_id"], summary["worker_run_id"]
        if not intent or not worker or intent in by_intent or worker in workers:
            return None, False
        by_intent[intent] = summary
        workers.add(worker)
        count, activities = summary["tool_calls"], summary["tool_activities"]
        if count > 0 and not activities:
            fallback = True
        elif count != len(activities):
            return None, False
        call_ids = set()
        for activity in activities:
            if (
                not isinstance(activity, dict)
                or not _fields(activity, {"call_id": str, "tool_name": str, "status": str})
                or not activity["tool_name"]
                or not activity["call_id"]
                or activity["call_id"] in call_ids
                or activity["status"] not in _ACTIVITY_STATUSES
            ):
                return None, False
            call_ids.add(activity["call_id"])
    return by_intent, fallback


def _archive_shape(baseline: _Report | None, evaluated: _Report) -> _Shape:
    if baseline is None:
        return _Shape("missing_baseline_rev0", "baseline_rev0_missing", "baseline_rev0_missing")
    reports = (baseline,) if baseline is evaluated else (baseline, evaluated)
    for report in reports:
        doc = report.doc
        if (
            report.meta.get("note") == "Terminal accounting summary"
            or not _fields(doc, _REPORT_FIELDS)
            or not _fields(doc["state"], _STATE_FIELDS)
            or (
                doc["schema_version"] == EXPORT_SCHEMA_VERSION
                and not _fields(doc, {"worker_summaries": dict, "exports": list})
            )
        ):
            return _Shape("summary_receipt_only", "summary_receipt_only",
                          "archive_shape:summary_receipt")
    ambiguous = "ambiguous_or_partial_archive"
    trigger = "archive_shape:ambiguous_or_incomplete"
    fallback = False
    baseline_workers = None
    for report in reports:
        doc = report.doc
        state = doc["state"]
        intents, steps, calls = (state[k] for k in ("intents_executed", "steps_used", "tool_calls_used"))
        # The producer charges planner usage to these totals too. Older archives
        # with no planner breakdown may pass only if worker records explain the
        # entire call count and a no-worker archive has no unexplained steps.
        planner_steps = state.get("planner_steps_used", 0)
        planner_calls = state.get("planner_tool_calls_used", 0)
        workers, is_fallback = _summaries(report)
        if (
            workers is None or intents != len(workers)
            or type(planner_steps) is not int or not 0 <= planner_steps <= steps
            or type(planner_calls) is not int or not 0 <= planner_calls <= calls
            or calls - planner_calls != sum(w["tool_calls"] for w in workers.values())
            or (not workers and (steps != planner_steps or doc["vulnerabilities"] or doc["evidence_snapshots"]))
        ):
            return _Shape(ambiguous, "inconsistent_or_missing_worker_summaries", trigger)
        projected = doc.get("worker_summaries")
        if isinstance(projected, dict) and (
            projected.keys() != workers.keys()
            or any(
                not isinstance(row, dict) or row.get("intent_id") != intent
                or row.get("worker_run_id") != workers[intent]["worker_run_id"]
                or row.get("tool_calls", workers[intent]["tool_calls"]) != workers[intent]["tool_calls"]
                for intent, row in projected.items()
            )
        ):
            return _Shape(ambiguous, "inconsistent_or_missing_worker_summaries", trigger)
        observed_workers = {
            intent: (
                row["worker_run_id"], row["tool_calls"],
                [(a["call_id"], a["tool_name"], a["status"]) for a in row["tool_activities"]],
            )
            for intent, row in workers.items()
        }
        if baseline_workers is not None and observed_workers != baseline_workers:
            return _Shape(ambiguous, "inconsistent_or_missing_worker_summaries", trigger)
        baseline_workers = observed_workers
        fallback |= is_fallback
        _, records_valid = _verdicts(doc)
        if not records_valid:
            return _Shape(ambiguous, "inconsistent_finding_records", trigger)
        if any(not isinstance(row, dict) for row in doc["evidence_snapshots"]):
            return _Shape(ambiguous, "inconsistent_snapshot_records", trigger)
    if fallback:
        return _Shape(ambiguous, _FALLBACK, trigger)
    return _Shape("complete_full_report")


def _verdicts(doc: dict) -> tuple[dict[str, int], bool]:
    counts = Counter({v.value: 0 for v in Verdict})
    records = doc.get("vulnerabilities")
    if not isinstance(records, list):
        return dict(counts), False
    valid = True
    identities = set()
    for record in records:
        finding = record.get("finding") if isinstance(record, dict) else None
        verdict = finding.get("verdict") if isinstance(finding, dict) else None
        vid = record.get("vulnerability_id") if isinstance(record, dict) else None
        if not isinstance(verdict, str) or verdict not in counts:
            valid = False
            continue
        if not isinstance(vid, str) or not vid or vid in identities:
            valid = False
            # Preserve a recorded FAIL even when neighboring records or IDs are damaged.
            if verdict == Verdict.FAIL:
                counts[verdict] += 1
            continue
        identities.add(vid)
        counts[verdict] += 1
    return dict(counts), valid


def load_retrospective_accounting(
    archive_path: Path | str, run_id: str, revision: int
) -> dict:
    """Derive a separate JSON-compatible view; never update or publish an archive.

    The administrator supplies a closed, checkpointed database or standalone SQLite
    backup, not a live path. Approval reads also verify the selected public traffic.
    """
    if (
        not isinstance(run_id, str) or not run_id
        or type(revision) is not int or not 0 <= revision <= 9999
    ):
        raise RevisionReadError(422, "invalid_revision_request")
    with _offline_snapshot(Path(archive_path)) as db:
        inputs = _retrospective_in_snapshot(db, run_id, revision)
    if isinstance(inputs, dict):
        return inputs
    return _legacy_retrospective(revision, *inputs)


def _legacy_retrospective(revision, evaluated, baseline, decision, valid):
    shape = _archive_shape(baseline, evaluated)
    doc, original = evaluated.doc, baseline.doc if baseline else None
    counts, _ = _verdicts(doc)
    # Fallback can substantiate a recorded finding, not an archive-wide absence.
    findings_archived = shape.findings_archived and (shape.reason is None or any(counts.values()))
    positive = (
        _CONFIRMED if counts[Verdict.FAIL] else
        _NOT_ARCHIVED if not findings_archived else
        _REVIEW if counts[Verdict.REVIEW] else
        _PASS if counts[Verdict.PASS] else _EMPTY
    )
    activity, activity_triggers = derive_activity(original, doc, shape_reason=shape.reason)
    findings, finding_triggers = derive_findings(
        original, doc, findings_archived=findings_archived, shape_reason=shape.reason
    )
    triggers = set(activity_triggers) | set(finding_triggers)
    if shape.trigger:
        triggers.add(shape.trigger)
    settlement = doc.get("settlement")
    reason = settlement.get("reason") if isinstance(settlement, dict) else None
    unspecified = isinstance(reason, str) and reason in _CRITERIA_REASONS
    if unspecified:
        triggers.add(f"settlement_reason:{reason}")
    if not unspecified and doc.get("objective_outcome") != ObjectiveOutcome.ACHIEVED:
        triggers.add("objective_outcome_not_achieved")
    if doc.get("incomplete_work") or (
        isinstance(doc.get("state"), dict) and doc["state"].get("incomplete_work")
    ):
        triggers.add("incomplete_work_present")
    if not valid:
        triggers.add(_INTEGRITY)
    completeness = (
        _INTEGRITY if not valid else _UNSPECIFIED if unspecified else
        _INCOMPLETE if triggers else _SETTLED
    )
    return {"retrospective_accounting_view": {
        "schema_version": "retrospective_accounting_view.v4_erratum",
        "provenance": {
            "read_only_mode": "archived_revision_bytes_only",
            "input_revision_binding": {
                "evaluated_revision": revision,
                "evaluated_json_sha256": sha256(evaluated.data).hexdigest(),
                "baseline_rev0_json_sha256": sha256(baseline.data).hexdigest() if baseline else None,
            },
            "settlement_provenance": decision,
        },
        "archive_shape_status": shape.status,
        "archive_shape_reason": shape.reason,
        **({"ambiguous_reason": shape.reason} if shape.status == "ambiguous_or_partial_archive" else {}),
        "positive_finding_status": positive,
        "verdict_counts": counts if findings_archived else None,
        "completeness_and_accounting_status": completeness,
        "completeness_triggers": sorted(triggers),
        "conclusion_basis": _CONCLUSIONS[positive][_COMPLETENESS_ORDER.index(completeness)],
        "is_scope_wide_negative_result": False,
        **activity,
        **findings,
    }}
