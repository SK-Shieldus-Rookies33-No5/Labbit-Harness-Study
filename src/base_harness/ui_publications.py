"""Read and verify published UI report revisions."""

from __future__ import annotations

import json
import sqlite3
from collections.abc import Callable
from contextlib import AbstractContextManager
from http import HTTPStatus
from pathlib import Path
from typing import Any

from base_harness.errors import RevisionReadError
from base_harness.redaction import sanitize_output, sanitize_output_text
from base_harness.report.approval_revision_read import _metadata as _approval_metadata
from base_harness.report.approval_revision_read import read_verified_approval_revision
from base_harness.report.docx_report import DOCX_MIME_TYPE, render_report_docx_from_payload
from base_harness.report.html_report import render_report_html_from_payload
from base_harness.report.publication_markdown import validate_v2_publication_markdown
from base_harness.report.reporter import REPORT_REVISION_SCHEMA_VERSION
from base_harness.report.revision_view import _verified_revision_meta, verified_archive_report
from base_harness.run_db import APPROVAL_WORKFLOW_VERSION, MAX_EVENT, MAX_REPORT, RunDB
from base_harness.run_db import NAME as RUN_DB_NAME
from base_harness.types import EngineStopReason, ObjectiveOutcome, RunLifecycleStatus
from base_harness.ui_config_files import UiJobApiError

_MAX_EXPORT_BYTES = MAX_REPORT


def list_report_revisions(
    run_id: str,
    rec: dict[str, Any],
    archive_errors: Callable[[dict[str, Any]], AbstractContextManager],
    manager_for: Callable[[str], object | None],
) -> dict[str, Any]:
    db_path = Path(rec["run_dir"]) / RUN_DB_NAME
    if not db_path.is_file():
        if manager_for(run_id) is not None:
            return {"run_id": run_id, "published": False, "revisions": []}
        raise UiJobApiError(
            HTTPStatus.UNPROCESSABLE_ENTITY, "archive_missing", "run archive is missing"
        )
    archive = RunDB(db_path)
    try:
        with archive_errors(rec), archive.revision_snapshot(
            run_id, consider_legacy=False
        ) as (db, ruleset, head):
            if head is None:
                return {"run_id": run_id, "published": False, "revisions": []}
            # revision_snapshot already checks that the highest registration equals head.
            # Share the detail readers' metadata checks without verifying report bodies.
            read_meta = (
                _approval_metadata if ruleset == APPROVAL_WORKFLOW_VERSION
                else _verified_revision_meta
            )
            rows = db.execute(
                "SELECT revision, CAST(meta AS BLOB) FROM main.public_reports "
                "ORDER BY revision DESC"
            )
            revisions: list[dict[str, Any]] = []
            for rev_num, raw_meta in rows:
                if (type(rev_num) is not int or not 0 <= rev_num <= head
                        or raw_meta is None or len(raw_meta) > MAX_EVENT):
                    raise RevisionReadError(422, "revision_unreadable")
                meta = read_meta(raw_meta, run_id, rev_num)
                revisions.append(
                    sanitize_output(
                        {
                            "run_id": run_id,
                            "revision": rev_num,
                            "registered": True,
                            "created_at": meta.get("created_at", ""),
                            "note": meta.get("note", ""),
                        }
                    )
                )
            return {"run_id": run_id, "published": True, "revisions": revisions}
    except RevisionReadError as exc:
        raise UiJobApiError(exc.status, exc.code, str(exc)) from exc
    except (sqlite3.Error, ValueError, TypeError) as exc:
        raise UiJobApiError(
            HTTPStatus.UNPROCESSABLE_ENTITY, "revision_unreadable", "archive is unreadable"
        ) from exc


def _verify_v2_settlement(
    db: sqlite3.Connection,
    run_id: str,
    revision: int,
    head: int,
    ruleset: str | None,
    raw_meta: bytes | None,
    json_blob: bytes,
    *,
    receipt_public_key: bytes | None,
    verify_decision: Callable,
) -> tuple[dict[str, Any], dict[str, Any]]:
    if raw_meta is None or len(raw_meta) > MAX_EVENT or len(json_blob) > MAX_REPORT:
        raise RevisionReadError(422, "revision_unreadable")
    report, _ = verified_archive_report(
        json_blob, raw_meta, run_id, revision, receipt_public_key
    )
    decision = verify_decision(
        db, run_id, revision, head, ruleset, report, embedded_required=True
    )
    if decision is None:
        # Owned UI publications require a ledger. Plain reports still use
        # their existing report-view and export paths.
        raise RevisionReadError(500, "internal_error")
    return report, decision


def _read_published_run_verdict(
    db: sqlite3.Connection,
    ruleset: str | None,
    run_id: str,
    head: int,
    *,
    verify_settlement: Callable,
) -> tuple[str, str, str]:
    try:
        if ruleset == APPROVAL_WORKFLOW_VERSION:
            _, document, _ = read_verified_approval_revision(db, run_id, head)
            decision = document["settlement"]
        else:
            row = db.execute(
                "SELECT CAST(meta AS BLOB), json FROM main.public_reports WHERE revision=?",
                (head,),
            ).fetchone()
            if row is None or not isinstance(row[1], bytes):
                raise RevisionReadError(422, "revision_unreadable")
            _, decision = verify_settlement(db, run_id, head, head, ruleset, *row)
        status = RunLifecycleStatus(decision["status"])
        stop_reason = EngineStopReason(decision["stop_reason"])
        outcome = ObjectiveOutcome(decision["objective_outcome"])
    except (ValueError, TypeError, KeyError, AttributeError, RecursionError) as exc:
        raise RevisionReadError(422, "revision_unreadable") from exc
    if not status.is_terminal:
        raise RevisionReadError(422, "revision_unreadable")
    return status.value, stop_reason.value, outcome.value


def get_published_report(
    run_id: str,
    revision: int,
    fmt: str,
    rec: dict[str, Any],
    archive_errors: Callable[[dict[str, Any]], AbstractContextManager],
    verify_settlement: Callable,
) -> tuple[bytes, str, str]:
    if (
        type(revision) is not int
        or not 0 <= revision <= 9999
        or fmt not in ("json", "markdown", "html", "docx")
    ):
        raise UiJobApiError(
            HTTPStatus.BAD_REQUEST, "invalid_query_param", "invalid revision/format"
        )
    db_path = Path(rec["run_dir"]) / RUN_DB_NAME
    if not db_path.is_file():
        raise UiJobApiError(HTTPStatus.NOT_FOUND, "revision_not_found", "report not published")
    archive = RunDB(db_path)
    try:
        with archive_errors(rec), archive.revision_snapshot(
            run_id, consider_legacy=False
        ) as (db, ruleset, head):
            if head is None or revision > head:
                raise RevisionReadError(404, "revision_not_found")
            if ruleset == APPROVAL_WORKFLOW_VERSION:
                if fmt in ("html", "docx"):
                    raise RevisionReadError(400, "unsupported_approval_report_format")
                _, document, _ = read_verified_approval_revision(db, run_id, revision)
                row = db.execute(
                    f"SELECT {fmt} FROM main.public_reports WHERE revision=?", (revision,)
                ).fetchone()
                if row is None or not isinstance(row[0], bytes):
                    raise RevisionReadError(422, "revision_unreadable")
                content = row[0]
                if fmt == "json" and sanitize_output(document) != document:
                    raise RevisionReadError(500, "invalid_export")
                if fmt == "markdown":
                    text = content.decode("utf-8")
                    if sanitize_output_text(text) != text:
                        raise RevisionReadError(500, "invalid_export")
            else:
                row = db.execute(
                    "SELECT CAST(meta AS BLOB), json, markdown "
                    "FROM main.public_reports WHERE revision=?",
                    (revision,),
                ).fetchone()
                if row is None:
                    if revision == head:
                        raise RevisionReadError(422, "revision_unreadable")
                    raise RevisionReadError(404, "revision_not_found")
                raw_meta, json_blob, md_blob = row
                if not isinstance(json_blob, bytes) or (
                    fmt == "markdown" and not isinstance(md_blob, bytes)
                ):
                    raise RevisionReadError(422, "revision_unreadable")
                if len(json_blob) > _MAX_EXPORT_BYTES or (
                    isinstance(md_blob, bytes) and len(md_blob) > _MAX_EXPORT_BYTES
                ):
                    raise RevisionReadError(413, "export_too_large")
                report, _ = verify_settlement(
                    db, run_id, revision, head, ruleset, raw_meta, json_blob
                )
                detailed = report.get("schema_version") == REPORT_REVISION_SCHEMA_VERSION
                has_correction = "operator_correction" in report
                corrected = has_correction or (not detailed and revision > 0)
                if fmt == "markdown":
                    validate_v2_publication_markdown(
                        md_blob,
                        run_id,
                        revision,
                        detailed=detailed,
                        correction=report["settlement"] if corrected else None,
                    )
                    content = md_blob
                elif fmt in ("html", "docx"):
                    judge_doc: dict[str, Any] | None = None
                    judge_path = Path(rec["run_dir"]) / "judge" / "judge_assessment.json"
                    if judge_path.is_file():
                        try:
                            parsed_judge = json.loads(judge_path.read_text(encoding="utf-8"))
                            if isinstance(parsed_judge, dict):
                                judge_doc = parsed_judge
                        except (OSError, ValueError):
                            judge_doc = None
                    if fmt == "html":
                        content = render_report_html_from_payload(
                            report, judge_doc=judge_doc
                        ).encode("utf-8")
                    else:
                        content = render_report_docx_from_payload(
                            report, judge_doc=judge_doc
                        )
                else:
                    content = json_blob
    except RevisionReadError as exc:
        raise UiJobApiError(exc.status, exc.code, str(exc)) from exc
    except (sqlite3.Error, ValueError, TypeError, KeyError, UnicodeDecodeError) as exc:
        raise UiJobApiError(
            HTTPStatus.UNPROCESSABLE_ENTITY,
            "revision_unreadable",
            "report verification failed",
        ) from exc

    mime = {
        "json": "application/json; charset=utf-8",
        "markdown": "text/markdown; charset=utf-8",
        "html": "text/html; charset=utf-8",
        "docx": DOCX_MIME_TYPE,
    }[fmt]
    suffix = {"json": "json", "markdown": "md", "html": "html", "docx": "docx"}[fmt]
    filename = f"{run_id}.rev-{revision:04d}.{suffix}"
    return content, mime, filename
