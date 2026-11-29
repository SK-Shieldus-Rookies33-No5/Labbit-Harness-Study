"""Start the standalone, loopback-only public run reader."""

import argparse
import re
import signal
import sqlite3
import sys
from functools import partial
from pathlib import Path
from threading import Event

from base_harness.engine import RunManager
from base_harness.errors import HarnessError, RevisionReadError, TrafficStoreUnreadable
from base_harness.redaction import sanitize_output, sanitize_output_text
from base_harness.report.approval_revision_read import (
    _archive_head,
    read_verified_approval_revision,
)
from base_harness.report.approval_work_projection import _ITEM_FIELDS
from base_harness.report.publication_markdown import (
    validate_approval_correction_markdown,
    validate_v2_publication_markdown,
)
from base_harness.report.reporter import REPORT_REVISION_SCHEMA_VERSION, load_report_history
from base_harness.report.revision_view import (
    _json_equal,
    _sqlite_revision_snapshot,
    load_revision_view,
    verified_archive_report,
)
from base_harness.run_db import (
    APPROVAL_WORKFLOW_VERSION,
    MAX_EVENT,
    MAX_REPORT,
    RunDB,
    RunReportNotPublished,
    archive_revision_head,
    sqlite_revision_ruleset,
    verified_revision_decision,
)
from base_harness.server import ServerConfig
from base_harness.server.readonly import LocalReadOnlyRunServer, is_readable_run_id
from base_harness.settlement import VERSION as V2_RULESET
from base_harness.traffic.page_snapshot import TrafficPageSnapshots
from base_harness.traffic.search import search_traffic_page
from base_harness.types import (
    EngineStopReason,
    ExplorationState,
    ObjectiveOutcome,
    ObjectiveSpec,
    RunLifecycleStatus,
    RunSnapshot,
    objective_exit_code,
    to_jsonable,
)

_APPROVAL_REPORT_FIELDS = frozenset(
    {
        "schema_version",
        "run_id",
        "revision",
        "generated_at",
        "objective",
        "settlement",
        "work_records",
        "work_record_refs",
        "reviewed_evidence_supply",
    }
)
_APPROVAL_SETTLEMENT_FIELDS = frozenset(
    {
        "id",
        "parent",
        "run",
        "version",
        "criteria_hash",
        "cutoff",
        "status",
        "stop_reason",
        "deadline_phase",
        "assessment",
        "objective_outcome",
        "reason",
        "reasons",
        "work_items",
        "unfinished",
        "correction",
    }
)


def _approval_snapshot(archive: RunDB, run_id: str) -> RunSnapshot | None:
    with _sqlite_revision_snapshot(archive) as (db, ruleset):
        if ruleset != APPROVAL_WORKFLOW_VERSION:
            return None
        _, head = _archive_head(db, run_id)
        if head is None:
            raise RunReportNotPublished("report revision not published")
        _, document, _ = read_verified_approval_revision(db, run_id, head)
        decision = document["settlement"]
        goal = document["objective"].get("goal")
        objective = goal if isinstance(goal, str) and goal.strip() else "공개 목표 없음"
        start, end = db.execute(
            "SELECT started_at,ended_at FROM main.archive WHERE singleton=1",
        ).fetchone()
        (last_seq,) = db.execute("SELECT coalesce(max(seq),0) FROM main.public_events").fetchone()
        return RunSnapshot(
            run_id=run_id,
            objective=ObjectiveSpec(objective),
            status=RunLifecycleStatus(decision["status"]),
            stop_reason=EngineStopReason(decision["stop_reason"]),
            objective_outcome=ObjectiveOutcome(decision["objective_outcome"]),
            started_at=start,
            ended_at=end,
            last_event_seq=last_seq,
            settlement=decision,
        )


def _approval_state(archive: RunDB, run_id: str) -> ExplorationState | None:
    if _approval_snapshot(archive, run_id) is None:
        return None
    # Approval reports contain no exploration graph.
    return ExplorationState(run_id=run_id)


def _read_approval_attachment(archive_for, run_id, revision, fmt, *, limit):
    if fmt not in ("json", "markdown"):
        raise ValueError("unknown public report format")
    with archive_for(run_id).connect() as db:
        db.execute("BEGIN")
        if sqlite_revision_ruleset(db) != APPROVAL_WORKFLOW_VERSION:
            return None
        return _verified_approval_attachment(db, run_id, revision, fmt, min(limit, MAX_REPORT))


def _read_portable_attachment(
    receipt_public_key, archive, db, ruleset, run_id, revision, fmt, *, limit,
):
    limit = min(limit, MAX_REPORT)
    if ruleset == APPROVAL_WORKFLOW_VERSION:
        return _verified_approval_attachment(db, run_id, revision, fmt, limit), None, None

    sql = (
        "SELECT CASE WHEN length(CAST(meta AS BLOB))<=? THEN CAST(meta AS BLOB) END, "
        "CASE WHEN typeof(json)='blob' AND length(json)<=? THEN json END, "
        "CASE WHEN typeof(json)='blob' THEN length(json) END"
    )
    params = (MAX_EVENT, limit)
    if fmt == "markdown":
        sql += (
            ", CASE WHEN typeof(markdown)='blob' AND length(markdown)<=? THEN markdown END, "
            "CASE WHEN typeof(markdown)='blob' THEN length(markdown) END"
        )
        params += (limit,)
    row = db.execute(
        sql + " FROM main.public_reports WHERE revision=?", (*params, revision),
    ).fetchone()
    if row is None:
        raise RevisionReadError(404, "revision_not_found")
    raw_meta, json_blob, json_size, *markdown = row
    content, content_size = markdown or (json_blob, json_size)
    if any(size is not None and size > limit for size in (json_size, content_size)):
        raise RevisionReadError(413, "export_too_large")
    if json_blob is None or content is None:
        raise RevisionReadError(422, "revision_unreadable")

    report, ref = verified_archive_report(json_blob, raw_meta, run_id, revision, receipt_public_key)

    def load_result():
        result = archive.result(run_id, revision=revision, _db=db)
        decision = to_jsonable(result.settlement)
        if (
            not isinstance(decision, dict)
            or decision.get("run") != run_id
            # Archives without runs.version use the earlier v2 read path (lookup design).
            or decision.get("version") != (V2_RULESET if ruleset is None else ruleset)
        ):
            raise ValueError("invalid archive settlement")
        # The writer projects the ledger decision before embedding it in either format.
        public_decision = sanitize_output(decision)
        if "settlement" in report and not _json_equal(report["settlement"], public_decision):
            raise ValueError("publication settlement does not match the public archive decision")
        detailed = report["schema_version"] == REPORT_REVISION_SCHEMA_VERSION
        has_correction = "operator_correction" in report
        corrected = has_correction or (not detailed and revision > 0)
        if corrected and (
            not decision.get("parent")
            or (
                has_correction
                and not _json_equal(
                    report["operator_correction"],
                    {"parent": decision["parent"], "reason": public_decision["reason"]},
                )
            )
        ):
            raise ValueError("invalid publication correction")
        if fmt == "markdown":
            validate_v2_publication_markdown(
                content, run_id, revision, detailed=detailed,
                correction=public_decision if corrected else None,
            )
        # Preserve the portable verifier's established invalid_export errors above.
        # Validate the selected row's identity while its key and pointer are available.
        _, head = archive_revision_head(db, run_id)
        verified_revision_decision(db, run_id, revision, head, ruleset, report)
        return result

    return content, load_result, ref


def _verified_approval_attachment(db, run_id, revision, fmt, limit):
    try:
        row = db.execute(
            f"SELECT CASE WHEN typeof({fmt})='blob' THEN length({fmt}) END, "
            f"CASE WHEN typeof({fmt})='blob' AND length({fmt})<=? THEN {fmt} END "
            "FROM main.public_reports WHERE revision=?",
            (limit, revision),
        ).fetchone()
        if row and row[0] is not None and row[0] > limit:
            raise RevisionReadError(413, "export_too_large")
        meta, document, original = read_verified_approval_revision(db, run_id, revision)
    except (sqlite3.Error, ValueError, TypeError, KeyError, RecursionError) as exc:
        if isinstance(exc, sqlite3.Error) and getattr(exc, "sqlite_errorcode", 0) & 0xFF in (
            sqlite3.SQLITE_BUSY,
            sqlite3.SQLITE_LOCKED,
        ):
            raise  # The archive connection maps temporary contention to 503.
        raise RevisionReadError(422, "revision_unreadable") from exc
    content = row[1]
    try:
        if not _has_public_approval_fields(document) or (
            revision and not _has_public_approval_fields(original)
        ):
            raise ValueError("nonpublic report fields")
        if fmt == "json":
            public = sanitize_output(document) == document and (
                not revision or _matches_approval_correction(document, original, revision)
            )
        else:
            if revision:
                # The publication writer restricts the footer to public correction fields.
                (parent,) = db.execute(
                    "SELECT markdown FROM main.public_reports WHERE revision=?",
                    (revision - 1,),
                ).fetchone()
                validate_approval_correction_markdown(
                    parent, content, document["settlement"], revision, meta["created_at"]
                )
            source = content.decode("utf-8")
            public = sanitize_output_text(source) == source
        if not public:
            raise ValueError("nonpublic report")
    except (ValueError, TypeError, RecursionError) as exc:
        raise RevisionReadError(500, "invalid_export") from exc
    return content


def _has_public_approval_fields(document):
    # A matching hash establishes consistency with the archive, without granting release
    # authority to additional fields in the report or its fixed decision projection.
    decision = document["settlement"]
    if decision.keys() - _APPROVAL_SETTLEMENT_FIELDS or any(
        item.keys() != _ITEM_FIELDS for item in decision["work_items"]
    ):
        return False

    # Some reports duplicate terminal facts outside the settlement. Only their derived
    # values are public here. The structured reader verifies the criteria and evidence.
    outcome = decision["objective_outcome"]
    mirrors = {
        "status": decision["status"],
        "stop_reason": decision["stop_reason"],
        "objective_outcome": outcome,
        "exit_code": objective_exit_code(ObjectiveOutcome(outcome)),
        "summary": {"objective_outcome": outcome},
    }
    return all(
        key in mirrors and _json_equal(document[key], mirrors[key])
        for key in document.keys() - _APPROVAL_REPORT_FIELDS
    )


def _matches_approval_correction(document, original, revision):
    # Mirror the writer's inherited JSON projection. A matching hash cannot establish
    # that a new free-form field, such as the operator's note, was approved for release.
    expected = original | {
        "revision": revision,
        "generated_at": document["generated_at"],
        "settlement": document["settlement"],
        "work_records": {
            key: record | {"revision": revision} for key, record in original["work_records"].items()
        },
    }
    outcome = ObjectiveOutcome.INCOMPLETE
    if "objective_outcome" in original:
        expected["objective_outcome"] = outcome.value
    if "exit_code" in original:
        expected["exit_code"] = objective_exit_code(outcome)
    if isinstance(summary := original.get("summary"), dict) and "objective_outcome" in summary:
        expected["summary"] = summary | {"objective_outcome": outcome.value}
    return _json_equal(expected, document)


def _no_engine(_spec, _directory):
    raise RuntimeError("archive readers cannot build an engine")


def _read_history(run_id, path):
    return load_report_history(path, expected_run_id=run_id, standalone=True)


def _read_traffic(snapshots, run_id, path, **filters):
    try:
        with RunDB(path, standalone=True).connect() as archive:
            RunDB.identity(archive, run_id)
            return search_traffic_page(snapshots, run_id, path, **filters)
    except (sqlite3.Error, ValueError, OSError) as exc:
        raise TrafficStoreUnreadable("traffic store is unreadable") from exc


def _mount(manager, root, path):
    if not path.is_file():
        raise ValueError("mount must be an existing SQLite file")
    run_id = manager.mount_archive(path)
    if not is_readable_run_id(run_id):
        raise ValueError("mounted ID is outside the HTTP identifier range")
    known = root / run_id
    if known.exists() or known.is_symlink():
        raise ValueError("mounted ID conflicts with an archive under the output root")
    manager.get_snapshot(run_id)


def _public_key(value):
    if not re.fullmatch(r"[0-9a-fA-F]{64}", value):
        raise argparse.ArgumentTypeError("use a 64-character hexadecimal Ed25519 public key")
    return bytes.fromhex(value)


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument(
        "--out-dir", type=Path, required=True, help="existing experiment output root"
    )
    parser.add_argument("--mount", type=Path, action="append", default=[], help="SQLite backup")
    parser.add_argument("--receipt-public-key", type=_public_key, help="hexadecimal trusted key")
    parser.add_argument(
        "--port", type=int, default=8765, help="loopback port (0 selects a free port)"
    )
    args = parser.parse_args(argv)
    if not args.out_dir.is_dir():
        parser.error("--out-dir must be an existing directory")
    if not 0 <= args.port <= 65535:
        parser.error("--port must be between 0 and 65535")
    root = args.out_dir.resolve()
    manager = RunManager(
        _no_engine,
        out_dir=root,
        read_only=True,
        archive_snapshot=_approval_snapshot,
        archive_state=_approval_state,
        search_traffic_page=partial(_read_traffic, TrafficPageSnapshots()),
        report_history=_read_history,
        revision_view=partial(
            load_revision_view,
            receipt_public_key=args.receipt_public_key,
            input_limit=ServerConfig().max_export_bytes,
            standalone=True,
        ),
    )
    stopped = Event()

    def stop(_signal, _frame):
        stopped.set()

    for sig in (signal.SIGINT, signal.SIGTERM):
        signal.signal(sig, stop)
    try:
        for path in args.mount:
            _mount(manager, root, path)
        with LocalReadOnlyRunServer(
            manager,
            port=args.port,
            read_approval_attachment=partial(_read_approval_attachment, manager.archive),
            read_portable_attachment=partial(_read_portable_attachment, args.receipt_public_key),
        ) as server:
            print(server.url, flush=True)
            stopped.wait()
    except (HarnessError, OSError, sqlite3.Error, ValueError, KeyError, TypeError) as exc:
        print(f"run-read-server: {exc}", file=sys.stderr)
        return 1
    finally:
        manager.shutdown()
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
