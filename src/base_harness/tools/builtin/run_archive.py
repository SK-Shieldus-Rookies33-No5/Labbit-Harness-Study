"""Run-local, allowlisted archive projections for ordinary planning and workers."""

from __future__ import annotations

import json
from pathlib import Path

from base_harness.run_db import RunDB, review_summary
from base_harness.types import EngineEventType, ToolOutput, ToolSpec

_PAGE = {
    "limit": {"type": "integer", "minimum": 1, "maximum": 50},
    "cursor": {"type": "string", "pattern": "^[0-9]{1,19}$"},
}
_TABLES = {"capture": ("traffic_entries", "observations"),
           "events": ("public_events", "events"),
           "revisions": ("public_reports", "revisions")}


def _page(db, run_id: str, operation: str, limit: int, cursor: str | None) -> dict:
    table, key = _TABLES[operation]
    after = int(cursor) if cursor is not None else (-1 if operation == "revisions" else 0)
    if after >= 2**63:
        raise ValueError("invalid cursor")
    if not db.execute(
        "SELECT 1 FROM sqlite_schema WHERE type='table' AND name=?", (table,)
    ).fetchone():
        return {"status": "ok", key: [], "next_cursor": None}
    if operation == "capture":
        rows = db.execute(
            "SELECT seq,status_code FROM traffic_entries WHERE run_id=? AND "
            "source='proxy' AND seq>? ORDER BY seq LIMIT ?",
            (run_id, after, limit + 1),
        ).fetchall()
        items = [{"seq": seq, "status_code": status} for seq, status in rows[:limit]
                 if type(seq) is int and type(status) is int and 100 <= status <= 599]
    elif operation == "events":
        rows = db.execute(
            "SELECT seq,event FROM public_events WHERE seq>? ORDER BY seq LIMIT ?",
            (after, limit + 1),
        ).fetchall()
        kinds = {kind.value for kind in EngineEventType}
        items = [{"seq": seq, "kind": kind} for seq, kind in rows[:limit]
                 if type(seq) is int and kind in kinds]
    else:
        rows = db.execute(
            "SELECT revision FROM public_reports WHERE revision>? ORDER BY revision LIMIT ?",
            (after, limit + 1),
        ).fetchall()
        items = [{"revision": row[0]} for row in rows[:limit]
                 if type(row[0]) is int and 0 <= row[0] <= 9999]
    return {"status": "ok", key: items,
            "next_cursor": str(rows[limit - 1][0]) if len(rows) > limit else None}


def _summary(db, run_id: str) -> dict:
    if not db.execute(
        "SELECT 1 FROM sqlite_schema WHERE type='table' AND name='runs'"
    ).fetchone():
        return {"status": "missing"}
    rows = db.execute(
        "SELECT json_extract(body,'$.status'), json_extract(body,'$.stop_reason'),"
        " json_extract(body,'$.objective_outcome') FROM runs LEFT JOIN decisions "
        "ON runs.current=decisions.id AND runs.run=decisions.run "
        "WHERE runs.run=? AND runs.current IS NOT NULL LIMIT 2", (run_id,),
    ).fetchall()
    if len(rows) != 1:
        return {"status": "missing"}
    lifecycle, stop, outcome = review_summary(rows[0])
    return {"status": "ok", "lifecycle": lifecycle, "stop_reason": stop,
            "objective_outcome": outcome}


def run_archive_tools(path: Path, run_id: str) -> tuple[ToolSpec, ToolSpec]:
    """Bind fixed read projections to the host-selected run, never to model input."""
    archive = RunDB(path, live=True)

    def read(operation: str, arguments: dict) -> ToolOutput:
        try:
            with archive.connect() as db:
                archive.identity(db, run_id)
                result = (_summary(db, run_id) if operation == "summary" else
                          _page(db, run_id, operation, arguments.get("limit", 25),
                                arguments.get("cursor")))
            return ToolOutput(json.dumps(result, ensure_ascii=True, separators=(",", ":")))
        except Exception:
            return ToolOutput('{"status":"unavailable"}', is_error=True)

    page = {"type": "object", "properties": _PAGE, "additionalProperties": False}
    query = {"type": "object", "properties": {
        "query": {"enum": ["summary", "events", "revisions"]}, **_PAGE,
    }, "required": ["query"], "additionalProperties": False,
        "allOf": [{"if": {"properties": {"query": {"const": "summary"}}},
                   "then": {"not": {"anyOf": [{"required": ["limit"]},
                                               {"required": ["cursor"]}]}}}]}
    return (
        ToolSpec("capture_explorer", "List current-run captured response sequence and HTTP status. "
                 "Bodies, URLs and identifiers are excluded.", page,
                 lambda args, context: read("capture", args)),
        ToolSpec("run_db_read", "Read allowlisted current-run summary, event kinds or report "
                 "revision numbers. Evidence and free-text fields are excluded.", query,
                 lambda args, context: read(args["query"], args)),
    )
