"""Run-local, allowlisted archive projections for ordinary planning and workers."""

from __future__ import annotations

import json
from pathlib import Path
from threading import Lock

from base_harness.capture_generation import capture_generation
from base_harness.run_db import RunDB, review_summary
from base_harness.traffic.store import validate_approval_traffic_schema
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
    if operation == "capture":
        validate_approval_traffic_schema(db)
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


def run_archive_tools(path: Path, run_id: str) -> tuple[ToolSpec, ...]:
    """Bind fixed read projections to the host-selected run, never to model input."""
    archive = RunDB(path, live=True)
    capture_archive = RunDB(path)
    graph_generation = capture_generation(path)
    graph_lock = Lock()
    exhausted_generation: int | None = None

    def read(operation: str, arguments: dict) -> ToolOutput:
        try:
            reader = capture_archive if operation == "capture" else archive
            with reader.connect() as db:
                if operation == "capture" and not db.in_transaction:
                    db.execute("BEGIN")
                archive.identity(db, run_id)
                result = (_summary(db, run_id) if operation == "summary" else
                          _page(db, run_id, operation, arguments.get("limit", 25),
                                arguments.get("cursor")))
            return ToolOutput(json.dumps(result, ensure_ascii=True, separators=(",", ":")))
        except Exception:
            return ToolOutput('{"status":"unavailable"}', is_error=True)

    def graph(arguments: dict, context) -> ToolOutput:
        with graph_lock:
            return read_graph(arguments, context)

    def read_graph(arguments: dict, context) -> ToolOutput:
        nonlocal exhausted_generation
        del context
        try:
            if type(arguments) is not dict or set(arguments) - {"after", "limit"}:
                raise ValueError("unsupported graph arguments")
            after = arguments.get("after", 0)
            limit = arguments.get("limit", 5)
            if type(after) is not int or not 0 <= after < 2**63:
                raise ValueError("invalid cursor")
            if type(limit) is not int or not 1 <= limit <= 5:
                raise ValueError("invalid limit")
            generation = graph_generation.current()
            if exhausted_generation == generation:
                return ToolOutput(json.dumps({
                    "status": "already_exhausted", "is_error": False,
                    "reason": "no_new_capture_data", "edges": [], "next_after": after,
                    "script_elements_omitted": 0,
                }, separators=(",", ":")), synthetic=True)
            page = capture_archive.capture_graph(run_id, after=after, limit=limit)
            if (not page["edges"] and page["next_after"] == after
                    and graph_generation.current() == generation):
                exhausted_generation = generation
            # Keep a complete prefix of responses so next_after always points to
            # the last response actually returned. Reduce the response count
            # before omitting more script elements from a single response.
            response_seqs = [edge["seq"] for edge in page["edges"]
                             if edge["relation"] == "observed_response"]
            for count in range(len(response_seqs), 0, -1):
                last_seq = response_seqs[count - 1]
                response_edges = [edge for edge in page["edges"]
                                  if edge["seq"] <= last_seq]
                script_caps = range(8, -1, -1) if count == 1 else (8,)
                for script_cap in script_caps:
                    script_counts: dict[int, int] = {}
                    edges = []
                    omitted = 0
                    for edge in response_edges:
                        if edge["relation"] == "contains_script_element":
                            seq = edge["seq"]
                            script_counts[seq] = script_counts.get(seq, 0) + 1
                            if script_counts[seq] > script_cap:
                                omitted += 1
                                continue
                        edges.append(edge)
                    output = json.dumps(
                        {"status": "ok", "is_error": False,
                         "edges": edges, "next_after": last_seq,
                         "script_elements_omitted": omitted},
                        ensure_ascii=True, separators=(",", ":"),
                    )
                    if len(output) <= 12_000:
                        return ToolOutput(output)
            if not response_seqs:
                return ToolOutput(json.dumps(
                    {"status": "ok", "is_error": False,
                     "edges": [], "next_after": page["next_after"],
                     "script_elements_omitted": 0},
                    ensure_ascii=True, separators=(",", ":"),
                ))
            raise ValueError("graph response provenance exceeds size limit")
        except Exception:
            return ToolOutput('{"status":"unavailable","is_error":true}', is_error=True)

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
        ToolSpec("capture_graph", "Read bounded current-run observed response provenance and "
                 "structural script leads. This is evidence, not permission or a vulnerability "
                 "verdict. status=ok and is_error=false mean the read succeeded, even with "
                 "edges=[]. An empty page with unchanged next_after ends this read; later "
                 "requests return already_exhausted until new capture data arrives. "
                 "Bodies, URLs, headers and secret values are excluded.",
                 {"type": "object", "properties": {
                     "after": {"type": "integer", "minimum": 0, "maximum": 2**63 - 1},
                     "limit": {"type": "integer", "minimum": 1, "maximum": 5},
                 }, "additionalProperties": False}, graph),
    )
