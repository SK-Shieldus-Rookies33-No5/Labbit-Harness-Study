"""Read-only projections of one run for the jobs UI: node traces and the Layer 3 judge summary.

Both readers take a run directory that the caller has already authorized (`_authorize_run`)
and never write anything. Their output is display data, not a verdict: the deterministic
settlement and the published report stay the only source of the run's result.

Node trace
    What one Intent Graph node did, turn by turn: the model's reasoning, its text and the tool
    calls it asked for. Sources, in order of preference:

    * `private/model_exchanges.sqlite3`, only its `normalized_response` column (the client's
      parsed, already key-redacted response). Request bodies, raw response bodies and their
      redaction maps are never selected.
    * `workers/<intent_id>/<worker_run_id>.events.jsonl`, the worker's own event log: the
      `model_response` turns and the status of each tool call. Tool result bodies are never
      returned.
    * `public_events` in `run.sqlite3`, which only names event kinds; an archive without the
      two files above still shows when the worker asked the model and called a tool.

    Every returned string passes `sanitize_output_text`, each field is truncated and the whole
    trace is capped, so a long run degrades into a marked partial trace instead of a large
    response.

Judge summary
    The counts of `judge/judge_assessment.json` (or the `judge_error.json` of a failed pass),
    so the report view can show the post-run Layer 3 opinion beside, never inside, the
    deterministic result.
"""

from __future__ import annotations

import json
import os
import re
import sqlite3
import stat
from collections import Counter
from collections.abc import Iterable, Mapping
from contextlib import closing
from pathlib import Path
from typing import Any

from base_harness.discovery_release import trace_decision_content, trace_restricted
from base_harness.judge import public_omission_counts
from base_harness.model.exchanges import (
    ExchangeArchiveNotClosedError,
    ExchangeSchemaError,
    open_closed_exchange_db,
)
from base_harness.redaction import MASK, sanitize_output, sanitize_output_text
from base_harness.run_notes import RECORD_RUN_NOTE_TOOL

TRACE_SCHEMA = "node-trace-1"
JUDGE_SUMMARY_SCHEMA = "judge-summary-1"
# Intent and worker ids as the public event projection publishes them (`_VALID_PUBLIC_ID`).
PUBLIC_ID_RE = re.compile(r"^[A-Za-z0-9_-]{1,64}$")

MAX_TEXT_CHARS = 16_000  # reasoning or content of one turn
MAX_ARGUMENT_CHARS = 4_000  # one tool call's formatted arguments
MAX_TOOL_CALLS_PER_TURN = 32
MAX_TURNS = 200  # per trace, across all workers of a node
MAX_TRACE_CHARS = 1_000_000  # all returned text of one trace
MAX_WORKER_LOG_BYTES = 16 << 20
MAX_JUDGE_BYTES = 8 << 20
MAX_JUDGE_ITEMS = 200
MAX_JUDGE_RATIONALE_CHARS = 600
MAX_EXCHANGE_ROWS = 5_000
_EXCHANGES = ("private", "model_exchanges.sqlite3")
_WORKER_PUBLIC_KINDS = ("model_request", "model_response", "tool_call", "tool_result")
_JUDGE_VERDICTS = ("FAIL", "PASS", "REVIEW")
_TOKEN_RE = re.compile(r"[A-Za-z0-9_.:-]+")
_DIR = os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW
_FILE = os.O_RDONLY | os.O_NONBLOCK | os.O_NOFOLLOW


class TraceReadError(Exception):
    """Bad node selection: `invalid_query_param`, or `node_not_found` for an unrecorded node."""

    def __init__(self, code: str, message: str) -> None:
        super().__init__(message)
        self.code = code


class _Budget:
    """Total characters left for the trace; once spent every later text is cut to empty."""

    def __init__(self, limit: int) -> None:
        self.left = limit
        self.exhausted = False

    def take(self, text: str) -> str:
        if len(text) <= self.left:
            self.left -= len(text)
            return text
        self.exhausted = True
        kept = text[: max(self.left, 0)]
        self.left = 0
        return kept


def _clip(value: object, limit: int) -> tuple[str, bool]:
    text = value if isinstance(value, str) else ("" if value is None else str(value))
    text = sanitize_output_text(text)
    if len(text) > limit:
        return text[: limit - 1] + "…", True
    return text, False


def _number(value: object) -> float | int | None:
    if isinstance(value, bool) or not isinstance(value, (int, float)):
        return None
    return value


def _count(value: object) -> int:
    return value if isinstance(value, int) and not isinstance(value, bool) and value >= 0 else 0


def _usage(value: object) -> dict[str, int] | None:
    if not isinstance(value, Mapping):
        return None
    keys = ("prompt_tokens", "completion_tokens", "total_tokens")
    out = {key: _count(value.get(key)) for key in keys if key in value}
    return out or None


def _token(value: object, limit: int = 64) -> str:
    """An enumeration-like value (tool name, finish reason, phase); anything else is dropped."""
    if isinstance(value, str) and len(value) <= limit and _TOKEN_RE.fullmatch(value):
        return value
    return ""


def _read_regular(base: Path, parts: Iterable[str], limit: int) -> tuple[bytes, bool] | None:
    """Bytes of base/parts and whether they were cut at limit; no component is followed.

    None when any component is absent. A component that is a symlink, or a final entry that is
    not a regular file, raises OSError: the caller reports such a file as unreadable.
    """
    names = list(parts)
    fds: list[int] = []
    try:
        fds.append(os.open(base, _DIR))
        for name in names[:-1]:
            fds.append(os.open(name, _DIR, dir_fd=fds[-1]))
        fd = os.open(names[-1], _FILE, dir_fd=fds[-1])
    except FileNotFoundError:
        return None
    finally:
        for opened in fds:
            os.close(opened)
    with os.fdopen(fd, "rb") as stream:
        if not stat.S_ISREG(os.fstat(stream.fileno()).st_mode):
            raise OSError("not a regular file")
        data = stream.read(limit + 1)
    return data[:limit], len(data) > limit


# --------------------------------------------------------------------------- node trace


def _tool_call(
    raw: object, results: Mapping[str, dict[str, Any]], budget: _Budget,
    withheld_call_ids: frozenset[str],
) -> dict | None:
    if not isinstance(raw, Mapping):
        return None
    call_id = raw.get("id") if isinstance(raw.get("id"), str) else ""
    arguments = raw.get("arguments")
    if call_id in withheld_call_ids:
        arguments = {}
    elif not isinstance(arguments, (Mapping, list)):
        arguments = raw.get("raw_arguments") if isinstance(raw.get("raw_arguments"), str) else ""
    if isinstance(arguments, (Mapping, list)):
        # sanitize_output masks credential-named keys and HTTP transaction records first.
        formatted = json.dumps(sanitize_output(arguments), ensure_ascii=False, indent=2)
    else:
        formatted = str(arguments)
    text, cut = _clip(formatted, MAX_ARGUMENT_CHARS)
    call: dict[str, Any] = {
        "id": _clip(call_id, 128)[0],
        "name": _token(raw.get("name"), 128) or "(unknown)",
        "arguments": budget.take(text),
        "arguments_truncated": cut or budget.exhausted,
    }
    result = results.get(call_id)
    if result is not None:
        call.update(result)
    return call


def _message(response: Mapping[str, Any]) -> Mapping[str, Any]:
    """The message of a normalized ModelResponse; a worker log turn keeps its fields flat."""
    message = response.get("message")
    return message if isinstance(message, Mapping) else response


def _turn(
    response: Mapping[str, Any],
    *,
    source: str,
    results: Mapping[str, dict[str, Any]],
    budget: _Budget,
    extra: Mapping[str, Any],
    withheld_call_ids: frozenset[str] = frozenset(),
) -> dict[str, Any]:
    message = _message(response)
    raw_calls = message.get("tool_calls")
    calls_in = raw_calls if isinstance(raw_calls, list) else []
    reasoning, reasoning_cut = _clip(response.get("reasoning"), MAX_TEXT_CHARS)
    content, content_cut = _clip(message.get("content"), MAX_TEXT_CHARS)
    calls = [
        call
        for raw in calls_in[:MAX_TOOL_CALLS_PER_TURN]
        if (call := _tool_call(raw, results, budget, withheld_call_ids)) is not None
    ]
    turn: dict[str, Any] = {
        **extra,
        "source": source,
        "finish_reason": _token(response.get("finish_reason")),
        "model": _clip(response.get("model"), 128)[0],
        "latency_s": _number(response.get("latency_s")),
        "usage": _usage(response.get("usage")),
        "reasoning": budget.take(reasoning),
        "content": budget.take(content),
        "tool_calls": calls,
        "omitted_tool_calls": max(len(calls_in) - MAX_TOOL_CALLS_PER_TURN, 0),
    }
    turn["truncated"] = reasoning_cut or content_cut or budget.exhausted
    return turn


def _call_ids(response: Mapping[str, Any]) -> frozenset[str]:
    calls = _message(response).get("tool_calls")
    return frozenset(
        call["id"]
        for call in (calls if isinstance(calls, list) else [])
        if isinstance(call, Mapping) and isinstance(call.get("id"), str) and call["id"]
    )


def _content(response: Mapping[str, Any]) -> str:
    content = _message(response).get("content")
    return content if isinstance(content, str) else ""


def _withheld_note_call_ids(response: Mapping[str, Any], notes_enabled: bool) -> frozenset[str]:
    calls = response.get("tool_calls")
    hidden = set()
    for call in calls if isinstance(calls, list) else ():
        if not isinstance(call, Mapping) or not isinstance(call.get("id"), str):
            continue
        name = call.get("name")
        legacy_note = notes_enabled and isinstance(name, str) and (
            name == RECORD_RUN_NOTE_TOOL or MASK in name
        )
        if legacy_note or call.get("note_arguments_withheld") is True:
            hidden.add(call["id"])
    return frozenset(hidden)


def _worker_log(
    run_dir: Path, intent_id: str, worker_run_id: str
) -> tuple[list[dict], bool] | None:
    """Events of one worker's own log, or None when the run kept no such log."""
    read = _read_regular(
        run_dir, ("workers", intent_id, f"{worker_run_id}.events.jsonl"), MAX_WORKER_LOG_BYTES
    )
    if read is None:
        return None
    data, cut = read
    events = []
    for line in data.splitlines():
        try:
            event = json.loads(line)
        except (ValueError, RecursionError):
            continue  # a line cut at the read limit, or the half-written tail of a live run
        if isinstance(event, dict) and isinstance(event.get("data"), dict):
            events.append(event)
    return events, cut


def _tool_results(events: Iterable[Mapping[str, Any]]) -> dict[str, dict[str, Any]]:
    """call_id -> status of the call; tool result bodies are not part of a trace."""
    results: dict[str, dict[str, Any]] = {}
    for event in events:
        if event.get("event") != "tool_result":
            continue
        data = event["data"]
        call_id = data.get("call_id")
        if isinstance(call_id, str):
            results[call_id] = {
                "status": _token(data.get("status")) or "unknown",
                "duration_ms": _number(data.get("duration_ms")),
                "result_truncated": data.get("truncated") is True,
            }
    return results


def _exchange_rows(run_dir: Path) -> tuple[str, list[dict[str, Any]]]:
    """(status, attempts with a normalized response). Only redacted columns are selected."""
    private = run_dir / _EXCHANGES[0]
    path = private / _EXCHANGES[1]
    try:
        if not stat.S_ISDIR(private.lstat().st_mode) or not stat.S_ISREG(path.lstat().st_mode):
            return "unavailable", []
    except FileNotFoundError:
        return "absent", []
    except OSError:
        return "unavailable", []
    try:
        with closing(open_closed_exchange_db(path)) as db:
            rows = db.execute(
                "SELECT seq, attempt, phase, normalized_response, disposition FROM attempts "
                "WHERE normalized_response IS NOT NULL ORDER BY seq LIMIT ?",
                (MAX_EXCHANGE_ROWS,),
            ).fetchall()
    except ExchangeArchiveNotClosedError:
        return "not_closed", []
    except (OSError, RuntimeError, ExchangeSchemaError, sqlite3.Error):
        return "unavailable", []
    out = []
    for seq, attempt, phase, body, disposition in rows:
        try:
            response = json.loads(bytes(body))
        except (ValueError, TypeError, RecursionError):
            continue
        if isinstance(response, dict):
            out.append({
                "seq": seq,
                "attempt": _count(attempt),
                "phase": _token(phase),
                "disposition": _token(disposition),
                "response": response,
            })
    return "read", out


def _match_exchange(
    logged: Mapping[str, Any], exchanges: list[dict[str, Any]], used: set[int]
) -> dict[str, Any] | None:
    """The worker exchange that produced one logged model_response.

    Tool call ids identify a response; one without calls is matched by its exact, non-empty
    text. Nothing else is trusted to link the two records, so an unmatched turn is shown from
    the worker log instead.
    """
    ids, content = _call_ids(logged), _content(logged)
    for exchange in exchanges:
        if exchange["seq"] in used or exchange["phase"] != "worker":
            continue
        response = exchange["response"]
        if ids and _call_ids(response) == ids:
            return exchange
        if not ids and content and not _call_ids(response) and _content(response) == content:
            return exchange
    return None


def _public_skeleton(events: Iterable[Mapping[str, Any]], worker_run_id: str) -> dict[str, Any]:
    """Counts of the worker's public event kinds: all an archive without logs still holds."""
    counts: Counter[str] = Counter()
    first = last = ""
    for event in events:
        if event.get("worker_run_id") != worker_run_id or event.get("event") != "worker_event":
            continue
        data = event.get("data") if isinstance(event.get("data"), Mapping) else {}
        inner = data.get("worker_event") if isinstance(data.get("worker_event"), Mapping) else {}
        if inner.get("event") in _WORKER_PUBLIC_KINDS:
            counts[inner["event"]] += 1
        ts = event.get("ts") if isinstance(event.get("ts"), str) else ""
        first = first or ts
        last = ts or last
    return {
        **{kind: counts[kind] for kind in _WORKER_PUBLIC_KINDS},
        "first_ts": _clip(first, 64)[0],
        "last_ts": _clip(last, 64)[0],
    }


def _worker_trace(
    run_dir: Path,
    node: tuple[str, str, int | None],
    public_events: list[Mapping[str, Any]],
    exchanges: list[dict[str, Any]],
    used: set[int],
    budget: _Budget,
    turns_left: int,
) -> dict[str, Any]:
    intent_id, worker_run_id, round_index = node
    trace: dict[str, Any] = {
        "intent_id": intent_id,
        "worker_run_id": worker_run_id,
        "round_index": round_index,
        "public": _public_skeleton(public_events, worker_run_id),
        "worker_log": "absent",
        "stop_reason": "",
        "turns": [],
        "omitted_turns": 0,
    }
    try:
        logged = _worker_log(run_dir, intent_id, worker_run_id)
    except OSError:
        trace["worker_log"] = "unreadable"
        return trace
    if logged is None:
        return trace
    events, cut = logged
    trace["worker_log"] = "truncated" if cut else "read"
    results = _tool_results(events)
    responses = [event["data"] for event in events if event.get("event") == "model_response"]
    # Earlier opt-in logs kept raw calls. A masked tool name in those logs cannot rule
    # out a note. Carry the decision by call ID to the matched private exchange as well.
    notes_enabled = any(event.get("event") == "run_note_delivered" for event in events)
    for event in events:
        if event.get("event") == "run_end":
            trace["stop_reason"] = _token(event["data"].get("stop_reason"))
    trace["omitted_turns"] = max(len(responses) - turns_left, 0)
    for data in responses[:turns_left]:
        extra: dict[str, Any] = {"step": _count(data.get("step")) or None}
        withheld = _withheld_note_call_ids(data, notes_enabled)
        exchange = _match_exchange(data, exchanges, used)
        if exchange is None:
            trace["turns"].append(
                _turn(data, source="worker_log", results=results, budget=budget, extra=extra,
                      withheld_call_ids=withheld)
            )
            continue
        used.add(exchange["seq"])
        # An exchange is matched by call ID. Check its tool name too when a provider
        # reused an ID for a different call.
        withheld |= _withheld_note_call_ids(_message(exchange["response"]), notes_enabled)
        extra.update(
            phase=exchange["phase"], attempt=exchange["attempt"],
            disposition=exchange["disposition"],
        )
        trace["turns"].append(_turn(
            exchange["response"], source="model_exchanges", results=results, budget=budget,
            extra=extra, withheld_call_ids=withheld,
        ))
    return trace


def _planner_round(response: Mapping[str, Any], rounds: list[dict[str, Any]]) -> int | None:
    """The one round whose published decision names exactly the intents this response proposed."""
    try:
        decision = json.loads(_content(response))
    except (ValueError, RecursionError):
        return None
    intents = decision.get("intents") if isinstance(decision, dict) else None
    if not isinstance(intents, list):
        return None
    proposed = {item.get("id") for item in intents if isinstance(item, Mapping)}
    if not proposed:
        return None
    matches = [r["round_index"] for r in rounds if set(r["intent_ids"]) == proposed]
    return matches[0] if len(matches) == 1 else None


def _restricted_response(response: Mapping[str, Any], public_state: Any) -> Mapping[str, Any]:
    """The response with its decision text replaced by the closed projection (Iter43 6.2)."""
    content = trace_decision_content(_content(response), public_state)
    message = response.get("message")
    if isinstance(message, Mapping):
        return {**response, "message": {**message, "content": content}}
    return {**response, "content": content}


def _planner_trace(
    public_events: list[Mapping[str, Any]],
    exchanges: list[dict[str, Any]],
    budget: _Budget,
    public_state: Any,
) -> dict[str, Any]:
    rounds = []
    for event in public_events:
        if event.get("event") != "planner_decision":
            continue
        data = event.get("data") if isinstance(event.get("data"), Mapping) else {}
        ids = data.get("intent_ids") if isinstance(data.get("intent_ids"), list) else []
        round_index = event.get("round_index")
        rounds.append({
            "round_index": round_index if isinstance(round_index, int) else None,
            "action": _token(data.get("action")),
            "summary": budget.take(_clip(data.get("summary"), MAX_TEXT_CHARS)[0]),
            "intent_ids": [i for i in ids if isinstance(i, str) and PUBLIC_ID_RE.fullmatch(i)],
        })
    planner = [row for row in exchanges if row["phase"].startswith("planner_")]
    # Rule D is not decided again here: while the run's public state reports a withheld
    # discovery, or cannot be read, a decision text is shown only where that state shows it.
    restricted = trace_restricted(public_state)
    turns = [
        _turn(
            _restricted_response(row["response"], public_state) if restricted
            else row["response"],
            source="model_exchanges", results={}, budget=budget,
            extra={
                "phase": row["phase"],
                "attempt": row["attempt"],
                "disposition": row["disposition"],
                "round_index": _planner_round(row["response"], rounds),
            },
        )
        for row in planner[:MAX_TURNS]
    ]
    return {"rounds": rounds, "turns": turns, "omitted_turns": max(len(planner) - MAX_TURNS, 0)}


def read_node_trace(
    run_dir: Path,
    run_id: str,
    public_events: list[Mapping[str, Any]],
    *,
    intent_id: str | None = None,
    worker_run_id: str | None = None,
    scope: str = "worker",
    public_state: Any,
) -> dict[str, Any]:
    """Trace of one Intent Graph node: the planner (objective node), an intent or a worker.

    `public_events` are the run's public events (`event`, `intent_id`, `worker_run_id`,
    `round_index`, `ts`, `data`). An id the public events do not record for this run is
    `node_not_found`: ids name files below run_dir only after they matched a recorded node.

    `public_state` is the run's public state (the manager's last installed snapshot or the
    archive's result), or None when it is missing or unreadable. It has no default: a planner
    turn's decision text is shown as written only while that state reports no withheld
    discovery (Iter43 6.2, "Rule D in the planner trace").
    """
    if scope not in ("worker", "planner"):
        raise TraceReadError("invalid_query_param", "scope must be worker or planner")
    for value in (intent_id, worker_run_id):
        if value is not None and PUBLIC_ID_RE.fullmatch(value) is None:
            raise TraceReadError("invalid_query_param", "invalid node id")
    if scope == "planner" and (intent_id is not None or worker_run_id is not None):
        raise TraceReadError("invalid_query_param", "planner scope takes no node id")
    if scope == "worker" and intent_id is None and worker_run_id is None:
        raise TraceReadError("invalid_query_param", "intent_id or worker_run_id is required")

    # (intent, worker) -> round, in the order the run started them.
    nodes: dict[tuple[str, str], int | None] = {}
    known_intent = False
    for event in public_events:
        intent, worker = event.get("intent_id"), event.get("worker_run_id")
        if intent_id is not None and intent == intent_id:
            known_intent = True
        if not (isinstance(intent, str) and isinstance(worker, str)):
            continue
        if not (PUBLIC_ID_RE.fullmatch(intent) and PUBLIC_ID_RE.fullmatch(worker)):
            continue
        if intent_id not in (None, intent) or worker_run_id not in (None, worker):
            continue
        round_index = event.get("round_index")
        nodes.setdefault((intent, worker), round_index if isinstance(round_index, int) else None)
    if scope == "worker" and not nodes and not (known_intent and worker_run_id is None):
        raise TraceReadError("node_not_found", "no such node in this run")

    budget = _Budget(MAX_TRACE_CHARS)
    status, exchanges = _exchange_rows(run_dir)
    result: dict[str, Any] = {
        "schema": TRACE_SCHEMA,
        "run_id": run_id,
        "scope": scope,
        "intent_id": intent_id,
        "worker_run_id": worker_run_id,
        "sources": {"public_events": True, "model_exchanges": status, "worker_log": []},
        "limits": {
            "max_turns": MAX_TURNS,
            "max_text_chars": MAX_TEXT_CHARS,
            "max_argument_chars": MAX_ARGUMENT_CHARS,
            "max_trace_chars": MAX_TRACE_CHARS,
        },
        "planner": None,
        "workers": [],
    }
    if scope == "planner":
        planner = _planner_trace(public_events, exchanges, budget, public_state)
        result["planner"] = planner
        result["truncated"] = (
            budget.exhausted
            or planner["omitted_turns"] > 0
            or any(turn["truncated"] for turn in planner["turns"])
        )
        return result

    used: set[int] = set()
    turns = 0
    for (intent, worker), round_index in nodes.items():
        trace = _worker_trace(
            run_dir, (intent, worker, round_index), public_events, exchanges, used, budget,
            max(MAX_TURNS - turns, 0),
        )
        turns += len(trace["turns"])
        result["workers"].append(trace)
    result["sources"]["worker_log"] = sorted({t["worker_log"] for t in result["workers"]})
    result["truncated"] = budget.exhausted or any(
        trace["omitted_turns"]
        or trace["worker_log"] == "truncated"
        or any(turn["truncated"] for turn in trace["turns"])
        for trace in result["workers"]
    )
    return result


# ------------------------------------------------------------------------ judge summary


def read_judge_summary(run_dir: Path, run_id: str) -> dict[str, Any]:
    """The post-run Layer 3 judge counts of run_dir/judge, or `status: absent`.

    The judge is an opinion published beside the closed archive; nothing here feeds the
    report's verdicts. A document bound to another run is `mismatch`, one that cannot be read
    is `unreadable`, and a judge pass that failed (judge_error.json) is `unavailable`.
    """
    base: dict[str, Any] = {"schema": JUDGE_SUMMARY_SCHEMA, "run_id": run_id}
    try:
        read = _read_regular(run_dir, ("judge", "judge_assessment.json"), MAX_JUDGE_BYTES)
        if read is None:
            failed = _read_regular(run_dir, ("judge", "judge_error.json"), 64 << 10)
            if failed is None:
                return {**base, "status": "absent"}
            record = None if failed[1] else json.loads(failed[0])
            if not isinstance(record, dict):
                return {**base, "status": "unreadable"}
            if record.get("run_id") != run_id:
                return {**base, "status": "mismatch"}
            return {
                **base,
                "status": "unavailable",
                "error": _token(record.get("error")) or "unknown",
                "source_revision": _count(record.get("source_revision")),
            }
        data, cut = read
        document = None if cut else json.loads(data)
    except (OSError, ValueError, RecursionError):
        return {**base, "status": "unreadable"}
    if not isinstance(document, dict) or not isinstance(document.get("summary"), dict):
        return {**base, "status": "unreadable"}
    if document.get("run_id") != run_id:
        return {**base, "status": "mismatch"}
    summary = document["summary"]
    verdicts = summary.get("verdicts") if isinstance(summary.get("verdicts"), dict) else {}
    codes = summary.get("reason_codes") if isinstance(summary.get("reason_codes"), dict) else {}
    raw = document.get("assessments")
    assessments = [a for a in raw if isinstance(a, dict)] if isinstance(raw, list) else []
    tiers = Counter(_token(a.get("assurance_tier")) or "unknown" for a in assessments)
    items = [
        {
            "item_id": _clip(item.get("item_id"), 128)[0],
            "check": _clip(item.get("check"), 128)[0],
            "verdict": item.get("verdict") if item.get("verdict") in _JUDGE_VERDICTS else "REVIEW",
            "assurance_tier": _token(item.get("assurance_tier")),
            "reason_code": _token(item.get("reason_code")),
            **({"omission_reasons": public_omission_counts(item["omission_reasons"])}
               if "omission_reasons" in item else {}),
            "rationale": _clip(item.get("rationale"), MAX_JUDGE_RATIONALE_CHARS)[0],
        }
        for item in assessments[:MAX_JUDGE_ITEMS]
    ]
    return {
        **base,
        "status": "available",
        "source_revision": _count(document.get("source_revision")),
        "snapshot_sha256": _token(document.get("snapshot_sha256")),
        "eligible_items": _count(summary.get("eligible_items")),
        "capped_items": _count(summary.get("capped_items")),
        "judged_items": len(assessments),
        "budget_exceeded": _count(codes.get("JUDGE_BUDGET_EXCEEDED", 0)),
        **({"omission_reasons": public_omission_counts(summary["omission_reasons"])}
           if "omission_reasons" in summary else {}),
        "verdicts": {key: _count(verdicts.get(key)) for key in _JUDGE_VERDICTS},
        "tiers": dict(sorted(tiers.items())),
        "items": items,
        "omitted_items": max(len(assessments) - MAX_JUDGE_ITEMS, 0),
    }
