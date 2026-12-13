"""Read-only projections of one run for the jobs UI: node traces and the Layer 3 judge summary.

Both readers take a run directory that the caller has already authorized (`_authorize_run`)
and never write anything. Their output is display data, not a verdict: the deterministic
settlement and the published report stay the only source of the run's result.

Node trace
    What one Intent Graph node did, turn by turn: the model's reasoning, its text and the tool
    calls it asked for. Sources, in order of preference:

    * `private/model_exchanges.sqlite3`, the normalized, already key-redacted response and
      attempt metadata. A worker turn needs an explicit exchange_seq or a logical_call_id
      with attempt. Request bodies, raw responses and redaction maps are never selected.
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
from collections.abc import Iterable, Iterator, Mapping
from contextlib import closing, contextmanager
from pathlib import Path
from typing import Any, BinaryIO

from base_harness.discovery_release import trace_decision_content, trace_restricted
from base_harness.judge import public_omission_counts
from base_harness.model.exchanges import (
    ExchangeArchiveNotClosedError,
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
MAX_TRACE_BYTES = 2 << 20  # UTF-8 JSON, including structure and escaping
MAX_WORKERS = 256
MAX_ROUNDS = 512
MAX_ROUND_INTENTS = 256
MAX_EXCHANGE_BYTES = 1 << 20
MAX_EXCHANGE_TOTAL_BYTES = 16 << 20
MAX_LOG_TOTAL_BYTES = 32 << 20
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
    """Charge complete JSON items as well as projected text and raw input."""

    def __init__(self, limit: int) -> None:
        self.left = limit
        self.exhausted = False
        self.reasons: set[str] = set()
        self.log_left = MAX_LOG_TOTAL_BYTES
        # Envelope, limits, source statuses and bounded omission/reason fields.
        self.bytes_left = MAX_TRACE_BYTES - 4096

    def accept(self, item: dict, *, reserve: int = 0) -> bool:
        try:
            size = len(json.dumps(item, ensure_ascii=False, allow_nan=False).encode()) + 2 + reserve
        except ValueError:
            self.reasons.add("invalid_json")
            self.exhausted = True
            return False
        if size > self.bytes_left:
            self.reasons.add("response_bytes")
            self.exhausted = True
            return False
        self.bytes_left -= size
        return True

    def take(self, text: str) -> str:
        if len(text) <= self.left:
            self.left -= len(text)
            return text
        self.exhausted = True
        self.reasons.add("text_budget")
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


@contextmanager
def _open_regular(base: Path, parts: Iterable[str]) -> Iterator[BinaryIO | None]:
    """Open a regular file without following any component, or yield None if absent."""
    names = list(parts)
    fds: list[int] = []
    try:
        fds.append(os.open(base, _DIR))
        for name in names[:-1]:
            fds.append(os.open(name, _DIR, dir_fd=fds[-1]))
        fd = os.open(names[-1], _FILE, dir_fd=fds[-1])
    except FileNotFoundError:
        yield None
        return
    finally:
        for opened in fds:
            os.close(opened)
    with os.fdopen(fd, "rb") as stream:
        if not stat.S_ISREG(os.fstat(stream.fileno()).st_mode):
            raise OSError("not a regular file")
        yield stream


def _read_regular(base: Path, parts: Iterable[str], limit: int) -> tuple[bytes, bool] | None:
    with _open_regular(base, parts) as stream:
        if stream is None:
            return None
        data = stream.read(limit + 1)
    return data[:limit], len(data) > limit


# --------------------------------------------------------------------------- node trace


def _tool_call(
    raw: object, result: dict[str, Any] | None, budget: _Budget,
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
    display_id, id_cut = _clip(call_id, 128)
    call: dict[str, Any] = {
        "id": display_id,
        "name": _token(raw.get("name"), 128) or "(unknown)",
        "arguments": budget.take(text),
        "arguments_truncated": cut or budget.exhausted,
    }
    if id_cut:
        call["id_truncated"] = True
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
    results: Mapping[int, dict[str, Any]],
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
        for i, raw in enumerate(calls_in[:MAX_TOOL_CALLS_PER_TURN])
        if (call := _tool_call(raw, results.get(i), budget, withheld_call_ids)) is not None
    ]
    model, model_cut = _clip(response.get("model"), 128)
    turn: dict[str, Any] = {
        **extra,
        "source": source,
        "finish_reason": _token(response.get("finish_reason")),
        "model": model,
        "latency_s": _number(response.get("latency_s")),
        "usage": _usage(response.get("usage")),
        "reasoning": budget.take(reasoning),
        "content": budget.take(content),
        "tool_calls": calls,
        "omitted_tool_calls": len(calls_in) - len(calls),
    }
    cuts = {
        "reasoning": reasoning_cut,
        "content": content_cut,
        "model": model_cut,
        "tool_calls": bool(turn["omitted_tool_calls"]),
        "arguments": any(call["arguments_truncated"] for call in calls),
        "call_id": any(call.get("id_truncated") for call in calls),
    }
    budget.reasons.update(key for key, cut in cuts.items() if cut)
    turn["truncated"] = any(cuts.values()) or budget.exhausted
    return turn


def _call_keys(response: Mapping[str, Any]) -> list[tuple[Any, Any]]:
    calls = _message(response).get("tool_calls")
    if not isinstance(calls, list):
        return []
    return [
        (call.get("id"), call.get("name")) if isinstance(call, dict) else (None, None)
        for call in calls[:MAX_TOOL_CALLS_PER_TURN]
    ]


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


class _Exchanges:
    """A bounded window over the closed archive. Only fetch bodies for selected turns."""

    def __init__(self, run_dir: Path, budget: _Budget) -> None:
        self.db: sqlite3.Connection | None = None
        self.budget = budget
        self.remaining = MAX_EXCHANGE_TOTAL_BYTES
        self.used: set[int] = set()
        self.status = "unavailable"
        self.stop: int | None = None
        private = run_dir / _EXCHANGES[0]
        path = private / _EXCHANGES[1]
        try:
            if not stat.S_ISDIR(private.lstat().st_mode) or not stat.S_ISREG(path.lstat().st_mode):
                budget.reasons.add("exchange_unavailable")
                return
            self.db = open_closed_exchange_db(path)
            # The 5,001st normalized row is a sentinel, even if the phase changes there.
            sentinel = self.db.execute(
                "SELECT seq FROM attempts WHERE normalized_response IS NOT NULL "
                "ORDER BY seq LIMIT 1 OFFSET ?", (MAX_EXCHANGE_ROWS,),
            ).fetchone()
            if sentinel is not None:
                self.stop = sentinel[0]
                budget.reasons.add("exchange_rows")
            self.status = "read"
        except FileNotFoundError:
            self.status = "absent"
        except ExchangeArchiveNotClosedError:
            self.status = "not_closed"
            budget.reasons.add("exchange_not_closed")
        except (OSError, RuntimeError, sqlite3.Error):
            self._failed()

    def _failed(self) -> None:
        self.status = "unavailable"
        self.budget.reasons.add("exchange_unavailable")
        self.close()

    def close(self) -> None:
        if self.db is not None:
            self.db.close()
            self.db = None

    def _read(self, seq: int) -> dict[str, Any] | None:
        assert self.db is not None
        # The length check runs in SQLite before any BLOB crosses into Python.
        row = self.db.execute(
            "SELECT phase, attempt, disposition, typeof(normalized_response), "
            "length(normalized_response) FROM attempts WHERE seq=?", (seq,),
        ).fetchone()
        if row is None or row[3] != "blob" or not _count(row[1]):
            self.budget.reasons.add("exchange_invalid")
            return None
        phase, attempt, disposition, _, size = row
        if size > min(self.remaining, MAX_EXCHANGE_BYTES):
            self.budget.reasons.add("exchange_bytes")
            return None
        self.remaining -= size
        body, = self.db.execute(
            "SELECT normalized_response FROM attempts WHERE seq=?", (seq,),
        ).fetchone()
        try:
            response = json.loads(body)
            if (not isinstance(response, dict)
                    or not isinstance(response.get("message", {}), dict)
                    or not isinstance(_message(response).get("tool_calls", []), list)):
                raise ValueError
        except (ValueError, RecursionError):
            self.budget.reasons.add("exchange_invalid")
            return None
        return {
            "phase": _token(phase), "attempt": attempt, "disposition": _token(disposition),
            "response": response,
        }

    def worker(self, data: Mapping[str, Any]) -> dict[str, Any] | None:
        """Never infer ownership from text, tool IDs, or a worker log's own event seq."""
        if self.db is None:
            return None
        seq = data.get("exchange_seq")
        logical, attempt = data.get("logical_call_id"), data.get("attempt")
        try:
            if seq is None:
                if not isinstance(logical, str) or not logical or not _count(attempt):
                    return None
                row = self.db.execute(
                    "SELECT seq FROM attempts WHERE logical_call_id=? AND attempt=?",
                    (logical, attempt),
                ).fetchone()
                if row is None:
                    return None
                seq = row[0]
            if not _count(seq) or seq in self.used or (self.stop is not None and seq >= self.stop):
                return None
            identity = self.db.execute(
                "SELECT logical_call_id, attempt FROM attempts WHERE seq=? AND phase='worker'",
                (seq,),
            ).fetchone()
            if (
                identity is None
                or (logical is not None and logical != identity[0])
                or (attempt is not None and _count(attempt) != identity[1])
            ):
                return None
            self.used.add(seq)
            return self._read(seq)
        except (OverflowError, UnicodeError):
            self.budget.reasons.add("worker_log_invalid")
            return None
        except sqlite3.Error:
            self._failed()
            return None

    def planner(self) -> Iterator[dict[str, Any]]:
        if self.db is None:
            return
        try:
            count = 0
            for seq, in self.db.execute(
                "SELECT seq FROM attempts WHERE normalized_response IS NOT NULL "
                "AND phase GLOB 'planner_*' AND seq <= ? ORDER BY seq",
                (self.stop - 1 if self.stop is not None else 2**63 - 1,),
            ):
                if count == MAX_TURNS:
                    self.budget.reasons.add("turns")
                    break
                if (row := self._read(seq)) is not None:
                    count += 1
                    yield row
        except sqlite3.Error:
            self._failed()


class _TurnResults:
    """Match results inside one model response, in call order for repeated IDs."""

    def __init__(self, response: dict) -> None:
        self.step = response.get("step")
        self.indices: dict[str, list[int]] = {}
        self.active: dict[str, int] = {}
        self.results: dict[int, dict] = {}
        self.calls = response.get("tool_calls") or []
        for i, call in enumerate(self.calls):
            cid = call.get("id") if isinstance(call, dict) else None
            if not isinstance(cid, str) or not cid:
                continue
            if i < MAX_TOOL_CALLS_PER_TURN:
                self.indices.setdefault(cid, []).append(i)
            else:
                # An occurrence outside the visible window makes an ID ambiguous.
                self.indices.pop(cid, None)

    def observe(self, kind: str, data: dict) -> None:
        cid = data.get("call_id")
        if not isinstance(cid, str) or cid not in self.indices:
            return
        if "step" in data and data["step"] != self.step:
            return
        indices = self.indices[cid]
        if kind == "tool_call":
            # Only explicit, non-overlapping calls disambiguate duplicate IDs.
            index = next((i for i in indices if i not in self.results), None)
            if cid in self.active or index is None:
                del self.indices[cid]
            else:
                self.active[cid] = index
            return
        index = self.active.pop(cid, None)
        if index is None:
            if len(indices) != 1 or indices[0] in self.results:
                for i in indices:
                    self.results.pop(i, None)
                del self.indices[cid]
                return
            index = indices[0]
        name = self.calls[index].get("name")
        if data.get("name", name) != name:
            del self.indices[cid]
            return
        self.results[index] = {
            "status": _token(data.get("status")) or "unknown",
            "duration_ms": _number(data.get("duration_ms")),
            "result_truncated": data.get("truncated") is True,
        }


def _worker_responses(
    stream: BinaryIO, worker: dict[str, Any], budget: _Budget, turns_left: int,
) -> Iterator[tuple[dict, dict, bool]]:
    """Keep just one response and its result window, ending at the next response."""
    remaining = min(MAX_WORKER_LOG_BYTES, budget.log_left)
    current = None
    window = _TurnResults({})
    notes_enabled = False
    worker["worker_log"] = "read"
    while line := stream.readline(remaining + 1):
        remaining -= len(line)
        budget.log_left -= len(line)
        if remaining < 0:
            budget.reasons.add("worker_log_bytes")
            worker["worker_log"] = "truncated"
            break
        try:
            event = json.loads(line)
            if (
                not isinstance(event, dict)
                or not isinstance(event.get("data"), dict)
                or not isinstance(event.get("event"), str)
                or event.get("run_id", worker["worker_run_id"]) != worker["worker_run_id"]
                or (event["event"] == "model_response"
                    and not isinstance(event["data"].get("tool_calls", []), list))
            ):
                raise ValueError
        except (ValueError, RecursionError):
            budget.reasons.add("worker_log_invalid" if line.endswith(b"\n") else "worker_log_tail")
            worker["worker_log"] = "truncated"
            window.indices.clear()
            continue
        kind, data = event["event"], event["data"]
        if kind == "run_note_delivered":
            notes_enabled = True
        elif kind == "run_note_rejected" and current is not None:
            # Some legacy logs name neither the rejected call nor the note tool.
            notes_enabled = True
            if not _withheld_note_call_ids(current, True):
                for call in current.get("tool_calls") or ():
                    if isinstance(call, dict):
                        call["note_arguments_withheld"] = True
        elif kind == "run_end":
            worker["stop_reason"] = _token(data.get("stop_reason"))
            window.indices.clear()
        elif kind == "model_response":
            if current is not None:
                yield current, window.results, notes_enabled
                turns_left -= 1
                if not turns_left or budget.exhausted:
                    if not turns_left:
                        budget.reasons.add("turns")
                    worker["worker_log"] = "truncated"
                    return
            current = data
            window = _TurnResults(data)
        elif kind in ("tool_call", "tool_result"):
            window.observe(kind, data)
    if current is not None:
        yield current, window.results, notes_enabled


def _worker_trace(
    run_dir: Path, trace: dict[str, Any], exchanges: _Exchanges, budget: _Budget, turns_left: int,
) -> None:
    parts = ("workers", trace["intent_id"], f"{trace['worker_run_id']}.events.jsonl")
    try:
        with _open_regular(run_dir, parts) as stream:
            if stream is None:
                return
            responses = _worker_responses(stream, trace, budget, turns_left)
            for data, results, notes_enabled in responses:
                extra: dict[str, Any] = {"step": _count(data.get("step")) or None}
                withheld = _withheld_note_call_ids(data, notes_enabled)
                exchange = exchanges.worker(data)
                response = data
                source = "worker_log"
                if exchange is not None:
                    response = exchange.pop("response")
                    if _call_keys(data) != _call_keys(response):
                        results = {}
                    extra.update(exchange)
                    source = "model_exchanges"
                    withheld |= _withheld_note_call_ids(_message(response), notes_enabled)
                elif exchanges.status == "read":
                    extra["exchange_match"] = "unconfirmed"
                turn = _turn(
                    response, source=source, results=results, budget=budget, extra=extra,
                    withheld_call_ids=withheld,
                )
                if not budget.accept(turn):
                    trace["worker_log"] = "truncated"
                    break
                trace["turns"].append(turn)
    except OSError:
        trace["worker_log"] = "unreadable"
        budget.reasons.add("worker_log_unreadable")
    if trace["worker_log"] in ("truncated", "unreadable"):
        trace["omitted_turns"] = None


def _worker_nodes(
    events: Iterable[Mapping[str, Any]], intent_id: str | None, worker_run_id: str | None,
    budget: _Budget,
) -> list[dict[str, Any]]:
    nodes: dict[tuple[str, str], dict[str, Any]] = {}
    known_intent = False
    for event in events:
        intent, worker = event.get("intent_id"), event.get("worker_run_id")
        if intent_id is not None and intent == intent_id:
            known_intent = True
        if not (isinstance(intent, str) and isinstance(worker, str)):
            continue
        if intent_id not in (None, intent) or worker_run_id not in (None, worker):
            continue
        if not (PUBLIC_ID_RE.fullmatch(intent) and PUBLIC_ID_RE.fullmatch(worker)):
            continue
        key = intent, worker
        if key not in nodes:
            if len(nodes) >= MAX_WORKERS:
                budget.reasons.add("workers")
                continue
            index = event.get("round_index")
            nodes[key] = {
                "intent_id": intent, "worker_run_id": worker,
                "round_index": index if type(index) is int else None,
                "public": {**dict.fromkeys(_WORKER_PUBLIC_KINDS, 0), "first_ts": "", "last_ts": ""},
                "worker_log": "absent", "stop_reason": "", "turns": [], "omitted_turns": 0,
            }
        if event.get("event") != "worker_event":
            continue
        public = nodes[key]["public"]
        data = event.get("data")
        inner = data.get("worker_event") if isinstance(data, Mapping) else None
        if isinstance(inner, Mapping) and inner.get("event") in _WORKER_PUBLIC_KINDS:
            public[inner["event"]] += 1
        if ts := event.get("ts"):
            public["first_ts"] = public["first_ts"] or ts
            public["last_ts"] = ts
    if not nodes and not (known_intent and worker_run_id is None):
        raise TraceReadError("node_not_found", "no such node in this run")
    for node in nodes.values():
        for field in ("first_ts", "last_ts"):
            node["public"][field], cut = _clip(node["public"][field], 64)
            if cut:
                budget.reasons.add("timestamp")
    return list(nodes.values())


def _planner_round(
    response: Mapping[str, Any], rounds: Mapping[frozenset[str], int | None],
) -> int | None:
    """The one round whose published decision names exactly the intents this response proposed."""
    try:
        decision = json.loads(_content(response))
    except (ValueError, RecursionError):
        return None
    intents = decision.get("intents") if isinstance(decision, dict) else None
    if not isinstance(intents, list):
        return None
    if not all(isinstance(i, Mapping) and isinstance(i.get("id"), str) for i in intents):
        return None
    proposed = frozenset(item["id"] for item in intents)
    if not proposed:
        return None
    return rounds.get(proposed)


def _restricted_response(response: Mapping[str, Any], public_state: Any) -> Mapping[str, Any]:
    """The response with its decision text replaced by the closed projection (Iter43 6.2)."""
    content = trace_decision_content(_content(response), public_state)
    message = response.get("message")
    if isinstance(message, Mapping):
        return {**response, "message": {**message, "content": content}}
    return {**response, "content": content}


def _planner_trace(
    public_events: Iterable[Mapping[str, Any]],
    exchanges: _Exchanges,
    budget: _Budget,
    public_state: Any,
) -> dict[str, Any]:
    rounds = []
    for event in public_events:
        if event.get("event") != "planner_decision":
            continue
        if len(rounds) == MAX_ROUNDS:
            budget.reasons.add("rounds")
            break
        data = event.get("data") if isinstance(event.get("data"), Mapping) else {}
        ids = data.get("intent_ids") if isinstance(data.get("intent_ids"), list) else []
        round_index = event.get("round_index")
        summary, cut = _clip(data.get("summary"), MAX_TEXT_CHARS)
        if cut:
            budget.reasons.add("summary")
        if len(ids) > MAX_ROUND_INTENTS:
            budget.reasons.add("round_intents")
        item = {
            "round_index": round_index if type(round_index) is int else None,
            "action": _token(data.get("action")),
            "summary": budget.take(summary),
            "intent_ids": [i for i in ids[:MAX_ROUND_INTENTS]
                           if isinstance(i, str) and PUBLIC_ID_RE.fullmatch(i)],
        }
        if not budget.accept(item):
            break
        rounds.append(item)
        if budget.exhausted:
            break
    # Incomplete round membership cannot establish a unique match.
    matching: dict[frozenset[str], int | None] = {}
    if not {"rounds", "round_intents"} & budget.reasons:
        for item in rounds:
            key = frozenset(item["intent_ids"])
            matching[key] = None if key in matching else item["round_index"]
    restricted = trace_restricted(public_state)
    turns = []
    if not budget.exhausted:
        for row in exchanges.planner():
            response = row.pop("response")
            row["round_index"] = _planner_round(response, matching)
            turn = _turn(
                _restricted_response(response, public_state) if restricted else response,
                source="model_exchanges", results={}, budget=budget, extra=row,
            )
            if not budget.accept(turn):
                break
            turns.append(turn)
            if budget.exhausted:
                break
    incomplete = budget.exhausted or any(
        r.startswith("exchange_") or r == "turns" for r in budget.reasons
    )
    return {"rounds": rounds, "turns": turns, "omitted_turns": None if incomplete else 0}


def read_node_trace(
    run_dir: Path,
    run_id: str,
    public_events: Iterable[Mapping[str, Any]],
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

    budget = _Budget(MAX_TRACE_CHARS)
    result: dict[str, Any] = {
        "schema": TRACE_SCHEMA,
        "run_id": run_id,
        "scope": scope,
        "intent_id": intent_id,
        "worker_run_id": worker_run_id,
        "sources": {"public_events": True, "worker_log": []},
        "limits": {
            "max_turns": MAX_TURNS,
            "max_text_chars": MAX_TEXT_CHARS,
            "max_argument_chars": MAX_ARGUMENT_CHARS,
            "max_trace_chars": MAX_TRACE_CHARS,
            "max_trace_bytes": MAX_TRACE_BYTES,
            "max_workers": MAX_WORKERS,
            "max_rounds": MAX_ROUNDS,
            "max_round_intents": MAX_ROUND_INTENTS,
        },
        "planner": None,
        "workers": [],
    }
    nodes = (
        _worker_nodes(public_events, intent_id, worker_run_id, budget) if scope == "worker" else []
    )
    with closing(_Exchanges(run_dir, budget)) as exchanges:
        if scope == "planner":
            result["planner"] = _planner_trace(public_events, exchanges, budget, public_state)
        else:
            left = MAX_TURNS
            for node in nodes:
                if not left or budget.log_left <= 0 or budget.exhausted:
                    if not left:
                        budget.reasons.add("turns")
                    if budget.log_left <= 0:
                        budget.reasons.add("worker_log_bytes")
                    break
                # The stop reason (a token <=64), status and omission count can grow.
                if not budget.accept(node, reserve=96):
                    break
                _worker_trace(run_dir, node, exchanges, budget, left)
                left -= len(node["turns"])
                result["workers"].append(node)
            if "workers" in budget.reasons:
                result["omitted_workers"] = None
            elif len(result["workers"]) < len(nodes):
                result["omitted_workers"] = len(nodes) - len(result["workers"])
            result["sources"]["worker_log"] = sorted({t["worker_log"] for t in result["workers"]})
        result["sources"]["model_exchanges"] = exchanges.status
    result["truncated"] = bool(budget.reasons)
    if budget.reasons:
        result["partial_reasons"] = sorted(budget.reasons)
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
