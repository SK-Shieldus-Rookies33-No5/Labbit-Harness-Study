"""Trace provenance, partial reads and per-request work limits."""

import json
import sqlite3
from contextlib import closing

import pytest

from base_harness import ui_node_trace as trace
from tests.test_ui_node_trace import (
    _INTENT,
    _OTHER_WORKER,
    _RUN,
    _WORKER,
    _event,
    _normalized,
    _worker_event,
    _write_exchanges,
)


def _worker(tmp_path, events, worker=_WORKER):
    directory = tmp_path / "workers" / _INTENT
    directory.mkdir(parents=True, exist_ok=True)
    path = directory / f"{worker}.events.jsonl"
    path.write_bytes(
        b"".join(
            e if isinstance(e, bytes) else (json.dumps(e, ensure_ascii=False) + "\n").encode()
            for e in events
        )
    )
    return path


def _response(**data):
    return {"event": "model_response", "data": data}


def _read(tmp_path, events=None, **kwargs):
    if events is None:
        events = [_worker_event(1, "model_response")]
    if kwargs.get("scope") != "planner":
        kwargs.setdefault("intent_id", _INTENT)
    return trace.read_node_trace(tmp_path, _RUN, events, public_state=None, **kwargs)


def _db(tmp_path):
    return sqlite3.connect(tmp_path / "private" / "model_exchanges.sqlite3")


@pytest.mark.parametrize("linked", [False, True])
def test_identical_text_does_not_decide_exchange_ownership(tmp_path, linked):
    _write_exchanges(tmp_path)
    with closing(_db(tmp_path)) as db, db:
        for seq, owner in [(2, "A"), (3, "B")]:
            body = json.loads(_normalized("완료", f"private-{owner}", []))
            body["model"] = owner
            db.execute(
                "UPDATE attempts SET normalized_response=? WHERE seq=?",
                (json.dumps(body).encode(), seq),
            )
    _worker(tmp_path, [_response(content="완료", exchange_seq=2)])
    link = {"exchange_seq": 3} if linked else {}
    _worker(tmp_path, [_response(content="완료", reasoning="local-B", **link)], _OTHER_WORKER)
    events = [_worker_event(1, "model_response"), _worker_event(2, "model_response", _OTHER_WORKER)]
    single = _read(tmp_path, events, worker_run_id=_OTHER_WORKER)
    both = _read(tmp_path, events)
    (turn,) = single["workers"][0]["turns"]
    assert both["workers"][1]["turns"] == [turn]
    assert turn["source"] == ("model_exchanges" if linked else "worker_log")
    assert turn["reasoning"] == ("private-B" if linked else "local-B")
    if linked:
        assert turn["model"] == "B"
    else:
        assert turn["exchange_match"] == "unconfirmed"
    assert "private-A" not in json.dumps(single)


def test_reused_call_id_is_scoped_to_response_and_step(tmp_path):
    _write_exchanges(tmp_path)
    call = {"name": "read", "id": "call_trace_1"}

    def result(step, status):
        return {
            "event": "tool_result",
            "data": {
                "step": step,
                "call_id": call["id"],
                "status": status,
                "duration_ms": step,
            },
        }

    _worker(
        tmp_path,
        [
            _response(step=1, tool_calls=[call]),
            result(1, "ok"),
            _response(step=2, tool_calls=[call]),
            result(2, "error"),
            _response(step=3, tool_calls=[call]),
            result(2, "late"),
            _response(step=4, tool_calls=[call, call]),
            result(4, "ambiguous"),
        ],
    )
    turns = _read(tmp_path)["workers"][0]["turns"]
    assert all(t["source"] == "worker_log" for t in turns)
    assert [(c.get("status"), c.get("duration_ms")) for t in turns for c in t["tool_calls"]] == [
        ("ok", 1),
        ("error", 2),
        (None, None),
        (None, None),
        (None, None),
    ]


@pytest.mark.parametrize("overflow", [False, True])
def test_exchange_window_checks_one_more_without_loading_worker_bodies(
    tmp_path, overflow, monkeypatch
):
    _write_exchanges(tmp_path)
    with closing(_db(tmp_path)) as db, db:
        db.execute("DELETE FROM attempts")
        db.executemany(
            "INSERT INTO attempts(seq, logical_call_id, attempt, phase, request_body, "
            "request_bytes, request_redactions, normalized_response) VALUES(?,?,1,?,x'',0,'[]',?)",
            (
                (i, str(i), "worker" if i <= 5000 else "planner_decision", b'{"model":"skip"}')
                for i in range(1, 5001 + overflow)
            ),
        )
    original = json.loads

    def checked(data, *args, **kwargs):
        assert data != b'{"model":"skip"}'
        return original(data, *args, **kwargs)

    monkeypatch.setattr(json, "loads", checked)
    doc = _read(tmp_path, scope="planner")
    assert doc["truncated"] is overflow
    assert doc["planner"]["turns"] == []
    if overflow:
        assert "exchange_rows" in doc["partial_reasons"]
        assert doc["planner"]["omitted_turns"] is None
    else:
        assert doc["planner"]["omitted_turns"] == 0


@pytest.mark.parametrize(
    "body,reason",
    [
        (b"{", "exchange_invalid"),
        (b"[]", "exchange_invalid"),
        (b" " * (2**20 + 1), "exchange_bytes"),
    ],
)
def test_damaged_or_oversized_planner_exchange_is_partial(tmp_path, body, reason):
    _write_exchanges(tmp_path)
    with closing(_db(tmp_path)) as db, db:
        db.execute("UPDATE attempts SET normalized_response=? WHERE seq=1", (body,))
    doc = _read(tmp_path, scope="planner")
    assert doc["truncated"] and reason in doc["partial_reasons"]
    assert doc["planner"]["omitted_turns"] is None


@pytest.mark.parametrize(
    "line,reason", [(b"{bad\n", "worker_log_invalid"), (b"{half", "worker_log_tail")]
)
def test_log_damage_is_visible_without_losing_valid_turns(tmp_path, line, reason):
    events = [_response(content="first"), line]
    if line.endswith(b"\n"):
        events.append(_response(content="second"))
    _worker(tmp_path, events)
    doc = _read(tmp_path)
    (worker,) = doc["workers"]
    assert doc["truncated"] and reason in doc["partial_reasons"]
    assert worker["worker_log"] == "truncated" and worker["omitted_turns"] is None
    assert [t["content"] for t in worker["turns"]] == (
        ["first", "second"] if line.endswith(b"\n") else ["first"]
    )


@pytest.mark.parametrize(
    "size,count,reason",
    [
        (4000, 1, None),
        (4001, 1, "arguments"),
        (1, 33, "tool_calls"),
    ],
)
def test_turn_limits_propagate_to_trace(tmp_path, size, count, reason):
    calls = [{"id": str(i), "raw_arguments": "x" * size} for i in range(count)]
    _worker(tmp_path, [_response(tool_calls=calls)])
    doc = _read(tmp_path)
    (turn,) = doc["workers"][0]["turns"]
    assert turn["truncated"] is doc["truncated"] is bool(reason)
    if reason:
        assert reason in doc["partial_reasons"]


def test_round_summary_overflow_is_partial(tmp_path):
    doc = _read(
        tmp_path, [_event(1, "planner_decision", data={"summary": "가" * 16001})], scope="planner"
    )
    assert doc["truncated"] and "summary" in doc["partial_reasons"]
    assert len(doc["planner"]["rounds"][0]["summary"]) == 16000


def test_single_pass_and_no_open_after_last_turn(tmp_path, monkeypatch):
    events = [_worker_event(1, "model_response"), _worker_event(2, "model_response", _OTHER_WORKER)]
    _worker(tmp_path, [_response(step=i) for i in range(1, 201)])
    _worker(tmp_path, [_response(content="never")], _OTHER_WORKER)
    opened = []
    original = trace.os.open

    def record(name, *args, **kwargs):
        if str(name).endswith(".events.jsonl"):
            opened.append(name)
        return original(name, *args, **kwargs)

    monkeypatch.setattr(trace.os, "open", record)
    doc = _read(tmp_path, iter(events))
    assert opened == [f"{_WORKER}.events.jsonl"]
    assert doc["workers"][0]["public"]["model_response"] == 1
    assert len(doc["workers"][0]["turns"]) == 200
    assert doc["truncated"] and doc["omitted_workers"] == 1


@pytest.mark.parametrize("summary", ["", "가🌏" * 8000])
def test_serialized_trace_including_public_structure_is_bounded(tmp_path, summary):
    data = {"summary": summary, "intent_ids": ["a" * 64] * 100}
    events = [_event(i, "planner_decision", data=data, round_index=i) for i in range(1000)]
    doc = _read(tmp_path, events, scope="planner")
    assert doc["truncated"] and doc["planner"]["rounds"]
    assert len(json.dumps(doc, ensure_ascii=False).encode()) <= trace.MAX_TRACE_BYTES


def test_same_turn_reuse_requires_ordered_occurrences(tmp_path):
    call = {"id": "repeat", "name": "read"}
    events = [_response(step=1, tool_calls=[call, call])]
    for status in ("ok", "error"):
        data = {"call_id": "repeat", "name": "read", "step": 1}
        events.append({"event": "tool_call", "data": data})
        events.append({"event": "tool_result", "data": {**data, "status": status}})
    _worker(tmp_path, events)
    (turn,) = _read(tmp_path)["workers"][0]["turns"]
    assert [c["status"] for c in turn["tool_calls"]] == ["ok", "error"]


@pytest.mark.parametrize("linked", [False, True])
def test_rejected_legacy_note_stays_hidden_with_or_without_verified_link(tmp_path, linked):
    _write_exchanges(tmp_path)
    call = {"name": "another_tool", "id": "repeat", "arguments": {"fact": "private-note"}}
    with closing(_db(tmp_path)) as db, db:
        db.execute(
            "UPDATE attempts SET normalized_response=? WHERE seq=2",
            (_normalized("", "", [{**call, "name": "record_run_note"}]),),
        )
    _worker(
        tmp_path,
        [
            {"event": "run_note_delivered", "data": {}},
            _response(tool_calls=[call], **({"exchange_seq": 2} if linked else {})),
            {"event": "run_note_rejected", "data": {"reason": "secret_screen"}},
        ],
    )
    doc = _read(tmp_path)
    (turn,) = doc["workers"][0]["turns"]
    assert turn["source"] == ("model_exchanges" if linked else "worker_log")
    assert "private-note" not in json.dumps(doc)


def test_only_selected_exchange_and_log_are_decoded(tmp_path, monkeypatch):
    _write_exchanges(tmp_path)
    with closing(_db(tmp_path)) as db, db:
        db.executemany(
            "INSERT INTO attempts(seq,logical_call_id,attempt,phase,request_body,request_bytes,"
            "request_redactions,normalized_response) VALUES(?,?,1,'worker',x'',0,'[]',?)",
            ((i, str(i), _normalized("x" * 32768, "", [])) for i in range(4, 104)),
        )
    log = _worker(tmp_path, [_response(exchange_seq=3)])
    events = [_worker_event(1, "model_response")]
    for i in range(100):
        _worker(tmp_path, [_response(content="unrelated")], f"other-{i}")
        events.append(_worker_event(i + 2, "model_response", f"other-{i}"))
    inputs = []
    original = json.loads

    def record(data, *args, **kwargs):
        inputs.append(data)
        return original(data, *args, **kwargs)

    monkeypatch.setattr(json, "loads", record)
    doc = _read(tmp_path, events, worker_run_id=_WORKER)
    assert not doc["truncated"]
    assert inputs == [log.read_bytes(), _normalized("헤더 2개 누락", "final why", [])]


def test_worker_and_exchange_input_budgets_are_cumulative(tmp_path, monkeypatch):
    _write_exchanges(tmp_path)
    first = _response(exchange_seq=2)
    second = _response(exchange_seq=3, content="fallback")
    path = _worker(tmp_path, [first, second])
    _worker(tmp_path, [second], _OTHER_WORKER)
    monkeypatch.setattr(trace, "MAX_LOG_TOTAL_BYTES", path.stat().st_size)
    with closing(_db(tmp_path)) as db:
        (size,) = db.execute(
            "SELECT length(normalized_response) FROM attempts WHERE seq=2"
        ).fetchone()
    monkeypatch.setattr(trace, "MAX_EXCHANGE_TOTAL_BYTES", size)
    events = [_worker_event(1, "model_response"), _worker_event(2, "model_response", _OTHER_WORKER)]
    doc = _read(tmp_path, events)
    assert doc["truncated"] and doc["omitted_workers"] == 1
    assert {"exchange_bytes", "worker_log_bytes"} <= set(doc["partial_reasons"])
    assert [t["source"] for t in doc["workers"][0]["turns"]] == ["model_exchanges", "worker_log"]
