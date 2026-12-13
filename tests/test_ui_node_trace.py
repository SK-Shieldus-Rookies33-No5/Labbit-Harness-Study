"""Node trace and Layer 3 judge summary reads of the jobs UI (Iteration 34).

Contract owner: `base_harness.ui_node_trace`, served by `UiJobService.get_node_trace` and
`get_judge_summary` (`GET /runs/<id>/node-trace`, `GET /runs/<id>/judge-summary`). What a user
would observe if it broke:

* double-clicking a graph node shows no reasoning or tool calls, or those of another worker;
* a request body, an API key or a tool result body from `private/model_exchanges.sqlite3` or the
  worker log reaching the browser;
* an intent id such as `../private` reading a file outside the node's worker directory;
* another owner reading the local operator's trace;
* an archive without the private capture showing an error instead of its public skeleton;
* the report header missing the post-run judge counts, or showing another run's counts.

Expected values are the literal fixtures written below, never re-derived through the reader.
"""

from __future__ import annotations

import json
import os
import sqlite3
from contextlib import closing
from pathlib import Path
from types import SimpleNamespace
from typing import Any

import pytest

from base_harness.model import exchanges
from base_harness.run_db import NAME as RUN_DB_NAME
from base_harness.run_db import RunDB
from base_harness.ui_jobs import UiJobApiError, UiJobServer, UiJobService
from base_harness.ui_node_trace import MAX_TEXT_CHARS, read_judge_summary
from tests.test_ui_existing_jobs import _http_json

_RUN = "trace-run-1"
_INTENT = "root_headers"
_WORKER = "a" * 32
_OTHER_WORKER = "b" * 32
_API_KEY = "sk-live-TRACEKEY-0123456789abcdef"
_PASSWORD = "Hunter2-Trace-Pw"
_RESULT_SECRET = "RESULT-BODY-ONLY-7731"
_CALL = "call_trace_1"


def _event(seq: int, event: str, **extra: Any) -> dict[str, Any]:
    return {
        "seq": seq, "ts": f"2026-12-10T00:00:{seq:02d}Z", "run_id": _RUN, "event": event,
        "round_index": extra.pop("round_index", 1), "intent_id": extra.pop("intent_id", ""),
        "worker_run_id": extra.pop("worker_run_id", ""), "data": extra.pop("data", {}),
    }


def _worker_event(seq: int, kind: str, worker: str = _WORKER) -> dict[str, Any]:
    return _event(
        seq, "worker_event", intent_id=_INTENT, worker_run_id=worker,
        data={"worker_event": {"event": kind, "run_id": worker}},
    )


def _write_archive(run_dir: Path) -> None:
    run_dir.mkdir(parents=True)
    db = RunDB(run_dir / RUN_DB_NAME)
    db.initialize(_RUN)
    db.append_events([
        _event(1, "planner_round_started"),
        _event(2, "planner_decision", data={
            "action": "continue", "summary": "헤더 점검 예약", "intent_ids": [_INTENT],
        }),
        _event(3, "intent_scheduled", intent_id=_INTENT),
        _worker_event(4, "model_request"),
        _worker_event(5, "model_response"),
        _worker_event(6, "tool_call"),
        _worker_event(7, "tool_result"),
        _worker_event(8, "model_request"),
        _worker_event(9, "model_response"),
        _event(10, "intent_scheduled", intent_id="other_intent", round_index=2),
        _event(11, "worker_event", intent_id="other_intent", worker_run_id=_OTHER_WORKER,
               round_index=2, data={"worker_event": {"event": "model_request"}}),
    ])


def _write_worker_log(run_dir: Path) -> None:
    directory = run_dir / "workers" / _INTENT
    directory.mkdir(parents=True)
    lines = [
        {"seq": 1, "event": "run_start", "data": {"task": "check headers"}},
        {"seq": 2, "event": "model_response", "data": {
            "exchange_seq": 2, "step": 1,
            "finish_reason": "tool_calls", "content": "", "reasoning": "log reasoning",
            "tool_calls": [{"id": _CALL, "name": "http_request",
                            "arguments": {"url": "https://t.example/", "password": _PASSWORD}}],
            "usage": {"prompt_tokens": 10, "completion_tokens": 2, "total_tokens": 12},
            "latency_s": 1.5, "model": "m-1",
        }},
        {"seq": 3, "event": "tool_call",
         "data": {"step": 1, "call_id": _CALL, "name": "http_request"}},
        {"seq": 4, "event": "tool_result", "data": {
            "step": 1, "call_id": _CALL, "name": "http_request", "status": "ok",
            "duration_ms": 42, "truncated": False, "content": f"HTTP/1.1 200 {_RESULT_SECRET}",
        }},
        {"seq": 5, "event": "model_response", "data": {
            "logical_call_id": "w-2", "attempt": 1,
            "step": 2, "finish_reason": "stop", "content": "헤더 2개 누락", "reasoning": "",
            "tool_calls": [], "usage": None, "latency_s": 0.5, "model": "m-1",
        }},
        {"seq": 6, "event": "run_end", "data": {"stop_reason": "completed"}},
    ]
    text = "\n".join(json.dumps(line, ensure_ascii=False) for line in lines) + "\n"
    (directory / f"{_WORKER}.events.jsonl").write_text(text, encoding="utf-8")


def _normalized(content: str, reasoning: str, calls: list[dict]) -> bytes:
    return json.dumps({
        "message": {"role": "assistant", "content": content, "tool_calls": calls},
        "finish_reason": "tool_calls" if calls else "stop", "model": "m-1", "latency_s": 1.5,
        "usage": {"prompt_tokens": 10, "completion_tokens": 2, "total_tokens": 12},
        "reasoning": reasoning,
    }, ensure_ascii=False).encode()


def _write_exchanges(run_dir: Path) -> None:
    private = run_dir / "private"
    private.mkdir(mode=0o700)
    path = private / "model_exchanges.sqlite3"
    request = json.dumps({"api_key": _API_KEY, "messages": ["secret prompt"]}).encode()
    rows = [
        (1, "plan-1", 1, "planner_decision", _normalized(
            json.dumps({"action": "continue", "intents": [{"id": _INTENT}]}), "plan why", []
        ), "accepted"),
        (2, "w-1", 1, "worker", _normalized("", f"Authorization: Bearer {_API_KEY}", [
            {"id": _CALL, "name": "http_request",
             "arguments": {"url": "https://t.example/", "password": _PASSWORD}},
        ]), None),
        (3, "w-2", 1, "worker", _normalized("헤더 2개 누락", "final why", []), None),
    ]
    with closing(sqlite3.connect(path)) as db, db:
        db.execute(exchanges._SCHEMA)
        db.execute("PRAGMA user_version=1")
        db.executemany(
            "INSERT INTO attempts(seq, logical_call_id, attempt, phase, request_body, "
            "request_bytes, request_redactions, response_state, response_body, "
            "normalized_response, disposition) VALUES(?,?,?,?,?,?,'[]','received',?,?,?)",
            [(seq, cid, att, phase, request, len(request), request, body, disp)
             for seq, cid, att, phase, body, disp in rows],
        )
    os.chmod(path, 0o600)


@pytest.fixture
def run_root(tmp_path) -> Path:
    root = tmp_path / "runs"
    _write_archive(root / _RUN)
    return root


def _service(tmp: Path, root: Path) -> UiJobService:
    return UiJobService(
        experiments_dir=tmp / "experiments", out_dir=tmp / "ui-out", state_dir=tmp / "ui-out",
        cli_runs_dir=root,
    )


def _error(fn, *args, **kwargs) -> tuple[int, str]:
    with pytest.raises(UiJobApiError) as info:
        fn(*args, **kwargs)
    return info.value.status, info.value.code


def test_worker_trace_joins_redacted_exchanges_and_never_returns_raw_bodies(run_root, tmp_path):
    _write_worker_log(run_root / _RUN)
    _write_exchanges(run_root / _RUN)
    service = _service(tmp_path, run_root)
    try:
        trace = service.get_node_trace("local", _RUN, intent_id=_INTENT)
    finally:
        service.close()
    assert trace["sources"] == {
        "public_events": True, "model_exchanges": "read", "worker_log": ["read"],
    }
    (worker,) = trace["workers"]
    assert (worker["intent_id"], worker["worker_run_id"], worker["round_index"]) == (
        _INTENT, _WORKER, 1,
    )
    assert worker["stop_reason"] == "completed"
    assert worker["public"]["model_response"] == 2 and worker["public"]["tool_call"] == 1
    first, last = worker["turns"]
    assert (first["source"], first["phase"], first["step"]) == ("model_exchanges", "worker", 1)
    assert first["usage"] == {"prompt_tokens": 10, "completion_tokens": 2, "total_tokens": 12}
    (call,) = first["tool_calls"]
    assert (call["id"], call["name"], call["status"], call["duration_ms"]) == (
        _CALL, "http_request", "ok", 42,
    )
    assert "https://t.example/" in call["arguments"]
    assert (last["source"], last["content"], last["reasoning"]) == (
        "model_exchanges", "헤더 2개 누락", "final why",
    )
    text = json.dumps(trace, ensure_ascii=False)
    for secret in (_API_KEY, _PASSWORD, _RESULT_SECRET, "secret prompt", "log reasoning"):
        assert secret not in text
    assert trace["truncated"] is False


def test_trace_falls_back_to_worker_log_then_public_skeleton(run_root, tmp_path):
    service = _service(tmp_path, run_root)
    try:
        skeleton = service.get_node_trace("local", _RUN, worker_run_id=_WORKER)
        _write_worker_log(run_root / _RUN)
        logged = service.get_node_trace("local", _RUN, intent_id=_INTENT, worker_run_id=_WORKER)
    finally:
        service.close()
    (bare,) = skeleton["workers"]
    assert skeleton["sources"]["model_exchanges"] == "absent"
    assert bare["worker_log"] == "absent" and bare["turns"] == []
    assert {k: bare["public"][k] for k in ("model_request", "model_response", "tool_call")} == {
        "model_request": 2, "model_response": 2, "tool_call": 1,
    }
    (worker,) = logged["workers"]
    assert [turn["source"] for turn in worker["turns"]] == ["worker_log", "worker_log"]
    assert worker["turns"][0]["reasoning"] == "log reasoning"
    assert _PASSWORD not in json.dumps(logged) and _RESULT_SECRET not in json.dumps(logged)


def test_planner_trace_maps_decisions_to_rounds(run_root, tmp_path):
    _write_exchanges(run_root / _RUN)
    service = _service(tmp_path, run_root)
    try:
        trace = service.get_node_trace("local", _RUN, scope="planner")
    finally:
        service.close()
    assert trace["workers"] == []
    assert trace["planner"]["rounds"] == [{
        "round_index": 1, "action": "continue", "summary": "헤더 점검 예약",
        "intent_ids": [_INTENT],
    }]
    (turn,) = trace["planner"]["turns"]
    assert (turn["phase"], turn["round_index"], turn["disposition"], turn["reasoning"]) == (
        "planner_decision", 1, "accepted", "plan why",
    )


@pytest.mark.parametrize(
    ("kwargs", "expected"),
    [
        ({"intent_id": "../private"}, (400, "invalid_query_param")),
        ({"intent_id": "missing_intent"}, (404, "node_not_found")),
        ({"worker_run_id": "c" * 32}, (404, "node_not_found")),
        # A worker of another intent is not a worker of this one.
        ({"intent_id": _INTENT, "worker_run_id": _OTHER_WORKER}, (404, "node_not_found")),
        ({}, (400, "invalid_query_param")),
        ({"scope": "planner", "intent_id": _INTENT}, (400, "invalid_query_param")),
        ({"scope": "everything"}, (400, "invalid_query_param")),
    ],
)
def test_unrecorded_or_unsafe_nodes_are_refused(run_root, tmp_path, kwargs, expected):
    service = _service(tmp_path, run_root)
    try:
        assert _error(service.get_node_trace, "local", _RUN, **kwargs) == expected
    finally:
        service.close()


def test_symlinked_worker_log_is_not_followed(run_root, tmp_path):
    outside = tmp_path / "outside.jsonl"
    outside.write_text(json.dumps({"event": "model_response", "data": {
        "content": "LEAKED-OUTSIDE", "tool_calls": [],
    }}) + "\n", encoding="utf-8")
    directory = run_root / _RUN / "workers" / _INTENT
    directory.mkdir(parents=True)
    (directory / f"{_WORKER}.events.jsonl").symlink_to(outside)
    service = _service(tmp_path, run_root)
    try:
        trace = service.get_node_trace("local", _RUN, intent_id=_INTENT)
    finally:
        service.close()
    assert trace["workers"][0]["worker_log"] == "unreadable"
    assert "LEAKED-OUTSIDE" not in json.dumps(trace)


def test_long_reasoning_is_truncated_and_marked(run_root, tmp_path):
    directory = run_root / _RUN / "workers" / _INTENT
    directory.mkdir(parents=True)
    line = {"event": "model_response", "data": {
        "step": 1, "content": "", "reasoning": "x" * (MAX_TEXT_CHARS + 50), "tool_calls": [],
    }}
    (directory / f"{_WORKER}.events.jsonl").write_text(json.dumps(line), encoding="utf-8")
    service = _service(tmp_path, run_root)
    try:
        trace = service.get_node_trace("local", _RUN, intent_id=_INTENT)
    finally:
        service.close()
    (turn,) = trace["workers"][0]["turns"]
    assert len(turn["reasoning"]) == MAX_TEXT_CHARS and turn["reasoning"].endswith("…")
    assert turn["truncated"] is True and trace["truncated"] is True


def _judge_document(run_id: str = _RUN) -> dict[str, Any]:
    return {
        "schema_version": "judge-assessment-2", "run_id": run_id, "source_revision": 0,
        "snapshot_sha256": "ab" * 32,
        "assessments": [
            {"item_id": "f1", "check": "sqli", "verdict": "FAIL", "assurance_tier": "llm_assessed",
             "reason_code": "JUDGE_FAIL", "rationale": f"sent Authorization: Bearer {_API_KEY}"},
            {"item_id": "f2", "check": "xss", "verdict": "REVIEW", "assurance_tier": "unassessed",
             "reason_code": "JUDGE_BUDGET_EXCEEDED", "rationale": ""},
        ],
        "summary": {
            "eligible_items": 3, "capped_items": 1,
            "verdicts": {"PASS": 0, "FAIL": 1, "REVIEW": 1},
            "reason_codes": {"JUDGE_BUDGET_EXCEEDED": 1, "JUDGE_FAIL": 1},
        },
    }


def test_judge_summary_reports_counts_beside_the_archive(run_root, tmp_path):
    run_dir = run_root / _RUN
    assert read_judge_summary(run_dir, _RUN)["status"] == "absent"
    (run_dir / "judge").mkdir()
    (run_dir / "judge" / "judge_assessment.json").write_text(json.dumps(_judge_document()))
    service = _service(tmp_path, run_root)
    try:
        summary = service.get_judge_summary("local", _RUN)
        assert _error(service.get_judge_summary, "alice", _RUN) == (404, "run_not_found")
    finally:
        service.close()
    assert {k: summary[k] for k in (
        "status", "eligible_items", "capped_items", "judged_items", "budget_exceeded", "verdicts",
        "tiers",
    )} == {
        "status": "available", "eligible_items": 3, "capped_items": 1, "judged_items": 2,
        "budget_exceeded": 1, "verdicts": {"FAIL": 1, "PASS": 0, "REVIEW": 1},
        "tiers": {"llm_assessed": 1, "unassessed": 1},
    }
    assert [item["verdict"] for item in summary["items"]] == ["FAIL", "REVIEW"]
    assert _API_KEY not in json.dumps(summary)


def test_judge_summary_of_another_run_or_a_failed_pass(run_root):
    run_dir = run_root / _RUN
    (run_dir / "judge").mkdir()
    path = run_dir / "judge" / "judge_assessment.json"
    path.write_text(json.dumps(_judge_document("someone-else")))
    assert read_judge_summary(run_dir, _RUN)["status"] == "mismatch"
    path.write_text("{not json")
    assert read_judge_summary(run_dir, _RUN)["status"] == "unreadable"
    path.unlink()
    (run_dir / "judge" / "judge_error.json").write_text(json.dumps({
        "status": "JUDGE_UNAVAILABLE", "error": "TimeoutError", "run_id": _RUN,
        "source_revision": 0, "snapshot_sha256": None,
    }))
    assert read_judge_summary(run_dir, _RUN) == {
        "schema": "judge-summary-1", "run_id": _RUN, "status": "unavailable",
        "error": "TimeoutError", "source_revision": 0,
    }


def test_judge_summary_returns_only_host_omission_labels(run_root):
    run_dir = run_root / _RUN
    (run_dir / "judge").mkdir()
    document = _judge_document()
    counts = {"snapshot_mismatch": 2, _API_KEY: 1, "foreign": True, "missing_anchor": -1}
    document["summary"]["omission_reasons"] = counts
    document["assessments"][1]["omission_reasons"] = counts
    (run_dir / "judge" / "judge_assessment.json").write_text(json.dumps(document))

    summary = read_judge_summary(run_dir, _RUN)
    assert summary["omission_reasons"] == {"snapshot_mismatch": 2}
    assert summary["items"][1]["omission_reasons"] == {"snapshot_mismatch": 2}
    assert "omission_reasons" not in summary["items"][0]
    assert _API_KEY not in json.dumps(summary)


def test_http_routes_validate_queries_and_owners(run_root, tmp_path):
    _write_worker_log(run_root / _RUN)
    service = _service(tmp_path, run_root)
    tokens = {"tok-a": "alice", "tok-l": "local"}
    try:
        with UiJobServer(service, port=0, token_principals=tokens) as srv:
            base = f"{srv.url}/runs/{_RUN}"
            status, body = _http_json(f"{base}/node-trace?intent_id={_INTENT}", token="tok-l")
            assert status == 200 and body["workers"][0]["worker_run_id"] == _WORKER
            status, body = _http_json(f"{base}/node-trace?scope=planner", token="tok-l")
            assert status == 200 and body["planner"]["rounds"][0]["round_index"] == 1
            status, body = _http_json(f"{base}/node-trace?intent_id={_INTENT}", token="tok-a")
            assert (status, body["error"]["code"]) == (404, "run_not_found")
            for query in ("intent_id=a&intent_id=b", "foo=1", "intent_id=..%2Fx"):
                status, _ = _http_json(f"{base}/node-trace?{query}", token="tok-l")
                assert status == 400, query
            status, body = _http_json(f"{base}/judge-summary", token="tok-l")
            assert status == 200 and body["status"] == "absent"
            status, _ = _http_json(f"{base}/judge-summary?x=1", token="tok-l")
            assert status == 400
    finally:
        service.close()


# --------------------------------------------------------------- Iter43: rule D in the trace
#
# Contract owner: `ui_node_trace.read_node_trace(..., public_state=)` with
# `discovery_release.trace_decision_content`, and the one hunk of `get_node_trace` that reads
# the run's public state (RFC revision 6, section 6.2, "Rule D in the planner trace"). What a
# user would observe if it broke: the owner's trace shows a planner decision text that every
# other surface withheld, or a clean run's trace loses its decision texts.

_DECISION = {"action": "continue", "intents": [{"id": _INTENT}]}


def _archive_state(monkeypatch, state: Any) -> None:
    """The archive's published result as `get_state` reads it for a CLI run."""

    def result(self, run, **_kwargs):
        if isinstance(state, Exception):
            raise state
        return SimpleNamespace(state=state)

    monkeypatch.setattr(RunDB, "result", result)


def _planner_turn(service: UiJobService, monkeypatch, state: Any) -> dict[str, Any]:
    _archive_state(monkeypatch, state)
    (turn,) = service.get_node_trace("local", _RUN, scope="planner")["planner"]["turns"]
    return turn


def test_planner_turns_keep_their_bytes_while_the_public_state_withholds_nothing(
    run_root, tmp_path, monkeypatch,
):
    _write_exchanges(run_root / _RUN)
    service = _service(tmp_path, run_root)
    try:
        turn = _planner_turn(service, monkeypatch, {
            "run_id": _RUN, "decisions": [{"round_index": 1, "summary": "헤더 점검 예약"}],
        })
    finally:
        service.close()
    assert turn["content"] == json.dumps(_DECISION)
    assert turn["round_index"] == 1


@pytest.mark.parametrize(
    "state",
    [
        {"run_id": _RUN, "decisions": [{"round_index": 1}], "discovery_withheld_count": 1},
        None,
        RuntimeError("archive unreadable"),
        # The manager's failure receipt: a state without decisions cannot vouch for a text.
        {"run_id": _RUN},
    ],
    ids=["withheld", "missing", "lookup_failed", "receipt"],
)
def test_planner_turns_are_a_closed_projection_otherwise(
    run_root, tmp_path, monkeypatch, state,
):
    _write_exchanges(run_root / _RUN)
    service = _service(tmp_path, run_root)
    try:
        turn = _planner_turn(service, monkeypatch, state)
    finally:
        service.close()
    # Five keys at most; no intent and no ID; the round is still matched from the private row.
    assert json.loads(turn["content"]) == {"action": "continue", "intent_count": 1}
    assert _INTENT not in turn["content"]
    assert (turn["phase"], turn["round_index"], turn["reasoning"]) == (
        "planner_decision", 1, "plan why",
    )


def test_worker_turns_are_not_projected(run_root, tmp_path, monkeypatch):
    _write_exchanges(run_root / _RUN)
    _write_worker_log(run_root / _RUN)
    service = _service(tmp_path, run_root)
    _archive_state(monkeypatch, None)
    try:
        trace = service.get_node_trace("local", _RUN, intent_id=_INTENT)
    finally:
        service.close()
    assert trace["workers"][0]["turns"][-1]["content"] == "헤더 2개 누락"


def test_read_node_trace_requires_the_public_state_keyword(run_root):
    from base_harness.ui_node_trace import read_node_trace

    with pytest.raises(TypeError):
        read_node_trace(run_root / _RUN, _RUN, [], scope="planner")  # type: ignore[call-arg]
