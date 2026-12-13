"""Offline contract checks for the model transport, private SQLite, and public receipts."""

import base64
import gzip
import json
import sqlite3
import zlib
from collections import Counter
from concurrent.futures import ThreadPoolExecutor
from contextlib import closing
from pathlib import Path
from threading import Barrier

import httpx2
import openai
import pytest

from base_harness.app import Harness
from base_harness.capture_graph_review import review_capture_graph
from base_harness.config import HarnessConfig, ModelConfig
from base_harness.errors import ModelError, ModelExchangeCaptureError, PlannerError
from base_harness.model.exchanges import ExchangeCapture, read_exchanges
from base_harness.model.openai_compat import ExchangeHTTPClient, OpenAICompatClient
from base_harness.planner import Planner
from base_harness.protocols import complete_phase
from base_harness.run_db import RunDB
from base_harness.run_db_cli import main
from base_harness.server.api import _serialize_result
from base_harness.tools.registry import ToolRegistry
from base_harness.types import EngineStopReason, Message, StopReason, ToolSpec

KEY = "synthetic-provider-key-184"
PRIVATE = "synthetic-private-marker-943"
DECISION = (
    '{"action":"complete","proposed_outcome":"achieved",'
    '"summary":"synthetic decision","intents":[]}'
)
FAILURE = "model_exchange_capture_failed"


def model(handler, *, sdk_retries=0, harness_retries=0, observable=True, key=KEY):
    config = ModelConfig(
        base_url="https://provider.invalid/v1", api_key=key, max_retries=harness_retries
    )
    cls = ExchangeHTTPClient if observable else openai.DefaultHttpxClient
    client = openai.OpenAI(
        api_key=key,
        base_url=config.base_url,
        max_retries=sdk_retries,
        http_client=cls(transport=httpx2.MockTransport(handler)),
    )
    return OpenAICompatClient(config, client=client, sleep=lambda _: None)


def body(text=DECISION, *, raw_reason="stop", tool=False, key=KEY):
    output = [
        {
            "type": "message",
            "role": "assistant",
            "content": [{"type": "output_text", "text": text}],
        }
    ]
    if tool:
        output.append(
            {
                "type": "function_call",
                "call_id": "call_synthetic",
                "name": "inert",
                "arguments": "{}",
            }
        )
    return json.dumps(
        {
            "status": "completed",
            "output": output,
            "finish_reason": raw_reason,
            "private_only": PRIVATE,
            "raw_key": key,
        },
        ensure_ascii=False,
    ).encode()


def response(raw):
    return httpx2.Response(200, headers={"content-type": "application/json"}, content=raw)


def audit_path(run_dir):
    return run_dir / "private" / "model_exchanges.sqlite3"


def test_before_send_and_decoded_response_with_sdk_retry(tmp_path, capsys):
    sent = []
    raw = body(f"{KEY} {PRIVATE}")
    unavailable = b'{"error":{"message":"synthetic retry"}}'

    def transport(request):
        sent.append(request.content)
        rows = read_exchanges(tmp_path)
        assert [row["attempt"] for row in rows] == list(range(1, len(sent) + 1))
        assert rows[-1]["response_state"] == "pending"
        if len(sent) == 1:
            return httpx2.Response(503, content=unavailable, headers={"retry-after": "0.001"})
        return httpx2.Response(
            200,
            headers={
                "content-type": "application/json",
                "content-encoding": "gzip",
                "x-inert-header": "never-serialize-this-header",
            },
            content=gzip.compress(raw),
        )

    capture = ExchangeCapture(tmp_path)
    client = ExchangeCapture.bind(model(transport, sdk_retries=1), capture)
    result = complete_phase(client, "planner_decision", [Message("user", f"{KEY} {PRIVATE}")], [])
    assert result.message.content == f"{KEY} {PRIVATE}"
    before_read = audit_path(tmp_path).read_bytes()
    assert main(["model-exchanges", str(tmp_path)]) == 0
    assert audit_path(tmp_path).read_bytes() == before_read
    rows = json.loads(capsys.readouterr().out)["attempts"]
    assert len(rows) == len(sent) == 2
    assert rows[0]["logical_call_id"] == rows[1]["logical_call_id"]
    assert [r["phase"] for r in rows] == ["planner_decision"] * 2
    assert rows[0]["http_status"] == 503
    assert base64.b64decode(rows[0]["response_body"]) == unavailable
    assert rows[0]["normalized_response"] is None
    assert rows[1]["content_encoding"] == "gzip"
    assert rows[1]["response_bytes"] == len(raw)
    assert base64.b64decode(rows[1]["response_body"]) == raw.replace(KEY.encode(), b"[redacted]")
    assert rows[1]["response_redactions"] == [
        {"offset": raw.index(KEY.encode()), "length": len(KEY)},
        {"offset": raw.rindex(KEY.encode()), "length": len(KEY)},
    ]
    assert rows[0]["request_redactions"] == [
        {"offset": sent[0].index(KEY.encode()), "length": len(KEY)}
    ]
    normalized = base64.b64decode(rows[1]["normalized_response"])
    assert KEY.encode() not in normalized and PRIVATE.encode() in normalized
    assert b"never-serialize-this-header" not in audit_path(tmp_path).read_bytes()
    assert KEY.encode() not in audit_path(tmp_path).read_bytes()
    assert audit_path(tmp_path).stat().st_mode & 0o777 == 0o600
    assert (tmp_path / "private").stat().st_mode & 0o777 == 0o700


class _Interrupted(httpx2.SyncByteStream):
    def __iter__(self):
        yield b"partial synthetic"
        raise httpx2.ReadError("synthetic interruption")


@pytest.mark.parametrize(
    ("mode", "state", "length", "status"),
    [
        ("connection", "not_received", None, None),
        ("interrupted", "interrupted", len(b"partial synthetic"), 200),
        ("invalid_gzip", "decoding_failed", None, 200),
        ("unknown_encoding", "received", len(b"opaque"), 400),
        ("truncated_gzip", "received", len(b"truncated synthetic"), 400),
        ("empty", "received", 0, 400),
    ],
)
def test_distinct_response_states(tmp_path, mode, state, length, status):
    def transport(request):
        if mode == "connection":
            raise httpx2.ConnectError("synthetic no response", request=request)
        if mode == "interrupted":
            return httpx2.Response(200, stream=_Interrupted())
        if mode == "invalid_gzip":
            return httpx2.Response(
                200, headers={"content-encoding": "gzip"}, stream=httpx2.ByteStream(b"not gzip")
            )
        if mode == "unknown_encoding":
            return httpx2.Response(
                400, headers={"content-encoding": "unknown"}, stream=httpx2.ByteStream(b"opaque")
            )
        if mode == "truncated_gzip":
            return httpx2.Response(
                400,
                headers={"content-encoding": "gzip"},
                stream=httpx2.ByteStream(gzip.compress(b"truncated synthetic")[:-8]),
            )
        return httpx2.Response(400, content=b"")

    client = ExchangeCapture.bind(model(transport), ExchangeCapture(tmp_path))
    with pytest.raises(ModelError):
        client.complete([Message("user", "synthetic")], [])
    (row,) = read_exchanges(tmp_path)
    assert (row["response_state"], row["response_bytes"], row["http_status"]) == (
        state,
        length,
        status,
    )
    expected = {
        "empty": b"",
        "unknown_encoding": b"opaque",
        "truncated_gzip": b"truncated synthetic",
    }
    assert row["response_body"] == (
        base64.b64encode(expected[mode]).decode() if mode in expected else None
    )
    assert row["normalized_response"] is None


@pytest.mark.parametrize("encoding", ["identity", "unknown", "gzip", "truncated_gzip", "bad_gzip"])
def test_capture_preserves_response_reads_and_retries(tmp_path, encoding):
    raw = body()
    wire = raw
    header = encoding
    if encoding in {"gzip", "truncated_gzip", "bad_gzip"}:
        header = "gzip"
        wire = gzip.compress(raw)
        if encoding == "truncated_gzip":
            wire = wire[:-8]
        elif encoding == "bad_gzip":
            wire = b"invalid gzip"

    def decide(enabled):
        requests = []

        def transport(request):
            requests.append(request.content)
            if len(requests) > 1:
                return response(raw)
            return httpx2.Response(
                200,
                headers={"content-type": "application/json", "content-encoding": header},
                stream=httpx2.ByteStream(wire),
            )

        harness = Harness(
            HarnessConfig(log_dir=tmp_path, capture_model_exchanges=enabled),
            model=model(transport, harness_retries=1, observable=enabled),
            tools=[],
        )
        return harness.decide("synthetic", run_dir=tmp_path), requests

    disabled, baseline_requests = decide(False)
    assert not audit_path(tmp_path).exists()
    enabled, captured_requests = decide(True)
    assert disabled == enabled and enabled.summary == "synthetic decision"
    assert captured_requests == baseline_requests
    rows = read_exchanges(tmp_path)
    assert len(rows) == len(captured_requests) == (2 if encoding == "bad_gzip" else 1)
    first = rows[0]
    assert first["http_status"] == 200 and first["content_encoding"] == header
    assert first["response_wire_bytes"] == len(wire)
    assert first["response_encoding_observation"] == {
        "unknown": "unsupported",
        "truncated_gzip": "incomplete",
    }.get(encoding)
    if encoding == "bad_gzip":
        assert first["response_state"] == "decoding_failed"
        assert first["response_bytes"] is None and first["response_body"] is None
        assert first["normalized_response"] is None and first["disposition"] is None
        assert first["logical_call_id"] == rows[1]["logical_call_id"]
        assert [row["attempt"] for row in rows] == [1, 2]
    last = rows[-1]
    assert last["response_state"] == "received" and last["response_bytes"] == len(raw)
    assert base64.b64decode(last["response_body"]) == raw.replace(KEY.encode(), b"[redacted]")
    assert last["normalized_response"] is not None and last["disposition"] == "accepted"


def test_partial_json_rejection_is_a_model_error_and_does_not_retry(tmp_path):
    partial = b'{"status": "completed", "output": ['
    encoder = zlib.compressobj(wbits=31)
    wire = encoder.compress(partial) + encoder.flush(zlib.Z_SYNC_FLUSH)
    def run(enabled):
        sent = []

        def transport(request):
            sent.append(request.content)
            return httpx2.Response(
                200,
                headers={"content-type": "application/json", "content-encoding": "gzip"},
                stream=httpx2.ByteStream(wire),
            )

        harness = Harness(
            HarnessConfig(log_dir=tmp_path, capture_model_exchanges=enabled),
            model=model(transport, sdk_retries=2, harness_retries=2, observable=enabled),
            tools=[],
        )
        with pytest.raises(PlannerError, match="Malformed Responses JSON") as failure:
            harness.decide("synthetic", run_dir=tmp_path)
        assert isinstance(failure.value.__cause__, ModelError)
        assert not failure.value.__cause__.retryable
        assert len(sent) == 1
        return str(failure.value)

    assert run(False) == run(True)
    (row,) = read_exchanges(tmp_path)
    assert row["response_state"] == "received"
    assert row["response_encoding_observation"] == "incomplete"
    assert row["response_wire_bytes"] == len(wire) and row["response_bytes"] == len(partial)
    assert base64.b64decode(row["response_body"]) == partial
    assert row["normalized_response"] is None and row["disposition"] is None


@pytest.mark.parametrize("boundary", ["request", "response", "decoding_error"])
@pytest.mark.parametrize("manager", [False, True])
def test_storage_failure_is_public_fixed_and_not_retried(tmp_path, monkeypatch, boundary, manager):
    calls = []

    def transport(request):
        calls.append(request.content)
        if boundary == "decoding_error":
            return httpx2.Response(
                200,
                headers={"content-encoding": "gzip"},
                stream=httpx2.ByteStream(b"invalid gzip"),
            )
        return response(body(tool=True))

    prepare = ExchangeCapture.prepare

    def prepare_with_fault(capture):
        ready = capture._ready
        prepare(capture)
        if not ready:
            operation = "INSERT" if boundary == "request" else "UPDATE OF response_body"
            with closing(sqlite3.connect(capture._path)) as db, db:
                db.execute(
                    f"CREATE TRIGGER fail_capture BEFORE {operation} ON attempts "
                    "BEGIN SELECT RAISE(ABORT, 'synthetic-internal-exception'); END"
                )

    monkeypatch.setattr(ExchangeCapture, "prepare", prepare_with_fault)
    harness = Harness(
        HarnessConfig(log_dir=tmp_path),
        model=model(transport, sdk_retries=2, harness_retries=2),
        tools=[],
    )
    if manager:
        api = harness.create_manager()
        try:
            snapshot = api.start_run("synthetic", background=False)
            result = api.get_result(snapshot.run_id)
        finally:
            api.shutdown()
    else:
        result = harness.run_iterative("synthetic")
    assert result.stop_reason is EngineStopReason.MODEL_EXCHANGE_CAPTURE_FAILED
    assert result.error == FAILURE and result.rounds_decided == 0
    assert len(calls) == (0 if boundary == "request" else 1)
    archive = RunDB(result.events_path)
    assert archive.outcome(result.run_id)["stop_reason"] == FAILURE
    events = archive.events(result.run_id)
    assert all("decision" not in event["event"] for event in events)
    safe = Path(result.events_path).read_bytes()
    assert b"synthetic-internal-exception" not in safe
    assert PRIVATE.encode() not in safe and b"model_exchanges.sqlite3" not in safe


def test_concurrent_calls_reader_and_sidecar_permissions(tmp_path, capsys):
    barrier = Barrier(5)
    release = Barrier(5)

    def transport(request):
        barrier.wait(timeout=5)
        release.wait(timeout=5)
        prompt = json.loads(request.content)["input"][0]["content"]
        return response(body(prompt))

    shared = ExchangeCapture.bind(model(transport), ExchangeCapture(tmp_path))
    inputs = [("planner_decision", "planner"), *[("worker", f"worker-{n}") for n in range(3)]]
    with ThreadPoolExecutor(max_workers=4) as pool:
        futures = [
            pool.submit(complete_phase, shared, phase, [Message("user", prompt)], [])
            for phase, prompt in inputs
        ]
        barrier.wait(timeout=5)
        with closing(sqlite3.connect(audit_path(tmp_path).as_uri() + "?mode=ro", uri=True)) as db:
            db.execute("BEGIN")
            first = db.execute("SELECT count(*) FROM attempts WHERE response_state='pending'")
            assert first.fetchone() == (4,)
            assert main(["model-exchanges", str(tmp_path)]) == 0
            assert len(json.loads(capsys.readouterr().out)["attempts"]) == 4
            for suffix in ("-wal", "-shm"):
                assert Path(str(audit_path(tmp_path)) + suffix).stat().st_mode & 0o777 == 0o600
            release.wait(timeout=5)
            for future in futures:
                future.result(timeout=10)
            held = db.execute("SELECT count(*) FROM attempts WHERE response_state='pending'")
            assert held.fetchone() == (4,)
    rows = read_exchanges(tmp_path)
    assert len({row["logical_call_id"] for row in rows}) == len(inputs)
    assert Counter(row["phase"] for row in rows) == Counter(phase for phase, _ in inputs)
    for row in rows:
        request = json.loads(base64.b64decode(row["request_body"]))
        normalized = json.loads(base64.b64decode(row["normalized_response"]))
        assert row["attempt"] == 1 and row["response_state"] == "received"
        assert request["input"][0]["content"] == normalized["message"]["content"]


def test_disable_opaque_transport_and_public_backup_independence(tmp_path, capsys):
    calls = []

    def transport(request):
        calls.append(request.content)
        return response(body())

    baseline = Harness(
        HarnessConfig(log_dir=tmp_path / "off", capture_model_exchanges=False),
        model=model(transport, observable=False),
        tools=[],
    ).run_iterative("synthetic")
    assert len(calls) == 1
    assert not (Path(baseline.events_path).parent / "private").exists()
    rejected = Harness(
        HarnessConfig(log_dir=tmp_path / "unsupported"),
        model=model(transport, observable=False),
        tools=[],
    ).run_iterative("synthetic")
    assert len(calls) == 1
    assert rejected.stop_reason is EngineStopReason.MODEL_EXCHANGE_CAPTURE_FAILED
    assert rejected.rounds_started == 0

    enabled = Harness(
        HarnessConfig(log_dir=tmp_path / "on"), model=model(transport), tools=[]
    ).run_iterative("synthetic")
    assert len(calls) == 2
    assert enabled.stop_reason == baseline.stop_reason
    assert enabled.objective_outcome == baseline.objective_outcome
    assert enabled.state.decisions == baseline.state.decisions
    public_db = Path(enabled.events_path)
    private_db = audit_path(public_db.parent)
    assert PRIVATE.encode() in private_db.read_bytes()
    assert read_exchanges(public_db.parent)[0]["disposition"] == "accepted"
    public_json = json.dumps(_serialize_result(enabled))
    assert PRIVATE not in public_json and "model_exchanges.sqlite3" not in public_json
    archive = RunDB(public_db)
    expected = {fmt: archive.report(enabled.run_id, fmt, 0) for fmt in ("json", "markdown")}
    elsewhere = tmp_path / "detached"
    elsewhere.mkdir()
    detached = elsewhere / "copy.sqlite3"
    archive.backup(detached)
    private_db.unlink()
    manager = Harness(HarnessConfig(log_dir=tmp_path), tools=[]).create_manager()
    try:
        assert manager.mount_archive(detached) == enabled.run_id
        for fmt, raw in expected.items():
            assert manager.read_public_report(enabled.run_id, fmt, revision=0) == raw
            assert PRIVATE.encode() not in raw and b"model_exchanges.sqlite3" not in raw
    finally:
        manager.shutdown()
    assert PRIVATE.encode() not in detached.read_bytes()
    assert KEY.encode() not in detached.read_bytes()
    assert main(["summary", str(detached)]) == 0
    assert PRIVATE not in capsys.readouterr().out


@pytest.mark.parametrize(
    ("wire_reason", "tools", "normalized", "expected_disposition"),
    [
        ("stop", False, "stop", "accepted"),
        ("tool_calls", True, "tool_calls", "rejected"),
        pytest.param("tool_calls", False, "stop", "accepted", id="zero-call-accepted"),
    ],
)
def test_tool_free_decision_boundaries(
    tmp_path, wire_reason, tools, normalized, expected_disposition
):
    client = model(lambda _: response(body(raw_reason=wire_reason, tool=tools)))
    executed = []
    inert = ToolSpec(
        "inert",
        "Inert test tool",
        {"type": "object"},
        lambda *_: executed.append("called") or "synthetic tool output",
    )
    harness = Harness(HarnessConfig(log_dir=tmp_path), model=client, tools=[inert])
    try:
        harness.decide("synthetic", run_dir=tmp_path)
    except PlannerError:
        actual = "rejected"
    else:
        actual = "accepted"
    (row,) = read_exchanges(tmp_path)
    assert row["offered_tools"] == 0
    assert (row["provider_finish_reason"], row["provider_tool_calls"]) == (wire_reason, int(tools))
    assert row["normalized_finish_reason"] == normalized
    assert row["normalized_tool_calls"] == int(tools)
    assert row["disposition"] == actual
    if wire_reason == "tool_calls" and not tools:
        baseline = Harness(
            HarnessConfig(log_dir=tmp_path, capture_model_exchanges=False),
            model=model(
                lambda _: response(body(raw_reason=wire_reason, tool=tools)), observable=False
            ),
            tools=[],
        )
        try:
            baseline.decide("synthetic")
        except PlannerError:
            assert actual == "rejected"
        else:
            assert actual == "accepted"
    assert actual == expected_disposition
    assert row["decision_validation"] == ("valid" if actual == "accepted" else "not_checked")
    assert executed == []


@pytest.mark.parametrize("enabled", [False, True])
def test_capture_switch_preserves_existing_retry_and_refusal(tmp_path, enabled):
    sends = []

    def transport(request):
        sends.append(request.content)
        if len(sends) == 1:
            return httpx2.Response(503, content=b"synthetic retry")
        return response(body(raw_reason="tool_calls", tool=True))

    harness = Harness(
        HarnessConfig(log_dir=tmp_path, capture_model_exchanges=enabled),
        model=model(transport, harness_retries=1, observable=enabled),
        tools=[],
    )
    with pytest.raises(PlannerError, match="did not finish normally: tool_calls"):
        harness.decide("synthetic", run_dir=tmp_path)
    assert len(sends) == 2 and sends[0] == sends[1]
    assert audit_path(tmp_path).exists() == enabled
    if enabled:
        assert [r["disposition"] for r in read_exchanges(tmp_path)] == [None, "rejected"]


def test_plan_permission_revision_and_finalization_phases(tmp_path):
    texts = iter(
        [
            '{"tasks":[{"id":"one","task":"synthetic","instructions":"fixed",'
            '"tools":[],"max_steps":1,"max_tool_calls":0}]}',
            '{"request_index":0,"operation":"reduce_calls","max_calls":1}',
            '{"summary":"synthetic","objective_outcome":"incomplete"}',
        ]
    )
    client = model(lambda _: response(body(next(texts))))
    capture = ExchangeCapture(tmp_path)
    planner = Planner(ExchangeCapture.bind(client, capture), ToolRegistry())
    assert planner.plan("synthetic").tasks[0].id == "one"
    result = planner.revise_permission(
        {"tool": "inert", "method": "GET", "url": "https://example.invalid/", "max_calls": 2},
        request_index=0,
        reason_code="synthetic",
        purpose="confirm audit phase",
    )
    assert result["max_calls"] == 1
    assert planner.finalize("synthetic").text == "synthetic"
    assert [(row["phase"], row["disposition"]) for row in read_exchanges(tmp_path)] == [
        ("planner_plan", "accepted"),
        ("planner_permission_revision", "accepted"),
        ("planner_finalize", "accepted"),
    ]


@pytest.mark.parametrize("fail_response_commit", [False, True])
def test_worker_does_not_execute_tool_when_response_commit_fails(tmp_path, fail_response_commit):
    calls = []
    tools_executed = []

    def transport(request):
        calls.append(request.content)
        if len(calls) == 1:
            if fail_response_commit:
                (run_dir,) = (p.parent for p in tmp_path.glob("*/private"))
                with closing(sqlite3.connect(audit_path(run_dir))) as db, db:
                    db.execute(
                        "CREATE TRIGGER fail_worker_response BEFORE UPDATE OF response_body "
                        "ON attempts BEGIN SELECT RAISE(ABORT, 'synthetic write failure'); END"
                    )
            return response(body(tool=True))
        return response(body("synthetic worker finished"))

    inert = ToolSpec(
        "inert",
        "Return fixed text",
        {"type": "object"},
        lambda *_: tools_executed.append("called") or "synthetic data",
    )
    harness = Harness(
        HarnessConfig(log_dir=tmp_path),
        model=model(transport, sdk_retries=2, harness_retries=2),
        tools=[inert],
    )
    output = harness.run("synthetic")
    rows = read_exchanges(tmp_path / output.result.run_id)
    assert all(row["phase"] == "worker" and row["offered_tools"] == 1 for row in rows)
    if fail_response_commit:
        assert output.result.stop_reason is StopReason.MODEL_EXCHANGE_CAPTURE_FAILED
        assert len(calls) == 1 and tools_executed == []
        assert "synthetic write failure" not in output.log_path.read_text()
    else:
        assert output.result.stop_reason is StopReason.COMPLETED
        assert len(calls) == 2 and tools_executed == ["called"]


def test_capture_graph_review_requires_original_run_directory(tmp_path):
    baseline_client = model(lambda _: response(body()))
    harness = Harness(HarnessConfig(log_dir=tmp_path), model=baseline_client, tools=[])
    result = harness.run_iterative("synthetic")
    run_dir = Path(result.events_path).parent
    copied = tmp_path / "backup.sqlite3"
    RunDB(result.events_path).backup(copied)
    archive = RunDB(copied)
    calls = []

    def transport(request):
        calls.append(request.content)
        if len(calls) % 2:
            envelope = json.loads(body())
            envelope["output"] = [
                {
                    "type": "function_call",
                    "name": "read_capture_graph",
                    "call_id": f"call_synthetic_{len(calls)}",
                    "arguments": '{"after":0,"limit":1}',
                }
            ]
            return response(json.dumps(envelope).encode())
        return response(body('["summary"]' if len(calls) == 2 else "synthetic summary"))

    client = model(transport)
    with pytest.raises(ModelExchangeCaptureError):
        review_capture_graph(archive, client)
    assert calls == []
    review = review_capture_graph(archive, client, run_dir=run_dir)
    assert review["reports"]["summary"]["summary"] == "synthetic summary"
    phases = [row["phase"] for row in read_exchanges(run_dir)]
    assert phases == ["planner_decision", *(["capture_graph_review"] * 4)]


KEY_P = "synthetic-planner-key-501"
KEY_W = "synthetic-worker-key-502"


def _split_models(planner_calls, worker_calls, *, observable=True):
    """A planner and a worker client with different keys; the planner answers a decision."""
    summary = f"{KEY_P} {KEY_W} {PRIVATE}"
    decision = json.dumps({"action": "complete", "proposed_outcome": "achieved",
        "summary": summary, "intents": []})

    def planner_transport(request):
        planner_calls.append(request.content)
        return response(body(decision, key=KEY_P))

    def worker_transport(request):
        worker_calls.append(request.content)
        return response(body(key=KEY_W))

    return (
        model(planner_transport, key=KEY_P, observable=observable),
        model(worker_transport, key=KEY_W, observable=observable),
    )


def _all_bytes(run_dir):
    return b"".join(p.read_bytes() for p in sorted(run_dir.rglob("*")) if p.is_file())


def test_split_planner_and_worker_keys_are_both_masked_while_capture_is_enabled(tmp_path):
    planner_calls, worker_calls = [], []
    planner, worker = _split_models(planner_calls, worker_calls)
    harness = Harness(HarnessConfig(log_dir=tmp_path), model=worker, tools=[])
    assert set(harness._provider_keys(planner)) == {KEY_P, KEY_W}
    result = harness.run_iterative("synthetic", planner_model=planner)
    assert len(planner_calls) == 1 and worker_calls == []
    run_dir = Path(result.events_path).parent
    stored = _all_bytes(run_dir)
    assert KEY_P.encode() not in stored and KEY_W.encode() not in stored
    assert PRIVATE.encode() in audit_path(run_dir).read_bytes()
    (row,) = read_exchanges(run_dir)
    assert row["phase"].startswith("planner") and row["disposition"] == "accepted"
    events = json.dumps(RunDB(Path(result.events_path)).events(result.run_id, after=0, limit=100))
    assert f"[masked] [masked] {PRIVATE}" in events
    assert KEY_P not in events and KEY_W not in events
    for fmt in ("json", "markdown"):
        report = RunDB(Path(result.events_path)).report(result.run_id, fmt, 0)
        assert KEY_P.encode() not in report and KEY_W.encode() not in report


def test_split_keys_are_not_in_the_redaction_set_when_capture_is_disabled(tmp_path):
    """Masking only while capture is enabled: with capture off the set is empty (pinned)."""
    planner_calls, worker_calls = [], []
    planner, worker = _split_models(planner_calls, worker_calls, observable=False)
    harness = Harness(
        HarnessConfig(log_dir=tmp_path, capture_model_exchanges=False), model=worker, tools=[]
    )
    assert harness._provider_keys(planner) == ()
    result = harness.run_iterative("synthetic", planner_model=planner)
    events = json.dumps(RunDB(Path(result.events_path)).events(result.run_id, after=0, limit=100))
    assert f"{KEY_P} {KEY_W} {PRIVATE}" in events  # not masked: nothing is captured or redacted
    assert not (Path(result.events_path).parent / "private").exists()
    # Clients without the capture transport are never part of the set, even with capture on.
    on = Harness(HarnessConfig(log_dir=tmp_path), model=worker, tools=[])
    assert on._provider_keys(planner) == ()


KEY_A = "synthetic-profile-a-key-503"
KEY_B = "synthetic-profile-b-key-504"
ALL_KEYS = (KEY_P, KEY_W, KEY_A, KEY_B)


def _named_model(handler, name, key):
    config = ModelConfig(
        model=name, base_url="https://provider.invalid/v1", api_key=key, max_retries=0
    )
    client = openai.OpenAI(
        api_key=key,
        base_url=config.base_url,
        max_retries=0,
        http_client=ExchangeHTTPClient(transport=httpx2.MockTransport(handler)),
    )
    return OpenAICompatClient(config, client=client, sleep=lambda _: None)


def _routing_models(sent):
    """planner/worker/profile A/profile B clients with distinct keys and model names."""
    leak = f"{KEY_P} {KEY_W} {KEY_A} {KEY_B} {PRIVATE}"

    def make(name, key, text):
        def transport(request):
            sent.setdefault(name, []).append(request.content)
            return response(body(text, key=key))

        return _named_model(transport, name, key)

    state = {"n": 0}

    def planner_transport(request):
        sent.setdefault("planner-m", []).append(request.content)
        state["n"] += 1
        intents = [
            {
                "id": pid, "profile_id": pid, "task": f"Do {pid} {leak}",
                "instructions": "Report.", "max_steps": 2,
                "max_tool_calls": 0, "intent": "check",
            }
            for pid in ("sqli_proof", "document_summary", "general")
        ]
        text = json.dumps(
            {"action": "continue", "summary": leak, "intents": intents}
            if state["n"] == 1
            else {"action": "complete", "proposed_outcome": "achieved",
                "summary": leak, "intents": []}
        )
        return response(body(text, key=KEY_P))

    return (
        _named_model(planner_transport, "planner-m", KEY_P),
        make("worker-m", KEY_W, f"worker says {leak}"),
        make("model-a", KEY_A, f"A says {leak}"),
        make("model-b", KEY_B, f"B says {leak}"),
    )


def test_profile_model_keys_are_masked_everywhere_and_models_are_routed(tmp_path):
    sent = {}
    planner, worker, model_a, model_b = _routing_models(sent)
    harness = Harness(HarnessConfig(log_dir=tmp_path), model=worker, tools=[])
    profile_models = {"sqli_proof": model_a, "document_summary": model_b}
    assert set(harness._provider_keys(planner, profile_models)) == set(ALL_KEYS)
    result = harness.run_iterative(
        "synthetic",
        planner_model=planner,
        worker_profile_models={"sqli_proof": model_a, "document_summary": model_b},
    )
    # every profile reached its own provider
    assert {k: len(v) for k, v in sent.items()} == {
        "planner-m": 2, "worker-m": 1, "model-a": 1, "model-b": 1
    }
    run_dir = Path(result.events_path).parent
    stored = _all_bytes(run_dir)
    for key in ALL_KEYS:
        assert key.encode() not in stored
    assert PRIVATE.encode() in audit_path(run_dir).read_bytes()
    rows = read_exchanges(run_dir)
    models_seen = set()
    for row in rows:
        request = json.loads(base64.b64decode(row["request_body"]))
        models_seen.add(request["model"])
        for key in ALL_KEYS:
            assert key not in json.dumps(request)
    assert models_seen == {"planner-m", "worker-m", "model-a", "model-b"}
    events = json.dumps(RunDB(Path(result.events_path)).events(result.run_id, after=0, limit=1000))
    for key in ALL_KEYS:
        assert key not in events
    for fmt in ("json", "markdown"):
        report = RunDB(Path(result.events_path)).report(result.run_id, fmt, 0)
        for key in ALL_KEYS:
            assert key.encode() not in report


def test_run_planned_masks_other_profile_keys_in_exchange_db(tmp_path):
    sent = {}
    leak = f"{KEY_W} {KEY_A} {KEY_B}"

    def planner_transport(request):
        sent.setdefault("planner-m", []).append(request.content)
        tasks = [
            {
                "id": "a", "profile_id": "sqli_proof", "task": f"Do a {leak} {PRIVATE}",
                "instructions": "Report.", "tools": [], "max_steps": 2, "max_tool_calls": 0,
            }
        ]
        return response(body(json.dumps({"tasks": tasks}), key=KEY_P))

    def worker_transport(request):
        sent.setdefault("worker-m", []).append(request.content)
        return response(body("worker", key=KEY_W))

    def a_transport(request):
        sent.setdefault("model-a", []).append(request.content)
        return response(body("a done", key=KEY_A))

    planner = _named_model(planner_transport, "planner-m", KEY_P)
    worker = _named_model(worker_transport, "worker-m", KEY_W)
    model_a = _named_model(a_transport, "model-a", KEY_A)
    model_b = _named_model(lambda r: response(body("b", key=KEY_B)), "model-b", KEY_B)
    harness = Harness(HarnessConfig(log_dir=tmp_path), model=worker, tools=[])
    output = harness.run_planned(
        "synthetic", planner_model=planner,
        worker_profile_models={"sqli_proof": model_a, "general": model_b},
    )
    assert output.completed
    assert len(sent["model-a"]) == 1 and "worker-m" not in sent
    (run_dir,) = [p for p in tmp_path.iterdir() if p.is_dir()]
    # The plan stage (planner capture) cannot know worker keys; only task-run rows are checked.
    bodies = [json.loads(base64.b64decode(r["request_body"])) for r in read_exchanges(run_dir)]
    request_a = [b for b in bodies if b["model"] == "model-a"]
    assert len(request_a) == 1
    dumped = json.dumps(request_a[0])
    assert "[redacted]" in dumped and PRIVATE in dumped
    for key in (KEY_W, KEY_A, KEY_B):
        assert key not in dumped



def _salvage_intent(identifier, **changes):
    return {
        "id": identifier, "profile_id": "general", "intent": f"Inspect {identifier}",
        "task": f"Do {identifier}", "instructions": f"Steps for {identifier}",
        "max_steps": 2, "max_tool_calls": 1, **changes,
    }


@pytest.mark.parametrize("accepted", [False, True])
def test_salvaged_decision_marks_its_source_exchange_only_when_accepted(tmp_path, accepted):
    """Planner Stage-2 salvage: the rejected response the executed decision came from is
    recorded as salvaged (its validation stays invalid) once the engine accepts it; the
    failed retry keeps no decision outcome."""
    decision_text = json.dumps({
        "action": "continue", "summary": "synthetic",
        "intents": [_salvage_intent("kept"), _salvage_intent("broken", max_steps=0)],
    })
    replies = iter([
        response(body(decision_text)),
        httpx2.Response(502, content=b'{"error":{"message":"synthetic bad gateway"}}'),
    ])
    capture = ExchangeCapture(tmp_path)
    planner = Planner(
        ExchangeCapture.bind(model(lambda _: next(replies)), capture), ToolRegistry()
    )
    decision = planner.decide("synthetic")
    assert [intent.id for intent in decision.intents] == ["kept"]
    if accepted:
        capture.accept_decision(decision)
    rows = [(r["attempt"], r["decision_validation"], r["disposition"])
            for r in read_exchanges(tmp_path)]
    source = ("invalid", "salvaged") if accepted else ("invalid", "rejected")
    assert rows == [(1, *source), (1, None, None)]



def test_unaccepted_salvaged_decision_is_released_by_the_next_planner_decision(tmp_path):
    """The salvaged-decision slot holds at most one decision and is cleared when the next
    planner decision call starts; a stale decision can then never mark its source row."""
    decision_text = json.dumps({
        "action": "continue", "summary": "synthetic",
        "intents": [_salvage_intent("kept"), _salvage_intent("broken", max_steps=0)],
    })
    replies = iter([
        response(body(decision_text)),
        httpx2.Response(502, content=b'{"error":{"message":"synthetic bad gateway"}}'),
        response(body(DECISION)),
    ])
    capture = ExchangeCapture(tmp_path)
    planner = Planner(
        ExchangeCapture.bind(model(lambda _: next(replies)), capture), ToolRegistry()
    )
    salvaged = planner.decide("synthetic")
    assert capture._salvaged is not None and capture._salvaged[0] is salvaged
    complete = planner.decide("synthetic")  # the next decision call clears the stale slot
    assert capture._salvaged is None
    capture.accept_decision(salvaged)  # stale: no effect
    capture.accept_decision(complete)
    assert capture._decisions == {}
    rows = [(r["decision_validation"], r["disposition"]) for r in read_exchanges(tmp_path)]
    assert rows == [("invalid", "rejected"), (None, None), ("valid", "accepted")]
