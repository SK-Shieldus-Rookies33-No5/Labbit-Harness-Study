"""Invariant 7 (B2): literal-secret redaction across tool results, events, DB, and reports."""

from __future__ import annotations

import json
import sqlite3
from pathlib import Path
from urllib.parse import quote

from base_harness.app import Harness, _ForwardingEventSink, _WorkerSecrets, _write_engine_reports
from base_harness.audit.jsonl import JsonlEventLog
from base_harness.config import (
    CredentialReference,
    HarnessConfig,
    ModelConfig,
    PolicyConfig,
    ToolLimits,
)
from base_harness.model.exchanges import ExchangeCapture
from base_harness.model.scripted import ScriptedClient
from base_harness.policy import DefaultPolicyGuard
from base_harness.redaction import MASK, expand_literal_secrets
from base_harness.tools import DefaultToolExecutor, ToolRegistry
from base_harness.tools.transactions import TransactionStore
from base_harness.traffic import TrafficStore
from base_harness.types import (
    EngineRunResult,
    EngineStopReason,
    EventType,
    EvidenceRef,
    ExplorationState,
    Finding,
    FinishReason,
    Message,
    ModelResponse,
    ObjectiveSpec,
    RunLifecycleStatus,
    ToolCall,
    ToolContext,
    ToolOutput,
    ToolSpec,
    ToolStatus,
    Verdict,
    VulnerabilityRecord,
    VulnerabilityStatus,
)


def test_reflected_credential_redacted_across_all_surfaces(tmp_path: Path) -> None:
    secret = "Reflected/Secret!9876"
    pct_secret = quote(secret, safe="")
    json_secret = json.dumps(secret)[1:-1]

    config = HarnessConfig(
        model=ModelConfig(),
        policy=PolicyConfig(allowed_hosts=("bank.test",)),
        login_credentials={
            "test1": CredentialReference("test1", "test1", secret, "https://bank.test")
        },
        capture_model_exchanges=True,
    )
    harness = Harness(
        config,
        model=ScriptedClient([ModelResponse(Message("assistant", "ok"), FinishReason.STOP)]),
    )

    # 1) Tool result returned to model via DefaultToolExecutor
    registry = ToolRegistry()
    registry.register(
        ToolSpec(
            name="echo_tool",
            description="echo",
            parameters={"type": "object", "properties": {}, "additionalProperties": False},
            handler=lambda _a, _c: ToolOutput(
                f"raw={secret} pct={pct_secret} json={json_secret}"
            ),
        )
    )
    executor = DefaultToolExecutor(
        registry,
        DefaultPolicyGuard(config.policy),
        ToolLimits(),
        extra_secrets=harness._literal_secrets,
    )
    tool_result = executor.execute(ToolCall("c1", "echo_tool", {}), ToolContext("r1", "c1"))
    assert tool_result.ok
    assert secret not in tool_result.content
    assert pct_secret not in tool_result.content
    assert json_secret not in tool_result.content
    assert MASK in tool_result.content

    # 2) Worker events JSONL (_WorkerSecrets + _ForwardingEventSink)
    events_path = tmp_path / "worker.events.jsonl"
    worker_secrets = _WorkerSecrets(
        TransactionStore(), "worker-1", extra_secrets=harness._literal_secrets
    )
    with JsonlEventLog(events_path, "worker-1") as raw_sink:
        sink = _ForwardingEventSink(raw_sink, "worker-1", None, worker_secrets)
        sink.emit(
            EventType.TOOL_RESULT,
            step=1,
            call_id="c1",
            name="echo_tool",
            status=ToolStatus.OK,
            content=f"reflected {secret} and {pct_secret}",
        )
    events_text = events_path.read_text(encoding="utf-8")
    assert secret not in events_text
    assert pct_secret not in events_text

    # 3) Model exchange DB (closed and reopened to inspect raw bytes)
    exchange_dir = tmp_path / "exchanges"
    capture = ExchangeCapture(exchange_dir)
    harness._bind_literal_capture(capture)
    logical = capture.start("worker", "call-1") if hasattr(capture, "start") else None
    if logical is None:
        from base_harness.model.exchanges import LogicalCall

        logical = LogicalCall(capture, "worker", "call-1")
    msg = json.dumps({"messages": [{"role": "user", "content": f"body {secret} {pct_secret}"}]})
    logical.request(msg.encode())
    ex_db_path = exchange_dir / "private" / "model_exchanges.sqlite3"
    with sqlite3.connect(ex_db_path) as db:
        row = db.execute("SELECT request_body FROM attempts").fetchone()
    assert row is not None
    assert secret.encode() not in row[0]
    assert pct_secret.encode() not in row[0]

    # 4) Traffic DB public projection (closed and reopened)
    db_path = tmp_path / "run.sqlite3"
    traffic_store = harness.open_traffic_store(db_path)
    traffic_store.append(
        run_id="run-1",
        intent_id="intent-1",
        worker_run_id="worker-1",
        record={
            "transaction_id": "tx-1",
            "request": {
                "method": "GET",
                "url": f"https://bank.test/search?q={pct_secret}",
                "headers": [],
                "query": [{"name": "q", "value": secret}],
                "body": {"state": "empty"},
            },
            "response": {
                "status": 200,
                "headers": [{"name": "X-Echo", "value": secret}],
                "body": {
                    "state": "captured",
                    "truncated": False,
                    "text": f'{{"echo":"{json_secret}","raw":"{secret}"}}',
                },
            },
            "execution": {"error": None, "redirects": []},
        },
    )
    traffic_store.close()
    reopened = TrafficStore(db_path, read_only=True)
    entry = reopened.get(run_id="run-1", worker_run_id="worker-1", transaction_id="tx-1")
    reopened.close()
    assert entry is not None
    entry_json = json.dumps(entry.record, ensure_ascii=False)
    assert secret not in entry_json
    assert pct_secret not in entry_json
    assert json_secret not in entry_json
    with sqlite3.connect(db_path) as raw_db:
        raw_rows = raw_db.execute("SELECT url, record_json FROM traffic_entries").fetchall()
    raw_blob = json.dumps(raw_rows).encode("utf-8")
    assert secret.encode() not in raw_blob
    assert pct_secret.encode() not in raw_blob

    # 5) Published reports in run.sqlite3 (closed and reopened)
    engine_result = EngineRunResult(
        run_id="run-1",
        objective=ObjectiveSpec("Check login"),
        status=RunLifecycleStatus.COMPLETED,
        stop_reason=EngineStopReason.PLANNER_COMPLETED,
        state=ExplorationState(run_id="run-1", round_index=1),
        started_at="2026-12-02T00:00:00+00:00",
        ended_at="2026-12-02T00:01:00+00:00",
        vulnerabilities=(
            VulnerabilityRecord(
                vulnerability_id="v1",
                run_id="run-1",
                intent_id="intent-1",
                worker_run_id="worker-1",
                finding=Finding(
                    check="xss",
                    verdict=Verdict.REVIEW,
                    title=f"Reflected {secret}",
                    target="https://bank.test/search",
                    rationale=f"Saw {pct_secret}",
                    evidence=(EvidenceRef("tx-1", note=f"echo {secret}", quote=secret),),
                ),
                status=VulnerabilityStatus.OPEN,
            ),
        ),
    )
    _write_engine_reports(
        engine_result,
        tmp_path,
        provider_keys=harness._literal_secrets(),
    )
    with sqlite3.connect(db_path) as rep_db:
        rep_row = rep_db.execute(
            "SELECT meta, json, markdown FROM public_reports WHERE revision=0"
        ).fetchone()
    assert rep_row is not None
    for blob in rep_row:
        raw_bytes = blob if isinstance(blob, bytes) else str(blob).encode("utf-8")
        assert secret.encode() not in raw_bytes
        assert pct_secret.encode() not in raw_bytes

    # 6) Dynamic registration (e.g., prepare_e2e_body value_env) updates literal secrets & capture
    dyn_secret = "DynamicE2E!Secret42"
    harness._register_literal_secret(dyn_secret)
    assert dyn_secret in harness._literal_secrets()
    assert dyn_secret in capture.keys
    assert dyn_secret in expand_literal_secrets((dyn_secret,))
