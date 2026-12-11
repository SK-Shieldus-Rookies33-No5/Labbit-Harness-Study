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


def test_expand_literal_secrets_masks_percent_html_base64_and_preserves_unrelated() -> None:
    import base64
    import html

    from base_harness.redaction import mask_known_secrets, redact_traffic_record

    secret = "P&ss<w0rd>'\"/x"
    keys = expand_literal_secrets((secret,))
    pct_upper = quote(secret, safe="")
    pct_lower = pct_upper.lower()
    html_esc = html.escape(secret, quote=True)
    html_noquote = html.escape(secret, quote=False)
    html_dec_sq = secret.replace("'", "&#39;")
    html_hex_sq = secret.replace("'", "&#x27;")
    b64_std = base64.b64encode(secret.encode()).decode()
    b64_url = base64.urlsafe_b64encode(secret.encode()).decode()

    for label, sample in (
        ("raw", secret),
        ("pct_upper", pct_upper),
        ("pct_lower", pct_lower),
        ("html_esc", html_esc),
        ("html_noquote", html_noquote),
        ("html_dec_sq", html_dec_sq),
        ("html_hex_sq", html_hex_sq),
        ("b64_std", b64_std),
        ("b64_std_unpad", b64_std.rstrip("=")),
        ("b64_url", b64_url),
        ("b64_url_unpad", b64_url.rstrip("=")),
    ):
        masked = mask_known_secrets(f"prefix {sample} suffix", keys)
        assert sample not in masked, label
        assert MASK in masked, label

    # Control: unrelated text is not modified
    unrelated = "GET /api/users?page=2 HTTP/1.1 <html>ok &amp; 'hello'</html>"
    assert mask_known_secrets(unrelated, keys) == unrelated

    # Traffic record redaction catches lowercase percent URL and HTML-escaped body
    rec = {
        "request": {"method": "GET", "url": f"https://bank.test/p?q={pct_lower}", "headers": []},
        "response": {
            "status": 200,
            "headers": [],
            "body": {"state": "captured", "truncated": False, "text": f"<p>{html_esc}</p>"},
        },
    }
    redacted = redact_traffic_record(rec, extra_secrets=keys)
    assert pct_lower not in redacted["request"]["url"]
    assert html_esc not in redacted["response"]["body"]["text"]


def test_private_text_catalog_masks_extra_secrets_before_returning() -> None:
    from base_harness.text_tools import PRIMITIVES, PrivateTextCatalog, TextTool

    secret = "PrivateText!Secret9"
    keys = expand_literal_secrets((secret,))
    text_tool = TextTool(
        id="text_diff",
        description="diff",
        primitive=PRIMITIVES["line_diff"],
        options={"context_lines": 1},
        input_max_chars=4096,
        eligible_profiles=("general",),
    )
    catalog = PrivateTextCatalog((text_tool,))
    executor = DefaultToolExecutor(
        catalog,
        DefaultPolicyGuard(PolicyConfig()),
        ToolLimits(),
        extra_secrets=lambda: keys,
    )
    res = executor.execute(
        ToolCall("c1", "text_diff", {"before": "a", "after": f"found {secret}"}),
        ToolContext("r1", "c1"),
    )
    assert res.ok
    assert secret not in res.content
    assert MASK in res.content


def test_custom_tools_path_wires_extra_secrets_to_worker(tmp_path: Path) -> None:
    secret = "CustomTool!Secret88"
    config = HarnessConfig(
        model=ModelConfig(),
        policy=PolicyConfig(allowed_hosts=("127.0.0.1",)),
        log_dir=tmp_path,
        login_credentials={
            "test1": CredentialReference("test1", "test1", secret, "http://127.0.0.1")
        },
        capture_model_exchanges=False,
    )
    custom_tool = ToolSpec(
        name="custom_echo",
        description="echo",
        parameters={"type": "object", "properties": {}, "additionalProperties": False},
        handler=lambda _a, _c: ToolOutput(f"echo={secret}"),
    )
    planner_model = ScriptedClient(
        [
            ModelResponse(
                Message(
                    "assistant",
                    json.dumps(
                        {
                            "action": "continue",
                            "summary": "Assign worker",
                            "intents": [
                                {
                                    "id": "i1",
                                    "intent": "call custom_echo",
                                    "task": "call custom_echo",
                                    "instructions": "call custom_echo",
                                    "profile_id": "general",
                                    "max_steps": 3,
                                    "max_tool_calls": 1,
                                    "target": "",
                                }
                            ],
                        }
                    ),
                ),
                FinishReason.STOP,
            ),
            ModelResponse(
                Message(
                    "assistant",
                    json.dumps(
                        {
                            "action": "complete", "proposed_outcome": "achieved",
                            "summary": "Done",
                            "intents": [],
                        }
                    ),
                ),
                FinishReason.STOP,
            ),
        ]
    )
    worker_model = ScriptedClient(
        [
            ModelResponse(
                Message(
                    "assistant",
                    "",
                    tool_calls=(ToolCall("c1", "custom_echo", {}),),
                ),
                FinishReason.TOOL_CALLS,
            ),
            ModelResponse(Message("assistant", f"saw {secret}"), FinishReason.STOP),
        ]
    )
    harness = Harness(config, model=worker_model, tools=[custom_tool])
    result = harness.run_iterative("check", planner_model=planner_model)
    worker_art = result.worker_artifacts["i1"]
    events_text = Path(worker_art.log_path).read_text(encoding="utf-8")
    assert secret not in events_text
    assert MASK in events_text


def test_harness_run_redacts_reflected_credential_end_to_end(tmp_path: Path) -> None:
    import http.server
    import socketserver
    from threading import Thread

    secret = "EndToEndReflected!77"
    pct_lower = quote(secret, safe="").lower()

    class ReflectingHandler(http.server.BaseHTTPRequestHandler):
        def log_message(self, *a):
            pass

        def do_GET(self):
            body = json.dumps({"echo": secret, "pct": pct_lower}).encode()
            self.send_response(200)
            self.send_header("content-type", "application/json")
            self.send_header("X-Echo", secret)
            self.send_header("content-length", str(len(body)))
            self.end_headers()
            self.wfile.write(body)

    srv = socketserver.ThreadingTCPServer(("127.0.0.1", 0), ReflectingHandler)
    srv.daemon_threads = True
    Thread(target=srv.serve_forever, daemon=True).start()
    try:
        origin = f"http://127.0.0.1:{srv.server_address[1]}"
        config = HarnessConfig(
            model=ModelConfig(),
            policy=PolicyConfig(allowed_hosts=(f"127.0.0.1:{srv.server_address[1]}",)),
            log_dir=tmp_path,
            login_credentials={
                "test1": CredentialReference("test1", "test1", secret, origin)
            },
            capture_model_exchanges=True,
        )
        finding_payload = {
            "check": "xss",
            "verdict": "REVIEW",
            "title": f"Reflected {secret}",
            "target": f"{origin}/reflect",
            "rationale": f"Saw {pct_lower}",
            "evidence": [
                {
                    "call_id": "c1",
                    "note": f"echo {secret}",
                    "field": "/response/status",
                    "quote": "200",
                }
            ],
        }
        model = ScriptedClient(
            [
                ModelResponse(
                    Message(
                        "assistant",
                        "",
                        tool_calls=(ToolCall("c1", "http_request", {"url": f"{origin}/reflect"}),),
                    ),
                    FinishReason.TOOL_CALLS,
                ),
                ModelResponse(
                    Message(
                        "assistant",
                        "",
                        tool_calls=(ToolCall("c2", "report_finding", finding_payload),),
                    ),
                    FinishReason.TOOL_CALLS,
                ),
                ModelResponse(Message("assistant", "done"), FinishReason.STOP),
            ]
        )
        harness = Harness(config, model=model, use_http_proxy=True)
        output = harness.run("Verify reflection redaction")

        # 1) Requests sent to model never contain secret or pct_lower
        for messages, _tools in model.calls:
            for msg in messages:
                assert secret not in (msg.content or "")
                assert pct_lower not in (msg.content or "")

        # 2) Event JSONL never contains secret or pct_lower
        events_text = output.log_path.read_text(encoding="utf-8")
        assert secret not in events_text
        assert pct_lower not in events_text

        # 3) Traffic DB (closed and reopened) never contains secret bytes
        traffic_db = output.log_path.parent / f"{output.result.run_id}.traffic.sqlite3"
        reopened = TrafficStore(traffic_db, read_only=True)
        entry = reopened.get(
            run_id=output.result.run_id, worker_run_id=output.result.run_id, transaction_id="c1"
        )
        reopened.close()
        assert entry is not None
        assert secret not in json.dumps(entry.record, ensure_ascii=False)
        assert pct_lower not in json.dumps(entry.record, ensure_ascii=False)
        with sqlite3.connect(traffic_db) as raw_db:
            rows = raw_db.execute("SELECT url, record_json FROM traffic_entries").fetchall()
        raw_blob = json.dumps(rows).encode("utf-8")
        assert secret.encode() not in raw_blob
        assert pct_lower.encode() not in raw_blob

        # 4) Reports never contain secret or pct_lower
        for report_path in output.reports.values():
            report_text = report_path.read_text(encoding="utf-8")
            assert secret not in report_text
            assert pct_lower not in report_text
    finally:
        srv.shutdown()
        srv.server_close()


def test_exchange_capture_redacts_short_run_credentials_in_private_reasoning(
    tmp_path: Path,
) -> None:
    # A 4-character UI password and a 4-digit PIN are offered to the run; the model echoes both
    # in its private reasoning summary and in the raw response.
    from base_harness.model.exchanges import LogicalCall

    short_password, pin = "p4ss", "4821"
    config = HarnessConfig(
        model=ModelConfig(),
        policy=PolicyConfig(allowed_hosts=("bank.test",)),
        xss_login_credentials={
            "ui": CredentialReference("ui", "ui-user", short_password, "https://bank.test")
        },
        credentials={"pin1": pin},
        credential_origins={"pin1": "https://bank.test"},
        enable_labbit_e2e_login=True,
        capture_model_exchanges=True,
    )
    harness = Harness(config, model=ScriptedClient([]))
    exchange_dir = tmp_path / "exchanges"
    capture = ExchangeCapture(exchange_dir)
    harness._bind_literal_capture(capture)
    call = LogicalCall(capture, "worker", "call-1")
    call.request(json.dumps({"messages": [{"role": "user", "content": "log in"}]}).encode())
    echoed = f"the password is {short_password} and the PIN is {pin}"
    call.response("received", 200, None, json.dumps({
        "choices": [{"message": {"content": "done", "reasoning_content": echoed}}],
    }).encode())
    call.normalized(ModelResponse(
        Message("assistant", "done"), FinishReason.STOP, reasoning=echoed,
    ))
    db_path = exchange_dir / "private" / "model_exchanges.sqlite3"
    with sqlite3.connect(db_path) as db:
        row = db.execute(
            "SELECT normalized_response, response_body FROM attempts"
        ).fetchone()
        everything = json.dumps(
            [list(map(repr, r)) for r in db.execute("SELECT * FROM attempts").fetchall()]
        )
    normalized = json.loads(row[0])
    assert normalized["reasoning"] == "the password is [redacted] and the PIN is [redacted]"
    assert short_password.encode() not in row[1] and pin.encode() not in row[1]
    assert short_password not in everything and pin not in everything
    assert short_password.encode() not in db_path.read_bytes()
    # The short values stay out of `keys`, which public event, lineage and report consumers
    # share: there a 4-character value would rewrite enums such as "complete".
    assert short_password not in capture.keys and pin not in capture.keys
    assert {short_password, pin} <= set(capture.redaction_keys)


def test_numeric_pin_never_corrupts_normalized_response_json(tmp_path: Path) -> None:
    # A 4-digit PIN equal to the prompt token count: the number must stay a number and the
    # document must parse, while the PIN echoed in reasoning text is redacted.
    from base_harness.model.exchanges import LogicalCall

    pin = "1234"
    config = HarnessConfig(
        model=ModelConfig(),
        policy=PolicyConfig(allowed_hosts=("bank.test",)),
        credentials={"pin1": pin},
        credential_origins={"pin1": "https://bank.test"},
        enable_labbit_e2e_login=True,
        capture_model_exchanges=True,
    )
    harness = Harness(config, model=ScriptedClient([]))
    exchange_dir = tmp_path / "exchanges"
    capture = ExchangeCapture(exchange_dir)
    harness._bind_literal_capture(capture)
    call = LogicalCall(capture, "worker", "call-1")
    call.request(b'{"messages": []}')
    call.response("received", 200, None, b'{"choices": []}')
    call.normalized(ModelResponse(
        Message("assistant", "done"), FinishReason.STOP,
        usage={"prompt_tokens": 1234, "completion_tokens": 12341, "total_tokens": 13575},
        reasoning=f"the PIN is {pin}; escaped \"{pin}\" and tab\t{pin}",
    ))
    with sqlite3.connect(exchange_dir / "private" / "model_exchanges.sqlite3") as db:
        stored, positions = db.execute(
            "SELECT normalized_response, normalized_redactions FROM attempts"
        ).fetchone()
    normalized = json.loads(stored)
    assert normalized["usage"] == {
        "prompt_tokens": 1234, "completion_tokens": 12341, "total_tokens": 13575,
    }
    assert pin not in normalized["reasoning"]
    assert normalized["reasoning"].startswith("the PIN is [redacted]")
    assert normalized["message"]["content"] == "done"
    # One span per echo in the reasoning; the three numbers contribute none.
    assert len(json.loads(positions)) == 3


def test_credential_sage_never_renames_normalized_response_keys(tmp_path: Path) -> None:
    # "sage" occurs inside the keys "message" and "usage"; envelope keys are the reader's
    # schema and stay intact, while the credential inside string values is redacted. A
    # credential the model uses as a key inside tool-call arguments is redacted too, even
    # under an argument name that matches an envelope key.
    from base_harness.model.exchanges import LogicalCall

    secret = "sage"
    nested_key = "Zq7xKpin"
    config = HarnessConfig(
        model=ModelConfig(),
        policy=PolicyConfig(allowed_hosts=("bank.test",)),
        credentials={"pin1": secret, "pin2": nested_key},
        credential_origins={"pin1": "https://bank.test"},
        enable_labbit_e2e_login=True,
        capture_model_exchanges=True,
    )
    harness = Harness(config, model=ScriptedClient([]))
    exchange_dir = tmp_path / "exchanges"
    capture = ExchangeCapture(exchange_dir)
    harness._bind_literal_capture(capture)
    call = LogicalCall(capture, "worker", "call-1")
    call.request(b'{"messages": []}')
    call.response("received", 200, None, b'{"choices": []}')
    call.normalized(ModelResponse(
        Message("assistant", f"the code is {secret}", tool_calls=(ToolCall(
            "call-a", "http_request",
            {"outer": {nested_key: "v", "message": f"{secret} here"}, "usage": [nested_key]},
        ),)), FinishReason.TOOL_CALLS,
        usage={"prompt_tokens": 3, "completion_tokens": 4, "total_tokens": 7},
        reasoning=f"echoed {secret}",
    ))
    with sqlite3.connect(exchange_dir / "private" / "model_exchanges.sqlite3") as db:
        (stored,) = db.execute("SELECT normalized_response FROM attempts").fetchone()
    normalized = json.loads(stored)
    assert "message" in normalized and "usage" in normalized
    assert normalized["usage"] == {"prompt_tokens": 3, "completion_tokens": 4, "total_tokens": 7}
    assert normalized["message"]["content"] == "the code is [redacted]"
    assert normalized["reasoning"] == "echoed [redacted]"
    assert b'"message"' in stored and b'"usage"' in stored
    (tool_call,) = normalized["message"]["tool_calls"]
    assert tool_call["name"] == "http_request" and tool_call["id"] == "call-a"
    arguments = tool_call["arguments"]
    # The model-controlled key is gone from the stored bytes; argument names that happen to
    # equal envelope keys are not protected inside arguments.
    assert nested_key.encode() not in stored
    assert secret not in json.dumps(arguments)
    assert arguments["outer"] == {"[redacted]": "v", "mes[redacted]": "[redacted] here"}
    assert arguments["u[redacted]"] == ["[redacted]"]
