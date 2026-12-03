"""End-to-end integration tests for Harness durable TrafficStore and opt-in HttpForwardProxy."""

from __future__ import annotations

import http.server
import json
import threading
import zipfile
from collections.abc import Iterator, Sequence
from contextlib import contextmanager
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

import pytest

from base_harness.app import Harness
from base_harness.config import Approval, HarnessConfig, PolicyConfig
from base_harness.errors import ModelError
from base_harness.redaction import MASK
from base_harness.traffic import ProxyConfig, TrafficStore
from base_harness.types import (
    ExportFormat,
    FinishReason,
    Message,
    ModelResponse,
    ObjectiveSpec,
    RevalidationStatus,
    RunConstraints,
    RunLifecycleStatus,
    ScopeSpec,
    ToolCall,
    ToolSpec,
)


@dataclass
class _SeenRequest:
    method: str
    path: str
    headers: list[tuple[str, str]]
    body: bytes


@dataclass
class _SyntheticUpstreamState:
    requests: list[_SeenRequest] = field(default_factory=list)
    lock: threading.Lock = field(default_factory=threading.Lock)
    include_security_header: bool = False


class _SyntheticHTTPServer(http.server.ThreadingHTTPServer):
    daemon_threads = True
    allow_reuse_address = True

    def __init__(self, state: _SyntheticUpstreamState) -> None:
        self.state = state
        super().__init__(("127.0.0.1", 0), _SyntheticHandler)


class _SyntheticHandler(http.server.BaseHTTPRequestHandler):
    protocol_version = "HTTP/1.1"
    server: _SyntheticHTTPServer

    def log_message(self, *_: Any) -> None:
        return

    def _handle(self) -> None:
        length = int(self.headers.get("Content-Length", "0"))
        body = self.rfile.read(length) if length > 0 else b""
        with self.server.state.lock:
            self.server.state.requests.append(
                _SeenRequest(
                    method=self.command,
                    path=self.path,
                    headers=list(self.headers.items()),
                    body=body,
                )
            )
            include_sec = self.server.state.include_security_header
        if self.command == "POST":
            payload = json.dumps({"created": True, "echo": body.decode("utf-8", "replace")}).encode(
                "utf-8"
            )
            status = 201
            reason = "Created"
        else:
            payload = json.dumps({"banner": "vulnerable-missing-csp", "path": self.path}).encode(
                "utf-8"
            )
            status = 200
            reason = "OK"

        self.send_response(status, reason)
        self.send_header("Content-Type", "application/json")
        self.send_header("Set-Cookie", "sid=upstream-cookie-secret-111; HttpOnly; Path=/")
        if include_sec:
            self.send_header("X-Content-Type-Options", "nosniff")
        self.send_header("Content-Length", str(len(payload)))
        self.send_header("Connection", "close")
        self.end_headers()
        self.wfile.write(payload)

    do_GET = _handle
    do_POST = _handle
    do_DELETE = _handle


@contextmanager
def _synthetic_upstream() -> Iterator[tuple[str, _SyntheticUpstreamState]]:
    state = _SyntheticUpstreamState()
    srv = _SyntheticHTTPServer(state)
    thread = threading.Thread(target=srv.serve_forever, daemon=True)
    thread.start()
    host, port = srv.server_address
    try:
        yield f"{host}:{port}", state
    finally:
        srv.shutdown()
        srv.server_close()
        thread.join(timeout=2.0)


class _CallableModel:
    def __init__(self, fn: Any) -> None:
        self._fn = fn
        self._lock = threading.Lock()
        self._idx = 0

    def complete(
        self, messages: Sequence[Message], tools: Sequence[dict[str, Any]]
    ) -> ModelResponse:
        with self._lock:
            idx = self._idx
            self._idx += 1
        return self._fn(idx, messages, tools)


def _decision_json(
    action: str, summary: str, intents: list[dict[str, Any]] | None = None
) -> ModelResponse:
    return ModelResponse(
        Message(
            "assistant",
            json.dumps(
                {
                    "action": action,
                    "summary": summary,
                    "stop_reason": "" if action == "continue" else summary,
                    "intents": intents or [],
                    **(
                        {}
                        if action == "continue"
                        else {
                            "proposed_outcome": (
                                "achieved" if action == "complete" else "incomplete"
                            )
                        }
                    ),
                }
            ),
        ),
        FinishReason.STOP,
    )


def _intent_dict(
    intent_id: str,
    *,
    tools: list[str],
    target: str,
    max_steps: int = 5,
    max_tool_calls: int = 6,
) -> dict[str, Any]:
    return {
        "id": intent_id,
        "intent": f"Inspect {target}",
        "task": f"Probe {target}",
        "instructions": "Use assigned tools and report findings with exact quotes.",
        "tools": tools,
        "max_steps": max_steps,
        "max_tool_calls": max_tool_calls,
        "target": target,
    }


def _calls(*items: tuple[str, str, dict[str, Any]]) -> ModelResponse:
    return ModelResponse(
        Message(
            "assistant",
            tool_calls=tuple(ToolCall(cid, name, args) for cid, name, args in items),
        ),
        FinishReason.TOOL_CALLS,
    )


def test_harness_run_iterative_with_opt_in_http_proxy_end_to_end(tmp_path: Path) -> None:
    with _synthetic_upstream() as (authority, upstream):
        base_url = f"http://{authority}"

        def model_fn(_idx: int, messages: Sequence[Message], _tools: Any) -> ModelResponse:
            if "iterative exploration planner" in messages[0].content:
                state = json.loads(messages[-1].content)
                if state["round_index"] == 1:
                    return _decision_json(
                        "continue",
                        "Inspect local fixture via proxy",
                        [
                            _intent_dict(
                                "w_proxy",
                                tools=["http_request", "http_send", "report_finding"],
                                target=base_url,
                            )
                        ],
                    )
                return _decision_json("complete", "done")

            # Worker turns: GET with secrets, approved POST, unapproved DELETE, then report_finding
            tool_results = [m for m in messages if m.role == "tool"]
            if not tool_results:
                return _calls(
                    (
                        "c_get",
                        "http_request",
                        {
                            "url": f"{base_url}/check?token=url-tok-secret-222",
                            "headers": {"Authorization": "Bearer hdr-jwt-secret-333"},
                        },
                    ),
                    (
                        "c_post",
                        "http_send",
                        {
                            "url": f"{base_url}/submit",
                            "method": "POST",
                            "headers": {"Content-Type": "application/json"},
                            "body": '{"password":"body-pw-secret-444"}',
                        },
                    ),
                    (
                        "c_del",
                        "http_send",
                        {
                            "url": f"{base_url}/submit",
                            "method": "DELETE",
                        },
                    ),
                )
            if len(tool_results) == 3:
                return _calls(
                    (
                        "c_find",
                        "report_finding",
                        {
                            "check": "security-headers",
                            "verdict": "FAIL",
                            "title": "Missing CSP header",
                            "target": f"{base_url}/check",
                            "rationale": "Banner response observed without CSP",
                            "evidence": [
                                {
                                    "call_id": "c_get",
                                    "note": "Observed vulnerable banner",
                                    "field": "/response/body/text",
                                    "quote": "vulnerable-missing-csp",
                                }
                            ],
                        },
                    )
                )
            return ModelResponse(Message("assistant", "Completed proxy probe"), FinishReason.STOP)

        config = HarnessConfig(
            capture_model_exchanges=False,
            log_dir=tmp_path,
            policy=PolicyConfig(
                allowed_hosts=(authority,),
                approvals=(
                    Approval("A-POST", "http_send", "POST", f"{base_url}/submit", max_calls=1),
                ),
            ),
        )
        harness = Harness(
            config,
            model=_CallableModel(model_fn),
            use_http_proxy=True,
            proxy_config=ProxyConfig(max_concurrent_clients=4),
        )
        result = harness.run_iterative(
            ObjectiveSpec(
                "Check local endpoint through proxy",
                scope=ScopeSpec(target_urls=(f"{base_url}/",)),
                constraints=RunConstraints(max_rounds=2),
            )
        )

        assert result.status is RunLifecycleStatus.COMPLETED
        assert len(result.vulnerabilities) == 1
        assert len(result.evidence_snapshots) == 1
        assert result.evidence_snapshots[0].transaction_id == "c_get"
        assert "traffic_db" in result.reports
        traffic_db = Path(result.reports["traffic_db"])
        assert traffic_db.exists()

        # Upstream saw only GET and approved POST (DELETE blocked by guard), headers stripped
        assert [req.method for req in upstream.requests] == ["GET", "POST"]
        for req in upstream.requests:
            header_names = {k.lower() for k, _ in req.headers}
            assert "x-harness-run-id" not in header_names
            assert "x-harness-transaction-id" not in header_names

        # Reopen closed SQLite store cleanly and verify zero duplicate durable keys + redaction
        with TrafficStore(traffic_db) as store:
            entries = store.search(run_id=result.run_id)
            assert [e.transaction_id for e in entries] == ["c_get", "c_post"]
            assert all(e.source == "proxy" for e in entries)
            assert all(e.intent_id == "w_proxy" for e in entries)
            assert len({e.worker_run_id for e in entries}) == 1
            for secret in (
                "upstream-cookie-secret-111",
                "url-tok-secret-222",
                "hdr-jwt-secret-333",
                "body-pw-secret-444",
            ):
                assert secret not in json.dumps([dict(e.record) for e in entries])
            assert MASK in entries[0].record["request"]["url"]


def test_harness_run_iterative_default_tools_persist_durable_traffic_without_proxy(
    tmp_path: Path,
) -> None:
    with _synthetic_upstream() as (authority, upstream):
        base_url = f"http://{authority}"

        def model_fn(_idx: int, messages: Sequence[Message], _tools: Any) -> ModelResponse:
            if "iterative exploration planner" in messages[0].content:
                state = json.loads(messages[-1].content)
                if state["round_index"] == 1:
                    return _decision_json(
                        "continue",
                        "Direct HTTP check",
                        [_intent_dict("w_direct", tools=["http_request"], target=base_url)],
                    )
                return _decision_json("complete", "done")
            if not any(m.role == "tool" for m in messages):
                return _calls(
                    (
                        "c_direct",
                        "http_request",
                        {
                            "url": f"{base_url}/direct?api_key=direct-secret-555",
                            "headers": {"X-API-Key": "direct-key-666"},
                        },
                    )
                )
            return ModelResponse(Message("assistant", "done"), FinishReason.STOP)

        config = HarnessConfig(
            capture_model_exchanges=False,
            log_dir=tmp_path,
            policy=PolicyConfig(allowed_hosts=(authority,)),
        )
        harness = Harness(config, model=_CallableModel(model_fn))
        result = harness.run_iterative(
            ObjectiveSpec("Direct durable check", constraints=RunConstraints(max_rounds=2))
        )
        assert result.status is RunLifecycleStatus.COMPLETED
        assert len(upstream.requests) == 1
        traffic_db = Path(result.reports["traffic_db"])
        with TrafficStore(traffic_db) as store:
            entries = store.search(run_id=result.run_id)
            assert len(entries) == 1
            assert entries[0].source == "tool"
            assert entries[0].intent_id == "w_direct"
            assert entries[0].transaction_id == "c_direct"
            assert "direct-secret-555" not in entries[0].url
            assert "direct-key-666" not in json.dumps(dict(entries[0].record))


def test_run_manager_background_proxy_runs_isolate_and_close_resources(tmp_path: Path) -> None:
    with _synthetic_upstream() as (authority, _upstream):
        base_url = f"http://{authority}"

        def model_fn(_idx: int, messages: Sequence[Message], _tools: Any) -> ModelResponse:
            if "iterative exploration planner" in messages[0].content:
                state = json.loads(messages[-1].content)
                if state["round_index"] == 1:
                    return _decision_json(
                        "continue",
                        "Manager probe",
                        [_intent_dict("w_mgr", tools=["http_request"], target=base_url)],
                    )
                return _decision_json("complete", "done")
            if not any(m.role == "tool" for m in messages):
                return _calls(("c_mgr", "http_request", {"url": f"{base_url}/mgr"}))
            return ModelResponse(Message("assistant", "done"), FinishReason.STOP)

        config = HarnessConfig(
            capture_model_exchanges=False,
            log_dir=tmp_path,
            policy=PolicyConfig(allowed_hosts=(authority,)),
        )
        harness = Harness(config, model=_CallableModel(model_fn))
        manager = harness.create_manager(use_http_proxy=True)
        try:
            snap_1 = manager.start_run("Run 1", run_id="mgr-run-1", background=True)
            snap_2 = manager.start_run("Run 2", run_id="mgr-run-2", background=True)
            final_1 = manager.wait(snap_1.run_id, timeout_s=10.0)
            final_2 = manager.wait(snap_2.run_id, timeout_s=10.0)
            assert final_1.status is RunLifecycleStatus.COMPLETED
            assert final_2.status is RunLifecycleStatus.COMPLETED

            for rid in ("mgr-run-1", "mgr-run-2"):
                artifacts = manager.get_artifacts(rid)
                db_path = Path(artifacts["reports"]["traffic_db"])
                assert db_path.exists()
                with TrafficStore(db_path) as store:
                    entries = store.search(run_id=rid)
                    assert len(entries) == 1
                    assert entries[0].source == "proxy"
                    assert entries[0].intent_id == "w_mgr"
                other_id = "mgr-run-2" if rid == "mgr-run-1" else "mgr-run-1"
                with TrafficStore(db_path) as store:
                    assert store.count(run_id=other_id) == 0
        finally:
            manager.shutdown()


def test_custom_tools_preserve_prior_behavior(tmp_path: Path) -> None:
    calls: list[str] = []

    def custom_handler(arguments: dict[str, Any], _context: Any) -> str:
        calls.append(str(arguments["x"]))
        return f"seen:{arguments['x']}"

    custom_tool = ToolSpec(
        name="echo_custom",
        description="Echo input",
        parameters={
            "type": "object",
            "properties": {"x": {"type": "string"}},
            "required": ["x"],
            "additionalProperties": False,
        },
        handler=custom_handler,
    )

    def model_fn(_idx: int, messages: Sequence[Message], _tools: Any) -> ModelResponse:
        if "iterative exploration planner" in messages[0].content:
            state = json.loads(messages[-1].content)
            if state["round_index"] == 1:
                return _decision_json(
                    "continue",
                    "Use custom tool",
                    [_intent_dict("w_cust", tools=["echo_custom"], target="custom")],
                )
            return _decision_json("complete", "done")
        if not any(m.role == "tool" for m in messages):
            return _calls(("c_cust", "echo_custom", {"x": "hello"}))
        return ModelResponse(Message("assistant", "done"), FinishReason.STOP)

    config = HarnessConfig(capture_model_exchanges=False, log_dir=tmp_path)
    with pytest.raises(ValueError, match="default tools"):
        Harness(config, model=_CallableModel(model_fn), tools=[custom_tool], use_http_proxy=True)

    harness = Harness(config, model=_CallableModel(model_fn), tools=[custom_tool])
    result = harness.run_iterative(
        ObjectiveSpec("Custom tool check", constraints=RunConstraints(max_rounds=2))
    )
    assert result.status is RunLifecycleStatus.COMPLETED
    assert calls == ["hello"]
    assert "traffic_db" not in result.reports
    assert not (tmp_path / result.run_id / "traffic.sqlite3").exists()


def test_initial_engine_reports_redact_objective_and_finding_secrets(tmp_path: Path) -> None:
    with _synthetic_upstream() as (authority, _upstream):
        base_url = f"http://{authority}"

        def model_fn(_idx: int, messages: Sequence[Message], _tools: Any) -> ModelResponse:
            if "iterative exploration planner" in messages[0].content:
                state = json.loads(messages[-1].content)
                if state["round_index"] == 1:
                    return _decision_json(
                        "continue",
                        "Inspect endpoint",
                        [
                            _intent_dict(
                                "w_red",
                                tools=["http_request", "report_finding"],
                                target=base_url,
                            )
                        ],
                    )
                return _decision_json("complete", "done")

            tool_results = [m for m in messages if m.role == "tool"]
            if not tool_results:
                return _calls(
                    (
                        "c_get",
                        "http_request",
                        {"url": f"{base_url}/check?token=leak-url-secret-111"},
                    )
                )
            if len(tool_results) == 1:
                return _calls(
                    (
                        "c_find",
                        "report_finding",
                        {
                            "check": "security-headers",
                            "verdict": "FAIL",
                            "title": "Finding with Bearer leak-title-jwt-222",
                            "target": f"{base_url}/check?token=leak-find-secret-333",
                            "rationale": "Authorization: Bearer leak-rationale-jwt-444",
                            "evidence": [
                                {
                                    "call_id": "c_get",
                                    "note": "Observed body",
                                    "field": "/response/body/text",
                                    "quote": "vulnerable-missing-csp",
                                }
                            ],
                        },
                    )
                )
            return ModelResponse(Message("assistant", "done"), FinishReason.STOP)

        config = HarnessConfig(
            capture_model_exchanges=False,
            log_dir=tmp_path,
            policy=PolicyConfig(allowed_hosts=(authority,)),
        )
        harness = Harness(config, model=_CallableModel(model_fn))
        result = harness.run_iterative(
            ObjectiveSpec(
                f"Scan {base_url}/check?token=leak-obj-secret-555 with Bearer leak-obj-jwt-666",
                constraints=RunConstraints(max_rounds=2),
            )
        )
        from base_harness.run_db import RunDB
        archive = RunDB(result.events_path)
        json_text = archive.report(result.run_id,"json").decode()
        md_text = archive.report(result.run_id,"markdown").decode()
        parsed_json = json.loads(json_text)
        assert parsed_json["run_id"] == result.run_id
        for secret in (
            "leak-url-secret-111",
            "leak-title-jwt-222",
            "leak-find-secret-333",
            "leak-rationale-jwt-444",
            "leak-obj-secret-555",
            "leak-obj-jwt-666",
        ):
            assert secret not in json_text
            assert secret not in md_text
        assert MASK in json_text
        assert MASK in md_text


def test_run_manager_search_update_report_revalidate_and_exports(tmp_path: Path) -> None:
    with _synthetic_upstream() as (authority, upstream):
        base_url = f"http://{authority}"

        def model_fn(_idx: int, messages: Sequence[Message], _tools: Any) -> ModelResponse:
            if "iterative exploration planner" in messages[0].content:
                state = json.loads(messages[-1].content)
                if state["round_index"] == 1:
                    return _decision_json(
                        "continue",
                        "Header check",
                        [
                            _intent_dict(
                                "w_hdr",
                                tools=["http_request", "report_finding"],
                                target=base_url,
                            )
                        ],
                    )
                return _decision_json("complete", "done")

            tool_results = [m for m in messages if m.role == "tool"]
            if not tool_results:
                return _calls(("c_hdr", "http_request", {"url": f"{base_url}/headers"}))
            if len(tool_results) == 1:
                return _calls(
                    (
                        "c_rep",
                        "report_finding",
                        {
                            "check": "security-headers",
                            "verdict": "FAIL",
                            "title": "Missing X-Content-Type-Options",
                            "target": f"{base_url}/headers",
                            "rationale": "x-content-type-options header was absent",
                            "evidence": [
                                {
                                    "call_id": "c_hdr",
                                    "note": "Observed body",
                                    "field": "/response/body/text",
                                    "quote": "vulnerable-missing-csp",
                                }
                            ],
                        },
                    )
                )
            return ModelResponse(Message("assistant", "done"), FinishReason.STOP)

        config = HarnessConfig(
            capture_model_exchanges=False,
            log_dir=tmp_path,
            policy=PolicyConfig(allowed_hosts=(authority,)),
        )
        harness = Harness(config, model=_CallableModel(model_fn), use_http_proxy=True)
        manager = harness.create_manager()
        try:
            snap = manager.start_run(
                ObjectiveSpec(
                    "Verify security headers",
                    scope=ScopeSpec(target_urls=(f"{base_url}/",)),
                    constraints=RunConstraints(max_rounds=2),
                ),
                run_id="mgr-e2e",
            )
            assert snap.status is RunLifecycleStatus.COMPLETED

            # 1. Scoped traffic search
            hits = manager.search_traffic("mgr-e2e", target=base_url)
            assert len(hits) == 1
            assert hits[0].source == "proxy"

            # 2. Update report revision
            rev_1 = manager.update_report("mgr-e2e", note="bind check")
            assert rev_1.reports["traffic_db"].endswith("run.sqlite3")
            assert manager.get_report_history("mgr-e2e").revisions

            # 3. Revalidate after upstream fixes header -> runs through proxy with no dup writes
            with upstream.lock:
                upstream.include_security_header = True
            reval_res = manager.revalidate_run(
                "mgr-e2e", required_headers=("x-content-type-options",)
            )
            assert len(reval_res.vulnerabilities) == 1
            assert (
                reval_res.vulnerabilities[0].revalidation_status is RevalidationStatus.REFUTED
            )
            # Original snapshot preserved + fresh revalidation snapshot appended
            assert len(reval_res.evidence_snapshots) == 2
            assert any(s.transaction_id == "c_hdr" for s in reval_res.evidence_snapshots)
            assert any(
                s.transaction_id.startswith("reval-call-") for s in reval_res.evidence_snapshots
            )

            # Traffic DB has exactly 1 initial proxy row + 1 revalidation proxy row (no duplicates)
            all_traffic = manager.search_traffic("mgr-e2e")
            assert len(all_traffic) == 2
            assert all(e.source == "proxy" for e in all_traffic)

            # 4. DefaultRunExporter supports all 4 formats including fresh snapshot in ZIP
            for fmt in (
                ExportFormat.JSON,
                ExportFormat.MARKDOWN,
                ExportFormat.CSV,
                ExportFormat.EVIDENCE_ZIP,
            ):
                artifact = manager.export_run("mgr-e2e", fmt)
                assert Path(artifact.path).exists()
                if fmt is ExportFormat.EVIDENCE_ZIP:
                    with zipfile.ZipFile(artifact.path) as zf:
                        manifest = json.loads(zf.read("manifest.json"))
                        assert manifest["snapshot_count"] == 2
        finally:
            manager.shutdown()


def test_run_manager_cleanup_closes_resources_when_planner_fails(tmp_path: Path) -> None:
    class _FailingPlannerModel:
        def complete(self, _messages: Sequence[Message], _tools: Any) -> ModelResponse:
            raise ModelError("planner crashed intentionally")

    config = HarnessConfig(
        capture_model_exchanges=False,
        log_dir=tmp_path,
        policy=PolicyConfig(allowed_hosts=("127.0.0.1",)),
    )
    harness = Harness(config, model=_FailingPlannerModel(), use_http_proxy=True)
    manager = harness.create_manager()
    try:
        snap = manager.start_run("Fail cleanup test", run_id="mgr-fail")
        assert snap.status is RunLifecycleStatus.FAILED
        db_path = Path(snap.out_dir) / "run.sqlite3"
        assert db_path.exists()
        with TrafficStore(db_path) as reopened:
            assert reopened.count(run_id="mgr-fail") == 0
    finally:
        manager.shutdown()
