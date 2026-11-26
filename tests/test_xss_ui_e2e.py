"""Exercise the local UI run contract through real Harness XSS tools."""

from __future__ import annotations

import json
import threading
import time
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from urllib.parse import parse_qs, parse_qsl, urlencode, urlsplit, urlunsplit

import httpx
import pytest

from base_harness.app import Harness
from base_harness.config import HarnessConfig, PolicyConfig
from base_harness.planner import Planner
from base_harness.server import LocalApprovalBroker, LocalRunServer, ServerConfig
from base_harness.tools import ToolRegistry
from base_harness.tools.builtin.xss.browser_runtime import (
    BrowserObservationRequest,
    BrowserObservationResult,
    _browser_block_reason,
    playwright_browser_observer,
)
from base_harness.types import (
    FinishReason,
    Message,
    ModelResponse,
    ObjectiveSpec,
    ToolCall,
    ToolSpec,
)

MARKER = "MARKER_XSS_UI_2468"


def test_xss_discovery_worker_may_use_one_get_without_verification_chain():
    registry = ToolRegistry()
    registry.register_all([
        ToolSpec(name, name, {"type": "object"}, lambda _args, _context: "ok")
        for name in ("http_request", "xss_surface_map")
    ])
    decision = {
        "action": "continue",
        "summary": "Discover candidate inputs",
        "intents": [{
            "id": "discover", "intent": "Discover XSS inputs", "task": "Read one page",
            "instructions": "Collect one baseline and map input surfaces",
            "tools": ["http_request", "xss_surface_map"],
            "max_steps": 3, "max_tool_calls": 2,
            "target": "https://example.test/search",
        }],
        "permission_requests": [{
            "tool": "http_request", "method": "GET",
            "url": "https://example.test/search", "max_calls": 1,
        }],
        "permission_intents": {"0": ["discover"]},
    }
    parsed = Planner(_XssWorkflowModel("https://example.test/search"), registry).parse_decision(
        ObjectiveSpec("Find XSS inputs", metadata={"goal_kind": "xss_execution"}),
        json.dumps(decision),
    )
    assert parsed.permission_requests[0]["max_calls"] == 1


class _XssWorkflowModel:
    def __init__(self, target: str, *, short_approval_attempts: int = 0) -> None:
        self.target = target
        self.short_approval_attempts = short_approval_attempts
        self.planner_calls = 0
        self.plan: dict | None = None
        self.planner_states: list[dict] = []

    @staticmethod
    def _text(content: str) -> ModelResponse:
        return ModelResponse(Message("assistant", content), FinishReason.STOP)

    @staticmethod
    def _tool(call_id: str, name: str, arguments: dict) -> ModelResponse:
        return ModelResponse(
            Message("assistant", tool_calls=(ToolCall(call_id, name, arguments),)),
            FinishReason.TOOL_CALLS,
        )

    def complete(self, messages, _tools) -> ModelResponse:
        if "writing the FINAL synthesis" in messages[0].content:
            return self._text(json.dumps({
                "summary": "The local XSS evidence chain is complete or requires review",
                "objective_outcome": "incomplete",
            }))
        if "iterative exploration planner" in messages[0].content:
            self.planner_calls += 1
            self.planner_states.append(json.loads(messages[1].content))
            if self.planner_calls <= max(1, self.short_approval_attempts + 1):
                path = self.target.partition("?")[0]
                decision = {
                    "action": "continue",
                    "summary": "Check one reflected input with linked browser evidence",
                    "intents": [{
                        "id": "xss-check",
                        "intent": "Check reflected XSS",
                        "task": "Test the q parameter",
                        "instructions": "Use one marker and one planned probe in this worker",
                        "tools": [
                            "http_request", "xss_probe_plan", "xss_browser_probe",
                            "xss_verify_reflected",
                        ],
                        "max_steps": 8,
                        "max_tool_calls": 5,
                        "target": path,
                    }],
                    "permission_requests": [{
                        "tool": "http_request", "method": "GET", "url": path,
                        "max_calls": (
                            1 if self.planner_calls <= self.short_approval_attempts else 2
                        ),
                    }],
                    "permission_intents": {"0": ["xss-check"]},
                }
                return self._text(json.dumps(decision))
            return self._text(json.dumps({
                "action": "complete", "summary": "No further candidate in this fixture",
                "intents": [],
            }))

        last = messages[-1]
        if last.role == "user":
            parsed = urlsplit(self.target)
            fields = [
                (key, MARKER if key == "q" else value)
                for key, value in parse_qsl(parsed.query, keep_blank_values=True)
            ]
            marker_url = urlunsplit(parsed._replace(query=urlencode(fields)))
            return self._tool("marker", "http_request", {"url": marker_url})
        if last.tool_call_id == "marker":
            return self._tool("plan", "xss_probe_plan", {
                "mode": "reflected", "marker_call_id": "marker",
                "marker": MARKER, "parameter": "q",
            })
        if last.tool_call_id == "plan":
            payload = last.content[last.content.find("{"):]
            self.plan, _ = json.JSONDecoder().raw_decode(payload)
            assert self.plan["plan_status"] == "ready"
            return self._tool(
                "probe", "http_request", self.plan["probes"][0]["request_arguments"]
            )
        if last.tool_call_id == "probe":
            assert self.plan is not None
            return self._tool("browser", "xss_browser_probe", {
                "baseline_call_id": "marker", "probe_call_id": "probe",
                "mode": "reflected", "probe_id": self.plan["probes"][0]["probe_id"],
                "parameter": "q",
            })
        if last.tool_call_id == "browser":
            assert self.plan is not None
            return self._tool("verify", "xss_verify_reflected", {
                "baseline_call_id": "marker", "probe_call_id": "probe",
                "observation_call_id": "browser",
                "probe_id": self.plan["probes"][0]["probe_id"], "parameter": "q",
            })
        return self._text("The linked XSS check is complete")


@pytest.fixture
def xss_target():
    requests: list[str] = []

    class Handler(BaseHTTPRequestHandler):
        def do_GET(self):  # noqa: N802
            requests.append(self.path)
            value = parse_qs(urlsplit(self.path).query).get("q", [""])[0]
            body = (
                '<html><head><link rel="icon" href="data:,"></head>'
                f"<body><p>{value}</p></body></html>"
            ).encode()
            self.send_response(200)
            self.send_header("Content-Type", "text/html; charset=utf-8")
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            self.wfile.write(body)

        def log_message(self, _format, *_args):
            pass

    server = ThreadingHTTPServer(("127.0.0.1", 0), Handler)
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()
    try:
        yield f"http://127.0.0.1:{server.server_port}/search?q=hello", requests
    finally:
        server.shutdown()
        server.server_close()
        thread.join(timeout=2)


def _wait_for(client: httpx.Client, url: str, key: str, *, timeout_s: float = 12):
    deadline = time.monotonic() + timeout_s
    while time.monotonic() < deadline:
        response = client.get(url)
        assert response.status_code == 200
        value = response.json()[key]
        if value is not None and (key != "is_terminal" or value):
            return response.json() if key == "is_terminal" else value
        time.sleep(0.02)
    pytest.fail(f"local run did not provide {key}")


def _require_local_chromium() -> None:
    from playwright.sync_api import sync_playwright

    with sync_playwright() as playwright:
        try:
            browser = playwright.chromium.launch(headless=True, channel="chrome")
        except Exception:
            try:
                browser = playwright.chromium.launch(headless=True)
            except Exception:
                if not Path(playwright.chromium.executable_path).exists():
                    pytest.skip("local Chrome and Playwright Chromium are unavailable")
                raise
        browser.close()


@pytest.mark.parametrize("extra_query", [False, True])
def test_ui_xss_goal_settles_real_playwright_execution(tmp_path, xss_target, extra_query):
    _require_local_chromium()
    target, requests = xss_target
    if extra_query:
        target += "&sort=recent"
    model = _XssWorkflowModel(target)
    broker = LocalApprovalBroker(timeout_s=15)
    policy = PolicyConfig(allowed_hosts=(urlsplit(target).netloc,))
    manager = Harness(
        HarnessConfig(log_dir=tmp_path, policy=policy, capture_model_exchanges=False),
        model=model,
        xss_browser_observer=playwright_browser_observer,
    ).create_manager(
        out_dir=tmp_path,
        max_concurrent_runs=1,
        permission_reviewer=broker.review,
        permission_approval_mode="interactive",
    )
    try:
        with (
            LocalRunServer(manager, ServerConfig(), approval_broker=broker) as server,
            httpx.Client(base_url=server.url, trust_env=False, timeout=5) as client,
        ):
            started = client.post("/runs", json={
                "objective": "Confirm reflected XSS in the local fixture",
                "scope": {"target_urls": [target]},
                "constraints": {
                    "max_rounds": 2, "max_total_steps": 40,
                    "max_total_tool_calls": 20,
                },
                "metadata": {
                    "goal_kind": "xss_execution", "xss_browser": "enabled",
                    "xss_repeat_safe_get": "confirmed",
                    "xss_static_paths": "[]",
                    "xss_versioned_font_paths": "[]",
                    "xss_external_static_origins": "[]",
                },
                "background": True,
            })
            assert started.status_code == 201
            run_id = started.json()["run_id"]
            pending = _wait_for(client, "/approvals/pending", "pending")
            assert pending["requests"] == [{
                "tool": "http_request", "method": "GET",
                "url": target.partition("?")[0], "max_calls": 2,
            }]
            assert requests == []
            assert client.post(
                f"/approvals/{pending['id']}/decision", json={"approved": True}
            ).status_code == 200
            snapshot = _wait_for(client, f"/runs/{run_id}", "is_terminal", timeout_s=60)
            response = client.get(f"/runs/{run_id}/result")
            assert response.status_code == 200
            result = response.json()
            assert snapshot["stop_reason"] == "verified_goal_achieved"
            assert result["objective_outcome"] == "achieved"
            assert result["vulnerabilities"][0]["finding"]["verdict"] == "FAIL"
            if extra_query:
                assert all("sort=recent" in path for path in requests)
            assert model.planner_calls == 1
            assert model.plan is not None
            assert 4 <= len(requests) <= 10
            assert all(path.startswith("/search?q=") for path in requests)
            assert "verified_xss_executions" not in response.text
    finally:
        broker.close()
        manager.shutdown(wait=True)


@pytest.mark.parametrize(
    "executes,short_approval_attempts,max_total_steps,stop_reason,outcome,planner_calls",
    [
        (True, 0, 80, "verified_goal_achieved", "achieved", 1),
        (False, 0, 80, "planner_completed", "incomplete", 2),
        (True, 1, 80, "verified_goal_achieved", "achieved", 2),
        (True, 2, 80, "permission_denied", "incomplete", 3),
        (True, 0, 5, "planner_completed", "incomplete", 2),
    ],
)
def test_ui_xss_goal_uses_one_approved_worker_chain(
    tmp_path, xss_target, executes, short_approval_attempts,
    max_total_steps, stop_reason, outcome, planner_calls,
):
    target, requests = xss_target
    model = _XssWorkflowModel(target, short_approval_attempts=short_approval_attempts)
    observed: list[BrowserObservationRequest] = []

    def observer(request: BrowserObservationRequest) -> BrowserObservationResult:
        observed.append(request)
        active = len(observed) == 2
        origin = ("http", "127.0.0.1", urlsplit(target).port)
        assert (
            _browser_block_reason(request, request.display_url, "GET", origin, "document")
            is None
        )
        assert request.policy.allowed_url_paths == ("/search",)
        return BrowserObservationResult(
            observation_complete=True,
            render_mode="html" if active and executes else "text",
            literal_value_visible=active and not executes,
            dom_element_created=active and executes,
            probe_executed=active and executes,
            reproduced_after_reload=True,
            probe_before_render=None,
            probe_after_render=1 if active and executes else None,
            probe_after_reload=1 if active and executes else None,
            requests_seen=2,
            observation_window_ms=1000,
        )

    broker = LocalApprovalBroker(timeout_s=10)
    policy = PolicyConfig(allowed_hosts=(urlsplit(target).netloc,))
    manager = Harness(
        HarnessConfig(log_dir=tmp_path, policy=policy, capture_model_exchanges=False),
        model=model,
        xss_browser_observer=observer,
    ).create_manager(
        out_dir=tmp_path,
        max_concurrent_runs=1,
        permission_reviewer=broker.review,
        permission_approval_mode="interactive",
    )
    try:
        with (
            LocalRunServer(manager, ServerConfig(), approval_broker=broker) as server,
            httpx.Client(base_url=server.url, trust_env=False, timeout=5) as client,
        ):
            response = client.post("/runs", json={
                "objective": "Confirm reflected XSS execution",
                "scope": {"target_urls": [target]},
                "constraints": {
                    "max_rounds": 0, "max_total_steps": max_total_steps,
                    "max_total_tool_calls": 60,
                },
                "metadata": {
                    "goal_kind": "xss_execution", "xss_browser": "enabled",
                    "xss_repeat_safe_get": "confirmed",
                    "xss_static_paths": "[]",
                    "xss_versioned_font_paths": "[]",
                    "xss_external_static_origins": "[]",
                },
                "background": True,
            })
            assert response.status_code == 201
            run_id = response.json()["run_id"]
            expects_approval = short_approval_attempts < 2 and max_total_steps >= 8
            if expects_approval:
                pending = _wait_for(client, "/approvals/pending", "pending")
                assert pending["requests"] == [{
                    "tool": "http_request", "method": "GET",
                    "url": target.partition("?")[0], "max_calls": 2,
                }]
                assert requests == []
                approved = client.post(
                    f"/approvals/{pending['id']}/decision", json={"approved": True}
                )
                assert approved.status_code == 200
            snapshot = _wait_for(client, f"/runs/{run_id}", "is_terminal")
            result = client.get(f"/runs/{run_id}/result")
            assert result.status_code == 200
            payload = result.json()
            assert len(requests) == (2 if expects_approval else 0)
            assert len(observed) == (2 if expects_approval else 0)
            assert (model.plan is not None) == expects_approval
            assert "verified_xss_executions" not in result.text
            assert snapshot["stop_reason"] == stop_reason
            assert snapshot["objective_outcome"] == outcome
            assert model.planner_calls == planner_calls
            if expects_approval:
                assert payload["vulnerabilities"][0]["finding"]["verdict"] == (
                    "FAIL" if executes else "PASS"
                )
            else:
                assert payload["vulnerabilities"] == []
                assert client.get("/approvals/pending").json()["pending"] is None
                assert payload["incomplete_work"]
                if max_total_steps == 5:
                    assert model.planner_states[1]["incomplete_work"][0]["reason"] == (
                        "xss_workflow_budget"
                    )
    finally:
        broker.close()
        manager.shutdown(wait=True)
