"""Exercise the reflected POST workflow through the real tool registry and agent loop.

All HTTP and browser traffic is local to the test process.  The scripted model
only reads compact tool output; it never receives a captured form body or auth.
"""

from __future__ import annotations

import hashlib
import json
import re
from dataclasses import replace
from pathlib import Path
from urllib.parse import parse_qs, urlencode

import httpx

from base_harness.audit.jsonl import JsonlEventLog
from base_harness.config import Approval, LoopLimits, PolicyConfig, ToolLimits
from base_harness.loop.agent_loop import AgentLoop
from base_harness.policy.guard import DefaultPolicyGuard
from base_harness.report.scan import write_scan_report
from base_harness.tools.auth import AuthContextStore
from base_harness.tools.builtin import XssObservationStore, default_tools
from base_harness.tools.builtin.xss.browser_runtime import BrowserObservationResult
from base_harness.tools.executor import DefaultToolExecutor
from base_harness.tools.registry import ToolRegistry
from base_harness.tools.transactions import TransactionStore
from base_harness.types import (
    FinishReason,
    Message,
    ModelResponse,
    ScanRequest,
    ToolCall,
    ToolStatus,
    Verdict,
)

TARGET = "https://site.test/search"
MARKER = "MARKER_XSS_2468"
AUTH_ID = "test-operator"
AUTH_VALUE = "Bearer private-fixture-token"


def _response_html(body: str) -> str:
    value = parse_qs(body)["q"][0]
    return f'<html><input value="{value}"></html>'


def _compact_tool_json(message: Message) -> dict:
    match = re.search(
        r"<<<UNTRUSTED_TOOL_OUTPUT [^>]+>>>\n(.*?)\n<<<END_UNTRUSTED_TOOL_OUTPUT",
        message.content,
        re.DOTALL,
    )
    assert match, message.content
    return json.loads(match.group(1))


class _PostWorkflowModel:
    def __init__(self) -> None:
        self.calls = 0
        self.probe: dict | None = None
        self.plan: dict | None = None

    def complete(self, messages, tools):
        self.calls += 1
        step = self.calls
        if step == 1:
            call = ToolCall("baseline", "http_send", {
                "url": TARGET, "method": "POST", "auth_context_id": AUTH_ID,
                "headers": {"Content-Type": "application/x-www-form-urlencoded"},
                "body": urlencode({"q": "old", "page": "1"}),
            })
        elif step == 2:
            if "status=blocked" in messages[-1].content:
                return ModelResponse(
                    Message("assistant", "POST approval missing"), FinishReason.STOP
                )
            call = ToolCall("marker", "http_send", {
                "url": TARGET, "method": "POST", "auth_context_id": AUTH_ID,
                "headers": {"Content-Type": "application/x-www-form-urlencoded"},
                "body": urlencode({"q": MARKER, "page": "1"}),
            })
        elif step == 3:
            call = ToolCall("plan", "xss_probe_plan", {
                "mode": "reflected", "input_location": "form_body",
                "marker_call_id": "marker", "marker": MARKER,
                "parameter": "q", "max_probes": 1,
            })
        elif step == 4:
            assert messages[-1].name == "xss_probe_plan"
            self.plan = _compact_tool_json(messages[-1])
            assert self.plan["plan_status"] == "approval_required"
            self.probe = self.plan["probes"][0]
            call = ToolCall("probe", "xss_send_planned_post", {
                "url": TARGET, "method": "POST", "source_call_id": "marker",
                "input_location": "form_body", "parameter": "q",
                "replacement_marker": self.plan["replacement_marker"],
                "marker_prefix": self.plan["marker_prefix"],
                "probe_id": self.probe["probe_id"], "value": self.probe["value"],
            })
        elif step in (5, 6):
            assert self.probe is not None
            role = "baseline" if step == 5 else "probe"
            call = ToolCall("control" if step == 5 else "browser", "xss_browser_probe_post", {
                "baseline_call_id": "baseline", "probe_call_id": "probe",
                "probe_id": self.probe["probe_id"], "parameter": "q",
                "input_location": "form_body", "observation_role": role,
                "method": "POST", "url": TARGET,
            })
        elif step == 7:
            assert self.probe is not None
            call = ToolCall("verify", "xss_verify_reflected", {
                "baseline_call_id": "baseline", "probe_call_id": "probe",
                "baseline_observation_call_id": "control",
                "observation_call_id": "browser",
                "probe_id": self.probe["probe_id"], "parameter": "q",
                "input_location": "form_body",
            })
        else:
            return ModelResponse(Message("assistant", "completed"), FinishReason.STOP)
        return ModelResponse(
            Message("assistant", tool_calls=(call,)), FinishReason.TOOL_CALLS
        )


def _run(tmp_path: Path, *, approve: bool):
    posts: list[httpx.Request] = []
    browser_posts = []

    def respond(request: httpx.Request) -> httpx.Response:
        posts.append(request)
        assert request.method == "POST"
        assert request.headers["Authorization"] == AUTH_VALUE
        return httpx.Response(
            200, text=_response_html(request.content.decode()),
            headers={"Content-Type": "text/html"},
        )

    def observe(request):
        browser_posts.append(request)
        assert request.request_method == "POST"
        assert request.post_replay_approval_ref
        assert request.auth_headers["Authorization"] == AUTH_VALUE
        assert request.request_body is not None
        active = not request.baseline_control
        response = _response_html(request.request_body)
        return BrowserObservationResult(
            observation_complete=True,
            render_mode="html" if active else "text",
            literal_value_visible=False,
            dom_element_created=active,
            probe_executed=active,
            reproduced_after_reload=False,
            probe_before_render=None,
            probe_after_render=1 if active else None,
            probe_after_reload=None,
            requests_seen=1,
            observation_window_ms=1500,
            navigation_method="POST",
            navigation_post_count=1,
            navigation_post_body_sha256=hashlib.sha256(
                request.request_body.encode()
            ).hexdigest(),
            navigation_response_body_sha256=hashlib.sha256(response.encode()).hexdigest(),
        )

    approvals = (
        Approval("baseline-post", "http_send", "POST", TARGET),
        Approval("marker-post", "http_send", "POST", TARGET),
        Approval("planned-post", "xss_send_planned_post", "POST", TARGET),
        Approval("control-browser", "xss_browser_probe_post", "POST", TARGET),
        Approval("probe-browser", "xss_browser_probe_post", "POST", TARGET),
    ) if approve else ()
    policy = PolicyConfig(allowed_hosts=("site.test",), approvals=approvals)
    store = TransactionStore()
    observations = XssObservationStore()
    auth = AuthContextStore()
    auth.register(AUTH_ID, origin="https://site.test", headers={"Authorization": AUTH_VALUE})
    registry = ToolRegistry()
    registry.register_all(default_tools(
        store, ToolLimits(), auth_store=auth,
        transport=httpx.MockTransport(respond),
        xss_observations=observations,
        xss_live_browser=True,
        xss_browser_policy=policy,
        xss_browser_observer=observe,
    ))
    model = _PostWorkflowModel()
    event_path = tmp_path / "run.events.jsonl"
    executor = DefaultToolExecutor(registry, DefaultPolicyGuard(policy), ToolLimits())
    with JsonlEventLog(event_path, "run") as sink:
        result = AgentLoop(
            model, registry, executor,
            sink, LoopLimits(max_steps=9, max_tool_calls=8),
            trusted_xss_verifiers=True,
        ).run("Verify reflected POST XSS", run_id="run", scan_check="xss", scan_target=TARGET)
    result = replace(result, log_path=str(event_path))
    tx_path = tmp_path / "run.transactions.jsonl"
    browser_path = tmp_path / "run.browser-observations.jsonl"
    store.export("run", tx_path)
    observations.export("run", browser_path)
    events = [json.loads(line) for line in event_path.read_text().splitlines()]
    return result, posts, browser_posts, events, tx_path, browser_path


def test_post_xss_agent_loop_approvals_attest_and_report_link(tmp_path):
    result, posts, browser_posts, events, tx_path, browser_path = _run(tmp_path, approve=True)
    assert result.findings and result.findings[0].verdict is Verdict.FAIL
    assert result.findings[0].reason_code == "XSS_BROWSER_EXECUTION"
    assert len(result.verified_xss_executions) == 1
    assert {request.content.decode() for request in posts} == {
        urlencode({"q": "old", "page": "1"}),
        urlencode({"q": MARKER, "page": "1"}),
        browser_posts[1].request_body,
    }
    assert len(posts) == 3 and len(browser_posts) == 2
    assert sum(row["event"] == "approval_used" for row in events) == 5
    assert all(
        row["data"]["status"] == ToolStatus.OK.value
        for row in events if row["event"] == "tool_result"
    )
    _, report = write_scan_report(
        "post-xss", [(ScanRequest("post", "xss", TARGET, "POST XSS"), result, tx_path)],
        tmp_path / "report",
    )
    assert report["coverage"][0]["verdict"] == "FAIL"
    assert report["coverage"][0]["complete"] is True
    links = report["runs"][0]["evidence_links"]
    assert len(links) == 6 and all(link["status"] == "linked" for link in links)
    assert {link["call_id"] for link in links} == {"baseline", "probe", "control", "browser"}
    assert len(browser_path.read_text().splitlines()) == 2
    assert AUTH_VALUE not in browser_path.read_text()


def test_post_xss_agent_loop_denied_without_approval_sends_nothing(tmp_path):
    result, posts, browser_posts, events, _, _ = _run(tmp_path, approve=False)
    assert not posts and not browser_posts
    assert not result.findings and not result.verified_xss_executions
    assert any(
        row["event"] == "tool_result"
        and row["data"].get("call_id") == "baseline"
        and row["data"].get("status") == ToolStatus.BLOCKED.value
        for row in events
    )


def test_post_xss_report_downgrades_tampered_browser_body_binding(tmp_path):
    result, _, _, _, tx_path, browser_path = _run(tmp_path, approve=True)
    rows = [json.loads(line) for line in browser_path.read_text().splitlines()]
    rows[1]["navigation_post_body_sha256"] = "0" * 64
    browser_path.write_text("".join(json.dumps(row) + "\n" for row in rows))
    _, report = write_scan_report(
        "post-xss-tampered",
        [(ScanRequest("post", "xss", TARGET, "POST XSS"), result, tx_path)],
        tmp_path / "tampered-report",
    )
    assert report["coverage"][0]["verdict"] == "REVIEW"
    assert report["findings"][0]["reason_code"] == (
        "XSS_BROWSER_REPORT_LINK_UNAVAILABLE"
    )
