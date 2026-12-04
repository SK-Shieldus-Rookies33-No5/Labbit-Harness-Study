"""Generic stored XSS findings retain browser provenance in integrated reports."""

from __future__ import annotations

import json
from datetime import UTC, datetime, timedelta
from pathlib import Path
from urllib.parse import urlencode

import httpx
import pytest

import base_harness.app as app_module
from base_harness.app import Harness
from base_harness.config import Approval, HarnessConfig, LoopLimits, PolicyConfig, ToolLimits
from base_harness.model import ScriptedClient
from base_harness.tools.builtin import XssObservationStore, default_tools
from base_harness.tools.builtin.xss.browser_runtime import BrowserObservationResult
from base_harness.tools.builtin.xss.stored_generic import (
    xss_browser_observe_stored_generic_tool,
)
from base_harness.tools.builtin.xss.stateful_get import xss_stored_get_write_tool
from base_harness.tools.transactions import TransactionStore
from base_harness.types import (
    FinishReason, Message, ModelResponse, ScanRequest, ToolCall, ToolContext,
)

ORIGIN = "http://localhost:8080"
READ = ORIGIN + "/api/comments/42"
WRITE = ORIGIN + "/api/comments"
DISPLAY = ORIGIN + "/posts/42"
PROBE_ID = "__xss_probe"
PAYLOAD = f"<img src=x onerror=window.{PROBE_ID}=1>"
GET_WRITE = WRITE + "?" + urlencode({"comment": PAYLOAD})


@pytest.mark.parametrize(
    ("reviewed_get", "display_url", "allowed"),
    [
        ("https://site.test:443/posts/42", "https://site.test/posts/42", True),
        ("https://site.test/posts/42", "https://site.test:443/posts/42", True),
        ("https://site.test:444/posts/42", "https://site.test/posts/42", False),
        ("https://site.test/posts/43", "https://site.test/posts/42", False),
        ("https://other.test/posts/42", "https://site.test/posts/42", False),
    ],
)
def test_stored_display_matches_repeat_safe_get_with_default_port_only(
    reviewed_get: str, display_url: str, allowed: bool,
) -> None:
    store, observations = TransactionStore(), XssObservationStore()
    origin = "https://site.test"
    read_url = origin + "/api/comments/42"
    payload = f"<img src=x onerror=window.{PROBE_ID}=1>"

    def saved_record(call_id: str, method: str, url: str,
                     request_body: str, response_body: str, age: int) -> dict:
        return {
            "run_id": "worker", "transaction_id": call_id,
            "request": {
                "method": method, "url": url, "auth_context_id": "", "headers": [],
                "body": {
                    "state": "captured", "truncated": False, "text": request_body,
                },
            },
            "response": {
                "status": 200,
                "body": {
                    "state": "captured", "truncated": False, "text": response_body,
                },
            },
            "execution": {
                "error": None, "timeout": False, "redirects": [],
                "sent_at": (datetime.now(UTC) - timedelta(seconds=age)).isoformat(),
            },
        }

    store.add("worker", saved_record("base", "GET", read_url, "", "old", 30))
    store.add("worker", saved_record(
        "write", "POST", origin + "/api/comments",
        json.dumps({"comment": payload}), "{}", 20,
    ))
    store.add("worker", saved_record("read", "GET", read_url, "", payload, 10))
    observed: list[str] = []

    def observer(request) -> BrowserObservationResult:
        observed.append(request.display_url)
        raise RuntimeError("browser navigation incomplete or outside read-only scope")

    output = xss_browser_observe_stored_generic_tool(
        store, observations, observer,
        policy=PolicyConfig(
            allowed_hosts=("site.test:443",),
            allowed_url_paths=("/posts/42",),
            repeat_safe_get_targets=(reviewed_get,),
        ),
    ).handler(
        {
            "baseline_call_id": "base", "write_call_id": "write",
            "read_call_id": "read", "probe_id": PROBE_ID,
            "display_url": display_url,
        },
        ToolContext("worker", "observe", frozenset({"base", "write", "read"})),
    )
    assert output.is_error
    assert observed == ([display_url] if allowed else [])
    if not allowed:
        assert output.content == "display URL outside approved repeat-safe scope"


def _call(call_id: str, name: str, arguments: dict) -> ModelResponse:
    return ModelResponse(
        Message("assistant", tool_calls=(ToolCall(call_id, name, arguments),)),
        FinishReason.TOOL_CALLS,
    )


def _scan(tmp_path: Path, verdict: str, *, write_via_get: bool = False) -> dict:
    state = {"comment": "old"}

    def respond(request: httpx.Request) -> httpx.Response:
        if request.method == "POST" or (write_via_get and request.url.query):
            state["comment"] = (
                request.url.params["comment"]
                if write_via_get
                else json.loads(request.content)["comment"]
            )
            return httpx.Response(200, json={"ok": True})
        return httpx.Response(200, json=state)

    def observe(_request) -> BrowserObservationResult:
        executed = verdict == "FAIL"
        return BrowserObservationResult(
            observation_complete=True,
            render_mode="html" if executed else "text",
            literal_value_visible=not executed,
            dom_element_created=executed,
            probe_executed=executed,
            reproduced_after_reload=True,
            probe_before_render=None,
            probe_after_render=1 if executed else None,
            probe_after_reload=1 if executed else None,
            requests_seen=2,
            observation_window_ms=1500,
        )

    calls = [
        _call("baseline", "http_request", {"url": READ}),
        _call(
            "write",
            "xss_stored_get_write" if write_via_get else "http_send",
            {"url": GET_WRITE, "method": "GET"}
            if write_via_get
            else {
                "url": WRITE,
                "method": "POST",
                "body": json.dumps({"comment": PAYLOAD}),
                "headers": {"Content-Type": "application/json"},
            },
        ),
        _call("read", "http_request", {"url": READ}),
        _call(
            "browser",
            "xss_browser_observe_stored_generic",
            {
                "baseline_call_id": "baseline",
                "write_call_id": "write",
                "read_call_id": "read",
                "probe_id": PROBE_ID,
                "display_url": DISPLAY,
            },
        ),
        _call(
            "verify",
            "xss_verify_stored_generic",
            {
                "baseline_call_id": "baseline",
                "write_call_id": "write",
                "read_call_id": "read",
                "probe_id": PROBE_ID,
                "observation_call_id": "browser",
            },
        ),
        ModelResponse(Message("assistant", "done"), FinishReason.STOP),
    ]
    policy = PolicyConfig(
        allowed_hosts=("localhost:8080",),
        approvals=(
            Approval(
                "approved",
                "xss_stored_get_write" if write_via_get else "http_send",
                "GET" if write_via_get else "POST",
                GET_WRITE if write_via_get else WRITE,
            ),
        ),
        repeat_safe_get_targets=(DISPLAY,),
    )
    store = TransactionStore()
    observations = XssObservationStore()
    tools = default_tools(
        store,
        ToolLimits(),
        transport=httpx.MockTransport(respond),
        xss_observations=observations,
        xss_live_browser=True,
        xss_browser_policy=policy,
        xss_browser_observer=observe,
    )
    if write_via_get:
        raw_http = next(tool for tool in tools if tool.name == "http_request")
        tools.append(xss_stored_get_write_tool(raw_http, GET_WRITE))
    harness = Harness(
        HarnessConfig(
            policy=policy,
            log_dir=tmp_path,
            loop=LoopLimits(max_steps=7, max_tool_calls=5),
        ),
        model=ScriptedClient(calls),
        tools=tools,
        store=store,
        xss_observations=observations,
    )
    _, report = harness.run_scan([ScanRequest("x", "stored_xss", DISPLAY, "test")])
    return report


@pytest.mark.parametrize("verdict", ["PASS", "FAIL"])
def test_generic_stored_finding_has_linked_evidence(tmp_path: Path, verdict: str) -> None:
    report = _scan(tmp_path, verdict)
    assert report["summary"]["verdict"] == verdict
    assert report["coverage"][0]["complete"] is True
    assert report["findings"][0]["reason_code"] == (
        "XSS_BROWSER_EXECUTION" if verdict == "FAIL" else "XSS_BROWSER_SAFE_RENDER"
    )
    links = report["runs"][0]["evidence_links"]
    assert all(link["status"] == "linked" for link in links)
    assert any(
        link["call_id"] == "browser"
        and link["transactions_path"].endswith(".browser-observations.jsonl")
        for link in links
    )


def test_approved_stateful_get_has_linked_evidence(tmp_path: Path) -> None:
    report = _scan(tmp_path, "FAIL", write_via_get=True)
    assert report["summary"]["verdict"] == "FAIL"
    assert report["coverage"][0]["complete"] is True
    assert all(link["status"] == "linked" for link in report["runs"][0]["evidence_links"])


@pytest.mark.parametrize("write_via_get", [False, True])
def test_missing_write_approval_downgrades_report(
    tmp_path: Path, monkeypatch, write_via_get: bool
) -> None:
    original = app_module.write_scan_report

    def remove_approval(scan_id, entries, directory):
        _, result, _ = entries[0]
        path = Path(result.log_path)
        rows = [json.loads(line) for line in path.read_text().splitlines()]
        path.write_text(
            "".join(
                json.dumps(row) + "\n" for row in rows if row.get("event") != "approval_used"
            )
        )
        return original(scan_id, entries, directory)

    monkeypatch.setattr(app_module, "write_scan_report", remove_approval)
    report = _scan(tmp_path, "FAIL", write_via_get=write_via_get)
    assert report["summary"]["verdict"] == "REVIEW"
    assert report["findings"][0]["reason_code"] == "XSS_BROWSER_REPORT_LINK_UNAVAILABLE"
    assert any(
        link["status"] == "unresolved" for link in report["runs"][0]["evidence_links"]
    )


@pytest.mark.parametrize(
    "fault",
    ["observed_value", "probe_transition", "browser_result", "write_status", "read_status"],
)
def test_modified_exported_proof_downgrades_verdict(tmp_path: Path, monkeypatch, fault) -> None:
    original = app_module.write_scan_report

    def corrupt(scan_id, entries, directory):
        _, result, transactions = entries[0]
        path = (
            Path(result.log_path)
            if fault == "browser_result"
            else transactions
            if fault in {"write_status", "read_status"}
            else transactions.with_name(f"{result.run_id}.browser-observations.jsonl")
        )
        rows = [json.loads(line) for line in path.read_text().splitlines()]
        if fault == "observed_value":
            rows[0]["observed_value_sha256"] = "0" * 64
        elif fault == "probe_transition":
            rows[0]["probe_stable_after_reload"] = False
        elif fault in {"write_status", "read_status"}:
            row = next(row for row in rows if row.get("transaction_id") == fault.split("_")[0])
            row["response"]["status"] = 500
        else:
            row = next(
                row for row in rows
                if row.get("event") == "tool_result"
                and row.get("data", {}).get("call_id") == "browser"
            )
            row["data"]["content"] = "{}"
        path.write_text("".join(json.dumps(row) + "\n" for row in rows))
        return original(scan_id, entries, directory)

    monkeypatch.setattr(app_module, "write_scan_report", corrupt)
    report = _scan(tmp_path, "FAIL")
    assert report["summary"]["verdict"] == "REVIEW"
    assert report["findings"][0]["reason_code"] == "XSS_BROWSER_REPORT_LINK_UNAVAILABLE"
