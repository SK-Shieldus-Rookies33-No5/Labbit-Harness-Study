"""The operator-owned browser observer feeds the stored-XSS scan evidence chain."""

import json
from pathlib import Path

import httpx
import pytest
from jsonschema import Draft202012Validator

from base_harness.app import Harness
from base_harness.config import Approval, HarnessConfig, LoopLimits, PolicyConfig, ToolLimits
from base_harness.model import ScriptedClient
from base_harness.tools.auth import AuthContextStore
from base_harness.tools.builtin import XssObservationStore, default_tools
from base_harness.tools.builtin.common.request_budget import NetworkRequestBudget
from base_harness.tools.builtin.xss.browser_runtime import (
    BrowserObservationRequest,
    BrowserObservationResult,
    NetworkRequestBudgetExceeded,
)
from base_harness.tools.transactions import TransactionStore
from base_harness.types import FinishReason, Message, ModelResponse, ScanRequest, ToolCall

BASE = "https://site.test/lab/accounts"
WRITE = BASE + "/A1/nickname"
DISPLAY = "https://site.test/lab/ui/accounts"
PROBE_ID = "__xss_probe"
PROBE = "offline-test-__xss_probe"
SCHEMAS = Path(__file__).resolve().parents[1] / "schemas"


def _call(call_id, name, arguments):
    return ModelResponse(
        Message("assistant", tool_calls=(ToolCall(call_id, name, arguments),)),
        FinishReason.TOOL_CALLS,
    )


def _run_scan(
    tmp_path,
    *,
    verdict,
    fail_browser=False,
    display_url=DISPLAY,
    browser_auth="owner",
    blocked_requests=0,
    rotate_after_read=False,
    budget_error=False,
):
    state = {"nickname": "old"}
    sent = []
    observed = []

    def respond(request: httpx.Request) -> httpx.Response:
        sent.append(request)
        if request.method == "POST":
            state["nickname"] = json.loads(request.content)["nickname"]
            return httpx.Response(200, json={"account_id": "A1", **state})
        headers = (
            {"Set-Cookie": "sid=rotated-private; Path=/"}
            if rotate_after_read and len(sent) == 3
            else {}
        )
        return httpx.Response(
            200, headers=headers, json={"accounts": [{"account_id": "A1", **state}]}
        )

    def observe(request: BrowserObservationRequest) -> BrowserObservationResult:
        observed.append(request)
        if budget_error:
            budget = NetworkRequestBudget(1)
            assert budget.reserve("browser")
            assert not budget.reserve("browser")
            raise NetworkRequestBudgetExceeded(budget)
        if fail_browser:
            raise RuntimeError("private browser detail")
        return BrowserObservationResult(
            observation_complete=True,
            render_mode="html" if verdict == "FAIL" else "text",
            literal_value_visible=verdict == "PASS",
            dom_element_created=verdict == "FAIL",
            probe_executed=verdict == "FAIL",
            reproduced_after_reload=True,
            probe_before_render=None,
            probe_after_render=1 if verdict == "FAIL" else None,
            probe_after_reload=1 if verdict == "FAIL" else None,
            requests_seen=2,
            observation_window_ms=1000,
            blocked_requests=blocked_requests,
        )

    calls = [
        _call("baseline", "http_request", {"url": BASE, "auth_context_id": "owner"}),
        _call(
            "write",
            "http_send",
            {
                "url": WRITE,
                "method": "POST",
                "body": json.dumps({"nickname": PROBE}),
                "headers": {"Content-Type": "application/json"},
                "auth_context_id": "owner",
            },
        ),
        _call("read", "http_request", {"url": BASE, "auth_context_id": "owner"}),
        _call(
            "browser",
            "xss_browser_observe",
            {
                "write_call_id": "write",
                "read_call_id": "read",
                "display_url": display_url,
                "probe_id": PROBE_ID,
                "auth_context_id": browser_auth,
            },
        ),
        _call(
            "verify",
            "xss_verify_stored",
            {
                "baseline_call_id": "baseline",
                "write_call_id": "write",
                "read_call_id": "read",
                **({} if fail_browser else {"observation_call_id": "browser"}),
            },
        ),
        ModelResponse(Message("assistant", "done"), FinishReason.STOP),
    ]
    policy = PolicyConfig(
        allowed_hosts=("site.test",),
        approvals=(Approval("approved-write", "http_send", "POST", WRITE),),
    )
    config = HarnessConfig(
        policy=policy,
        log_dir=tmp_path,
        loop=LoopLimits(max_steps=7, max_tool_calls=5),
    )
    store = TransactionStore()
    auth = AuthContextStore()
    auth.register(
        "owner", origin="https://site.test", headers={"Authorization": "Bearer private-owner"}
    )
    observations = XssObservationStore()
    tools = default_tools(
        store,
        ToolLimits(),
        auth_store=auth,
        transport=httpx.MockTransport(respond),
        xss_observations=observations,
        xss_live_browser=True,
        xss_browser_policy=policy,
        xss_browser_observer=observe,
    )
    harness = Harness(
        config, model=ScriptedClient(calls), tools=tools, store=store, xss_observations=observations
    )
    paths, report = harness.run_scan([ScanRequest("xss-1", "xss", DISPLAY, "stored XSS")])
    return paths, report, sent, observed


@pytest.mark.parametrize("verdict", ["PASS", "FAIL"])
def test_runtime_observation_yields_linked_integrated_scan_verdict(tmp_path, verdict):
    paths, report, sent, observed = _run_scan(tmp_path, verdict=verdict)
    schema = json.loads((SCHEMAS / "scan-v1.schema.json").read_text())
    Draft202012Validator(schema).validate(report)
    assert len(sent) == 3 and len(observed) == 1
    assert observed[0].observed_value == PROBE
    assert observed[0].auth_headers["Authorization"] == "Bearer private-owner"
    assert report["summary"]["verdict"] == verdict
    assert report["coverage"][0]["complete"]
    finding = report["findings"][0]
    assert finding["verdict"] == verdict and finding["target"] == DISPLAY
    links = report["runs"][0]["evidence_links"]
    browser_links = [item for item in links if item["call_id"] == "browser"]
    assert len(browser_links) == 2 and all(item["status"] == "linked" for item in browser_links)
    assert {item["source_call_id"] for item in browser_links} == {"read"}
    assert any(
        item["transactions_path"].endswith(".browser-observations.jsonl") for item in browser_links
    )
    exported = Path(
        next(
            item["transactions_path"]
            for item in browser_links
            if item["transactions_path"].endswith(".browser-observations.jsonl")
        )
    )
    observation = json.loads(exported.read_text())
    assert observation["source_kind"] == "browser_runtime"
    assert observation["source_transaction_id"] == "read"
    assert PROBE not in exported.read_text()
    assert "private-owner" not in exported.read_text()
    assert json.loads(paths["json"].read_text()) == report


def test_browser_failure_stays_review_and_does_not_export_observation(tmp_path):
    _, report, sent, observed = _run_scan(tmp_path, verdict="FAIL", fail_browser=True)
    assert len(sent) == 3 and len(observed) == 1
    assert report["summary"]["verdict"] == "REVIEW"
    assert "browser" not in {item["call_id"] for item in report["runs"][0]["evidence_links"]}
    assert "private browser detail" not in json.dumps(report)


def test_browser_budget_error_is_structured_without_exported_observation(tmp_path):
    _, report, _, _ = _run_scan(tmp_path, verdict="FAIL", budget_error=True)
    assert report["summary"]["verdict"] == "REVIEW"
    result = next(
        json.loads(line)["data"]
        for path in tmp_path.rglob("*.events.jsonl")
        for line in path.read_text().splitlines()
        if json.loads(line).get("event") == "tool_result"
        and json.loads(line)["data"].get("call_id") == "browser"
    )
    assert result["status"] == "error"
    assert json.loads(result["content"]) == {
        "reason_code": "XSS_NETWORK_REQUEST_BUDGET_EXHAUSTED",
        "limit": 1,
        "used": 1,
        "denied": 1,
    }
    observation_path = next(tmp_path.rglob("*.browser-observations.jsonl"))
    assert observation_path.read_text() == ""


def test_browser_registration_requires_explicit_policy():
    with pytest.raises(ValueError, match="explicit browser policy"):
        default_tools(TransactionStore(), ToolLimits(), xss_live_browser=True)


def test_observer_reporting_blocked_requests_cannot_create_runtime_evidence(tmp_path):
    _, report, sent, observed = _run_scan(tmp_path, verdict="FAIL", blocked_requests=1)
    assert len(sent) == 3 and len(observed) == 1
    assert report["summary"]["verdict"] == "REVIEW"
    assert report["summary"]["incomplete"] == 1
    observation_path = next(tmp_path.rglob("*.browser-observations.jsonl"))
    assert observation_path.read_text() == ""


@pytest.mark.parametrize(
    "display_url,browser_auth",
    [
        ("https://outside.test/lab/ui/accounts", "owner"),
        (DISPLAY + "/other", "owner"),
        (DISPLAY, "other"),
    ],
)
def test_out_of_scope_or_mismatched_auth_never_runs_observer(tmp_path, display_url, browser_auth):
    _, report, sent, observed = _run_scan(
        tmp_path, verdict="FAIL", display_url=display_url, browser_auth=browser_auth
    )
    assert len(sent) == 3 and observed == []
    assert report["summary"]["verdict"] == "REVIEW"
    assert report["summary"]["incomplete"] == 1
    event_path = next(tmp_path.rglob("*.events.jsonl"))
    browser_results = [
        item["data"]
        for line in event_path.read_text().splitlines()
        if (item := json.loads(line))["event"] == "tool_result"
        and item["data"].get("call_id") == "browser"
    ]
    assert len(browser_results) == 1
    assert browser_results[0]["status"] in {"blocked", "error"}


def test_cookie_change_on_read_response_blocks_observation(tmp_path):
    _, report, sent, observed = _run_scan(tmp_path, verdict="PASS", rotate_after_read=True)
    assert len(sent) == 3 and observed == []
    assert report["summary"]["verdict"] == "REVIEW"
    assert next(tmp_path.rglob("*.browser-observations.jsonl")).read_text() == ""
    assert "rotated-private" not in json.dumps(report)


def test_policy_alone_does_not_enable_unconfined_native_browser():
    with pytest.raises(ValueError, match="operator observer"):
        default_tools(
            TransactionStore(),
            ToolLimits(),
            xss_live_browser=True,
            xss_browser_policy=PolicyConfig(allowed_hosts=("site.test",)),
        )
