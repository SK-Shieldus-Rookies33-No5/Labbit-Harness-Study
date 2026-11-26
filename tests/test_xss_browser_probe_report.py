"""A reflected browser observation must bind both original GET captures in scan reports."""

import json
from dataclasses import replace
from pathlib import Path

import httpx
import pytest
from jsonschema import Draft202012Validator

from base_harness.app import Harness
from base_harness.config import HarnessConfig, LoopLimits, PolicyConfig, ToolLimits
from base_harness.model import ScriptedClient
from base_harness.report.scan import evidence_links, write_scan_report
from base_harness.tools.auth import AuthContextStore
from base_harness.tools.builtin import XssObservationStore, default_tools
from base_harness.tools.builtin.xss.browser_runtime import BrowserObservationResult
from base_harness.tools.transactions import TransactionStore
from base_harness.types import FinishReason, Message, ModelResponse, ScanRequest, ToolCall, Verdict

BASE = "https://site.test/page"
PROBE_ID = "__xss_probe"
VALUE = f"offline-marker-{PROBE_ID}"
BASELINE_URL = BASE + "?q=old"
PROBE_URL = str(httpx.URL(BASE, params={"q": VALUE}))
SCHEMA = Path(__file__).resolve().parents[1] / "schemas/scan-v1.schema.json"


def _call(call_id, name, args):
    return ModelResponse(
        Message("assistant", tool_calls=(ToolCall(call_id, name, args),)),
        FinishReason.TOOL_CALLS,
    )


def _capture(tmp_path, *, mode="reflected"):
    seen = []
    browser_visits = []
    baseline_url = BASELINE_URL if mode == "reflected" else BASE + "#/?q=old"
    probe_url = (
        PROBE_URL if mode == "reflected" else BASE + "#/?" + str(httpx.QueryParams({"q": VALUE}))
    )

    def respond(request):
        seen.append(request)
        body = (
            "<html>static</html>"
            if mode == "dom"
            else "<html>old</html>"
            if len(seen) == 1
            else f"<html>{VALUE}</html>"
        )
        return httpx.Response(200, text=body, headers={"Content-Type": "text/html"})

    def observe(request):
        browser_visits.append(request)
        active = len(browser_visits) == 2
        return BrowserObservationResult(
            observation_complete=True,
            render_mode="html" if active else "text",
            literal_value_visible=False,
            dom_element_created=active,
            probe_executed=active,
            reproduced_after_reload=True,
            probe_before_render=None,
            probe_after_render=1 if active else None,
            probe_after_reload=1 if active else None,
            requests_seen=2,
            observation_window_ms=1000,
        )

    model = ScriptedClient(
        [
            _call("baseline", "http_request", {"url": baseline_url, "auth_context_id": "owner"}),
            _call("probe", "http_request", {"url": probe_url, "auth_context_id": "owner"}),
            _call(
                "browser",
                "xss_browser_probe",
                {
                    "baseline_call_id": "baseline",
                    "probe_call_id": "probe",
                    "mode": mode,
                    "probe_id": PROBE_ID,
                    "parameter": "q",
                },
            ),
            _call(
                "report",
                "report_finding",
                {
                    "check": "xss",
                    "verdict": "REVIEW",
                    "title": "reflected probe",
                    "target": BASE,
                    "rationale": "browser observed",
                    "evidence": [
                        {"call_id": "baseline"},
                        {"call_id": "probe"},
                        {"call_id": "browser"},
                    ],
                },
            ),
            ModelResponse(Message("assistant", "done"), FinishReason.STOP),
        ]
    )
    policy = PolicyConfig(allowed_hosts=("site.test",))
    store = TransactionStore()
    observations = XssObservationStore()
    auth = AuthContextStore()
    auth.register("owner", origin="https://site.test", headers={"Authorization": "Bearer private"})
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
        HarnessConfig(policy=policy, log_dir=tmp_path, loop=LoopLimits(max_steps=6)),
        model=model,
        tools=tools,
        store=store,
        xss_observations=observations,
    )
    output = harness.run("reflected browser probe", scan_check="xss", scan_target=BASE)
    assert len(seen) == len(browser_visits) == 2
    assert output.result.findings and output.result.findings[0].verdict is Verdict.REVIEW
    return output


def _report(tmp_path, output, *, finding=None):
    result = output.result
    if finding is not None:
        result = replace(result, findings=(finding,))
    _, report = write_scan_report(
        "probe-report",
        [(ScanRequest("x", "xss", BASE, "reflected probe"), result, output.transactions_path)],
        tmp_path / "report",
    )
    Draft202012Validator(json.loads(SCHEMA.read_text())).validate(report)
    return report


def _browser_links(report):
    return [link for link in report["runs"][0]["evidence_links"] if link["call_id"] == "browser"]


@pytest.mark.parametrize("mode", ["reflected", "dom"])
def test_probe_observation_links_artifact_and_both_get_sources(tmp_path, mode):
    output = _capture(tmp_path, mode=mode)
    report = _report(tmp_path, output)
    assert report["coverage"][0]["complete"]
    links = _browser_links(report)
    assert len(links) == 3 and all(link["status"] == "linked" for link in links)
    assert {link["source_call_id"] for link in links} == {"baseline", "probe"}
    assert {link["transactions_path"] for link in links} == {
        str(output.transactions_path.resolve()),
        str(output.browser_observations_path.resolve()),
    }
    http_ids = [
        json.loads(output.transactions_path.read_text().splitlines()[link["transaction_line"] - 1])[
            "transaction_id"
        ]
        for link in links
        if link["transactions_path"] == str(output.transactions_path.resolve())
    ]
    assert http_ids == ["baseline", "probe"]
    exported = json.loads(output.browser_observations_path.read_text())
    assert exported["source_kind"] == "browser_runtime"
    assert exported["observation_kind"] == mode
    assert exported["baseline_transaction_id"] == "baseline"
    assert exported["source_transaction_id"] == "probe"
    assert exported["baseline_observation_complete"] is True
    assert exported["baseline_reproduced_after_reload"] is True
    assert exported["baseline_probe_executed"] is False
    assert len(exported["baseline_url_sha256"]) == 64
    assert len(exported["probe_url_sha256"]) == 64
    assert VALUE not in output.browser_observations_path.read_text()
    assert "private" not in output.browser_observations_path.read_text()
    assert "원본 `baseline`" in (tmp_path / "report/probe-report.scan.md").read_text()


def test_report_binds_matched_passive_font_blocks_to_browser_result(tmp_path):
    output = _capture(tmp_path)
    artifact = json.loads(output.browser_observations_path.read_text())
    events = [json.loads(line) for line in output.log_path.read_text().splitlines()]
    browser_result = next(
        row["data"]
        for row in events
        if row["event"] == "tool_result" and row["data"].get("call_id") == "browser"
    )
    content = json.loads(browser_result["content"])
    artifact.update(blocked_requests=2, matched_passive_font_blocks=2)
    content.update(blocked_requests=2, matched_passive_font_blocks=2)
    browser_result["content"] = json.dumps(content)
    output.browser_observations_path.write_text(json.dumps(artifact) + "\n")
    output.log_path.write_text("".join(json.dumps(row) + "\n" for row in events))
    assert all(link["status"] == "linked" for link in _browser_links(_report(tmp_path, output)))

    content["matched_passive_font_blocks"] = 1
    browser_result["content"] = json.dumps(content)
    output.log_path.write_text("".join(json.dumps(row) + "\n" for row in events))
    assert all(link["status"] == "unresolved" for link in _browser_links(_report(tmp_path, output)))


@pytest.mark.parametrize(
    "fault",
    [
        "wrong_baseline_id",
        "wrong_probe_id",
        "wrong_mode",
        "missing_kind",
        "invalid_kind_type",
        "bad_baseline_result",
        "artifact_probe_executed_mismatch",
        "artifact_dom_element_created_mismatch",
        "artifact_literal_value_visible_mismatch",
        "artifact_reproduced_after_reload_mismatch",
        "artifact_observed_at_mismatch",
        "artifact_observed_value_hash_mismatch",
        "artifact_render_mode_mismatch",
        "artifact_observation_window_mismatch",
        "event_probe_executed_mismatch",
        "event_baseline_probe_executed_mismatch",
        "event_source_transaction_id_mismatch",
        "event_blocked_requests_mismatch",
        "missing_event_content",
        "synthetic",
        "synthetic_event",
        "missing_baseline_http",
        "baseline_missing_synthetic",
        "probe_missing_synthetic",
        "baseline_invalid_synthetic",
        "probe_invalid_synthetic",
        "baseline_duplicate_incomplete",
        "probe_duplicate_incomplete",
        "reference_baseline",
        "wrong_http_method",
        "malformed_http_request",
        "partial_baseline",
        "changed_baseline_url",
        "changed_probe_url",
        "missing_baseline_event",
        "probe_result_error",
        "reversed_events",
        "duplicate_artifact",
    ],
)
def test_probe_report_fails_closed_for_invalid_two_source_provenance(tmp_path, fault):
    output = _capture(tmp_path)
    artifact = json.loads(output.browser_observations_path.read_text())
    events = [json.loads(line) for line in output.log_path.read_text().splitlines()]
    http = [json.loads(line) for line in output.transactions_path.read_text().splitlines()]
    if fault == "wrong_baseline_id":
        artifact["baseline_transaction_id"] = "missing"
    elif fault == "wrong_probe_id":
        artifact["source_transaction_id"] = "baseline"
    elif fault == "wrong_mode":
        artifact["observation_kind"] = "dom"
    elif fault == "missing_kind":
        artifact.pop("observation_kind")
    elif fault == "invalid_kind_type":
        artifact["observation_kind"] = ["reflected"]
    elif fault == "bad_baseline_result":
        artifact["baseline_probe_executed"] = True
    elif fault == "artifact_probe_executed_mismatch":
        artifact["probe_executed"] = False
    elif fault == "artifact_dom_element_created_mismatch":
        artifact["dom_element_created"] = False
    elif fault == "artifact_literal_value_visible_mismatch":
        artifact["literal_value_visible"] = True
    elif fault == "artifact_reproduced_after_reload_mismatch":
        artifact["reproduced_after_reload"] = False
    elif fault == "artifact_observed_at_mismatch":
        artifact["observed_at"] = "2099-01-01T00:00:00+00:00"
    elif fault == "artifact_observed_value_hash_mismatch":
        artifact["observed_value_sha256"] = "0" * 64
    elif fault == "artifact_render_mode_mismatch":
        artifact["render_mode"] = "text"
    elif fault == "artifact_observation_window_mismatch":
        artifact["observation_window_ms"] = 2000
    elif fault.startswith("event_") or fault == "missing_event_content":
        result = next(
            row["data"]
            for row in events
            if row["event"] == "tool_result" and row["data"].get("call_id") == "browser"
        )
        if fault == "missing_event_content":
            result.pop("content")
        else:
            content = json.loads(result["content"])
            if fault == "event_probe_executed_mismatch":
                content["probe_executed"] = False
            elif fault == "event_baseline_probe_executed_mismatch":
                content["baseline_probe_executed"] = 0
            elif fault == "event_source_transaction_id_mismatch":
                content["source_transaction_id"] = "baseline"
            elif fault == "event_blocked_requests_mismatch":
                content["blocked_requests"] = 1
            result["content"] = json.dumps(content)
    elif fault == "synthetic":
        artifact["source_kind"] = "synthetic_browser_fixture"
    elif fault == "synthetic_event":
        next(
            row
            for row in events
            if row["event"] == "tool_result" and row["data"].get("call_id") == "browser"
        )["data"]["synthetic"] = True
    elif fault.endswith(("_missing_synthetic", "_invalid_synthetic")):
        source = fault.split("_", 1)[0]
        result = next(
            row["data"]
            for row in events
            if row["event"] == "tool_result" and row["data"].get("call_id") == source
        )
        if fault.endswith("_missing_synthetic"):
            del result["synthetic"]
        else:
            result["synthetic"] = 0
    elif fault.endswith("_duplicate_incomplete"):
        source = fault.split("_", 1)[0]
        record = next(row for row in http if row["transaction_id"] == source)
        http.append({**record, "response": None})
    elif fault == "missing_baseline_http":
        http[0]["transaction_id"] = "missing"
    elif fault == "reference_baseline":
        http[0]["reference"] = {"kind": "read_only_reference"}
    elif fault == "wrong_http_method":
        http[0]["request"]["method"] = "POST"
    elif fault == "malformed_http_request":
        http[0]["request"] = ["GET"]
    elif fault == "partial_baseline":
        http[0]["response"]["body"]["truncated"] = True
    elif fault == "changed_baseline_url":
        http[0]["request"]["url"] += "&extra=1"
    elif fault == "changed_probe_url":
        http[1]["request"]["url"] += "&extra=1"
    elif fault == "missing_baseline_event":
        events = [
            row
            for row in events
            if not (row["event"] == "tool_result" and row["data"].get("call_id") == "baseline")
        ]
    elif fault == "probe_result_error":
        next(
            row
            for row in events
            if row["event"] == "tool_result" and row["data"].get("call_id") == "probe"
        )["data"]["status"] = "error"
    elif fault == "reversed_events":
        baseline_call = next(
            i
            for i, row in enumerate(events)
            if row["event"] == "tool_call" and row["data"].get("call_id") == "baseline"
        )
        probe_call = next(
            i
            for i, row in enumerate(events)
            if row["event"] == "tool_call" and row["data"].get("call_id") == "probe"
        )
        events[baseline_call], events[probe_call] = events[probe_call], events[baseline_call]
    if fault == "duplicate_artifact":
        output.browser_observations_path.write_text(
            json.dumps(artifact) + "\n" + json.dumps(artifact) + "\n"
        )
    else:
        output.browser_observations_path.write_text(json.dumps(artifact) + "\n")
    output.transactions_path.write_text("".join(json.dumps(row) + "\n" for row in http))
    output.log_path.write_text("".join(json.dumps(row) + "\n" for row in events))
    links, issues = evidence_links(output.result, output.transactions_path)
    assert issues and len([link for link in links if link["call_id"] == "browser"]) == 3
    assert all(link["status"] == "unresolved" for link in _browser_links(_report(tmp_path, output)))


def test_missing_probe_observation_cannot_fall_back_to_http_evidence(tmp_path):
    output = _capture(tmp_path)
    output.browser_observations_path.unlink()
    links, issues = evidence_links(output.result, output.transactions_path)
    browser_links = [link for link in links if link["call_id"] == "browser"]
    assert issues and browser_links
    assert all(link["status"] == "unresolved" for link in browser_links)


@pytest.mark.parametrize("verdict", [Verdict.PASS, Verdict.FAIL])
def test_probe_alone_cannot_promote_forged_xss_verdict(tmp_path, verdict):
    output = _capture(tmp_path)
    finding = replace(output.result.findings[0], verdict=verdict)
    report = _report(tmp_path, output, finding=finding)
    assert report["summary"]["verdict"] == "REVIEW"
    assert report["findings"][0]["reason_code"] == "XSS_BROWSER_REPORT_LINK_UNAVAILABLE"
