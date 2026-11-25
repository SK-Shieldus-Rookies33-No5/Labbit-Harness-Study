"""DOM XSS verdicts require linked fragment and runtime evidence in the final scan report."""

import json
from pathlib import Path

import httpx
import pytest
from jsonschema import Draft202012Validator

import base_harness.app as app_module
from base_harness.app import Harness
from base_harness.config import HarnessConfig, LoopLimits, PolicyConfig, ToolLimits
from base_harness.model import ScriptedClient
from base_harness.tools.auth import AuthContextStore
from base_harness.tools.builtin import XssObservationStore, default_tools
from base_harness.tools.builtin.xss.browser_runtime import BrowserObservationResult
from base_harness.tools.builtin.xss.reflected_dom import _fields
from base_harness.tools.transactions import TransactionStore
from base_harness.types import FinishReason, Message, ModelResponse, ScanRequest, ToolCall

BASE = "https://site.test/page"
MARKER = "__xss_probe"
VALUE = f"offline-marker-{MARKER}"
PROBE_URL = BASE + "#/?" + str(httpx.QueryParams({"q": VALUE}))
SCHEMA = Path(__file__).resolve().parents[1] / "schemas/scan-v1.schema.json"


@pytest.mark.parametrize("encoded,decoded", [
    ("%09", "\t"), ("%0A", "\n"), ("%0D", "\r"), ("%0C", "\f"),
])
def test_only_selected_probe_accepts_encoded_filter_whitespace(
    encoded: str, decoded: str
) -> None:
    assert _fields(f"q=a{encoded}b", probe_parameter="q") == {"q": f"a{decoded}b"}
    with pytest.raises(ValueError):
        _fields(f"q=a{encoded}b")
    with pytest.raises(ValueError):
        _fields(f"other=a{encoded}b", probe_parameter="q")
    with pytest.raises(ValueError):
        _fields(f"q=a{decoded}b", probe_parameter="q")
    with pytest.raises(ValueError):
        _fields("q=a%00b", probe_parameter="q")


def _call(call_id, name, args):
    return ModelResponse(
        Message("assistant", tool_calls=(ToolCall(call_id, name, args),)),
        FinishReason.TOOL_CALLS,
    )


def _scan(
    tmp_path,
    *,
    outcome,
    browser=True,
    target=BASE,
    mode=None,
    server_reflect=False,
    probe_url=PROBE_URL,
    baseline_url=None,
    input_location=None,
):
    seen = []
    observed = []

    def respond(request):
        seen.append(request)
        body = (
            f"<html>{VALUE}</html>" if server_reflect and len(seen) == 2 else "<html>static</html>"
        )
        return httpx.Response(200, text=body, headers={"Content-Type": "text/html"})

    def observe(request):
        observed.append(request)
        active = len(observed) == 2 and outcome == "FAIL"
        return BrowserObservationResult(
            observation_complete=True,
            render_mode=mode or ("html" if active else "text"),
            literal_value_visible=len(observed) == 2 and outcome == "PASS",
            dom_element_created=active,
            probe_executed=active,
            reproduced_after_reload=True,
            probe_before_render=None,
            probe_after_render=1 if active else None,
            probe_after_reload=1 if active else None,
            requests_seen=2,
            observation_window_ms=1000,
        )

    calls = [
        _call(
            "baseline",
            "http_request",
            {"url": baseline_url or BASE + "#/?q=old", "auth_context_id": "owner"},
        ),
        _call("probe", "http_request", {"url": probe_url, "auth_context_id": "owner"}),
    ]
    if browser:
        calls.append(
            _call(
                "browser",
                "xss_browser_probe",
                {
                    "baseline_call_id": "baseline",
                    "probe_call_id": "probe",
                    "mode": "dom",
                    **({"input_location": input_location} if input_location else {}),
                    "probe_id": MARKER,
                    "parameter": "q",
                },
            )
        )
    calls.extend(
        [
            _call(
                "verify",
                "xss_verify_dom",
                {
                    "baseline_call_id": "baseline",
                    "probe_call_id": "probe",
                    "probe_id": MARKER,
                    "parameter": "q",
                    **({"input_location": input_location} if input_location else {}),
                    **({"observation_call_id": "browser"} if browser else {}),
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
        model=ScriptedClient(calls),
        tools=tools,
        store=store,
        xss_observations=observations,
    )
    _, report = harness.run_scan([ScanRequest("x", "dom_xss", target, "DOM XSS")])
    Draft202012Validator(json.loads(SCHEMA.read_text())).validate(report)
    return report, observed


@pytest.mark.parametrize("outcome", ["PASS", "FAIL"])
def test_dom_verifier_produces_linked_scan_verdict(tmp_path, outcome):
    report, observed = _scan(tmp_path, outcome=outcome)
    assert len(observed) == 2
    assert report["summary"]["verdict"] == outcome
    assert report["coverage"][0]["complete"]
    finding = report["findings"][0]
    assert finding["verdict"] == outcome
    assert finding["check"] == "dom_xss" and finding["target"] == BASE
    links = report["runs"][0]["evidence_links"]
    browser_links = [link for link in links if link["call_id"] == "browser"]
    assert len(browser_links) == 3 and all(link["status"] == "linked" for link in links)


def test_missing_browser_evidence_stays_review(tmp_path):
    report, observed = _scan(tmp_path, outcome="FAIL", browser=False)
    assert not observed
    assert report["summary"]["verdict"] == "REVIEW"
    assert report["findings"][0]["reason_code"] == "XSS_EVIDENCE_INCOMPLETE"


@pytest.mark.parametrize("outcome", ["PASS", "FAIL"])
def test_query_dom_verifier_links_identical_server_html_and_browser(tmp_path, outcome):
    query_probe = BASE + "?" + str(httpx.QueryParams({"q": VALUE}))
    report, observed = _scan(
        tmp_path,
        outcome=outcome,
        baseline_url=BASE + "?q=old",
        probe_url=query_probe,
        input_location="query",
    )
    assert len(observed) == 2
    assert report["summary"]["verdict"] == outcome
    assert report["findings"][0]["check"] == "dom_xss"
    assert report["coverage"][0]["complete"]


def test_query_dom_server_reflection_stays_review(tmp_path):
    query_probe = BASE + "?" + str(httpx.QueryParams({"q": VALUE}))
    report, observed = _scan(
        tmp_path,
        outcome="FAIL",
        baseline_url=BASE + "?q=old",
        probe_url=query_probe,
        input_location="query",
        server_reflect=True,
    )
    assert not observed
    assert report["summary"]["verdict"] == "REVIEW"


def test_legacy_dom_artifact_without_input_location_still_links(tmp_path, monkeypatch):
    write_report = app_module.write_scan_report

    def strip_location_then_report(scan_id, entries, directory):
        _, result, transactions = entries[0]
        observations_path = transactions.with_name(f"{result.run_id}.browser-observations.jsonl")
        observations = [json.loads(line) for line in observations_path.read_text().splitlines()]
        for observation in observations:
            observation.pop("input_location", None)
        observations_path.write_text(
            "".join(json.dumps(row) + "\n" for row in observations)
        )

        events_path = Path(result.log_path)
        events = [json.loads(line) for line in events_path.read_text().splitlines()]
        browser_result = next(
            row["data"]
            for row in events
            if row["event"] == "tool_result" and row["data"]["call_id"] == "browser"
        )
        browser_content = json.loads(browser_result["content"])
        browser_content.pop("input_location", None)
        browser_result["content"] = json.dumps(browser_content)
        events_path.write_text("".join(json.dumps(row) + "\n" for row in events))
        return write_report(scan_id, entries, directory)

    monkeypatch.setattr(app_module, "write_scan_report", strip_location_then_report)
    report, _ = _scan(tmp_path, outcome="FAIL")
    assert report["summary"]["verdict"] == "FAIL"
    assert report["coverage"][0]["complete"]


@pytest.mark.parametrize("outcome", ["PASS", "FAIL"])
@pytest.mark.parametrize(
    "fault",
    [
        "baseline_body",
        "probe_body",
        "synthetic",
        "observation_input_location_mismatch",
        "verify_result",
        "http_call_url",
        "verifier_name",
    ],
)
def test_corrupt_export_downgrades_dom_finding(tmp_path, monkeypatch, outcome, fault):
    write_report = app_module.write_scan_report

    def corrupt_then_report(scan_id, entries, directory):
        _, result, transactions = entries[0]
        if fault in {"baseline_body", "probe_body"}:
            path = transactions
        elif fault in {"synthetic", "observation_input_location_mismatch"}:
            path = transactions.with_name(f"{result.run_id}.browser-observations.jsonl")
        else:
            path = Path(result.log_path)
        rows = [json.loads(line) for line in path.read_text().splitlines()]
        if fault in {"baseline_body", "probe_body"}:
            row = next(row for row in rows if row["transaction_id"] == fault.split("_")[0])
            row["response"]["body"]["text"] += " changed"
        elif fault == "synthetic":
            rows[0]["source_kind"] = "synthetic_browser_fixture"
        elif fault == "observation_input_location_mismatch":
            rows[0]["input_location"] = "query"
        elif fault in {"http_call_url", "verifier_name"}:
            call_id = "baseline" if fault == "http_call_url" else "verify"
            event = next(
                row["data"]
                for row in rows
                if row["event"] == "tool_call" and row["data"]["call_id"] == call_id
            )
            if fault == "http_call_url":
                event["arguments"]["url"] = BASE
            else:
                event["name"] = []
        else:
            row = next(
                row
                for row in rows
                if row["event"] == "tool_result" and row["data"]["call_id"] == "verify"
            )
            row["data"]["content"] = "{}"
        path.write_text("".join(json.dumps(row) + "\n" for row in rows))
        return write_report(scan_id, entries, directory)

    monkeypatch.setattr(app_module, "write_scan_report", corrupt_then_report)
    report, _ = _scan(tmp_path, outcome=outcome)
    assert report["summary"]["verdict"] == report["findings"][0]["verdict"] == "REVIEW"
    assert report["findings"][0]["reason_code"] == "XSS_BROWSER_REPORT_LINK_UNAVAILABLE"
    assert not report["coverage"][0]["complete"]


def test_text_mode_with_execution_claim_is_conflicting_evidence(tmp_path):
    report, _ = _scan(tmp_path, outcome="FAIL", mode="text")
    assert report["findings"][0]["reason_code"] == "XSS_BROWSER_CONFLICT"
    assert report["summary"]["verdict"] == "REVIEW"


def test_unobserved_scan_target_stays_review(tmp_path):
    report, _ = _scan(tmp_path, outcome="PASS", browser=False, target=BASE + "/other")
    assert report["findings"][0]["reason_code"] == "XSS_SCAN_SCOPE_MISMATCH"
    assert report["summary"]["verdict"] == "REVIEW"


def test_server_reflection_cannot_be_reported_as_fragment_only_dom_xss(tmp_path):
    report, observed = _scan(tmp_path, outcome="FAIL", server_reflect=True)
    assert not observed
    assert report["summary"]["verdict"] == "REVIEW"


def test_empty_query_delimiter_changes_server_request_target(tmp_path):
    report, observed = _scan(tmp_path, outcome="PASS", probe_url=PROBE_URL.replace("#", "?#"))
    assert not observed
    assert report["summary"]["verdict"] == "REVIEW"
