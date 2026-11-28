"""계획→HTTP→AI Tool Calling→판정→통합 보고서와 출처 연결 검증."""

import json
from dataclasses import replace
from pathlib import Path

import httpx
import pytest
from jsonschema import Draft202012Validator

from base_harness.app import Harness
from base_harness.config import HarnessConfig, ToolLimits
from base_harness.errors import ModelError
from base_harness.model import ScriptedClient
from base_harness.report.scan import evidence_links, write_scan_report
from base_harness.run_worker import main
from base_harness.tools.builtin import default_tools
from base_harness.tools.transactions import TransactionStore
from base_harness.types import (
    EvidenceRef,
    FinishReason,
    Message,
    ModelResponse,
    ScanRequest,
    ToolCall,
    Verdict,
)

TARGET = "http://localhost/items"
SCHEMAS = Path(__file__).resolve().parents[1] / "schemas"


def response(*calls):
    return ModelResponse(Message("assistant", tool_calls=calls), FinishReason.TOOL_CALLS)


def script(check="security-headers", verdict="PASS"):
    return [
        response(ToolCall("http1", "http_request", {"url": TARGET})),
        response(
            ToolCall(
                "report",
                "report_finding",
                {
                    "check": check,
                    "target": TARGET,
                    "title": check,
                    "verdict": verdict,
                    "rationale": "captured response",
                    "evidence": [{"call_id": "http1"}],
                },
            )
        ),
        ModelResponse(Message("assistant", "done"), FinishReason.STOP),
    ]


def harness(tmp_path, responses):
    store = TransactionStore()
    return Harness(
        HarnessConfig(log_dir=tmp_path),
        model=ScriptedClient(responses),
        store=store,
        tools=default_tools(
            store,
            ToolLimits(),
            transport=httpx.MockTransport(lambda req: httpx.Response(200, json={"ok": True})),
        ),
    )


def validate(name, document):
    schema = json.loads((SCHEMAS / f"{name}.schema.json").read_text())
    Draft202012Validator.check_schema(schema)
    Draft202012Validator(schema).validate(document)


def test_multiple_checks_and_same_call_id_across_runs(tmp_path):
    h = harness(tmp_path, script() + script("xss", "REVIEW"))
    requests = [
        ScanRequest("headers", "security-headers", TARGET, "check headers"),
        ScanRequest("xss", "xss", TARGET, "check xss"),
    ]
    paths, report = h.run_scan(requests)
    validate("scan-v1", report)
    assert json.loads(paths["json"].read_text()) == report
    markdown = paths["markdown"].read_text(encoding="utf-8")
    assert "http1: GET http://localhost/items → 200 OK" in markdown
    assert "FAIL 판정 수 (Finding verdict 집계): 0" in markdown
    assert report["summary"] == {
        "verdict": "REVIEW",
        "requests": 2,
        "incomplete": 0,
        "total": 2,
        "PASS": 1,
        "FAIL": 0,
        "REVIEW": 1,
    }
    assert len({r["report"]["run"]["run_id"] for r in report["runs"]}) == 2
    for run in report["runs"]:
        validate("report-v2", run["report"])
        (link,) = run["evidence_links"]
        assert link["status"] == "linked"
        for path, line, field in [
            ("events_path", "tool_call_line", "event"),
            ("events_path", "tool_result_line", "event"),
            ("transactions_path", "transaction_line", "transaction_id"),
        ]:
            record = json.loads(Path(link[path]).read_text().splitlines()[link[line] - 1])
            assert record["run_id"] == link["run_id"]
            assert record[field] in ("tool_call", "tool_result", "http1")
    assert "security-headers" in paths["markdown"].read_text()
    assert "xss" in paths["markdown"].read_text()


def test_collection_schema_applies_to_scan_and_nested_run(tmp_path):
    _, report = harness(tmp_path, script()).run_scan(
        [ScanRequest("headers", "security-headers", TARGET, "check headers")]
    )
    collection = {
        "status": "complete",
        "planned": "3/3",
        "total": 4,
        "outside_plan": 1,
        "unclassified": 0,
        "stages": {
            "baseline": {
                "expected": 3,
                "collected": 3,
                "missing": 0,
                "excess": 0,
            }
        },
    }
    report["findings"][0]["collection"] = collection
    report["runs"][0]["report"]["findings"][0]["collection"] = collection
    validate("scan-v1", report)
    report["findings"][0]["collection"] = {"status": "complete"}
    schema = json.loads((SCHEMAS / "scan-v1.schema.json").read_text())
    assert not Draft202012Validator(schema).is_valid(report)
    report["findings"][0]["collection"] = collection
    report["runs"][0]["report"]["findings"][0]["collection"] = {"status": "complete"}
    assert not Draft202012Validator(schema).is_valid(report)


def test_model_failure_and_no_finding_do_not_become_pass(tmp_path):
    h = harness(
        tmp_path,
        [ModelError("offline"), ModelResponse(Message("assistant", "safe"), FinishReason.STOP)]
        + script(),
    )
    requests = [ScanRequest(str(i), "security-headers", TARGET, "check") for i in range(3)]
    _, report = h.run_scan(requests)
    assert report["summary"]["verdict"] == "REVIEW"
    assert report["summary"]["incomplete"] == 2
    assert report["coverage"][2]["verdict"] == "PASS"
    validate("scan-v1", report)


def test_wrong_check_target_does_not_cover_requested_check(tmp_path):
    _, report = harness(tmp_path, script()).run_scan([ScanRequest("x", "sqli", TARGET, "check")])
    assert report["coverage"][0]["verdict"] == "REVIEW"
    assert not report["coverage"][0]["complete"]


def test_missing_or_foreign_http_evidence_marks_incomplete(tmp_path):
    h = harness(tmp_path, script())
    output = h.run("headers")
    tx = json.loads(output.transactions_path.read_text())
    tx["run_id"] = "other-run"
    output.transactions_path.write_text(json.dumps(tx) + "\n")
    _, report = write_scan_report(
        "test",
        [
            (
                ScanRequest("h", "security-headers", TARGET, "check"),
                output.result,
                output.transactions_path,
            )
        ],
        tmp_path,
    )
    assert report["summary"]["verdict"] == "REVIEW"
    assert report["summary"]["incomplete"] == 1
    assert report["runs"][0]["evidence_links"][0]["status"] == "unresolved"
    output.transactions_path.unlink()
    links, issues = evidence_links(output.result, output.transactions_path)
    assert links == [] and issues


def test_fail_takes_precedence_over_review(tmp_path):
    _, report = harness(tmp_path, script(verdict="FAIL") + [ModelError("offline")]).run_scan(
        [
            ScanRequest("h", "security-headers", TARGET, "check"),
            ScanRequest("x", "xss", TARGET, "check"),
        ]
    )
    assert report["summary"]["verdict"] == "FAIL"
    assert report["summary"]["incomplete"] == 1


@pytest.mark.parametrize(
    "requests",
    [[], [ScanRequest("x", "", TARGET, "check")], [ScanRequest("x", "xss", TARGET, "check")] * 2],
)
def test_invalid_plan_rejected_before_calls(tmp_path, requests):
    h = harness(tmp_path, [])
    with pytest.raises(ValueError):
        h.run_scan(requests)
    assert not list(tmp_path.iterdir())


def test_plan_schema_and_cli_validation(tmp_path):
    validate("plan-v1", json.loads((SCHEMAS.parent / "examples/scan-plan.json").read_text()))
    path = tmp_path / "plan.json"
    path.write_text('{"requests": [{"id": 1}]}')
    assert main(["--plan", str(path)]) == 2


def test_cli_runs_plan_and_prints_report_paths(tmp_path, monkeypatch, capsys):
    h = harness(tmp_path, script())
    monkeypatch.setattr("base_harness.run_worker.Harness", lambda config: h)
    provider = tmp_path / "provider.json"
    provider.write_text(
        json.dumps(
            {
                "schema_version": "provider-1",
                "base_url": "https://provider.example.invalid/v1",
                "model": "m",
                "api_key_env": "SCAN_TEST_KEY",
            }
        )
    )
    monkeypatch.setenv("LLM_PROVIDER_FILE", str(provider))
    monkeypatch.setenv("SCAN_TEST_KEY", "k-test")
    path = tmp_path / "plan.json"
    path.write_text(
        json.dumps(
            {
                "requests": [
                    {
                        "id": "headers",
                        "check": "security-headers",
                        "target": TARGET,
                        "task": "check headers",
                    }
                ]
            }
        )
    )
    assert main(["--plan", str(path), "--out-dir", str(tmp_path / "out")]) == 0
    output = json.loads(capsys.readouterr().out)
    assert output["summary"]["verdict"] == "PASS"
    assert Path(output["reports"]["json"]).is_file()


def test_unplanned_fail_is_preserved_and_never_hidden_by_pass(tmp_path):
    responses = script()
    responses.insert(
        2,
        response(
            ToolCall(
                "extra",
                "report_finding",
                {
                    "check": "other",
                    "target": TARGET,
                    "title": "other finding",
                    "verdict": "FAIL",
                    "rationale": "observed",
                    "evidence": [{"call_id": "http1"}],
                },
            )
        ),
    )
    _, report = harness(tmp_path, responses).run_scan(
        [ScanRequest("h", "security-headers", TARGET, "check")]
    )
    assert report["summary"]["verdict"] == "FAIL"
    assert report["summary"]["incomplete"] == 1
    assert report["summary"]["total"] == 2


@pytest.mark.parametrize(
    "tool, arguments",
    [
        ("http_extract", {"transaction_id": "http1", "part": "headers"}),
        ("http_compare", {"baseline_id": "http1", "test_id": "http1"}),
    ],
)
def test_derived_evidence_links_back_to_original_http(tmp_path, tool, arguments):
    responses = script()
    responses.insert(1, response(ToolCall("derived", tool, arguments)))
    responses[2].message.tool_calls[0].arguments["evidence"] = [{"call_id": "derived"}]
    _, report = harness(tmp_path, responses).run_scan(
        [ScanRequest("h", "security-headers", TARGET, "check")]
    )
    validate("scan-v1", report)
    assert report["summary"]["incomplete"] == 0
    for link in report["runs"][0]["evidence_links"]:
        assert link["status"] == "linked"
        assert link["call_id"] == "derived"
        assert link["source_call_id"] == "http1"
        assert link["source_tool_result_line"] < link["tool_call_line"]


def _browser_report_case(
    tmp_path,
    *,
    source_kind="browser_runtime",
    synthetic=False,
    source_id="http1",
    observation_run=None,
):
    output = harness(tmp_path, script(check="xss", verdict="REVIEW")).run("xss")
    result = replace(
        output.result,
        findings=(
            replace(
                output.result.findings[0],
                evidence=(EvidenceRef("http1"), EvidenceRef("browser")),
            ),
        ),
    )
    events = [json.loads(line) for line in output.log_path.read_text().splitlines()]
    insert_at = next(
        index + 1
        for index, event in enumerate(events)
        if event["event"] == "tool_result" and event["data"].get("call_id") == "http1"
    )
    events[insert_at:insert_at] = [
        {
            "run_id": result.run_id,
            "event": "tool_call",
            "data": {
                "call_id": "browser",
                "name": "browser_runtime",
                "arguments": {"read_call_id": "http1"},
            },
        },
        {
            "run_id": result.run_id,
            "event": "tool_result",
            "data": {
                "call_id": "browser",
                "name": "browser_runtime",
                "status": "ok",
                "synthetic": synthetic,
            },
        },
    ]
    output.log_path.write_text("".join(json.dumps(event) + "\n" for event in events))
    output.browser_observations_path.write_text(
        json.dumps(
            {
                "run_id": observation_run or result.run_id,
                "call_id": "browser",
                "source_kind": source_kind,
                "source_transaction_id": source_id,
            }
        )
        + "\n"
    )
    request = ScanRequest("x", "xss", TARGET, "check xss")
    _, report = write_scan_report(
        "browser-scan", [(request, result, output.transactions_path)], tmp_path / "report"
    )
    return output, report


def test_browser_runtime_links_observation_and_source_http_without_changing_http_links(tmp_path):
    output, report = _browser_report_case(tmp_path)
    validate("scan-v1", report)
    assert report["coverage"][0]["complete"]
    links = report["runs"][0]["evidence_links"]
    assert len(links) == 3
    (http_link,) = [link for link in links if link["call_id"] == "http1"]
    assert http_link["status"] == "linked"
    assert http_link["transactions_path"] == str(output.transactions_path.resolve())
    browser_links = [link for link in links if link["call_id"] == "browser"]
    assert len(browser_links) == 2
    assert {link["transactions_path"] for link in browser_links} == {
        str(output.browser_observations_path.resolve()),
        str(output.transactions_path.resolve()),
    }
    assert {link["source_call_id"] for link in browser_links} == {"http1"}
    assert all(link["status"] == "linked" for link in browser_links)
    for link in browser_links:
        record = json.loads(
            Path(link["transactions_path"]).read_text().splitlines()[link["transaction_line"] - 1]
        )
        assert record.get("call_id", record.get("transaction_id")) in {"browser", "http1"}
        assert link["source_tool_result_line"] < link["tool_call_line"]
    markdown = (tmp_path / "report" / "browser-scan.scan.md").read_text()
    assert "브라우저 관찰 `browser` (원본 HTTP `http1`)" in markdown


@pytest.mark.parametrize(
    "source_kind,synthetic,source_id,observation_run",
    [
        ("synthetic_browser_fixture", True, "http1", None),
        ("browser_runtime", True, "http1", None),
        ("browser_runtime", False, "unknown", None),
        ("browser_runtime", False, "http1", "other-run"),
    ],
)
def test_browser_observation_without_runtime_provenance_is_unresolved(
    tmp_path, source_kind, synthetic, source_id, observation_run
):
    _, report = _browser_report_case(
        tmp_path,
        source_kind=source_kind,
        synthetic=synthetic,
        source_id=source_id,
        observation_run=observation_run,
    )
    validate("scan-v1", report)
    assert report["summary"]["incomplete"] == 1
    browser_links = [
        link for link in report["runs"][0]["evidence_links"] if link["call_id"] == "browser"
    ]
    assert browser_links and all(link["status"] == "unresolved" for link in browser_links)


def test_synthetic_fixture_cannot_borrow_matching_http_transaction_id(tmp_path):
    output, _ = _browser_report_case(
        tmp_path, source_kind="synthetic_browser_fixture", synthetic=True
    )
    source = json.loads(output.transactions_path.read_text().splitlines()[0])
    source["transaction_id"] = "browser"
    with output.transactions_path.open("a", encoding="utf-8") as handle:
        handle.write(json.dumps(source) + "\n")
    result = replace(
        output.result,
        findings=(replace(output.result.findings[0], evidence=(EvidenceRef("browser"),)),),
    )
    links, issues = evidence_links(result, output.transactions_path)
    assert links and all(link["status"] == "unresolved" for link in links)
    assert issues


@pytest.mark.parametrize(
    "fault",
    [
        "wrong_tool",
        "other_source",
        "missing_source",
        "duplicate_result",
        "duplicate_observation",
        "missing_artifact",
    ],
)
def test_browser_evidence_cannot_be_rebound(tmp_path, fault):
    output, _ = _browser_report_case(tmp_path)
    result = replace(
        output.result,
        findings=(replace(output.result.findings[0], evidence=(EvidenceRef("browser"),)),),
    )
    events = [json.loads(line) for line in output.log_path.read_text().splitlines()]
    for event in list(events):
        data = event["data"]
        if data.get("call_id") != "browser":
            continue
        if fault == "wrong_tool":
            data["name"] = "read_file"
        elif fault == "missing_source" and event["event"] == "tool_call":
            data["arguments"] = {}
        elif fault == "other_source" and event["event"] == "tool_call":
            data["arguments"]["read_call_id"] = "another"
        elif fault == "duplicate_result" and event["event"] == "tool_result":
            events.append({**event, "data": {**data, "status": "error"}})
    output.log_path.write_text("".join(json.dumps(row) + "\n" for row in events))
    path = output.browser_observations_path
    if fault == "duplicate_observation":
        path.write_text(path.read_text() * 2)
    elif fault == "missing_artifact":
        path.unlink()
        record = json.loads(output.transactions_path.read_text().splitlines()[0])
        record["transaction_id"] = "browser"
        with output.transactions_path.open("a") as handle:
            handle.write(json.dumps(record) + "\n")
    links, issues = evidence_links(result, output.transactions_path)
    assert issues and links and all(item["status"] == "unresolved" for item in links)


@pytest.mark.parametrize(
    "source_kind,source_id",
    [
        ("browser_runtime", "unknown"),
        ("synthetic_browser_fixture", "http1"),
        ("browser_runtime", "http1"),
    ],
)
def test_scan_downgrades_xss_without_linked_runtime_observation(tmp_path, source_kind, source_id):
    output, _ = _browser_report_case(tmp_path, source_kind=source_kind, source_id=source_id)
    result = replace(
        output.result,
        findings=(
            replace(
                output.result.findings[0],
                verdict=Verdict.FAIL,
                evidence=(EvidenceRef("http1"), EvidenceRef("browser")),
            ),
        ),
    )
    _, report = write_scan_report(
        "unlinked-xss",
        [(ScanRequest("x", "xss", TARGET, "check xss"), result, output.transactions_path)],
        tmp_path / "unlinked-report",
    )
    validate("scan-v1", report)
    assert report["summary"]["verdict"] == "REVIEW"
    assert report["findings"][0]["verdict"] == "REVIEW"
    assert report["findings"][0]["reason_code"] == "XSS_BROWSER_REPORT_LINK_UNAVAILABLE"
