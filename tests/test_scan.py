"""계획→HTTP→AI Tool Calling→판정→통합 보고서와 출처 연결 검증."""

import json
from pathlib import Path

import httpx
import pytest
from jsonschema import Draft202012Validator

from base_harness.app import Harness
from base_harness.cli import main
from base_harness.config import HarnessConfig, ToolLimits
from base_harness.errors import ModelError
from base_harness.model import ScriptedClient
from base_harness.report.scan import evidence_links, write_scan_report
from base_harness.tools.builtin import default_tools
from base_harness.tools.transactions import TransactionStore
from base_harness.types import FinishReason, Message, ModelResponse, ScanRequest, ToolCall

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
        "status": "complete", "planned": "3/3", "total": 4,
        "outside_plan": 1, "unclassified": 0,
        "stages": {"baseline": {
            "expected": 3, "collected": 3, "missing": 0, "excess": 0,
        }},
    }
    report["findings"][0]["collection"] = collection
    report["runs"][0]["report"]["findings"][0]["collection"] = collection
    validate("scan-v1", report)
    report["findings"][0]["collection"] = {"status": "complete"}
    schema = json.loads((SCHEMAS / "scan-v1.schema.json").read_text())
    assert not Draft202012Validator(schema).is_valid(report)
    report["findings"][0]["collection"] = collection
    report["runs"][0]["report"]["findings"][0]["collection"] = {
        "status": "complete"
    }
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
    monkeypatch.setattr("base_harness.cli.Harness", lambda config: h)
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
