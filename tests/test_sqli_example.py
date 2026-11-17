"""반복 SQLi 점검이 실행 산출물과 정확도 보고서를 함께 만드는지 검증한다.

예전 examples/run_sqli_check.py의 오프라인 스크립트 흐름을 in-process로 재현한다.
"""

import json
from dataclasses import replace
from pathlib import Path

from sqli_fixture import running_fixture

from base_harness.app import Harness
from base_harness.config import HarnessConfig, LoopLimits, PolicyConfig
from base_harness.evaluation import (
    AccuracyObservation,
    verify_citation_integrity,
    write_accuracy_reports,
)
from base_harness.model import ScriptedClient
from base_harness.tools.builtin.sqli import probe_urls
from base_harness.types import FinishReason, Message, ModelResponse, ToolCall, Verdict

CASES = (
    ("a", "1", Verdict.PASS, "application-validation"),
    ("f", "alpha", Verdict.FAIL, "reproduced-database-error"),
    ("j", "alpha", Verdict.REVIEW, "unsupported-generic-error"),
)
SCOPE = "syntactic citation integrity, not semantic human review"


def calls(*items: ToolCall) -> ModelResponse:
    return ModelResponse(Message("assistant", tool_calls=items), FinishReason.TOOL_CALLS)


def scripted_model(url: str) -> ScriptedClient:
    script = [calls(ToolCall("plan", "sqli_plan", {"url": url, "parameter": "id"}))]
    for i, request_url in enumerate(probe_urls(url, "id")):
        script.append(
            calls(
                ToolCall(
                    f"h{i}",
                    "http_request",
                    {"url": request_url, "headers": {"Cache-Control": "no-cache"}},
                )
            )
        )
    script.append(
        calls(
            ToolCall(
                "verify",
                "sqli_verify",
                {"parameter": "id", "transaction_ids": [f"h{i}" for i in range(9)]},
            )
        )
    )
    script.append(ModelResponse(Message("assistant", "완료"), FinishReason.STOP))
    return ScriptedClient(script)


def run_repeated_check(out: Path, repeats: int) -> tuple[list[dict], list[AccuracyObservation]]:
    emitted: list[dict] = []
    observations: list[AccuracyObservation] = []
    with running_fixture() as server:
        origin = f"http://127.0.0.1:{server.server_port}"
        config = replace(
            HarnessConfig(),
            policy=PolicyConfig(allowed_hosts=(f"127.0.0.1:{server.server_port}",)),
            loop=LoopLimits(
                max_steps=16, max_tool_calls=20, repeat_call_limit=7, stop_after_findings=1
            ),
        )
        for repeat in range(1, repeats + 1):
            for route, value, expected, condition in CASES:
                url = f"{origin}/{route}?id={value}"
                output = Harness(config, model=scripted_model(url)).run(
                    f"Use sqli_plan for {url}, parameter id. Execute ALL nine requests in order "
                    "with http_request, then sqli_verify with their call IDs. The repeat limit is "
                    "7. Do not stop early or use report_finding if verification is possible.",
                    out_dir=out / route / f"repeat-{repeat}",
                )
                first = output.result.findings[0] if output.result.findings else None
                citation = verify_citation_integrity(
                    output.result.findings, output.transactions_path
                )
                observations.append(
                    AccuracyObservation(
                        case_id=route,
                        repeat=repeat,
                        condition=condition,
                        human_verdict=expected,
                        ai_verdict=first.verdict if first else None,
                        stop_reason=output.result.stop_reason.value,
                        citation_integrity=citation.passed,
                        reason_code=first.reason_code if first else "",
                        note=(
                            f"Automated citation integrity {citation.verified}/"
                            f"{citation.references}; not semantic human review. "
                            f"report={output.reports['json']}; "
                            f"transactions={output.transactions_path}"
                        ),
                    )
                )
                emitted.append(
                    {
                        "case_id": route,
                        "repeat": repeat,
                        "citation_integrity": {"passed": citation.passed, "scope": SCOPE},
                    }
                )
    return emitted, observations


def test_repeated_sqli_check_writes_machine_and_markdown_accuracy_reports(
    tmp_path: Path,
) -> None:
    out_dir = tmp_path / "sqli-accuracy"
    emitted, observations = run_repeated_check(out_dir, 2)
    accuracy_paths = write_accuracy_reports(observations, out_dir)
    emitted.append({"accuracy_reports": {k: str(v) for k, v in accuracy_paths.items()}})

    assert len(emitted) == 7
    assert {(row["case_id"], row["repeat"]) for row in emitted[:-1]} == {
        (case_id, repeat) for case_id in ("a", "f", "j") for repeat in (1, 2)
    }
    assert all(row["citation_integrity"]["passed"] is True for row in emitted[:-1])
    assert all(row["citation_integrity"]["scope"] == SCOPE for row in emitted[:-1])
    assert all(row.ai_verdict is row.human_verdict for row in observations)

    report = json.loads((out_dir / "accuracy.json").read_text(encoding="utf-8"))
    assert report["summary"] == {
        "observations": 6,
        "cases": 3,
        "completed": 6,
        "verdict_coverage": 1.0,
        "exact_matches": 6,
        "exact_accuracy": 1.0,
        "repeat_eligible_cases": 3,
        "repeat_complete_cases": 3,
        "repeat_agree_cases": 3,
        "repeat_agreement": 1.0,
    }
    assert report["expected_counts"] == {"FAIL": 2, "PASS": 2, "REVIEW": 2}
    assert report["predicted_counts"] == report["expected_counts"]
    assert report["citation_integrity"]["valid"] == 6
    assert len(report["runs"]) == 6
    markdown = (out_dir / "accuracy.md").read_text(encoding="utf-8")
    assert "반복 일치: 3/3 (100.0%)" in markdown
    assert "사람의 의미 검토가 아니다" in markdown
