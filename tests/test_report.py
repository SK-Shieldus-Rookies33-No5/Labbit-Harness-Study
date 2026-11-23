"""보고서 스키마와 한국어 표시 및 파일 출력을 검증한다."""

import json
from dataclasses import replace
from pathlib import Path

import pytest
from jsonschema import Draft202012Validator

from base_harness.protocols import Reporter
from base_harness.report import JsonReporter, MarkdownReporter, write_reports
from base_harness.types import EvidenceRef, Finding, RunResult, StopReason, Verdict


def result() -> RunResult:
    findings = tuple(
        Finding(
            check=f"check-{index}",
            verdict=verdict,
            title=f"결과-{index}",
            target="https://example.test",
            rationale="판단 근거",
            evidence=(EvidenceRef("call-1", "응답 확인"),),
            remediation="설정 수정",
        )
        for index, verdict in enumerate((Verdict.PASS, Verdict.FAIL, Verdict.REVIEW, Verdict.FAIL))
    )
    return RunResult(
        run_id="run-1",
        task="헤더 점검",
        stop_reason=StopReason.COMPLETED,
        final_text="모델 최종 답변",
        findings=findings,
        steps=2,
        tool_calls=3,
        started_at="2026-11-13T00:00:00+00:00",
        ended_at="2026-11-13T00:01:00+00:00",
        model="test-model",
        usage={"total_tokens": 42},
        log_path="runs/run-1.jsonl",
    )


def test_json_schema_and_counts() -> None:
    reporter = JsonReporter()
    assert isinstance(reporter, Reporter)
    data = json.loads(reporter.render(result()))
    assert set(data) == {"schema_version", "run", "summary", "findings", "final_text"}
    assert data["schema_version"] == 2
    assert set(data["run"]) == {
        "run_id",
        "task",
        "model",
        "stop_reason",
        "steps",
        "tool_calls",
        "started_at",
        "ended_at",
        "usage",
        "error",
        "log_path",
    }
    assert data["summary"] == {"total": 4, "PASS": 1, "FAIL": 2, "REVIEW": 1}
    assert data["run"]["stop_reason"] == "completed"
    assert data["run"]["usage"] == {"total_tokens": 42}
    assert data["run"]["error"] == ""
    assert data["findings"][1] == {
        "check": "check-1",
        "verdict": "FAIL",
        "title": "결과-1",
        "target": "https://example.test",
        "rationale": "판단 근거",
        "evidence": [{"call_id": "call-1", "note": "응답 확인", "field": "", "quote": ""}],
        "remediation": "설정 수정",
        "reason_code": "",
        "missing_evidence": [],
        "limitations": [],
        "next_checks": [],
    }
    assert data["final_text"] == "모델 최종 답변"


def test_json_korean_and_pretty_format() -> None:
    text = JsonReporter().render(result())
    assert "헤더 점검" in text
    assert "\\u" not in text
    assert '\n  "schema_version": 2,' in text


def test_markdown_order_and_content() -> None:
    reporter = MarkdownReporter()
    assert isinstance(reporter, Reporter)
    text = reporter.render(result())
    titles = [text.index(f"### 결과-{index}") for index in (1, 3, 2, 0)]
    assert titles == sorted(titles)
    for content in (
        "run-1",
        "헤더 점검",
        "test-model",
        "completed",
        "runs/run-1.jsonl",
        "양호 PASS | 1",
        "취약 FAIL | 2",
        "확인 필요 REVIEW | 1",
        "call-1 — 응답 확인",
        "판단 근거",
        "설정 수정",
        "모델 최종 답변",
    ):
        assert content in text
    assert "정상적으로 완료되지" not in text


def test_collection_counts_are_visible_in_json_and_markdown() -> None:
    collection = {
        "status": "complete", "planned": "12/12", "total": 13,
        "outside_plan": 1, "unclassified": 0,
        "stages": {"baseline": {
            "expected": 3, "collected": 3, "missing": 0, "excess": 0,
        }},
    }
    original = result()
    finding = replace(original.findings[0], collection=collection)
    report = replace(original, findings=(finding,))
    assert json.loads(JsonReporter().render(report))["findings"][0]["collection"] == collection
    markdown = MarkdownReporter().render(report)
    assert "계획 12/12" in markdown
    assert "계획 밖 1" in markdown
    assert "baseline: 3/3 (누락 0, 초과 0)" in markdown
    assert markdown.index("- 계획 수집:") < markdown.index("- 증거:")
    assert markdown.index("- 증거:") < markdown.index("  - call-1 — 응답 확인")


def test_collection_schema_rejects_missing_renderer_keys_and_invalid_counts() -> None:
    schemas = {
        name: json.loads((Path(__file__).parents[1] / "schemas" / name).read_text())
        for name in ("report-v2.schema.json", "scan-v1.schema.json")
    }
    valid = {
        "status": "complete", "planned": "12/12", "total": 13,
        "outside_plan": 1, "unclassified": 0,
        "stages": {"baseline": {
            "expected": 3, "collected": 3, "missing": 0, "excess": 0,
        }},
    }
    for schema in schemas.values():
        Draft202012Validator.check_schema(schema)
        validator = Draft202012Validator(schema["$defs"]["collection"])
        validator.validate(valid)
        assert not validator.is_valid({"status": "complete"})
        assert not validator.is_valid({**valid, "total": "13"})
        assert not validator.is_valid({**valid, "stages": {"baseline": {"expected": 3}}})
        assert not validator.is_valid({**valid, "stages": {"baseline": {
            **valid["stages"]["baseline"], "excess": -1,
        }}})
    original = result()
    report = replace(original, findings=(replace(original.findings[0], collection=valid),))
    Draft202012Validator(schemas["report-v2.schema.json"]).validate(
        json.loads(JsonReporter().render(report))
    )
    scan = schemas["scan-v1.schema.json"]
    assert scan["properties"]["findings"]["items"]["properties"]["collection"] == {
        "$ref": "#/$defs/collection"
    }
    run_report = scan["$defs"]["run_report"]
    nested_collection = run_report["properties"]["findings"]["items"]["properties"]["collection"]
    assert nested_collection == {
        "$ref": "#/$defs/collection"
    }


@pytest.mark.parametrize("reason", [reason for reason in StopReason if reason != "completed"])
def test_markdown_warning(reason: StopReason) -> None:
    text = MarkdownReporter().render(replace(result(), stop_reason=reason, error="연결 실패"))
    assert "⚠" in text
    assert "정상적으로 완료되지 않았습니다" in text
    assert reason.value in text
    assert "연결 실패" in text


def test_zero_findings() -> None:
    empty = replace(result(), findings=())
    assert json.loads(JsonReporter().render(empty))["summary"] == {
        "total": 0,
        "PASS": 0,
        "FAIL": 0,
        "REVIEW": 0,
    }
    assert "등록된 점검 결과가 없습니다." in MarkdownReporter().render(empty)


def test_table_cell_escaping() -> None:
    text = MarkdownReporter().render(
        replace(result(), task="작업 | 대상\n다음\r\n마지막\r끝", model="모델|명")
    )
    assert "| 작업 | 작업 \\| 대상<br>다음<br>마지막<br>끝 |" in text
    assert "| 모델 | 모델\\|명 |" in text


def test_empty_evidence() -> None:
    finding = replace(result().findings[0], evidence=())
    text = MarkdownReporter().render(replace(result(), findings=(finding,)))
    assert "- 증거:\n  - 없음" in text


def test_write_reports(tmp_path: Path) -> None:
    out_dir = tmp_path / "nested" / "reports"
    paths = write_reports(result(), out_dir)
    assert paths == {
        "json": out_dir / "run-1.json",
        "markdown": out_dir / "run-1.md",
    }
    assert paths["json"].read_text(encoding="utf-8") == JsonReporter().render(result())
    assert paths["markdown"].read_text(encoding="utf-8") == MarkdownReporter().render(result())


def test_worker_markdown_embeds_only_matching_stored_masked_http(tmp_path: Path) -> None:
    finding = replace(
        result().findings[0],
        evidence=(EvidenceRef("call-1", "stored", "/response/body/text", "observed"),),
    )
    run = replace(result(), findings=(finding,))
    transactions = tmp_path / "transactions.jsonl"
    foreign = {
        "run_id": "other-run",
        "transaction_id": "call-1",
        "request": {"method": "DELETE", "url": "https://foreign.test"},
    }
    stored = {
        "run_id": run.run_id,
        "transaction_id": "call-1",
        "request": {
            "method": "POST",
            "url": "https://example.test/a?api_key=secret-key&safe=1",
            "body": {"text": '{"password":"request-secret","ok":true}'},
        },
        "response": {
            "status": 201,
            "reason": "Created",
            "body": {"text": "<script>alert(1)</script> observed", "truncated": True},
        },
    }
    transactions.write_text(
        json.dumps(foreign) + "\n" + json.dumps(stored) + "\n", encoding="utf-8"
    )
    markdown = write_reports(run, tmp_path / "out", transactions_path=transactions)[
        "markdown"
    ].read_text(encoding="utf-8")
    assert markdown.index("- 판정: PASS") < markdown.index("- 저장된 HTTP 증거:")
    assert r"POST https://example.test/a?api\_key=\[masked\]&amp;safe=1 → 201 Created" in markdown
    assert "근거 필드 /response/body/text:" in markdown
    assert "&lt;script&gt;alert(1)&lt;/script&gt;" in markdown
    assert "(수집 중 잘림)" in markdown
    for secret in ("secret-key", "request-secret", "foreign.test", "<script>"):
        assert secret not in markdown


def test_worker_markdown_marks_missing_stored_http() -> None:
    text = MarkdownReporter().render(result())
    assert "call-1: 저장된 HTTP 기록 없음" in text


def test_markdown_shows_reason_quote_and_follow_ups() -> None:
    finding = Finding(
        check="sqli",
        verdict=Verdict.REVIEW,
        title="오류 응답",
        target="http://localhost/d",
        rationale="정상 기준이 없다.",
        evidence=(EvidenceRef("c1", "변조", "/response/body/text", "syntax | error"),),
        reason_code="SUSPECTED_UNCONFIRMED",
        missing_evidence=("정상 기준 응답",),
        next_checks=("기준 요청 수집",),
    )
    text = MarkdownReporter().render(replace(result(), findings=(finding,)))
    assert "- 판정: REVIEW (SUSPECTED_UNCONFIRMED)" in text
    assert "    - 인용 `/response/body/text`: syntax \\| error" in text
    assert "- 부족한 증거:\n  - 정상 기준 응답" in text
    assert "- 후속 확인:\n  - 기준 요청 수집" in text
    assert "- 한계:" not in text


def test_markdown_compacts_repeated_non_failure_bola_cases() -> None:
    findings = tuple(
        Finding(
            check="bola",
            verdict=Verdict.REVIEW if index < 4 else Verdict.PASS,
            title="BOLA/IDOR 범용 객체 수준 인가 점검",
            target=f"https://bank.example/accounts/{index}",
            rationale="교차 응답에서 대상 객체 노출을 확정하지 못함",
            evidence=(EvidenceRef(f"case-{index}", "교차 요청"),),
            reason_code="SUSPECTED_UNCONFIRMED" if index < 4 else "BOLA_CASE_DENIED_IN_SCOPE",
        )
        for index in range(6)
    )
    text = MarkdownReporter().render(replace(result(), findings=findings))

    assert text.count("### BOLA/IDOR 범용 객체 수준 인가 점검") == 1
    assert "개별 점검 결과: 6건" in text
    assert "| REVIEW | SUSPECTED_UNCONFIRMED | 4 |" in text
    assert "| PASS | BOLA_CASE_DENIED_IN_SCOPE | 2 |" in text
    assert "case-0 — 교차 요청" not in text


def test_markdown_keeps_bola_failures_as_detailed_cases() -> None:
    failure = Finding(
        check="bola",
        verdict=Verdict.FAIL,
        title="BOLA/IDOR 범용 객체 수준 인가 점검",
        target="https://bank.example/accounts/owner-account",
        rationale="비소유자 인증으로 소유자 객체가 반환됨",
        evidence=(EvidenceRef("cross", "교차 요청"),),
        reason_code="BOLA_CASE_READ_CONFIRMED",
    )
    text = MarkdownReporter().render(replace(result(), findings=(failure,)))

    assert "### BOLA/IDOR 범용 객체 수준 인가 점검 — 취약 사례 1" in text
    assert "cross — 교차 요청" in text
