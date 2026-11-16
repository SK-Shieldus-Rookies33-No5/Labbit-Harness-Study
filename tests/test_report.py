"""보고서 스키마와 한국어 표시 및 파일 출력을 검증한다."""

import json
from dataclasses import replace
from pathlib import Path

import pytest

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
