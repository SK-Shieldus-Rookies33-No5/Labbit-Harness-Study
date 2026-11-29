"""실행 결과와 판정 근거를 한국어 Markdown으로 출력한다."""

from collections.abc import Mapping
from typing import Any

from base_harness.redaction import public_log_path, sanitize_output_text
from base_harness.types import RunResult, StopReason, Verdict

from .exporter import escape_markdown_controls, mask_export_text, render_http_evidence_lines
from .summary import FAIL_TALLY_LABEL, has_http_response, sqli_finding_evidence_notes


def _cell(value: object, *, redact_paths: bool = True) -> str:
    return (
        sanitize_output_text(str(value), redact_paths=redact_paths)
        .replace("\\", "\\\\")
        .replace("|", "\\|")
        .replace("\r\n", "<br>")
        .replace("\r", "<br>")
        .replace("\n", "<br>")
    )


class MarkdownReporter:
    """위험 판정부터 보여 주며 비정상 종료를 명시한다."""

    def render(
        self,
        result: RunResult,
        masked_transactions: Mapping[str, Mapping[str, Any] | None] | None = None,
    ) -> str:
        lines = ["# 취약점 점검 보고서", ""]
        if result.stop_reason != StopReason.COMPLETED:
            reason = f"사유: {result.stop_reason.value}"
            if result.error:
                reason += f", 오류: {result.error}"
            lines.extend([f"> ⚠ 실행이 정상적으로 완료되지 않았습니다. {_cell(reason)}", ""])
        lines.extend(["## 실행 정보", "", "| 항목 | 값 |", "| --- | --- |"])
        metadata = (
            ("실행 ID", result.run_id),
            ("작업", result.task),
            ("모델", result.model),
            ("종료 사유", result.stop_reason.value),
            ("단계 수", result.steps),
            ("도구 호출 수", result.tool_calls),
            ("시작", result.started_at),
            ("종료", result.ended_at),
            ("로그 경로", public_log_path(result.log_path)),
        )
        lines.extend(f"| {label} | {_cell(value)} |" for label, value in metadata)
        lines.extend(["", "## 판정 요약", "", "| 판정 | 개수 |", "| --- | --- |"])
        for verdict, label in (
            (Verdict.PASS, "양호 PASS"),
            (Verdict.FAIL, FAIL_TALLY_LABEL),
            (Verdict.REVIEW, "확인 필요 REVIEW"),
        ):
            count = sum(f.verdict == verdict for f in result.findings)
            lines.append(f"| {label} | {count} |")
        lines.extend(["", "## 점검 결과", ""])
        if not result.findings:
            lines.extend(["등록된 점검 결과가 없습니다.", ""])
        order = {Verdict.FAIL: 0, Verdict.REVIEW: 1, Verdict.PASS: 2}
        for finding in sorted(result.findings, key=lambda item: order[item.verdict]):
            lines.extend(
                [
                    f"### {_cell(finding.title)}",
                    "",
                    f"- 점검 항목: {_cell(finding.check)}",
                    f"- 판정: {finding.verdict.value}"
                    + (f" ({_cell(finding.reason_code)})" if finding.reason_code else ""),
                ]
            )
            lines.append("- 저장된 HTTP 증거:")
            if not finding.evidence:
                lines.append("  - 이 판정에 연결된 저장 HTTP 증거 없음")
            for ref in finding.evidence:
                tx = (masked_transactions or {}).get(ref.call_id)
                if tx is None and masked_transactions and ref.call_id in masked_transactions:
                    lines.append(f"  - {_cell(ref.call_id)}: 저장된 HTTP 기록 없음 (거래 ID 중복)")
                    continue
                lines.extend(
                    render_http_evidence_lines(
                        ref.call_id, tx, field=ref.field, quote=ref.quote
                    )
                )
            lines.extend(
                [
                    f"- 대상: {_cell(finding.target, redact_paths=False)}",
                    f"- 판단 근거: {_cell(finding.rationale)}",
                ]
            )
            if finding.check == "sqli" and finding.verdict is Verdict.FAIL:
                basis, attr_exp = sqli_finding_evidence_notes(
                    finding,
                    has_http=any(
                        has_http_response(
                            (masked_transactions or {}).get(ref.call_id),
                            worker_run_id=result.run_id, transaction_id=ref.call_id,
                        )
                        for ref in finding.evidence
                    ),
                )
                lines.extend(
                    [
                        f"- 관측 근거: {_cell(basis)}",
                        "- 재검증 상태: 미기록 (단일 워커 RunResult에는 재검증 필드가 없음)",
                        f"- 귀속·노출 확인: {_cell(attr_exp)}",
                    ]
                )
            if finding.confirmed_impact and finding.verdict is Verdict.FAIL and finding.evidence:
                lines.append(f"- 확인된 영향 범위: {_cell(finding.confirmed_impact)}")
            if finding.potential_impact:
                lines.append(f"- 그 외 가능성 (미확인): {_cell(finding.potential_impact)}")
            if finding.collection:
                collection = finding.collection
                lines.append(
                    "- 계획 수집: "
                    f"{_cell(collection['status'])} · "
                    f"계획 {_cell(collection['planned'])} · "
                    f"계획 밖 {_cell(collection['outside_plan'])} · "
                    f"미분류 {_cell(collection['unclassified'])} · "
                    f"전체 {_cell(collection['total'])}"
                )
                for name, stage in collection["stages"].items():
                    lines.append(
                        f"  - {_cell(name)}: {stage['collected']}/{stage['expected']} "
                        f"(누락 {stage['missing']}, 초과 {stage['excess']})"
                    )
            lines.append("- 증거:")
            for ref in finding.evidence:
                lines.append(f"  - {_cell(ref.call_id)} — {_cell(mask_export_text(ref.note))}")
                if ref.quote and not masked_transactions:
                    lines.append(
                        f"    - 제출 인용 (저장 기록 없음) `{_cell(ref.field)}`: "
                        f"{_cell(ref.quote, redact_paths=False)}"
                    )
            if not finding.evidence:
                lines.append("  - 없음")
            for label, items in (
                ("부족한 증거", finding.missing_evidence),
                ("한계", finding.limitations),
                ("후속 확인", finding.next_checks),
            ):
                if items:
                    lines.append(f"- {label}:")
                    lines.extend(f"  - {_cell(item)}" for item in items)
            lines.extend([f"- 개선 방안: {_cell(finding.remediation)}", ""])
        response_text = sanitize_output_text(result.final_text)
        if result.stop_reason == StopReason.COMPLETED:
            response_heading = "모델 최종 응답"
        else:
            response_heading = (
                "부분 응답 · 출력 한도 도달"
                if result.stop_reason == StopReason.OUTPUT_TRUNCATED
                else "마지막으로 받은 응답"
            )
            response_text = response_text or "보관된 응답 텍스트 없음"
        lines.extend([f"## {response_heading}", "", response_text, ""])
        return escape_markdown_controls("\n".join(lines))
