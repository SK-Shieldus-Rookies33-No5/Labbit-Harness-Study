"""실행 결과와 판정 근거를 한국어 Markdown으로 출력한다."""

from collections import defaultdict
from collections.abc import Mapping
from typing import Any

from base_harness.types import Finding, RunResult, StopReason, Verdict

from .exporter import escape_markdown_controls, mask_export_text, render_http_evidence_lines

BOLA_CASE_TITLE = "BOLA/IDOR 범용 객체 수준 인가 점검"


def _cell(value: object) -> str:
    return (
        str(value)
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
        masked_transactions: Mapping[str, Mapping[str, Any]] | None = None,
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
            ("로그 경로", result.log_path),
        )
        lines.extend(f"| {label} | {_cell(value)} |" for label, value in metadata)
        lines.extend(["", "## 판정 요약", "", "| 판정 | 개수 |", "| --- | --- |"])
        for verdict, label in (
            (Verdict.PASS, "양호 PASS"),
            (Verdict.FAIL, "취약 FAIL"),
            (Verdict.REVIEW, "확인 필요 REVIEW"),
        ):
            count = sum(f.verdict == verdict for f in result.findings)
            lines.append(f"| {label} | {count} |")
        lines.extend(["", "## 점검 결과", ""])
        if not result.findings:
            lines.extend(["등록된 점검 결과가 없습니다.", ""])
        order = {Verdict.FAIL: 0, Verdict.REVIEW: 1, Verdict.PASS: 2}
        ordered = sorted(result.findings, key=lambda item: order[item.verdict])
        compact_bola = tuple(
            item for item in ordered
            if item.title == BOLA_CASE_TITLE and item.verdict is not Verdict.FAIL
        )
        summary_written = False
        bola_failure_number = 0
        for finding in ordered:
            if finding in compact_bola:
                if not summary_written:
                    lines.extend(_compact_bola_cases(compact_bola))
                    summary_written = True
                continue
            title = finding.title
            if finding.title == BOLA_CASE_TITLE:
                bola_failure_number += 1
                title = f"{title} — 취약 사례 {bola_failure_number}"
            lines.extend(
                [
                    f"### {_cell(title)}",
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
                lines.extend(
                    render_http_evidence_lines(
                        ref.call_id, tx, field=ref.field, quote=ref.quote
                    )
                )
            lines.extend(
                [
                    f"- 대상: {_cell(finding.target)}",
                    f"- 판단 근거: {_cell(finding.rationale)}",
                ]
            )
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
                if ref.quote and ref.call_id not in (masked_transactions or {}):
                    lines.append(
                        f"    - 인용 `{_cell(ref.field)}`: {_cell(mask_export_text(ref.quote))}"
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
        lines.extend(["## 모델 최종 응답", "", result.final_text, ""])
        return escape_markdown_controls("\n".join(lines))


def _compact_bola_cases(findings: tuple[Finding, ...]) -> list[str]:
    groups: dict[tuple[Verdict, str], list[Finding]] = defaultdict(list)
    for finding in findings:
        groups[(finding.verdict, finding.reason_code)].append(finding)
    lines = [
        f"### {BOLA_CASE_TITLE} 요약", "",
        f"- 개별 점검 결과: {len(findings)}건",
        "- PASS·REVIEW 반복 사례는 아래 표로 묶었습니다. 개별 증거는 실행 로그와 "
        "트랜잭션 기록에 보존됩니다.", "",
        "| 판정 | 사유 코드 | 건수 | 대표 대상 | 판단 요약 |",
        "| --- | --- | ---: | --- | --- |",
    ]
    verdict_order = {Verdict.REVIEW: 0, Verdict.PASS: 1}
    for (verdict, reason_code), items in sorted(
        groups.items(), key=lambda item: (verdict_order[item[0][0]], item[0][1])
    ):
        targets = list(dict.fromkeys(item.target for item in items))
        examples = targets[:3]
        target_text = "<br>".join(_cell(mask_export_text(target)) for target in examples)
        if len(targets) > len(examples):
            target_text += f"<br>외 {len(targets) - len(examples)}개"
        rationale = mask_export_text(items[0].rationale)
        if len(rationale) > 160:
            rationale = rationale[:157] + "..."
        lines.append(
            f"| {verdict.value} | {_cell(reason_code or '-')} | {len(items)} | "
            f"{target_text} | {_cell(rationale)} |"
        )
    lines.append("")
    return lines
