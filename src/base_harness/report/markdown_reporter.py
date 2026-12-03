"""실행 결과와 판정 근거를 한국어 Markdown으로 출력한다."""

import re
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


_STAGE_KEYS = ("status", "planned", "outside_plan", "unclassified", "total", "stages")
_COUNT_KEYS = ("outside_plan", "unclassified", "total")
_STAGE_FIELDS = ("collected", "expected", "missing", "excess")
_STATUSES = ("complete", "incomplete", "pending")
_PLANNED_RE = re.compile(r"[0-9]+/[0-9]+")


def _is_count(value: object) -> bool:
    return isinstance(value, int) and not isinstance(value, bool) and value >= 0


def _stage_summary(collection: object) -> dict[str, Any] | None:
    """단계 요약 형식과 생산자 집계 규칙을 모두 만족할 때만 반환한다.

    규칙(schemas/report-v2.schema.json `$defs.collection`과 SQLi 검증기 `stage_summary`):
    - planned는 "수집/계획" 문자열이고, 단계 collected 합 = 수집 수, expected 합 = 계획 수.
    - 단계마다 collected <= expected, missing = expected - collected.
    - excess는 계획 밖 시도의 일부이므로 excess 합 <= outside_plan.
    - 수집 + outside_plan + unclassified = total.
    - status가 complete면 수집 = 계획이고 누락이 없으며, incomplete면 수집 < 계획.
    """
    if not isinstance(collection, dict):
        return None
    status = collection.get("status")
    if status not in _STATUSES:
        return None
    planned = collection.get("planned")
    if not isinstance(planned, str) or not _PLANNED_RE.fullmatch(planned):
        return None
    try:
        numerator, denominator = (int(part) for part in planned.split("/"))
    except ValueError:  # e.g. beyond sys.get_int_max_str_digits(): malformed, keep rendering
        return None
    if numerator > denominator:
        return None
    if not all(_is_count(collection.get(key)) for key in _COUNT_KEYS):
        return None
    stages = collection.get("stages")
    if not isinstance(stages, dict) or not stages:
        return None
    collected_sum = expected_sum = excess_sum = missing_sum = 0
    for stage in stages.values():
        if not isinstance(stage, dict) or not all(_is_count(stage.get(k)) for k in _STAGE_FIELDS):
            return None
        if stage["collected"] > stage["expected"]:
            return None
        if stage["missing"] != stage["expected"] - stage["collected"]:
            return None
        collected_sum += stage["collected"]
        expected_sum += stage["expected"]
        excess_sum += stage["excess"]
        missing_sum += stage["missing"]
    if numerator + collection["outside_plan"] + collection["unclassified"] != collection["total"]:
        return None
    if collected_sum != numerator or expected_sum != denominator:
        return None
    if excess_sum > collection["outside_plan"]:
        return None
    if status == "complete" and (numerator != denominator or missing_sum):
        return None
    if status == "incomplete" and numerator == denominator:
        return None
    return collection


def _id_list_line(label: str, value: object) -> str | None:
    if not isinstance(value, dict):
        return None
    count, ids = value.get("count"), value.get("transaction_ids")
    if not _is_count(count) or not isinstance(ids, list) or count == 0:
        return None
    shown = ", ".join(_cell(item) for item in ids)
    run_id = _cell(value.get("worker_run_id", ""))
    if value.get("preview") is True or len(ids) < count:
        head = f"전체 {count}건 중 미리보기 {len(ids)}건"
    else:
        head = f"전체 {count}건"
    return f"  - {label}: {head} (worker run {run_id}): {shown}"


def _collection_lines(collection: object) -> list[str]:
    if not collection or not isinstance(collection, dict):
        return []
    if not any(key in collection for key in _STAGE_KEYS):
        return []
    summary = _stage_summary(collection)
    if summary is None:
        return ["- 계획 수집: 형식 불일치로 표시하지 않음"]
    lines = [
        "- 계획 수집: "
        f"{_cell(summary['status'])} · "
        f"계획 {_cell(summary['planned'])} · "
        f"계획 밖 {_cell(summary['outside_plan'])} · "
        f"미분류 {_cell(summary['unclassified'])} · "
        f"전체 {_cell(summary['total'])}"
    ]
    for name, stage in summary["stages"].items():
        lines.append(
            f"  - {_cell(name)}: {stage['collected']}/{stage['expected']} "
            f"(누락 {stage['missing']}, 초과 {stage['excess']})"
        )
    accounting = summary.get("accounting")
    accounting = accounting if isinstance(accounting, dict) else {}
    for label, value in (
        ("계획 이전 시도", summary.get("pre_plan_transactions")),
        ("계획 이전 수동 변조 의심 시도", summary.get("prior_probe_transactions")),
        ("계획 이후 기록 거래", accounting.get("recorded_after_plan")),
        ("실패 거래(증거 /execution/error)", accounting.get("failed_transactions")),
    ):
        line = _id_list_line(label, value)
        if line:
            lines.append(line)
    unmatched = accounting.get("planned_requests_without_matching_transaction")
    if _is_count(unmatched) and unmatched > 0:
        lines.append(
            f"  - 거래 기록 없는 계획 요청: {_cell(unmatched)}건 "
            "(반복 호출 가드 등으로 도구에 도달하지 않은 호출 포함 가능, 실패 거래와 별개)"
        )
    candidate = summary.get("candidate")
    if isinstance(candidate, dict) and isinstance(candidate.get("comparison"), str):
        counts = candidate.get("counts")
        if isinstance(counts, dict) and all(
            _is_count(counts.get(k))
            for k in ("worker_runs", "plans", "terminal_findings_constructed_in_process")
        ):
            lines.append(
                f"  - 후보 비교: {_cell(candidate['comparison'])} · "
                f"워커 실행 {_cell(counts['worker_runs'])} · "
                f"계획 {_cell(counts['plans'])} · "
                "검증기가 만든 종결 finding(이 프로세스, 공개 여부 미확인) "
                f"{_cell(counts['terminal_findings_constructed_in_process'])}"
            )
    return lines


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
            lines.extend(_collection_lines(finding.collection))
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
