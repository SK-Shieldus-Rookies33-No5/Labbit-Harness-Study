"""Markdown presentation of individual finding and contract verdicts."""

from __future__ import annotations

from html import escape

from base_harness.redaction import sanitize_output_text
from base_harness.types import EngineRunResult, VulnerabilityRecord
from base_harness.verdict_tiers import LLM_VERDICT_NOT_ADMITTED, read_assurance_tier

AI_CANDIDATE = "AI_CANDIDATE (AI 추정·미검증)"
_FAIL = "취약 (FAIL)"
_REVIEW = "미확인 (REVIEW)"
_PASS = "양호 (PASS)"


def is_ai_candidate(record: VulnerabilityRecord) -> bool:
    return record.finding.verdict.value == "REVIEW" and (
        record.finding.reason_code == LLM_VERDICT_NOT_ADMITTED
        or read_assurance_tier(record) == "llm_assessed"
    )


def target_summary_lines(result: EngineRunResult) -> list[str]:
    """Summarize issued decisions without inferring verification for legacy findings."""
    rows = []

    def add(
        target: str,
        check: str,
        verdict: str,
        tier: str,
        reason: str,
        row_id: str,
        *,
        candidate: bool = False,
    ) -> None:
        verified = tier in {"specialist_verifier", "host_contract"}
        if candidate:
            rank, label = 1, AI_CANDIDATE
        elif verdict == "REVIEW":
            rank, label = 2, _REVIEW
        elif verified and verdict == "FAIL":
            rank, label = 0, _FAIL
        elif verified and verdict == "PASS":
            rank, label = 3, _PASS
        else:
            # Keep the issued verdict visible for LLM and pre-tier PASS/FAIL records.
            rank, label = 2, verdict
        cells = tuple(_summary_cell(value) for value in (target, check, label, tier, reason))
        rows.append(((rank, cells[0], cells[1], row_id), cells))

    for record in result.vulnerabilities:
        finding = record.finding
        add(
            finding.target,
            finding.check,
            finding.verdict.value,
            read_assurance_tier(record),
            finding.reason_code or finding.rationale,
            record.vulnerability_id,
            candidate=is_ai_candidate(record),
        )

    contract = result.contract or {}
    for item in contract.get("items", ()):
        if item.get("verdict") in {"PASS", "FAIL", "REVIEW"}:
            # Public contract items identify the catalog and rule, without an endpoint URL.
            item_id = item.get("id") or item.get("item_id", "")
            add(
                item.get("target") or contract.get("catalog_id") or "계약 범위",
                item.get("title") or item.get("kind") or item_id,
                item["verdict"],
                "host_contract",
                item.get("reason") or item.get("claim", ""),
                item_id,
            )

    lines = ["", "## 점검 대상별 결과 요약", ""]
    # Imported here: .summary imports this module. An abbreviated publication omits its
    # finding rows, so an empty table must not read as a known absence of results.
    from .summary import detail_unavailable

    omitted = detail_unavailable(result)
    if not rows:
        lines.append(
            "Finding 상세가 이 게시본에 없습니다 (미게시)." if omitted else "기록된 점검 결과 없음."
        )
        return lines
    show_tier = result.assurance_policy is not None or any(
        cells[3] != "not_recorded" for _, cells in rows
    )
    columns = ("점검 대상", "점검 항목", "결과", "검증 등급", "사유/근거")

    def table_line(cells: tuple[str, ...]) -> str:
        visible = cells if show_tier else (*cells[:3], cells[4])
        return "| " + " | ".join(visible) + " |"

    lines.extend((table_line(columns), table_line(("---",) * len(columns))))
    lines.extend(table_line(cells) for _, cells in sorted(rows))
    if omitted:
        lines.extend(
            ["", "Finding 행은 이 게시본에 없습니다 (미게시); 위 표는 계약 점검 항목만 보입니다."]
        )
    return lines


def _summary_cell(value: str) -> str:
    text = " ".join(sanitize_output_text(value).split())
    if len(text) > 96:
        text = text[:95] + "…"
    return escape(text, quote=False).replace("\\", "\\\\").replace("|", "\\|") or "—"
