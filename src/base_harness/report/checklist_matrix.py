"""Checklist coverage matrix: the host adapter between a finalized run and the pure reducer.

`checklist_pdf.evaluate_checklist_matrix` decides each row from explicit inputs. This module
supplies those inputs and nothing else decides:

  * Evidence is read only from the result being rendered: its finalized, effective
    `VulnerabilityRecord` rows and the `FindingAssessment` persisted with each one. A record
    written before assurance tiers keeps the reader state `not_recorded`; no tier is inferred
    for it. A detached `run-judge` document lives outside the run and is never read here.
  * A finding is attributed to an item only through the host table below (never a planner tag
    or an intent): its check must belong to exactly one family, and that family must match
    exactly one catalog title. Anything else stays unattributed and is counted, not copied.
  * No item-to-obligation mapping exists yet, so no row can reach PASS. An applicable item
    without an attributed, assessed FAIL is `REVIEW` / `unassessed`; its attributed findings
    are listed beneath it with their own verdict and tier as supporting evidence.

The matrix has no settlement authority: it is derived at render time and feeds no rule.
"""

from __future__ import annotations

import re
import unicodedata
from collections.abc import Callable, Mapping
from typing import Any

from base_harness.check_families import is_bola_check, is_file_download_check, is_xss_check
from base_harness.checklist_pdf import (
    ChecklistCatalog,
    ChecklistEvidenceInput,
    ChecklistItem,
    evaluate_checklist_matrix,
)
from base_harness.types import EngineRunResult, RevalidationStatus, VulnerabilityRecord
from base_harness.verdict_tiers import read_assurance_tier

from .summary import detail_unavailable

CHECKLIST_MATRIX_TITLE = "점검 기준표 항목별 결과 (Checklist Coverage Matrix)"
CHECKLIST_BINDING_VERSION = "checklist-binding-v1"
MAX_ROW_EVIDENCE = 8
_VERDICTS = ("PASS", "FAIL", "REVIEW", "NOT_APPLICABLE")
_DISPUTED = (RevalidationStatus.REFUTED, RevalidationStatus.INCONCLUSIVE)


def _is_sqli_check(check: str) -> bool:
    words = re.findall(r"[^\W_]+", unicodedata.normalize("NFKC", check).casefold())
    return "sqli" in words or "sqlinjection" in "".join(words)


# checklist-binding-v1: (family, pattern over the NFKC whitespace-free title, check predicate).
_BINDINGS: tuple[tuple[str, re.Pattern[str], Callable[[str], bool]], ...] = (
    ("sqli", re.compile(r"SQLInjection|SQL인젝션", re.IGNORECASE), _is_sqli_check),
    ("xss", re.compile(r"크로스사이트스크립팅"), is_xss_check),
    ("file_download", re.compile(r"^파일다운로드"), is_file_download_check),
    ("bola", re.compile(r"소유주검증$|^부적절한이용자인가"), is_bola_check),
)


def strip_control_format(text: str) -> str:
    """Drop control (Cc) and format (Cf) characters; tab and line breaks become a space."""
    return "".join(
        " " if ch in "\t\n\r" else ch
        for ch in text
        if ch in "\t\n\r" or unicodedata.category(ch) not in ("Cc", "Cf")
    )


def display_text(value: Any, limit: int = 240) -> str:
    """Catalog text as shown to a reader: one bounded line without control/format characters."""
    text = " ".join(strip_control_format(str(value)).split())
    return text if len(text) <= limit else text[: limit - 1] + "…"


def checklist_binding(catalog: ChecklistCatalog) -> dict[str, Any]:
    """What a run keeps of its bound catalog: provenance and the row index, no cell bodies.

    This is the value of `EngineRunResult.checklist`. Descriptions and mapping columns stay in
    the run directory's catalog file; `catalog_digest` still identifies the full catalog.
    """
    return {
        "schema_version": catalog.schema_version,
        "source_name": display_text(catalog.source_name),
        "pdf_sha256": catalog.pdf_sha256,
        "catalog_digest": catalog.catalog_digest,
        "page_count": catalog.page_count,
        "target_kind": catalog.target_kind,
        "items": [
            {
                "item_id": display_text(item.item_id, 64),
                "section": display_text(item.section, 64),
                "number": display_text(item.number, 16),
                "title": display_text(item.title),
                "pages": list(item.pages),
                "scope": item.scope,
                "applicable": item.applicable,
                "inapplicable_reason": item.inapplicable_reason,
            }
            for item in catalog.items
        ],
    }


def _row_index(binding: Mapping[str, Any]) -> ChecklistCatalog:
    """The reducer's view of a kept binding (identity, title, pages and applicability only)."""
    items = tuple(
        ChecklistItem(
            item_id=str(item["item_id"]),
            section=str(item["section"]),
            number=str(item["number"]),
            title=str(item["title"]),
            description="",
            web_mapping="",
            mobile_mapping="",
            pages=tuple(int(page) for page in item["pages"]),
            scope=item["scope"],
            applicable=item["applicable"] is True,
            inapplicable_reason=item.get("inapplicable_reason"),
        )
        for item in binding["items"]
    )
    if len({item.item_id for item in items}) != len(items):
        raise ValueError("duplicate checklist item id")
    return ChecklistCatalog(
        str(binding["source_name"]),
        str(binding["pdf_sha256"]),
        int(binding["page_count"]),
        binding["target_kind"],
        items,
    )


def _family_items(catalog: ChecklistCatalog) -> dict[str, str]:
    """Family -> the one item whose title it names. Two matching controls bind neither."""
    owners: dict[str, str] = {}
    for family, pattern, _ in _BINDINGS:
        hits = [
            item.item_id
            for item in catalog.items
            if pattern.search("".join(unicodedata.normalize("NFKC", item.title).split()))
        ]
        if len(hits) == 1:
            owners[family] = hits[0]
    return owners


def _evidence_input(vuln: VulnerabilityRecord, owners: Mapping[str, str]) -> ChecklistEvidenceInput:
    finding = vuln.finding
    verdict = finding.verdict.value
    refs = tuple(dict.fromkeys(ref for ref in map(str, vuln.snapshot_ids) if ref.strip()))
    families = [family for family, _, belongs in _BINDINGS if belongs(finding.check)]
    item_id = owners.get(families[0]) if len(families) == 1 else None
    if vuln.revalidation_status in _DISPUTED or (verdict == "FAIL" and not refs):
        # A disputed finding, or a FAIL with no stored snapshot behind it, decides no item.
        item_id = None
    scope = vuln.assessment.derived_scope.get("claim_scope") if vuln.assessment else None
    return ChecklistEvidenceInput(
        finding_id=vuln.vulnerability_id,
        item_ids=(item_id,) if item_id is not None else (),
        check=finding.check,
        verdict=verdict,
        # The persisted tier as it is; `not_recorded` for a record without an assessment.
        assurance_tier=read_assurance_tier(vuln),
        scope_summary=display_text(scope, 200) if isinstance(scope, str) else "",
        evidence_refs=refs,
    )


def checklist_evidence(
    result: EngineRunResult, catalog: ChecklistCatalog
) -> tuple[ChecklistEvidenceInput, ...]:
    """One reducer input per finalized vulnerability record of this result, in record order."""
    owners = _family_items(catalog)
    return tuple(_evidence_input(vuln, owners) for vuln in result.vulnerabilities)


def checklist_matrix(result: EngineRunResult) -> dict[str, Any] | None:
    """The public matrix of a run with a bound checklist; None for every other run."""
    binding = result.checklist
    if binding is None:
        return None
    catalog = _row_index(binding)
    evidence = checklist_evidence(result, catalog)
    matrix = evaluate_checklist_matrix(catalog, evidence)
    rows = []
    for row in matrix.rows:
        rows.append({
            "item_id": row.item_id,
            "section": row.section,
            "title": row.title,
            "pages": list(row.pages),
            "verdict": row.verdict,
            "assurance_tier": row.assurance_tier,
            "reason_code": row.reason_code,
            "supporting_evidence": [
                {
                    "finding_id": item["finding_id"],
                    "check": item["check"],
                    "verdict": item["verdict"],
                    "assurance_tier": item["assurance_tier"],
                    "scope_summary": item["scope_summary"],
                    "evidence_refs": list(item["evidence_refs"]),
                }
                for item in row.supporting_evidence[:MAX_ROW_EVIDENCE]
            ],
            "supporting_evidence_omitted_count": max(
                0, len(row.supporting_evidence) - MAX_ROW_EVIDENCE
            ),
        })
    return {
        "title": CHECKLIST_MATRIX_TITLE,
        "binding_version": CHECKLIST_BINDING_VERSION,
        "source_name": binding["source_name"],
        "pdf_sha256": binding["pdf_sha256"],
        "catalog_digest": binding["catalog_digest"],
        "target_kind": binding["target_kind"],
        "summary": {
            verdict: sum(1 for row in rows if row["verdict"] == verdict) for verdict in _VERDICTS
        },
        # False when this result was restored from a publication without finding rows: the
        # matrix then states no evidence, which is not the same as none having been recorded.
        "finding_detail_available": not detail_unavailable(result),
        "unattributed_finding_count": sum(1 for item in evidence if not item.item_ids),
        "rows": rows,
    }


def checklist_lines(result: EngineRunResult, cell: Callable[[Any], str]) -> list[str]:
    """Markdown section of the matrix; empty for a run without a bound checklist."""
    matrix = checklist_matrix(result)
    if matrix is None:
        return []
    tally = matrix["summary"]
    lines = [
        "", f"## {CHECKLIST_MATRIX_TITLE}", "",
        f"- **기준표:** `{cell(matrix['source_name'])}` "
        f"(pdf sha256 `{cell(matrix['pdf_sha256'])}`, "
        f"catalog `{cell(matrix['catalog_digest'])}`, "
        f"target_kind `{cell(matrix['target_kind'])}`)",
        "- **집계:** " + " / ".join(f"{verdict} {tally[verdict]}" for verdict in _VERDICTS)
        + f" · 항목에 귀속되지 않은 finding {matrix['unattributed_finding_count']}",
        "- **읽는 법:** `REVIEW` / `unassessed`는 호스트가 항목 전체 범위를 검증하지 못했다는 "
        "뜻이며 적합 판정이 아니다. supporting_evidence의 finding은 항목 일부 범위에 대한 참고 "
        "증거이고, 함께 적힌 판정과 등급은 그 finding 자체의 것이다. `NOT_APPLICABLE`은 "
        "target_kind에 해당하지 않는 항목이며 증거가 있어도 판정하지 않는다. 이 표는 실행의 "
        "정산 판정과 종료 코드에 영향을 주지 않는다.",
    ]
    if not matrix["finding_detail_available"]:
        lines.append("- **주의:** 이 게시본에는 finding 상세가 없어 증거 칸이 비어 있다.")
    lines.extend([
        "",
        "| item_id | section | title | verdict | assurance_tier | supporting_evidence |",
        "| --- | --- | --- | --- | --- | --- |",
    ])
    for row in matrix["rows"]:
        shown = [
            f"`{cell(item['finding_id'])}` {cell(item['check'])} · {cell(item['verdict'])} · "
            f"{cell(item['assurance_tier'])}"
            + (f" · {cell(item['scope_summary'])}" if item["scope_summary"] else "")
            for item in row["supporting_evidence"]
        ]
        if row["supporting_evidence_omitted_count"]:
            shown.append(f"외 {row['supporting_evidence_omitted_count']}건")
        lines.append(
            f"| {cell(row['item_id'])} | {cell(row['section'])} | {cell(row['title'])} | "
            f"{row['verdict']} | {row['assurance_tier']} | {'<br>'.join(shown) or '-'} |"
        )
    return lines


__all__ = [
    "CHECKLIST_BINDING_VERSION",
    "CHECKLIST_MATRIX_TITLE",
    "checklist_binding",
    "checklist_evidence",
    "checklist_lines",
    "checklist_matrix",
    "display_text",
    "strip_control_format",
]
