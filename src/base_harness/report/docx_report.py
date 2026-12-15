"""Zero-dependency monochrome OOXML (.docx) report generator.

Builds a clean, formal, black-and-white table-based Microsoft Word (.docx) security
report directly from an ``EngineRunResult``, a published ``run-report.json`` dict, or
a completed ``run_dir`` containing ``run.sqlite3`` (and optional
``judge/judge_assessment.json``). Uses only Python's standard library.
"""
# ruff: noqa: E501

from __future__ import annotations

import argparse
import io
import json
import re
import sys
import zipfile
from collections import defaultdict
from collections.abc import Mapping, Sequence
from pathlib import Path
from typing import Any
from xml.sax.saxutils import escape as xml_escape

from base_harness.redaction import sanitize_output_text
from base_harness.types import CitedObservation, EngineRunResult

from .exporter import _report_payload, atomic_write_bytes, mask_export_mapping
from .html_report import (
    _assurance_tier,
    _extract_body_text,
    _format_headers,
    _format_int,
    _http_summary_parts,
    _sort_key_vuln,
    _verdict_category,
    load_run_dir_report,
)

RUN_REPORT_DOCX_NAME = "run-report.docx"
DOCX_MIME_TYPE = "application/vnd.openxmlformats-officedocument.wordprocessingml.document"
_MAX_DOCX_BODY_CHARS = 2_000
_ZIP_FIXED_DATE_TIME = (2026, 1, 1, 0, 0, 0)
# XML 1.0 forbids NUL and most C0 control characters except TAB (0x09), LF (0x0A), CR (0x0D).
_XML_ILLEGAL_RE = re.compile(r"[\x00-\x08\x0b\x0c\x0e-\x1f\x7f-\x84\x86-\x9f\ud800-\udfff]")

_CONTENT_TYPES_XML = """<?xml version="1.0" encoding="UTF-8" standalone="yes"?>
<Types xmlns="http://schemas.openxmlformats.org/package/2006/content-types">
  <Default Extension="rels" ContentType="application/vnd.openxmlformats-package.relationships+xml"/>
  <Default Extension="xml" ContentType="application/xml"/>
  <Override PartName="/word/document.xml" ContentType="application/vnd.openxmlformats-officedocument.wordprocessingml.document.main+xml"/>
  <Override PartName="/word/styles.xml" ContentType="application/vnd.openxmlformats-officedocument.wordprocessingml.styles+xml"/>
</Types>
"""

_RELS_XML = """<?xml version="1.0" encoding="UTF-8" standalone="yes"?>
<Relationships xmlns="http://schemas.openxmlformats.org/package/2006/relationships">
  <Relationship Id="rId1" Type="http://schemas.openxmlformats.org/officeDocument/2006/relationships/officeDocument" Target="word/document.xml"/>
</Relationships>
"""

_DOC_RELS_XML = """<?xml version="1.0" encoding="UTF-8" standalone="yes"?>
<Relationships xmlns="http://schemas.openxmlformats.org/package/2006/relationships">
  <Relationship Id="rId1" Type="http://schemas.openxmlformats.org/officeDocument/2006/relationships/styles" Target="styles.xml"/>
</Relationships>
"""

_STYLES_XML = """<?xml version="1.0" encoding="UTF-8" standalone="yes"?>
<w:styles xmlns:w="http://schemas.openxmlformats.org/wordprocessingml/2006/main">
  <w:docDefaults>
    <w:rPrDefault>
      <w:rPr>
        <w:rFonts w:ascii="Malgun Gothic" w:hAnsi="Malgun Gothic" w:eastAsia="Malgun Gothic" w:cs="Malgun Gothic"/>
        <w:color w:val="111111"/>
        <w:sz w:val="19"/>
        <w:szCs w:val="19"/>
      </w:rPr>
    </w:rPrDefault>
    <w:pPrDefault>
      <w:pPr>
        <w:spacing w:after="60" w:line="276" w:lineRule="auto"/>
      </w:pPr>
    </w:pPrDefault>
  </w:docDefaults>
  <w:style w:type="paragraph" w:default="1" w:styleId="Normal">
    <w:name w:val="Normal"/>
  </w:style>
  <w:style w:type="paragraph" w:styleId="ReportTitle">
    <w:name w:val="ReportTitle"/>
    <w:basedOn w:val="Normal"/>
    <w:pPr>
      <w:spacing w:before="0" w:after="80"/>
      <w:pBdr><w:bottom w:val="single" w:sz="12" w:space="6" w:color="111111"/></w:pBdr>
    </w:pPr>
    <w:rPr><w:b/><w:sz w:val="34"/><w:szCs w:val="34"/></w:rPr>
  </w:style>
  <w:style w:type="paragraph" w:styleId="Heading1">
    <w:name w:val="heading 1"/>
    <w:basedOn w:val="Normal"/>
    <w:pPr>
      <w:keepNext/>
      <w:spacing w:before="240" w:after="100"/>
      <w:pBdr><w:bottom w:val="single" w:sz="8" w:space="4" w:color="111111"/></w:pBdr>
    </w:pPr>
    <w:rPr><w:b/><w:sz w:val="24"/><w:szCs w:val="24"/></w:rPr>
  </w:style>
  <w:style w:type="paragraph" w:styleId="Heading2">
    <w:name w:val="heading 2"/>
    <w:basedOn w:val="Normal"/>
    <w:pPr>
      <w:keepNext/>
      <w:spacing w:before="180" w:after="60"/>
    </w:pPr>
    <w:rPr><w:b/><w:sz w:val="21"/><w:szCs w:val="21"/></w:rPr>
  </w:style>
</w:styles>
"""


def _clean_text(value: Any, *, redact_paths: bool = False) -> str:
    if value is None:
        return ""
    masked = sanitize_output_text(str(value), redact_paths=redact_paths)
    return _XML_ILLEGAL_RE.sub("", masked).replace("\r\n", "\n").replace("\r", "\n")


def _xml_text_runs(text: str, *, bold: bool = False, mono: bool = False, size_half_pt: int | None = None, color: str | None = None) -> str:
    rpr_parts: list[str] = []
    if mono:
        rpr_parts.append('<w:rFonts w:ascii="Consolas" w:hAnsi="Consolas" w:eastAsia="Malgun Gothic" w:cs="Consolas"/>')
    if bold:
        rpr_parts.append("<w:b/>")
    if size_half_pt is not None:
        rpr_parts.append(f'<w:sz w:val="{size_half_pt}"/><w:szCs w:val="{size_half_pt}"/>')
    if color is not None:
        rpr_parts.append(f'<w:color w:val="{color}"/>')
    rpr = f"<w:rPr>{''.join(rpr_parts)}</w:rPr>" if rpr_parts else ""

    lines = text.split("\n")
    pieces: list[str] = []
    for idx, line in enumerate(lines):
        if idx > 0:
            pieces.append("<w:br/>")
        pieces.append(f'<w:t xml:space="preserve">{xml_escape(line)}</w:t>')
    return f"<w:r>{rpr}{''.join(pieces)}</w:r>"


def _p(
    text: str,
    *,
    style: str | None = None,
    bold: bool = False,
    mono: bool = False,
    size_half_pt: int | None = None,
    color: str | None = None,
    align: str | None = None,
    space_after: int | None = None,
) -> str:
    ppr_parts: list[str] = []
    if style:
        ppr_parts.append(f'<w:pStyle w:val="{style}"/>')
    if align:
        ppr_parts.append(f'<w:jc w:val="{align}"/>')
    if space_after is not None:
        ppr_parts.append(f'<w:spacing w:before="0" w:after="{space_after}" w:line="240" w:lineRule="auto"/>')
    ppr = f"<w:pPr>{''.join(ppr_parts)}</w:pPr>" if ppr_parts else ""
    return f"<w:p>{ppr}{_xml_text_runs(text, bold=bold, mono=mono, size_half_pt=size_half_pt, color=color)}</w:p>"


def _cell(
    text: str,
    *,
    width_dxa: int,
    header: bool = False,
    bold: bool = False,
    mono: bool = False,
    align: str | None = None,
    colspan: int = 1,
    shade: str | None = None,
    size_half_pt: int = 17,
) -> str:
    tcpr_parts = [f'<w:tcW w:w="{width_dxa}" w:type="dxa"/>']
    if colspan > 1:
        tcpr_parts.append(f'<w:gridSpan w:val="{colspan}"/>')
    fill = shade if shade is not None else ("F2F2F2" if header else None)
    if fill:
        tcpr_parts.append(f'<w:shd w:val="clear" w:color="auto" w:fill="{fill}"/>')
    tcpr_parts.append(
        '<w:tcMar>'
        '<w:top w:w="80" w:type="dxa"/>'
        '<w:bottom w:w="80" w:type="dxa"/>'
        '<w:left w:w="110" w:type="dxa"/>'
        '<w:right w:w="110" w:type="dxa"/>'
        "</w:tcMar>"
    )
    tcpr_parts.append('<w:vAlign w:val="top"/>')
    para = _p(
        text,
        bold=header or bold,
        mono=mono,
        size_half_pt=size_half_pt,
        align=align,
        space_after=0,
    )
    return f"<w:tc><w:tcPr>{''.join(tcpr_parts)}</w:tcPr>{para}</w:tc>"


def _table(col_widths: Sequence[int], rows_xml: Sequence[str]) -> str:
    total_w = sum(col_widths)
    grid = "".join(f'<w:gridCol w:w="{w}"/>' for w in col_widths)
    return (
        "<w:tbl>"
        "<w:tblPr>"
        f'<w:tblW w:w="{total_w}" w:type="dxa"/>'
        '<w:tblLayout w:type="fixed"/>'
        "<w:tblBorders>"
        '<w:top w:val="single" w:sz="10" w:space="0" w:color="111111"/>'
        '<w:bottom w:val="single" w:sz="10" w:space="0" w:color="111111"/>'
        '<w:left w:val="single" w:sz="4" w:space="0" w:color="CCCCCC"/>'
        '<w:right w:val="single" w:sz="4" w:space="0" w:color="CCCCCC"/>'
        '<w:insideH w:val="single" w:sz="4" w:space="0" w:color="CCCCCC"/>'
        '<w:insideV w:val="single" w:sz="4" w:space="0" w:color="CCCCCC"/>'
        "</w:tblBorders>"
        "</w:tblPr>"
        f"<w:tblGrid>{grid}</w:tblGrid>"
        f"{''.join(rows_xml)}"
        "</w:tbl>"
    )


def _row(
    cells_xml: Sequence[str], *, is_header: bool = False, allow_split: bool = False
) -> str:
    trpr_parts: list[str] = []
    if not allow_split:
        trpr_parts.append("<w:cantSplit/>")
    if is_header:
        trpr_parts.append("<w:tblHeader/>")
    trpr = f"<w:trPr>{''.join(trpr_parts)}</w:trPr>" if trpr_parts else ""
    return f"<w:tr>{trpr}{''.join(cells_xml)}</w:tr>"


def _verdict_label(category: str, verdict: str, tier: str) -> str:
    if category == "verified_fail":
        base = "확정 FAIL"
    elif category == "llm_fail":
        base = "LLM FAIL"
    elif category == "review":
        base = "REVIEW"
    elif category == "pass":
        base = "PASS"
    else:
        base = verdict or "UNKNOWN"
    return f"{base} ({tier})" if tier else base


def _token_usage_blocks(doc: Mapping[str, Any]) -> list[str]:
    usage = doc.get("token_usage")
    if not isinstance(usage, Mapping):
        return []
    total = usage.get("total")
    if not isinstance(total, Mapping):
        return []
    total_all = int(total.get("total_tokens", 0) or 0)

    def _hit(bucket: Mapping[str, Any]) -> str:
        prompt = int(bucket.get("prompt_tokens", 0) or 0)
        cached = int(bucket.get("cached_tokens", 0) or 0)
        if prompt <= 0 or cached <= 0:
            return _format_int(cached)
        return f"{cached:,} ({cached / prompt * 100.0:.1f}%)"

    def _share(bucket: Mapping[str, Any]) -> str:
        tot = int(bucket.get("total_tokens", 0) or 0)
        if total_all <= 0:
            return _format_int(tot)
        return f"{tot:,} ({tot / total_all * 100.0:.1f}%)"

    # Total usable A4 width = 9920 dxa (11906 - 2*993 margins)
    widths = (1920, 1500, 1900, 1400, 1400, 1800)
    rows = [
        _row(
            [
                _cell("구분", width_dxa=widths[0], header=True),
                _cell("입력 토큰", width_dxa=widths[1], header=True, align="right"),
                _cell("캐시 읽기 (적중률)", width_dxa=widths[2], header=True, align="right"),
                _cell("캐시 쓰기", width_dxa=widths[3], header=True, align="right"),
                _cell("출력 토큰", width_dxa=widths[4], header=True, align="right"),
                _cell("합계 (비중)", width_dxa=widths[5], header=True, align="right"),
            ],
            is_header=True,
        )
    ]
    for label, key in (("전체 (합계)", "total"), ("계획기 (Planner)", "planner"), ("워커 (Workers)", "workers")):
        bucket = usage.get(key)
        if not isinstance(bucket, Mapping):
            continue
        is_tot = key == "total"
        shade = "F7F7F7" if is_tot else None
        rows.append(
            _row(
                [
                    _cell(label, width_dxa=widths[0], bold=is_tot, shade=shade),
                    _cell(_format_int(bucket.get("prompt_tokens", 0)), width_dxa=widths[1], align="right", bold=is_tot, shade=shade),
                    _cell(_hit(bucket), width_dxa=widths[2], align="right", bold=is_tot, shade=shade),
                    _cell(_format_int(bucket.get("cache_creation_tokens", 0)), width_dxa=widths[3], align="right", bold=is_tot, shade=shade),
                    _cell(_format_int(bucket.get("completion_tokens", 0)), width_dxa=widths[4], align="right", bold=is_tot, shade=shade),
                    _cell(_share(bucket), width_dxa=widths[5], align="right", bold=True, shade=shade),
                ]
            )
        )

    blocks = [_p("2. LLM 토큰 사용 통계", style="Heading1"), _table(widths, rows)]

    by_round = doc.get("token_usage_by_round")
    if isinstance(by_round, Mapping) and by_round:
        sortable: list[tuple[int, Mapping[str, Any]]] = []
        for k, v in by_round.items():
            if not isinstance(v, Mapping):
                continue
            try:
                sortable.append((int(k), v))
            except (TypeError, ValueError):
                continue
        if sortable:
            r_widths = (1020, 2100, 1400, 2100, 1400, 1900)
            r_rows = [
                _row(
                    [
                        _cell("라운드", width_dxa=r_widths[0], header=True),
                        _cell("플래너 입력/캐시", width_dxa=r_widths[1], header=True, align="right"),
                        _cell("플래너 출력", width_dxa=r_widths[2], header=True, align="right"),
                        _cell("워커 입력/캐시", width_dxa=r_widths[3], header=True, align="right"),
                        _cell("워커 출력", width_dxa=r_widths[4], header=True, align="right"),
                        _cell("합계", width_dxa=r_widths[5], header=True, align="right"),
                    ],
                    is_header=True,
                )
            ]
            for r_idx, r_val in sorted(sortable):
                p_b = r_val.get("planner") if isinstance(r_val.get("planner"), Mapping) else {}
                w_b = r_val.get("workers") if isinstance(r_val.get("workers"), Mapping) else {}
                t_b = r_val.get("total") if isinstance(r_val.get("total"), Mapping) else {}
                p_in = _hit(p_b) if int(p_b.get("cached_tokens", 0) or 0) else _format_int(p_b.get("prompt_tokens", 0))
                w_in = _hit(w_b) if int(w_b.get("cached_tokens", 0) or 0) else _format_int(w_b.get("prompt_tokens", 0))
                r_rows.append(
                    _row(
                        [
                            _cell(f"R{r_idx}", width_dxa=r_widths[0]),
                            _cell(p_in, width_dxa=r_widths[1], align="right"),
                            _cell(_format_int(p_b.get("completion_tokens", 0)), width_dxa=r_widths[2], align="right"),
                            _cell(w_in, width_dxa=r_widths[3], align="right"),
                            _cell(_format_int(w_b.get("completion_tokens", 0)), width_dxa=r_widths[4], align="right"),
                            _cell(_format_int(t_b.get("total_tokens", 0)), width_dxa=r_widths[5], align="right", bold=True),
                        ]
                    )
                )
            blocks.append(_p(f"라운드별 토큰 사용량 ({len(sortable)}개 라운드)", style="Heading2"))
            blocks.append(_table(r_widths, r_rows))
    return blocks


def render_report_docx_from_payload(
    report_doc: Mapping[str, Any],
    *,
    judge_doc: Mapping[str, Any] | None = None,
) -> bytes:
    """Render a self-contained monochrome OOXML (.docx) security report from a report JSON dict."""
    doc = mask_export_mapping(report_doc)
    judge_masked = mask_export_mapping(judge_doc) if isinstance(judge_doc, Mapping) else None

    run_id = _clean_text(doc.get("run_id", "unknown"))
    status = _clean_text(doc.get("status", ""))
    stop_reason = _clean_text(doc.get("stop_reason", ""))
    objective_outcome = _clean_text(doc.get("objective_outcome", ""))
    started_at = _clean_text(doc.get("started_at", ""))
    ended_at = _clean_text(doc.get("ended_at", ""))
    objective_obj = doc.get("objective")
    objective_text = _clean_text(
        objective_obj.get("objective", "") if isinstance(objective_obj, Mapping) else objective_obj
    )
    final_synthesis = _clean_text(doc.get("final_synthesis", ""))

    state = doc.get("state") if isinstance(doc.get("state"), Mapping) else {}
    round_index = state.get("round_index", 0)
    intents_executed = state.get("intents_executed", 0)
    steps_used = state.get("steps_used", 0)
    planner_steps = state.get("planner_steps_used", 0)
    tool_calls_used = state.get("tool_calls_used", 0)
    planner_tool_calls = state.get("planner_tool_calls_used", 0)

    raw_vulns = doc.get("vulnerabilities")
    vulns_list: list[Mapping[str, Any]] = (
        [v for v in raw_vulns if isinstance(v, Mapping)] if isinstance(raw_vulns, list) else []
    )
    raw_snaps = doc.get("evidence_snapshots")
    snaps_list: list[Mapping[str, Any]] = (
        [s for s in raw_snaps if isinstance(s, Mapping)] if isinstance(raw_snaps, list) else []
    )

    # Sequential evidence numbering E-001, E-002, ...
    sid_to_code: dict[str, str] = {}
    code_to_snap: dict[str, Mapping[str, Any] | None] = {}
    tx_to_ev_codes: dict[str, list[str]] = defaultdict(list)

    def _register_snapshot(sid: str, snap: Mapping[str, Any] | None) -> str:
        if sid in sid_to_code:
            return sid_to_code[sid]
        code = f"E-{len(sid_to_code) + 1:03d}"
        sid_to_code[sid] = code
        code_to_snap[code] = snap
        if isinstance(snap, Mapping):
            tx_id = str(snap.get("transaction_id") or "")
            if tx_id:
                tx_to_ev_codes[tx_id].append(code)
        return code

    for snap in snaps_list:
        sid = str(snap.get("snapshot_id") or "")
        if sid:
            _register_snapshot(sid, snap)

    sorted_vulns = sorted(enumerate(vulns_list), key=_sort_key_vuln)
    for _orig_idx, v in sorted_vulns:
        for sid in v.get("snapshot_ids") or ():
            sid_str = str(sid)
            if sid_str and sid_str not in sid_to_code:
                _register_snapshot(sid_str, None)

    counts = {"verified_fail": 0, "llm_fail": 0, "review": 0, "pass": 0, "other": 0}
    ev_backrefs: dict[str, list[str]] = defaultdict(list)
    vuln_entries: list[dict[str, Any]] = []

    for seq, (_orig_idx, v) in enumerate(sorted_vulns, start=1):
        v_code = f"V-{seq:03d}"
        category = _verdict_category(v)
        counts[category] = counts.get(category, 0) + 1
        finding = v.get("finding") if isinstance(v.get("finding"), Mapping) else {}
        verdict = _clean_text(finding.get("verdict", "")).upper()
        tier = _clean_text(_assurance_tier(v))
        check = _clean_text(finding.get("check", ""))
        title = _clean_text(finding.get("title", "")) or check
        target = _clean_text(finding.get("target", ""))
        reason_code = _clean_text(finding.get("reason_code", ""))
        rationale = _clean_text(finding.get("rationale", ""))
        remediation = _clean_text(finding.get("remediation", ""))
        missing_ev = finding.get("missing_evidence")
        missing_list = [_clean_text(m) for m in missing_ev] if isinstance(missing_ev, list) else []

        ev_codes: list[str] = []
        seen_ev: set[str] = set()
        for sid in v.get("snapshot_ids") or ():
            code = sid_to_code.get(str(sid))
            if code and code not in seen_ev:
                seen_ev.add(code)
                ev_codes.append(code)
                ev_backrefs[code].append(f"{v_code} ({check} · {verdict})")

        vuln_entries.append(
            {
                "code": v_code,
                "category": category,
                "label": _verdict_label(category, verdict, tier),
                "check": check,
                "title": title,
                "target": target,
                "reason_code": reason_code,
                "rationale": rationale,
                "remediation": remediation,
                "missing": missing_list,
                "vuln_id": _clean_text(v.get("vulnerability_id", "")),
                "intent_id": _clean_text(v.get("intent_id", "")),
                "status": _clean_text(v.get("status", "")),
                "reval": _clean_text(v.get("revalidation_status", "")),
                "ev_codes": ev_codes,
            }
        )

    # Judge summary & items
    judge_fail_count = 0
    judge_items: list[dict[str, Any]] = []
    judge_summary_line = ""
    if isinstance(judge_masked, Mapping):
        assessments = judge_masked.get("assessments")
        if not isinstance(assessments, list):
            assessments = []
        j_sum = judge_masked.get("summary") if isinstance(judge_masked.get("summary"), Mapping) else {}
        j_verdicts = j_sum.get("verdicts") if isinstance(j_sum.get("verdicts"), Mapping) else {}
        judge_fail_count = int(j_verdicts.get("FAIL", 0) or 0)
        j_review = int(j_verdicts.get("REVIEW", 0) or 0)
        j_pass = int(j_verdicts.get("PASS", 0) or 0)
        j_elig = int(j_sum.get("eligible_items", len(assessments)) or 0)
        judge_summary_line = (
            f"FAIL {judge_fail_count}건 · REVIEW {j_review}건 · PASS {j_pass}건 "
            f"(심사 대상 {j_elig}건). 사후 Judge 판정은 참고용이며 결정론적 정산(settlement)을 변경하지 않습니다."
        )
        order = {"FAIL": 0, "REVIEW": 1, "PASS": 2}
        sorted_judge = sorted(
            enumerate(assessments),
            key=lambda pair: (
                order.get(str(pair[1].get("verdict", "")).upper(), 3),
                str(pair[1].get("check", "")),
                str(pair[1].get("item_id", "")),
                pair[0],
            ),
        )
        for seq, (_idx, item) in enumerate(sorted_judge, start=1):
            if not isinstance(item, Mapping):
                continue
            j_code = f"J-{seq:03d}"
            verdict = _clean_text(item.get("verdict", "")).upper()
            check = _clean_text(item.get("check", ""))
            linked: list[str] = []
            seen: set[str] = set()
            for key in ("transaction_ids", "cited_transaction_ids", "evidence_transaction_ids"):
                cites = item.get(key)
                if isinstance(cites, list):
                    for tx_id in cites:
                        for ev_code in tx_to_ev_codes.get(str(tx_id), ()):
                            if ev_code not in seen:
                                seen.add(ev_code)
                                linked.append(ev_code)
                                ev_backrefs[ev_code].append(f"{j_code} (Judge · {check} · {verdict})")
            judge_items.append(
                {
                    "code": j_code,
                    "verdict": verdict,
                    "check": check,
                    "item_id": _clean_text(item.get("item_id", "")),
                    "confidence": _clean_text(item.get("confidence", "")),
                    "reason_code": _clean_text(item.get("reason_code", "")),
                    "rationale": _clean_text(item.get("rationale", "")),
                    "ev_codes": linked,
                }
            )

    # Assemble document body blocks (A4 usable width = 9920 dxa)
    body_blocks: list[str] = [
        _p("웹·API 보안 점검 결과 보고서", style="ReportTitle"),
        _p(
            f"실행 ID: {run_id}   |   점검 기간: {started_at or '-'} ~ {ended_at or '-'}",
            size_half_pt=17,
            color="444444",
        ),
        _p("1. 실행 및 판정 요약", style="Heading1"),
    ]

    # KPI table
    kpi_w = (1420, 1420, 1420, 1420, 1420, 1410, 1410)
    kpi_rows = [
        _row(
            [
                _cell("확정 FAIL\n(검증기)", width_dxa=kpi_w[0], header=True, align="center"),
                _cell("LLM FAIL", width_dxa=kpi_w[1], header=True, align="center"),
                _cell("사후 Judge\nFAIL", width_dxa=kpi_w[2], header=True, align="center"),
                _cell("REVIEW", width_dxa=kpi_w[3], header=True, align="center"),
                _cell("PASS", width_dxa=kpi_w[4], header=True, align="center"),
                _cell("총 취약점", width_dxa=kpi_w[5], header=True, align="center"),
                _cell("증거 스냅샷", width_dxa=kpi_w[6], header=True, align="center"),
            ],
            is_header=True,
        ),
        _row(
            [
                _cell(str(counts["verified_fail"]), width_dxa=kpi_w[0], bold=True, align="center", size_half_pt=22),
                _cell(str(counts["llm_fail"]), width_dxa=kpi_w[1], bold=True, align="center", size_half_pt=22),
                _cell(str(judge_fail_count), width_dxa=kpi_w[2], bold=True, align="center", size_half_pt=22),
                _cell(str(counts["review"]), width_dxa=kpi_w[3], bold=True, align="center", size_half_pt=22),
                _cell(str(counts["pass"]), width_dxa=kpi_w[4], bold=True, align="center", size_half_pt=22),
                _cell(str(len(vuln_entries)), width_dxa=kpi_w[5], bold=True, align="center", size_half_pt=22),
                _cell(str(len(sid_to_code)), width_dxa=kpi_w[6], bold=True, align="center", size_half_pt=22),
            ]
        ),
    ]
    body_blocks.append(_table(kpi_w, kpi_rows))
    body_blocks.append(_p("", space_after=40))

    # Run metadata table
    meta_w = (1800, 3160, 1800, 3160)
    meta_rows = [
        _row(
            [
                _cell("실행 상태 / 종료", width_dxa=meta_w[0], header=True),
                _cell(f"{status} / {stop_reason}", width_dxa=meta_w[1], mono=True),
                _cell("목표 결과", width_dxa=meta_w[2], header=True),
                _cell(objective_outcome, width_dxa=meta_w[3], mono=True),
            ]
        ),
        _row(
            [
                _cell("탐색 라운드 / 작업", width_dxa=meta_w[0], header=True),
                _cell(f"{_format_int(round_index)} 라운드 / {_format_int(intents_executed)} 작업", width_dxa=meta_w[1]),
                _cell("단계 / 도구 호출", width_dxa=meta_w[2], header=True),
                _cell(
                    f"{_format_int(steps_used)} 단계 (계획기 {_format_int(planner_steps)}) · "
                    f"{_format_int(tool_calls_used)} 호출 (계획기 {_format_int(planner_tool_calls)})",
                    width_dxa=meta_w[3],
                ),
            ]
        ),
        _row(
            [
                _cell("점검 목표", width_dxa=meta_w[0], header=True),
                _cell(objective_text or "기록 없음", width_dxa=meta_w[1] + meta_w[2] + meta_w[3], colspan=3),
            ],
            allow_split=True,
        ),
    ]
    if final_synthesis:
        meta_rows.append(
            _row(
                [
                    _cell("최종 요약", width_dxa=meta_w[0], header=True),
                    _cell(final_synthesis, width_dxa=meta_w[1] + meta_w[2] + meta_w[3], colspan=3),
                ],
                allow_split=True,
            )
        )
    body_blocks.append(_table(meta_w, meta_rows))

    # Section 2: Token usage
    body_blocks.extend(_token_usage_blocks(doc))

    # Section 3: Vulnerability summary table
    body_blocks.append(_p(f"3. 취약점 요약 목록 ({len(vuln_entries)}건)", style="Heading1"))
    if vuln_entries:
        vs_w = (820, 1480, 1280, 3540, 1300, 1500)
        vs_rows = [
            _row(
                [
                    _cell("번호", width_dxa=vs_w[0], header=True),
                    _cell("판정", width_dxa=vs_w[1], header=True),
                    _cell("점검 항목", width_dxa=vs_w[2], header=True),
                    _cell("취약점 제목 및 대상", width_dxa=vs_w[3], header=True),
                    _cell("증거 번호", width_dxa=vs_w[4], header=True),
                    _cell("사유 코드", width_dxa=vs_w[5], header=True),
                ],
                is_header=True,
            )
        ]
        for v in vuln_entries:
            ev_txt = ", ".join(f"[{c}]" for c in v["ev_codes"]) if v["ev_codes"] else "-"
            title_target = f"{v['title']}\n{v['target']}" if v["target"] else v["title"]
            vs_rows.append(
                _row(
                    [
                        _cell(v["code"], width_dxa=vs_w[0], bold=True, mono=True),
                        _cell(v["label"], width_dxa=vs_w[1], bold=v["category"] in ("verified_fail", "llm_fail")),
                        _cell(v["check"], width_dxa=vs_w[2], mono=True),
                        _cell(title_target, width_dxa=vs_w[3]),
                        _cell(ev_txt, width_dxa=vs_w[4], mono=True),
                        _cell(v["reason_code"] or "-", width_dxa=vs_w[5], mono=True, size_half_pt=15),
                    ]
                )
            )
        body_blocks.append(_table(vs_w, vs_rows))
    else:
        body_blocks.append(_p("기록된 취약점이 없습니다."))

    # Section 4: Vulnerability detail tables
    body_blocks.append(_p("4. 취약점 상세 내역", style="Heading1"))
    if vuln_entries:
        vd_w = (1700, 3260, 1700, 3260)
        for v in vuln_entries:
            body_blocks.append(_p(f"{v['code']} · [{v['label']}] {v['title']}", style="Heading2"))
            ev_txt = ", ".join(f"[{c}]" for c in v["ev_codes"]) if v["ev_codes"] else "연결된 저장 HTTP 증거 없음"
            rows = [
                _row(
                    [
                        _cell("점검 항목", width_dxa=vd_w[0], header=True),
                        _cell(v["check"], width_dxa=vd_w[1], mono=True),
                        _cell("사유 코드", width_dxa=vd_w[2], header=True),
                        _cell(v["reason_code"] or "-", width_dxa=vd_w[3], mono=True),
                    ]
                ),
                _row(
                    [
                        _cell("점검 대상", width_dxa=vd_w[0], header=True),
                        _cell(v["target"] or "-", width_dxa=vd_w[1] + vd_w[2] + vd_w[3], colspan=3, mono=True),
                    ]
                ),
                _row(
                    [
                        _cell("ID / 작업", width_dxa=vd_w[0], header=True),
                        _cell(f"{v['vuln_id']} / {v['intent_id']}", width_dxa=vd_w[1], mono=True),
                        _cell("상태 / 재검증", width_dxa=vd_w[2], header=True),
                        _cell(f"{v['status']} / {v['reval']}", width_dxa=vd_w[3], mono=True),
                    ]
                ),
                _row(
                    [
                        _cell("연결 증거 번호", width_dxa=vd_w[0], header=True),
                        _cell(ev_txt, width_dxa=vd_w[1] + vd_w[2] + vd_w[3], colspan=3, mono=True),
                    ]
                ),
                _row(
                    [
                        _cell("판정 근거", width_dxa=vd_w[0], header=True),
                        _cell(v["rationale"] or "기록 없음", width_dxa=vd_w[1] + vd_w[2] + vd_w[3], colspan=3),
                    ],
                    allow_split=True,
                ),
            ]
            if v["remediation"]:
                rows.append(
                    _row(
                        [
                            _cell("개선 권고", width_dxa=vd_w[0], header=True),
                            _cell(v["remediation"], width_dxa=vd_w[1] + vd_w[2] + vd_w[3], colspan=3),
                        ],
                        allow_split=True,
                    )
                )
            if v["missing"]:
                rows.append(
                    _row(
                        [
                            _cell("누락 증거", width_dxa=vd_w[0], header=True),
                            _cell("\n".join(f"- {m}" for m in v["missing"]), width_dxa=vd_w[1] + vd_w[2] + vd_w[3], colspan=3),
                        ],
                        allow_split=True,
                    )
                )
            body_blocks.append(_table(vd_w, rows))
    else:
        body_blocks.append(_p("기록된 취약점 상세가 없습니다."))

    # Section 5: Optional Layer 3 Judge
    ev_sec_num = 5
    if judge_masked is not None:
        ev_sec_num = 6
        body_blocks.append(_p("5. Layer 3 · LLM 근거 기반 사후 판정 (참고용)", style="Heading1"))
        body_blocks.append(_p(judge_summary_line, size_half_pt=17, color="444444"))
        if judge_items:
            jw = (760, 1000, 1280, 1780, 1100, 1300, 2700)
            j_rows = [
                _row(
                    [
                        _cell("번호", width_dxa=jw[0], header=True),
                        _cell("판정", width_dxa=jw[1], header=True),
                        _cell("점검 항목", width_dxa=jw[2], header=True),
                        _cell("항목 ID", width_dxa=jw[3], header=True),
                        _cell("증거", width_dxa=jw[4], header=True),
                        _cell("신뢰도/사유", width_dxa=jw[5], header=True),
                        _cell("근거 요약", width_dxa=jw[6], header=True),
                    ],
                    is_header=True,
                )
            ]
            for j in judge_items:
                ev_txt = ", ".join(f"[{c}]" for c in j["ev_codes"]) if j["ev_codes"] else "-"
                j_rows.append(
                    _row(
                        [
                            _cell(j["code"], width_dxa=jw[0], bold=True, mono=True),
                            _cell(j["verdict"], width_dxa=jw[1], bold=j["verdict"] == "FAIL"),
                            _cell(j["check"], width_dxa=jw[2], mono=True, size_half_pt=15),
                            _cell(j["item_id"], width_dxa=jw[3], mono=True, size_half_pt=15),
                            _cell(ev_txt, width_dxa=jw[4], mono=True, size_half_pt=15),
                            _cell(f"{j['confidence']}\n{j['reason_code']}", width_dxa=jw[5], size_half_pt=15),
                            _cell(j["rationale"], width_dxa=jw[6], size_half_pt=16),
                        ]
                    )
                )
            body_blocks.append(_table(jw, j_rows))
        else:
            body_blocks.append(_p("기록된 사후 Judge 심사 결과가 없습니다."))

    # Section 6 (or 5): Evidence Appendix
    body_blocks.append(_p(f"{ev_sec_num}. 증거 스냅샷 부록 ({len(sid_to_code)}건)", style="Heading1"))
    if sid_to_code:
        ev_w = (1700, 3260, 1700, 3260)
        for sid, code in sid_to_code.items():
            snap = code_to_snap.get(code)
            refs_txt = ", ".join(ev_backrefs.get(code, ())) or "직접 참조 취약점 없음"
            body_blocks.append(_p(f"[{code}] {_clean_text(sid)}", style="Heading2"))
            if isinstance(snap, Mapping):
                tx = snap.get("masked_transaction")
                method, url, status_txt = _http_summary_parts(tx)
                call_id = _clean_text(snap.get("call_id", ""))
                tx_id = _clean_text(snap.get("transaction_id", ""))
                field = _clean_text(snap.get("field", ""))
                quote = _clean_text(snap.get("quote", ""))
                note = _clean_text(snap.get("note", ""))

                http_line = f"{_clean_text(method) or 'HTTP'} {_clean_text(url) or '(URL 기록 없음)'}"
                if status_txt:
                    http_line += f" → {_clean_text(status_txt)}"

                rows = [
                    _row(
                        [
                            _cell("참조 취약점", width_dxa=ev_w[0], header=True),
                            _cell(refs_txt, width_dxa=ev_w[1] + ev_w[2] + ev_w[3], colspan=3),
                        ]
                    ),
                    _row(
                        [
                            _cell("HTTP 요약", width_dxa=ev_w[0], header=True),
                            _cell(http_line, width_dxa=ev_w[1] + ev_w[2] + ev_w[3], colspan=3, mono=True, size_half_pt=16),
                        ]
                    ),
                    _row(
                        [
                            _cell("call_id", width_dxa=ev_w[0], header=True),
                            _cell(call_id or "-", width_dxa=ev_w[1], mono=True, size_half_pt=15),
                            _cell("transaction_id", width_dxa=ev_w[2], header=True),
                            _cell(tx_id or "-", width_dxa=ev_w[3], mono=True, size_half_pt=15),
                        ]
                    ),
                ]
                if field or quote:
                    rows.append(
                        _row(
                            [
                                _cell("근거 필드", width_dxa=ev_w[0], header=True),
                                _cell(field or "-", width_dxa=ev_w[1], mono=True, size_half_pt=15),
                                _cell("인용 발췌", width_dxa=ev_w[2], header=True),
                                _cell(quote[:400] or "-", width_dxa=ev_w[3], mono=True, size_half_pt=15),
                            ]
                        )
                    )
                if note:
                    rows.append(
                        _row(
                            [
                                _cell("메모", width_dxa=ev_w[0], header=True),
                                _cell(note, width_dxa=ev_w[1] + ev_w[2] + ev_w[3], colspan=3),
                            ]
                        )
                    )

                req = tx.get("request") if isinstance(tx, Mapping) else None
                resp = tx.get("response") if isinstance(tx, Mapping) else None
                req_h = _clean_text(_format_headers(req.get("headers"))) if isinstance(req, Mapping) else ""
                resp_h = _clean_text(_format_headers(resp.get("headers"))) if isinstance(resp, Mapping) else ""
                req_b, req_trunc = _extract_body_text(req)
                resp_b, resp_trunc = _extract_body_text(resp)
                req_b = _clean_text(req_b)
                resp_b = _clean_text(resp_b)
                if len(req_b) > _MAX_DOCX_BODY_CHARS:
                    req_b = req_b[:_MAX_DOCX_BODY_CHARS] + "\n… (길이 제한으로 생략됨)"
                if len(resp_b) > _MAX_DOCX_BODY_CHARS:
                    resp_b = resp_b[:_MAX_DOCX_BODY_CHARS] + "\n… (길이 제한으로 생략됨)"

                if req_h or req_b:
                    req_val = "\n\n".join(p for p in (req_h, req_b) if p)
                    if req_trunc:
                        req_val += "\n(수집 중 잘림)"
                    rows.append(
                        _row(
                            [
                                _cell("요청 원문", width_dxa=ev_w[0], header=True),
                                _cell(req_val, width_dxa=ev_w[1] + ev_w[2] + ev_w[3], colspan=3, mono=True, size_half_pt=14, shade="FAFAFA"),
                            ],
                            allow_split=True,
                        )
                    )
                if resp_h or resp_b:
                    resp_val = "\n\n".join(p for p in (resp_h, resp_b) if p)
                    if resp_trunc:
                        resp_val += "\n(수집 중 잘림)"
                    rows.append(
                        _row(
                            [
                                _cell("응답 원문", width_dxa=ev_w[0], header=True),
                                _cell(resp_val, width_dxa=ev_w[1] + ev_w[2] + ev_w[3], colspan=3, mono=True, size_half_pt=14, shade="FAFAFA"),
                            ],
                            allow_split=True,
                        )
                    )
                body_blocks.append(_table(ev_w, rows))
            else:
                body_blocks.append(
                    _table(
                        ev_w,
                        [
                            _row(
                                [
                                    _cell("참조 취약점", width_dxa=ev_w[0], header=True),
                                    _cell(refs_txt, width_dxa=ev_w[1] + ev_w[2] + ev_w[3], colspan=3),
                                ]
                            ),
                            _row(
                                [
                                    _cell("상태", width_dxa=ev_w[0], header=True),
                                    _cell("저장된 HTTP 스냅샷 본문이 이 보고서에 포함되어 있지 않습니다.", width_dxa=ev_w[1] + ev_w[2] + ev_w[3], colspan=3),
                                ]
                            ),
                        ],
                    )
                )
    else:
        body_blocks.append(_p("저장된 증거 스냅샷이 없습니다."))

    document_xml = (
        '<?xml version="1.0" encoding="UTF-8" standalone="yes"?>'
        '<w:document xmlns:w="http://schemas.openxmlformats.org/wordprocessingml/2006/main">'
        "<w:body>"
        f"{''.join(body_blocks)}"
        "<w:sectPr>"
        '<w:pgSz w:w="11906" w:h="16838"/>'
        '<w:pgMar w:top="1000" w:right="993" w:bottom="1000" w:left="993" w:header="708" w:footer="708" w:gutter="0"/>'
        "</w:sectPr>"
        "</w:body>"
        "</w:document>"
    )

    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w", compression=zipfile.ZIP_DEFLATED) as zf:
        for arcname, payload_str in (
            ("[Content_Types].xml", _CONTENT_TYPES_XML),
            ("_rels/.rels", _RELS_XML),
            ("word/_rels/document.xml.rels", _DOC_RELS_XML),
            ("word/styles.xml", _STYLES_XML),
            ("word/document.xml", document_xml),
        ):
            info = zipfile.ZipInfo(arcname, _ZIP_FIXED_DATE_TIME)
            info.compress_type = zipfile.ZIP_DEFLATED
            zf.writestr(info, payload_str.encode("utf-8"))
    return buf.getvalue()


def render_report_docx(
    result: EngineRunResult,
    *,
    citations: tuple[CitedObservation, ...] = (),
    judge_doc: Mapping[str, Any] | None = None,
) -> bytes:
    """Render a self-contained OOXML (.docx) report directly from an ``EngineRunResult``."""
    payload = _report_payload(result, citations)
    return render_report_docx_from_payload(payload, judge_doc=judge_doc)


def export_run_dir_docx(
    run_dir: Path,
    out_path: Path | None = None,
    *,
    revision: int | None = None,
) -> Path:
    """Load a completed run directory and write its standalone DOCX report atomically."""
    report_doc, judge_doc = load_run_dir_report(run_dir, revision=revision)
    docx_bytes = render_report_docx_from_payload(report_doc, judge_doc=judge_doc)
    target = Path(out_path) if out_path is not None else Path(run_dir) / RUN_REPORT_DOCX_NAME
    return atomic_write_bytes(target.parent, target.name, docx_bytes)


def _build_arg_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        description="Generate a standalone monochrome OOXML (.docx) security report.",
    )
    src = parser.add_mutually_exclusive_group(required=True)
    src.add_argument("--run-dir", type=Path, help="Completed run directory containing run.sqlite3")
    src.add_argument("--report-json", type=Path, help="Path to a published run-report.json file")
    parser.add_argument("--judge-json", type=Path, default=None, help="Optional judge_assessment.json")
    parser.add_argument("--revision", type=int, default=None, help="Specific report revision in run.sqlite3")
    parser.add_argument("--out", type=Path, default=None, help="Output DOCX file path")
    return parser


def main(argv: list[str] | None = None) -> int:
    parser = _build_arg_parser()
    args = parser.parse_args(argv)
    if args.run_dir is not None:
        written = export_run_dir_docx(args.run_dir, args.out, revision=args.revision)
    else:
        report_doc = json.loads(args.report_json.read_text(encoding="utf-8"))
        judge_doc = (
            json.loads(args.judge_json.read_text(encoding="utf-8"))
            if args.judge_json is not None
            else None
        )
        docx_bytes = render_report_docx_from_payload(report_doc, judge_doc=judge_doc)
        target = args.out or args.report_json.with_suffix(".docx")
        written = atomic_write_bytes(target.parent, target.name, docx_bytes)
    print(f"docx_report={written}")
    return 0


__all__ = [
    "DOCX_MIME_TYPE",
    "RUN_REPORT_DOCX_NAME",
    "export_run_dir_docx",
    "render_report_docx",
    "render_report_docx_from_payload",
]


if __name__ == "__main__":
    raise SystemExit(main(sys.argv[1:]))
