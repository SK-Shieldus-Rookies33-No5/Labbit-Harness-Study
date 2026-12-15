"""Self-contained monochrome HTML report generator with bidirectional evidence anchors.

Renders a formal, print-friendly, black-and-white table-based security report from either
an in-memory ``EngineRunResult``, a published ``run-report.json`` payload, or a completed
``run_dir`` containing ``run.sqlite3`` (and optional ``judge/judge_assessment.json``).
"""
# ruff: noqa: E501

from __future__ import annotations

import argparse
import html
import json
import sqlite3
import sys
from collections import defaultdict
from collections.abc import Mapping
from pathlib import Path
from typing import Any

from base_harness.redaction import sanitize_output_text
from base_harness.types import CitedObservation, EngineRunResult

from .exporter import (
    _report_payload,
    atomic_write_bytes,
    mask_export_mapping,
)

RUN_REPORT_HTML_NAME = "run-report.html"
_MAX_BODY_PREVIEW_CHARS = 8_000


def _esc(value: Any, *, redact_paths: bool = False) -> str:
    if value is None:
        return ""
    masked = sanitize_output_text(str(value), redact_paths=redact_paths)
    return html.escape(masked, quote=True)


def _format_int(value: Any) -> str:
    try:
        return f"{int(value):,}"
    except (TypeError, ValueError):
        return "0"


def _assurance_tier(vuln: Mapping[str, Any]) -> str:
    assessment = vuln.get("assessment")
    if isinstance(assessment, Mapping):
        tier = assessment.get("assurance_tier")
        if isinstance(tier, str) and tier:
            return tier
    return ""


def _verdict_category(vuln: Mapping[str, Any]) -> str:
    finding = vuln.get("finding")
    verdict = str(finding.get("verdict", "")).upper() if isinstance(finding, Mapping) else ""
    tier = _assurance_tier(vuln)
    if verdict == "FAIL":
        if tier == "llm_assessed":
            return "llm_fail"
        return "verified_fail"
    if verdict == "REVIEW":
        return "review"
    if verdict == "PASS":
        return "pass"
    return "other"


def _sort_key_vuln(item: tuple[int, Mapping[str, Any]]) -> tuple[int, str, str, int]:
    idx, vuln = item
    category = _verdict_category(vuln)
    rank = {
        "verified_fail": 0,
        "llm_fail": 1,
        "review": 2,
        "pass": 3,
        "other": 4,
    }.get(category, 4)
    finding = vuln.get("finding") if isinstance(vuln.get("finding"), Mapping) else {}
    check = str(finding.get("check", ""))
    target = str(finding.get("target", ""))
    return (rank, check, target, idx)


def _badge_html(category: str, verdict: str, tier: str) -> str:
    if category == "verified_fail":
        label = "확정 FAIL"
        css = "badge-fail"
    elif category == "llm_fail":
        label = "LLM FAIL"
        css = "badge-llm-fail"
    elif category == "review":
        label = "REVIEW"
        css = "badge-review"
    elif category == "pass":
        label = "PASS"
        css = "badge-pass"
    else:
        label = verdict or "UNKNOWN"
        css = "badge-muted"
    tier_html = f'<div class="tier-tag">{_esc(tier)}</div>' if tier else ""
    return f'<span class="badge {css}">{_esc(label)}</span>{tier_html}'


def _http_summary_parts(tx: Any) -> tuple[str, str, str]:
    if not isinstance(tx, Mapping):
        return ("", "", "")
    req = tx.get("request")
    resp = tx.get("response")
    method = str(req.get("method", "")) if isinstance(req, Mapping) else ""
    url = str(req.get("url", "")) if isinstance(req, Mapping) else ""
    status = ""
    if isinstance(resp, Mapping):
        code = resp.get("status", resp.get("status_code", ""))
        reason = resp.get("reason", "")
        status = f"{code} {reason}".strip() if code != "" else ""
    return (method, url, status)


def _format_headers(headers: Any) -> str:
    if isinstance(headers, Mapping):
        return "\n".join(f"{k}: {v}" for k, v in headers.items())
    if isinstance(headers, list):
        lines: list[str] = []
        for entry in headers:
            if isinstance(entry, (list, tuple)) and len(entry) >= 2:
                lines.append(f"{entry[0]}: {entry[1]}")
            elif isinstance(entry, Mapping):
                name = entry.get("name", entry.get("key", ""))
                val = entry.get("value", "")
                lines.append(f"{name}: {val}")
            else:
                lines.append(str(entry))
        return "\n".join(lines)
    return ""


def _extract_body_text(section: Any) -> tuple[str, bool]:
    if not isinstance(section, Mapping):
        return ("", False)
    body = section.get("body")
    if isinstance(body, Mapping):
        text = str(body.get("text") or "")
        truncated = bool(body.get("truncated"))
        return (text, truncated)
    if isinstance(body, str):
        return (body, False)
    return ("", False)


def _render_token_usage_section(report_doc: Mapping[str, Any]) -> str:
    usage = report_doc.get("token_usage")
    if not isinstance(usage, Mapping):
        return ""
    total = usage.get("total")
    if not isinstance(total, Mapping):
        return ""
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

    rows_html: list[str] = []
    for label, key in (("전체 (합계)", "total"), ("계획기 (Planner)", "planner"), ("워커 (Workers)", "workers")):
        bucket = usage.get(key)
        if not isinstance(bucket, Mapping):
            continue
        row_cls = ' class="row-total"' if key == "total" else ""
        rows_html.append(
            f"<tr{row_cls}>"
            f"<td>{_esc(label)}</td>"
            f'<td class="num">{_format_int(bucket.get("prompt_tokens", 0))}</td>'
            f'<td class="num">{_esc(_hit(bucket))}</td>'
            f'<td class="num">{_format_int(bucket.get("cache_creation_tokens", 0))}</td>'
            f'<td class="num">{_format_int(bucket.get("completion_tokens", 0))}</td>'
            f'<td class="num"><strong>{_esc(_share(bucket))}</strong></td>'
            "</tr>"
        )

    round_block = ""
    by_round = report_doc.get("token_usage_by_round")
    if isinstance(by_round, Mapping) and by_round:
        round_rows: list[str] = []
        sortable: list[tuple[int, str, Mapping[str, Any]]] = []
        for k, v in by_round.items():
            if not isinstance(v, Mapping):
                continue
            try:
                sortable.append((int(k), str(k), v))
            except (TypeError, ValueError):
                continue
        for r_idx, _k, r_val in sorted(sortable):
            p_b = r_val.get("planner") if isinstance(r_val.get("planner"), Mapping) else {}
            w_b = r_val.get("workers") if isinstance(r_val.get("workers"), Mapping) else {}
            t_b = r_val.get("total") if isinstance(r_val.get("total"), Mapping) else {}
            round_rows.append(
                "<tr>"
                f"<td>R{r_idx}</td>"
                f'<td class="num">{_esc(_hit(p_b)) if int(p_b.get("cached_tokens", 0) or 0) else _format_int(p_b.get("prompt_tokens", 0))}</td>'
                f'<td class="num">{_format_int(p_b.get("completion_tokens", 0))}</td>'
                f'<td class="num">{_esc(_hit(w_b)) if int(w_b.get("cached_tokens", 0) or 0) else _format_int(w_b.get("prompt_tokens", 0))}</td>'
                f'<td class="num">{_format_int(w_b.get("completion_tokens", 0))}</td>'
                f'<td class="num"><strong>{_format_int(t_b.get("total_tokens", 0))}</strong></td>'
                "</tr>"
            )
        if round_rows:
            round_block = (
                '<details class="collapsible">'
                f"<summary>라운드별 토큰 사용량 상세 ({len(round_rows)}개 라운드)</summary>"
                '<div class="table-wrap"><table class="report-table compact">'
                "<thead><tr>"
                '<th>라운드</th><th class="num">플래너 입력/캐시</th><th class="num">플래너 출력</th>'
                '<th class="num">워커 입력/캐시</th><th class="num">워커 출력</th>'
                '<th class="num">합계</th>'
                "</tr></thead>"
                f"<tbody>{''.join(round_rows)}</tbody>"
                "</table></div></details>"
            )

    return (
        '<section id="sec-tokens" class="report-section">'
        "<h2>2. LLM 토큰 사용 통계</h2>"
        '<div class="table-wrap"><table class="report-table">'
        "<thead><tr>"
        '<th>구분</th><th class="num">입력 토큰</th><th class="num">캐시 읽기 (적중률)</th>'
        '<th class="num">캐시 쓰기</th><th class="num">출력 토큰</th><th class="num">합계 (비중)</th>'
        "</tr></thead>"
        f"<tbody>{''.join(rows_html)}</tbody>"
        "</table></div>"
        f"{round_block}"
        "</section>"
    )


def _render_judge_section(
    judge_doc: Mapping[str, Any] | None,
    tx_to_ev_codes: Mapping[str, list[str]],
    ev_backrefs: dict[str, list[tuple[str, str, str]]],
) -> tuple[str, int]:
    if not isinstance(judge_doc, Mapping):
        return ("", 0)
    assessments = judge_doc.get("assessments")
    if not isinstance(assessments, list):
        assessments = []
    summary = judge_doc.get("summary") if isinstance(judge_doc.get("summary"), Mapping) else {}
    verdicts = summary.get("verdicts") if isinstance(summary.get("verdicts"), Mapping) else {}
    fail_count = int(verdicts.get("FAIL", 0) or 0)
    review_count = int(verdicts.get("REVIEW", 0) or 0)
    pass_count = int(verdicts.get("PASS", 0) or 0)

    order = {"FAIL": 0, "REVIEW": 1, "PASS": 2}
    sorted_items = sorted(
        enumerate(assessments),
        key=lambda pair: (
            order.get(str(pair[1].get("verdict", "")).upper(), 3),
            str(pair[1].get("check", "")),
            str(pair[1].get("item_id", "")),
            pair[0],
        ),
    )

    rows: list[str] = []
    for seq, (_orig_idx, item) in enumerate(sorted_items, start=1):
        if not isinstance(item, Mapping):
            continue
        j_code = f"J-{seq:03d}"
        j_anchor = f"judge-{j_code}"
        verdict = str(item.get("verdict", "")).upper()
        check = str(item.get("check", ""))
        item_id = str(item.get("item_id", ""))
        confidence = str(item.get("confidence", ""))
        reason_code = str(item.get("reason_code", ""))
        rationale = str(item.get("rationale", ""))

        linked_codes: list[str] = []
        seen_codes: set[str] = set()
        for cite_key in ("transaction_ids", "cited_transaction_ids", "evidence_transaction_ids"):
            cites = item.get(cite_key)
            if isinstance(cites, list):
                for tx_id in cites:
                    for ev_code in tx_to_ev_codes.get(str(tx_id), ()):
                        if ev_code not in seen_codes:
                            seen_codes.add(ev_code)
                            linked_codes.append(ev_code)
        for ev_code in linked_codes:
            ev_backrefs[ev_code].append((j_anchor, j_code, f"Judge · {check} · {verdict}"))

        if linked_codes:
            ev_chips = " ".join(
                f'<a class="ev-chip" href="#evidence-{ev_code}" data-from="{j_anchor}">[{ev_code}]</a>'
                for ev_code in linked_codes
            )
        else:
            ev_chips = '<span class="muted">-</span>'

        cat = "llm_fail" if verdict == "FAIL" else verdict.lower()
        rows.append(
            f'<tr id="{j_anchor}">'
            f'<td class="col-id"><strong>{j_code}</strong></td>'
            f'<td class="col-badge">{_badge_html(cat, verdict, "judge")}</td>'
            f"<td><code>{_esc(check)}</code></td>"
            f"<td><code>{_esc(item_id)}</code></td>"
            f'<td class="cell-ev">{ev_chips}</td>'
            f"<td>{_esc(confidence)}<br><code>{_esc(reason_code)}</code></td>"
            f"<td>{_esc(rationale)}</td>"
            "</tr>"
        )

    body = (
        '<div class="table-wrap"><table class="report-table">'
        "<thead><tr>"
        "<th>번호</th><th>판정</th><th>점검 항목</th><th>항목 ID</th>"
        "<th>증거 번호</th><th>신뢰도 / 사유</th><th>근거 요약</th>"
        "</tr></thead>"
        f"<tbody>{''.join(rows)}</tbody>"
        "</table></div>"
        if rows
        else '<p class="muted">기록된 사후 Judge 심사 결과가 없습니다.</p>'
    )

    section_html = (
        '<section id="sec-judge" class="report-section">'
        "<h2>5. Layer 3 · LLM 근거 기반 사후 판정 (참고용)</h2>"
        '<p class="section-note">'
        f"FAIL <strong>{fail_count}</strong>건 · REVIEW <strong>{review_count}</strong>건 · "
        f"PASS <strong>{pass_count}</strong>건 "
        f"(심사 대상 {int(summary.get('eligible_items', len(assessments)) or 0)}건). "
        "사후 Judge 판정은 참고용이며 결정론적 정산(settlement)을 변경하지 않습니다."
        "</p>"
        f"{body}"
        "</section>"
    )
    return (section_html, fail_count)


def render_report_html_from_payload(
    report_doc: Mapping[str, Any],
    *,
    judge_doc: Mapping[str, Any] | None = None,
) -> str:
    """Render a self-contained, monochrome, XSS-safe HTML report from a report JSON dict."""
    doc = mask_export_mapping(report_doc)
    judge_masked = mask_export_mapping(judge_doc) if isinstance(judge_doc, Mapping) else None

    run_id = str(doc.get("run_id", "unknown"))
    status = str(doc.get("status", ""))
    stop_reason = str(doc.get("stop_reason", ""))
    objective_outcome = str(doc.get("objective_outcome", ""))
    started_at = str(doc.get("started_at", ""))
    ended_at = str(doc.get("ended_at", ""))
    objective_obj = doc.get("objective")
    objective_text = (
        str(objective_obj.get("objective", ""))
        if isinstance(objective_obj, Mapping)
        else str(objective_obj or "")
    )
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

    # 1. Assign stable sequential evidence numbers E-001, E-002, ...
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

    # Sort vulnerabilities: Verified FAIL -> LLM FAIL -> REVIEW -> PASS
    sorted_vulns = sorted(enumerate(vulns_list), key=_sort_key_vuln)

    for _orig_idx, v in sorted_vulns:
        for sid in v.get("snapshot_ids") or ():
            sid_str = str(sid)
            if sid_str and sid_str not in sid_to_code:
                _register_snapshot(sid_str, None)

    # 2. Build vulnerability summary rows, detail specification tables, and reverse index
    ev_backrefs: dict[str, list[tuple[str, str, str]]] = defaultdict(list)
    counts = {"verified_fail": 0, "llm_fail": 0, "review": 0, "pass": 0, "other": 0}
    summary_rows_html: list[str] = []
    detail_tables_html: list[str] = []

    for seq, (_orig_idx, v) in enumerate(sorted_vulns, start=1):
        v_code = f"V-{seq:03d}"
        v_anchor = f"vuln-{v_code}"
        row_anchor = f"row-{v_code}"
        category = _verdict_category(v)
        counts[category] = counts.get(category, 0) + 1

        finding = v.get("finding") if isinstance(v.get("finding"), Mapping) else {}
        verdict = str(finding.get("verdict", "")).upper()
        tier = _assurance_tier(v)
        check = str(finding.get("check", ""))
        title = str(finding.get("title", "")) or check
        target = str(finding.get("target", ""))
        reason_code = str(finding.get("reason_code", ""))
        rationale = str(finding.get("rationale", ""))
        remediation = str(finding.get("remediation", ""))
        vuln_id = str(v.get("vulnerability_id", ""))
        intent_id = str(v.get("intent_id", ""))
        v_status = str(v.get("status", ""))
        reval_status = str(v.get("revalidation_status", ""))

        ev_codes: list[str] = []
        seen_ev: set[str] = set()
        for sid in v.get("snapshot_ids") or ():
            code = sid_to_code.get(str(sid))
            if code and code not in seen_ev:
                seen_ev.add(code)
                ev_codes.append(code)
                ev_backrefs[code].append((v_anchor, v_code, f"{check} · {verdict}"))

        if ev_codes:
            row_chips = " ".join(
                f'<a class="ev-chip" href="#evidence-{code}" data-from="{row_anchor}" '
                f'title="증거 {code}로 이동">[{code}]</a>'
                for code in ev_codes
            )
            card_chips = " ".join(
                f'<a class="ev-chip" href="#evidence-{code}" data-from="{v_anchor}" '
                f'title="증거 {code}로 이동">[{code}]</a>'
                for code in ev_codes
            )
        else:
            row_chips = '<span class="muted">-</span>'
            card_chips = '<span class="muted">연결된 저장 HTTP 증거 없음</span>'

        badge = _badge_html(category, verdict, tier)
        summary_rows_html.append(
            f'<tr id="{row_anchor}" data-cat="{category}">'
            f'<td class="col-id"><a class="id-link" href="#{v_anchor}"><strong>{v_code}</strong></a></td>'
            f'<td class="col-badge">{badge}</td>'
            f"<td><code>{_esc(check)}</code></td>"
            f'<td class="cell-title"><a href="#{v_anchor}"><strong>{_esc(title)}</strong></a>'
            f'<div class="cell-target"><code>{_esc(target)}</code></div></td>'
            f'<td class="cell-ev">{row_chips}</td>'
            f"<td><code>{_esc(reason_code) if reason_code else '-'}</code></td>"
            "</tr>"
        )

        # Formal monochrome specification table per vulnerability
        extra_rows: list[str] = []
        if remediation:
            extra_rows.append(
                f'<tr><th>개선 권고</th><td colspan="3" class="pre-cell">{_esc(remediation)}</td></tr>'
            )
        missing_ev = finding.get("missing_evidence")
        if isinstance(missing_ev, list) and missing_ev:
            items = "".join(f"<li>{_esc(m)}</li>" for m in missing_ev)
            extra_rows.append(
                f'<tr><th>누락 증거</th><td colspan="3"><ul class="compact-list">{items}</ul></td></tr>'
            )

        detail_tables_html.append(
            f'<article id="{v_anchor}" class="vuln-card spec-block" data-cat="{category}">'
            '<div class="spec-caption">'
            f'<div class="spec-caption-left"><span class="doc-num">{v_code}</span>'
            f'{badge}<span class="spec-title">{_esc(title)}</span></div>'
            '<div class="spec-caption-right">'
            f'<a class="mini-link" href="#{row_anchor}">↑ 요약표</a>'
            "</div>"
            "</div>"
            '<table class="spec-table">'
            "<tbody>"
            "<tr>"
            f'<th>점검 항목</th><td><code>{_esc(check)}</code></td>'
            f'<th>사유 코드</th><td><code>{_esc(reason_code) if reason_code else "-"}</code></td>'
            "</tr>"
            "<tr>"
            f'<th>점검 대상</th><td colspan="3"><code>{_esc(target)}</code></td>'
            "</tr>"
            "<tr>"
            f'<th>취약점 ID / 작업</th><td><code>{_esc(vuln_id)}</code> / <code>{_esc(intent_id)}</code></td>'
            f'<th>상태 / 재검증</th><td><code>{_esc(v_status)}</code> / <code>{_esc(reval_status)}</code></td>'
            "</tr>"
            "<tr>"
            f'<th>연결 증거 번호</th><td colspan="3">{card_chips}</td>'
            "</tr>"
            "<tr>"
            f'<th>판정 근거</th><td colspan="3" class="pre-cell">{_esc(rationale) or "<span class=muted>기록 없음</span>"}</td>'
            "</tr>"
            f"{''.join(extra_rows)}"
            "</tbody>"
            "</table>"
            "</article>"
        )

    # 3. Render optional Layer 3 Judge section
    judge_html, judge_fail_count = _render_judge_section(judge_masked, tx_to_ev_codes, ev_backrefs)

    # 4. Render Evidence Appendix as formal monochrome specification tables with back-anchors
    evidence_tables_html: list[str] = []
    for sid, code in sid_to_code.items():
        snap = code_to_snap.get(code)
        backrefs = ev_backrefs.get(code, [])
        if backrefs:
            back_links_html = " ".join(
                f'<a class="back-chip" href="#{target_id}" title="취약점 {label}로 돌아가기">'
                f"↩ {_esc(label)} ({_esc(desc)})</a>"
                for target_id, label, desc in backrefs
            )
        else:
            back_links_html = '<span class="muted">직접 참조 취약점 없음</span>'

        if isinstance(snap, Mapping):
            tx = snap.get("masked_transaction")
            method, url, status_txt = _http_summary_parts(tx)
            call_id = str(snap.get("call_id", ""))
            tx_id = str(snap.get("transaction_id", ""))
            field = str(snap.get("field", ""))
            quote = str(snap.get("quote", ""))
            note = str(snap.get("note", ""))

            req = tx.get("request") if isinstance(tx, Mapping) else None
            resp = tx.get("response") if isinstance(tx, Mapping) else None
            req_headers = _format_headers(req.get("headers")) if isinstance(req, Mapping) else ""
            resp_headers = _format_headers(resp.get("headers")) if isinstance(resp, Mapping) else ""
            req_body, req_trunc = _extract_body_text(req)
            resp_body, resp_trunc = _extract_body_text(resp)

            if len(req_body) > _MAX_BODY_PREVIEW_CHARS:
                req_body = req_body[:_MAX_BODY_PREVIEW_CHARS] + "\n… (표시 길이 제한으로 생략됨)"
            if len(resp_body) > _MAX_BODY_PREVIEW_CHARS:
                resp_body = resp_body[:_MAX_BODY_PREVIEW_CHARS] + "\n… (표시 길이 제한으로 생략됨)"

            http_summary = (
                f"<strong>{_esc(method or 'HTTP')}</strong> "
                f"<code>{_esc(url or '(URL 기록 없음)')}</code>"
                + (f" → <strong>{_esc(status_txt)}</strong>" if status_txt else "")
            )

            cite_rows: list[str] = []
            if field or quote:
                cite_rows.append(
                    "<tr>"
                    f'<th>근거 필드</th><td><code>{_esc(field) if field else "-"}</code></td>'
                    f'<th>인용 발췌</th><td><code>{_esc(quote[:400]) if quote else "-"}</code></td>'
                    "</tr>"
                )
            if note:
                cite_rows.append(f'<tr><th>메모</th><td colspan="3">{_esc(note)}</td></tr>')

            raw_blocks: list[str] = []
            if req_headers or req_body:
                trunc_tag = " (수집 중 잘림)" if req_trunc else ""
                req_text = "\n\n".join(p for p in (req_headers, req_body) if p)
                raw_blocks.append(
                    '<details class="collapsible">'
                    f"<summary>요청 원문 보기 (Request Headers / Body){trunc_tag}</summary>"
                    f'<pre class="code-box">{_esc(req_text)}</pre>'
                    "</details>"
                )
            if resp_headers or resp_body:
                trunc_tag = " (수집 중 잘림)" if resp_trunc else ""
                resp_text = "\n\n".join(p for p in (resp_headers, resp_body) if p)
                raw_blocks.append(
                    '<details class="collapsible">'
                    f"<summary>응답 원문 보기 (Response Headers / Body){trunc_tag}</summary>"
                    f'<pre class="code-box">{_esc(resp_text)}</pre>'
                    "</details>"
                )
            raw_row = (
                f'<tr><th>HTTP 원문</th><td colspan="3">{"".join(raw_blocks)}</td></tr>'
                if raw_blocks
                else ""
            )

            ev_rows_html = (
                "<tr>"
                f'<th>참조 취약점</th><td colspan="3">{back_links_html}</td>'
                "</tr>"
                "<tr>"
                f'<th>HTTP 요약</th><td colspan="3">{http_summary}</td>'
                "</tr>"
                "<tr>"
                f'<th>call_id</th><td><code>{_esc(call_id) or "-"}</code></td>'
                f'<th>transaction_id</th><td><code>{_esc(tx_id) or "-"}</code></td>'
                "</tr>"
                f"{''.join(cite_rows)}"
                f"{raw_row}"
            )
        else:
            ev_rows_html = (
                "<tr>"
                f'<th>참조 취약점</th><td colspan="3">{back_links_html}</td>'
                "</tr>"
                "<tr>"
                '<th>상태</th><td colspan="3" class="muted">저장된 HTTP 스냅샷 본문이 이 보고서에 포함되어 있지 않습니다.</td>'
                "</tr>"
            )

        evidence_tables_html.append(
            f'<article id="evidence-{code}" class="ev-card spec-block">'
            '<div class="spec-caption">'
            f'<div class="spec-caption-left"><span class="doc-num ev-num">{code}</span>'
            f'<code class="ev-sid">{_esc(sid)}</code></div>'
            '<div class="spec-caption-right">'
            '<button type="button" class="btn-return hidden" data-return-btn '
            'title="방금 클릭한 취약점으로 돌아가기">↩ 방금 본 위치로</button>'
            '<a class="mini-link" href="#sec-vulns">↑ 취약점 목록</a>'
            "</div>"
            "</div>"
            '<table class="spec-table">'
            f"<tbody>{ev_rows_html}</tbody>"
            "</table>"
            "</article>"
        )

    final_synthesis = str(doc.get("final_synthesis") or "")
    token_section_html = _render_token_usage_section(doc)

    vuln_table_html = (
        '<div class="table-wrap"><table class="report-table" id="vuln-table">'
        "<thead><tr>"
        "<th>번호</th><th>판정</th><th>점검 항목</th><th>취약점 제목 및 점검 대상</th>"
        "<th>증거 번호</th><th>사유 코드</th>"
        "</tr></thead>"
        f"<tbody>{''.join(summary_rows_html)}</tbody>"
        "</table></div>"
        if summary_rows_html
        else '<p class="muted">기록된 취약점이 없습니다.</p>'
    )

    detail_section_body = (
        "".join(detail_tables_html)
        if detail_tables_html
        else '<p class="muted">기록된 취약점 상세가 없습니다.</p>'
    )
    evidence_section_body = (
        "".join(evidence_tables_html)
        if evidence_tables_html
        else '<p class="muted">저장된 증거 스냅샷이 없습니다.</p>'
    )

    nav_judge = '<a href="#sec-judge">5. 사후 Judge</a>' if judge_html else ""
    nav_tokens = '<a href="#sec-tokens">2. 토큰 통계</a>' if token_section_html else ""
    ev_sec_num = "6" if judge_html else "5"

    return f"""<!DOCTYPE html>
<html lang="ko">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>웹·API 보안 점검 결과 보고서 · {_esc(run_id)}</title>
<style>
:root {{
  --ink: #111111;
  --ink-sub: #444444;
  --muted: #666666;
  --border: #cccccc;
  --border-strong: #111111;
  --surface: #ffffff;
  --head-bg: #f3f3f3;
  --zebra: #fafafa;
  --code-bg: #f5f5f5;
  --mono: ui-monospace, SFMono-Regular, Menlo, Monaco, Consolas, monospace;
  --sans: "Pretendard", "Noto Sans KR", -apple-system, BlinkMacSystemFont, "Segoe UI", sans-serif;
}}
* {{ box-sizing: border-box; }}
html {{ scroll-behavior: smooth; }}
body {{
  margin: 0;
  font-family: var(--sans);
  background: #f0f0f0;
  color: var(--ink);
  line-height: 1.6;
  font-size: 13.5px;
}}
a {{ color: var(--ink); text-decoration: underline; text-underline-offset: 2px; }}
a:hover {{ background: #eaeaea; }}
code {{
  font-family: var(--mono);
  font-size: 0.88em;
  background: var(--code-bg);
  border: 1px solid #e2e2e2;
  padding: 1px 4px;
  border-radius: 2px;
  word-break: break-all;
}}
.topbar {{
  position: sticky;
  top: 0;
  z-index: 50;
  background: #ffffff;
  border-bottom: 2px solid var(--border-strong);
  padding: 9px 24px;
  display: flex;
  flex-wrap: wrap;
  align-items: center;
  justify-content: space-between;
  gap: 12px;
}}
.topbar-title {{
  font-weight: 700;
  font-size: 14px;
  letter-spacing: -0.01em;
  display: flex;
  align-items: center;
  gap: 8px;
}}
.topbar-nav {{
  display: flex;
  flex-wrap: wrap;
  align-items: center;
  gap: 14px;
  font-size: 12.5px;
}}
.topbar-nav a {{ text-decoration: none; font-weight: 600; color: var(--ink-sub); }}
.topbar-nav a:hover {{ color: var(--ink); text-decoration: underline; background: none; }}
.btn-print {{
  border: 1px solid var(--border-strong);
  background: #ffffff;
  color: var(--ink);
  padding: 4px 10px;
  border-radius: 2px;
  cursor: pointer;
  font-size: 12px;
  font-weight: 600;
}}
.btn-print:hover {{ background: var(--ink); color: #ffffff; }}
.page {{
  max-width: 1120px;
  margin: 24px auto 48px;
  background: var(--surface);
  border: 1px solid #d4d4d4;
  padding: 40px 44px;
  box-shadow: 0 2px 10px rgba(0, 0, 0, 0.05);
}}
.doc-header {{
  border-bottom: 2px solid var(--border-strong);
  padding-bottom: 18px;
  margin-bottom: 28px;
  display: flex;
  flex-wrap: wrap;
  justify-content: space-between;
  align-items: flex-end;
  gap: 12px;
}}
.doc-header h1 {{
  margin: 0;
  font-size: 24px;
  font-weight: 800;
  letter-spacing: -0.02em;
}}
.doc-subtitle {{
  margin: 4px 0 0;
  font-size: 13px;
  color: var(--muted);
}}
.doc-meta-right {{
  text-align: right;
  font-size: 12px;
  color: var(--ink-sub);
}}
.report-section {{
  margin-bottom: 34px;
  scroll-margin-top: 64px;
}}
.report-section h2 {{
  margin: 0 0 12px;
  font-size: 16px;
  font-weight: 700;
  padding-bottom: 6px;
  border-bottom: 1.5px solid var(--border-strong);
}}
.section-note {{
  margin: 0 0 12px;
  padding: 8px 12px;
  background: var(--zebra);
  border: 1px solid var(--border);
  border-left: 3px solid var(--border-strong);
  font-size: 12.5px;
  color: var(--ink-sub);
}}
.table-wrap {{ overflow-x: auto; }}
.report-table, .spec-table {{
  width: 100%;
  border-collapse: collapse;
  font-size: 13px;
  border-top: 2px solid var(--border-strong);
  border-bottom: 1.5px solid var(--border-strong);
}}
.report-table th, .report-table td,
.spec-table th, .spec-table td {{
  border: 1px solid var(--border);
  padding: 7px 10px;
  text-align: left;
  vertical-align: top;
}}
.report-table th {{
  background: var(--head-bg);
  font-weight: 700;
  color: var(--ink);
  white-space: nowrap;
}}
.report-table tbody tr:nth-child(even) {{ background: var(--zebra); }}
.report-table .row-total {{ background: var(--head-bg) !important; font-weight: 700; }}
.report-table .num {{ text-align: right; font-variant-numeric: tabular-nums; white-space: nowrap; }}
.report-table tr:target {{
  background: #e9e9e9 !important;
  outline: 2px solid var(--border-strong);
}}
.kpi-table th, .kpi-table td {{ text-align: center; }}
.kpi-table td {{ font-size: 18px; font-weight: 800; padding: 10px 8px; }}
.spec-table {{
  border-top: 1px solid var(--border-strong);
  border-bottom: 1px solid var(--border-strong);
}}
.spec-table th {{
  width: 145px;
  background: var(--head-bg);
  font-weight: 700;
  color: var(--ink);
  white-space: nowrap;
}}
.spec-block {{
  margin-bottom: 18px;
  scroll-margin-top: 68px;
}}
.spec-block:target {{
  outline: 2px solid var(--border-strong);
  outline-offset: 3px;
  background: #f5f5f5;
}}
.spec-caption {{
  display: flex;
  flex-wrap: wrap;
  align-items: center;
  justify-content: space-between;
  gap: 8px;
  padding: 7px 10px;
  background: #ececec;
  border: 1px solid var(--border-strong);
  border-bottom: none;
}}
.spec-caption-left, .spec-caption-right {{
  display: flex;
  flex-wrap: wrap;
  align-items: center;
  gap: 8px;
}}
.doc-num {{
  font-family: var(--mono);
  font-weight: 800;
  font-size: 12.5px;
  padding: 1px 7px;
  background: var(--ink);
  color: #ffffff;
  border-radius: 2px;
}}
.ev-num {{
  background: #ffffff;
  color: var(--ink);
  border: 1.5px solid var(--ink);
}}
.spec-title {{ font-weight: 700; font-size: 14px; }}
.col-id {{ width: 64px; white-space: nowrap; }}
.col-badge {{ width: 105px; white-space: nowrap; }}
.cell-target {{ margin-top: 3px; font-size: 12px; color: var(--muted); }}
.cell-ev {{ white-space: nowrap; }}
.pre-cell {{ white-space: pre-wrap; }}
.compact-list {{ margin: 0; padding-left: 18px; }}
.badge {{
  display: inline-block;
  padding: 1px 7px;
  border-radius: 2px;
  font-size: 11px;
  font-weight: 700;
  white-space: nowrap;
  letter-spacing: 0.01em;
}}
.badge-fail {{
  background: #111111;
  color: #ffffff;
  border: 1px solid #111111;
}}
.badge-llm-fail {{
  background: #ffffff;
  color: #111111;
  border: 1.5px solid #111111;
}}
.badge-review {{
  background: #ededed;
  color: #222222;
  border: 1px solid #888888;
}}
.badge-pass {{
  background: #ffffff;
  color: #555555;
  border: 1px solid #bbbbbb;
}}
.badge-muted {{
  background: #f5f5f5;
  color: #666666;
  border: 1px solid #cccccc;
}}
.tier-tag {{
  font-size: 10.5px;
  color: var(--muted);
  font-family: var(--mono);
  margin-top: 2px;
}}
.filter-bar {{
  display: flex;
  flex-wrap: wrap;
  gap: 6px;
  margin-bottom: 10px;
}}
.filter-btn {{
  border: 1px solid #999999;
  background: #ffffff;
  color: var(--ink);
  padding: 4px 10px;
  border-radius: 2px;
  cursor: pointer;
  font-size: 12px;
  font-weight: 600;
}}
.filter-btn.active {{
  background: var(--ink);
  border-color: var(--ink);
  color: #ffffff;
}}
.ev-chip {{
  display: inline-block;
  padding: 1px 6px;
  margin: 1px 3px 1px 0;
  border: 1px solid var(--border-strong);
  border-radius: 2px;
  background: #ffffff;
  color: var(--ink);
  font-family: var(--mono);
  font-size: 11.5px;
  font-weight: 700;
  text-decoration: none;
  white-space: nowrap;
}}
.ev-chip:hover {{
  background: var(--ink);
  color: #ffffff;
  text-decoration: none;
}}
.back-chip {{
  display: inline-block;
  padding: 1px 7px;
  margin: 1px 4px 1px 0;
  border: 1px solid #666666;
  border-radius: 2px;
  background: #ffffff;
  color: var(--ink);
  font-size: 12px;
  font-weight: 600;
  text-decoration: none;
}}
.back-chip:hover {{
  background: var(--ink);
  color: #ffffff;
  text-decoration: none;
}}
.btn-return {{
  border: 1px solid var(--border-strong);
  background: var(--ink);
  color: #ffffff;
  padding: 2px 8px;
  border-radius: 2px;
  font-size: 11.5px;
  font-weight: 600;
  cursor: pointer;
}}
.btn-return:hover {{ background: #333333; }}
.mini-link {{
  font-size: 12px;
  color: var(--ink-sub);
  text-decoration: none;
  font-weight: 600;
}}
.mini-link:hover {{ color: var(--ink); text-decoration: underline; background: none; }}
.hidden {{ display: none !important; }}
.collapsible {{
  margin: 6px 0;
  border: 1px solid var(--border);
  background: var(--zebra);
  padding: 5px 9px;
}}
.collapsible summary {{
  cursor: pointer;
  font-weight: 600;
  font-size: 12px;
  color: var(--ink);
}}
.code-box {{
  margin: 6px 0 2px;
  padding: 9px 10px;
  background: #f7f7f7;
  color: #111111;
  border: 1px solid #d4d4d4;
  font-family: var(--mono);
  font-size: 11.5px;
  overflow-x: auto;
  white-space: pre-wrap;
  word-break: break-all;
}}
.muted {{ color: var(--muted); }}
@media (max-width: 768px) {{
  .page {{ padding: 20px 16px; margin: 0; border: none; }}
  .spec-table th {{ width: 105px; }}
}}
@media print {{
  body {{ background: #ffffff; font-size: 11.5px; }}
  .topbar, .filter-bar, .btn-return, .mini-link {{ display: none !important; }}
  .page {{ max-width: 100%; margin: 0; padding: 0; border: none; box-shadow: none; }}
  .spec-block {{ break-inside: avoid; }}
}}
</style>
</head>
<body>
<header class="topbar">
  <div class="topbar-title">
    <span>보안 점검 결과 보고서</span>
    <code>{_esc(run_id)}</code>
  </div>
  <nav class="topbar-nav">
    <a href="#sec-summary">1. 실행 요약</a>
    {nav_tokens}
    <a href="#sec-vulns">3. 취약점 목록 ({len(sorted_vulns)})</a>
    <a href="#sec-details">4. 취약점 상세</a>
    {nav_judge}
    <a href="#sec-evidence">{ev_sec_num}. 증거 부록 ({len(sid_to_code)})</a>
    <button type="button" class="btn-print" onclick="window.print()">인쇄 / PDF</button>
  </nav>
</header>

<main class="page">
  <div class="doc-header">
    <div>
      <h1>웹·API 보안 점검 결과 보고서</h1>
      <p class="doc-subtitle">Automated Security Assessment Report · Bidirectional Evidence Traceability</p>
    </div>
    <div class="doc-meta-right">
      <div><strong>실행 ID:</strong> <code>{_esc(run_id)}</code></div>
      <div><strong>점검 기간:</strong> {_esc(started_at) or "-"} ~ {_esc(ended_at) or "-"}</div>
    </div>
  </div>

  <section id="sec-summary" class="report-section">
    <h2>1. 실행 및 판정 요약</h2>
    <div class="table-wrap" style="margin-bottom: 14px;">
      <table class="report-table kpi-table">
        <thead>
          <tr>
            <th>확정 FAIL (검증기)</th>
            <th>LLM FAIL</th>
            <th>사후 Judge FAIL</th>
            <th>REVIEW</th>
            <th>PASS</th>
            <th>총 취약점 항목</th>
            <th>증거 스냅샷</th>
          </tr>
        </thead>
        <tbody>
          <tr>
            <td>{counts["verified_fail"]}</td>
            <td>{counts["llm_fail"]}</td>
            <td>{judge_fail_count}</td>
            <td>{counts["review"]}</td>
            <td>{counts["pass"]}</td>
            <td>{len(sorted_vulns)}</td>
            <td>{len(sid_to_code)}</td>
          </tr>
        </tbody>
      </table>
    </div>

    <div class="table-wrap">
      <table class="spec-table">
        <tbody>
          <tr>
            <th>실행 상태 / 종료</th>
            <td><code>{_esc(status)}</code> / <code>{_esc(stop_reason)}</code></td>
            <th>목표 결과</th>
            <td><code>{_esc(objective_outcome)}</code></td>
          </tr>
          <tr>
            <th>탐색 라운드 / 작업</th>
            <td>{_format_int(round_index)} 라운드 / {_format_int(intents_executed)} 작업</td>
            <th>단계 / 도구 호출</th>
            <td>{_format_int(steps_used)} 단계 (계획기 {_format_int(planner_steps)}) · {_format_int(tool_calls_used)} 호출 (계획기 {_format_int(planner_tool_calls)})</td>
          </tr>
          <tr>
            <th>점검 목표</th>
            <td colspan="3" class="pre-cell">{_esc(objective_text) or "기록 없음"}</td>
          </tr>
          {f'<tr><th>최종 요약</th><td colspan="3" class="pre-cell">{_esc(final_synthesis)}</td></tr>' if final_synthesis else ""}
        </tbody>
      </table>
    </div>
  </section>

  {token_section_html}

  <section id="sec-vulns" class="report-section">
    <h2>3. 취약점 요약 목록</h2>
    <div class="filter-bar" role="group" aria-label="판정 필터">
      <button type="button" class="filter-btn active" data-filter="all">전체 ({len(sorted_vulns)})</button>
      <button type="button" class="filter-btn" data-filter="verified_fail">확정 FAIL ({counts["verified_fail"]})</button>
      <button type="button" class="filter-btn" data-filter="llm_fail">LLM FAIL ({counts["llm_fail"]})</button>
      <button type="button" class="filter-btn" data-filter="review">REVIEW ({counts["review"]})</button>
      <button type="button" class="filter-btn" data-filter="pass">PASS ({counts["pass"]})</button>
    </div>
    {vuln_table_html}
  </section>

  <section id="sec-details" class="report-section">
    <h2>4. 취약점 상세 내역</h2>
    {detail_section_body}
  </section>

  {judge_html}

  <section id="sec-evidence" class="report-section">
    <h2>{ev_sec_num}. 증거 스냅샷 부록 (Evidence Appendix)</h2>
    <p class="section-note">
      취약점 옆의 증거 번호(<code>[E-001]</code> 등)를 클릭하면 해당 증거로 이동합니다.
      각 증거 표의 <strong>참조 취약점(↩ V-xxx)</strong> 또는 <strong>↩ 방금 본 위치로</strong> 버튼을 클릭하면 원래 보던 취약점으로 즉시 돌아갈 수 있습니다.
    </p>
    {evidence_section_body}
  </section>
</main>

<script>
(function () {{
  var lastOriginId = null;

  document.addEventListener("click", function (ev) {{
    var chip = ev.target.closest("a.ev-chip[data-from]");
    if (chip) {{
      lastOriginId = chip.getAttribute("data-from");
      var href = chip.getAttribute("href") || "";
      if (href.startsWith("#")) {{
        var target = document.getElementById(href.slice(1));
        if (target) {{
          document.querySelectorAll("[data-return-btn]").forEach(function (b) {{
            b.classList.add("hidden");
          }});
          var btn = target.querySelector("[data-return-btn]");
          if (btn) {{
            btn.classList.remove("hidden");
          }}
        }}
      }}
      return;
    }}

    var retBtn = ev.target.closest("[data-return-btn]");
    if (retBtn && lastOriginId) {{
      var originEl = document.getElementById(lastOriginId);
      if (originEl) {{
        window.location.hash = "#" + lastOriginId;
        originEl.scrollIntoView({{ behavior: "smooth", block: "center" }});
      }}
      return;
    }}

    var fBtn = ev.target.closest(".filter-btn[data-filter]");
    if (fBtn) {{
      var filter = fBtn.getAttribute("data-filter");
      document.querySelectorAll(".filter-btn").forEach(function (b) {{
        b.classList.toggle("active", b === fBtn);
      }});
      document.querySelectorAll("#vuln-table tbody tr[data-cat]").forEach(function (tr) {{
        var show = filter === "all" || tr.getAttribute("data-cat") === filter;
        tr.classList.toggle("hidden", !show);
      }});
      document.querySelectorAll(".vuln-card[data-cat]").forEach(function (card) {{
        var show = filter === "all" || card.getAttribute("data-cat") === filter;
        card.classList.toggle("hidden", !show);
      }});
    }}
  }});
}})();
</script>
</body>
</html>
"""


def render_report_html(
    result: EngineRunResult,
    *,
    citations: tuple[CitedObservation, ...] = (),
    judge_doc: Mapping[str, Any] | None = None,
) -> str:
    """Render a self-contained HTML report directly from an ``EngineRunResult``."""
    payload = _report_payload(result, citations)
    return render_report_html_from_payload(payload, judge_doc=judge_doc)


def load_run_dir_report(
    run_dir: Path,
    *,
    revision: int | None = None,
) -> tuple[dict[str, Any], dict[str, Any] | None]:
    """Load the published report JSON (and optional Layer 3 judge JSON) from a run directory."""
    root = Path(run_dir)
    if not root.is_dir():
        raise FileNotFoundError(f"run directory not found: {root}")

    report_doc: dict[str, Any] | None = None
    db_path = root / "run.sqlite3"
    if db_path.is_file():
        con = sqlite3.connect(f"file:{db_path}?mode=ro", uri=True)
        try:
            if revision is None:
                row = con.execute(
                    "SELECT json FROM public_reports ORDER BY revision DESC LIMIT 1"
                ).fetchone()
            else:
                row = con.execute(
                    "SELECT json FROM public_reports WHERE revision = ?",
                    (revision,),
                ).fetchone()
            if row is not None and row[0] is not None:
                raw = row[0].decode("utf-8") if isinstance(row[0], bytes) else str(row[0])
                parsed = json.loads(raw)
                if isinstance(parsed, dict):
                    report_doc = parsed
        finally:
            con.close()

    if report_doc is None:
        for candidate in ("run-report.json", "run.report.json"):
            json_path = root / candidate
            if json_path.is_file():
                parsed = json.loads(json_path.read_text(encoding="utf-8"))
                if isinstance(parsed, dict):
                    report_doc = parsed
                    break

    if report_doc is None:
        raise FileNotFoundError(
            f"no published report found in {root} (checked run.sqlite3, run-report.json)"
        )

    judge_doc: dict[str, Any] | None = None
    judge_path = root / "judge" / "judge_assessment.json"
    if judge_path.is_file():
        parsed_judge = json.loads(judge_path.read_text(encoding="utf-8"))
        if isinstance(parsed_judge, dict):
            judge_doc = parsed_judge

    return report_doc, judge_doc


def export_run_dir_html(
    run_dir: Path,
    out_path: Path | None = None,
    *,
    revision: int | None = None,
) -> Path:
    """Load a completed run directory and write its standalone HTML report atomically."""
    report_doc, judge_doc = load_run_dir_report(run_dir, revision=revision)
    html_text = render_report_html_from_payload(report_doc, judge_doc=judge_doc)
    target = Path(out_path) if out_path is not None else Path(run_dir) / RUN_REPORT_HTML_NAME
    return atomic_write_bytes(target.parent, target.name, html_text.encode("utf-8"))


def _build_arg_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        description="Generate a standalone monochrome HTML report with bidirectional evidence anchors.",
    )
    src = parser.add_mutually_exclusive_group(required=True)
    src.add_argument("--run-dir", type=Path, help="Completed run directory containing run.sqlite3")
    src.add_argument("--report-json", type=Path, help="Path to a published run-report.json file")
    parser.add_argument("--judge-json", type=Path, default=None, help="Optional judge_assessment.json")
    parser.add_argument("--revision", type=int, default=None, help="Specific report revision in run.sqlite3")
    parser.add_argument("--out", type=Path, default=None, help="Output HTML file path")
    return parser


def main(argv: list[str] | None = None) -> int:
    parser = _build_arg_parser()
    args = parser.parse_args(argv)
    if args.run_dir is not None:
        written = export_run_dir_html(args.run_dir, args.out, revision=args.revision)
    else:
        report_doc = json.loads(args.report_json.read_text(encoding="utf-8"))
        judge_doc = (
            json.loads(args.judge_json.read_text(encoding="utf-8"))
            if args.judge_json is not None
            else None
        )
        html_text = render_report_html_from_payload(report_doc, judge_doc=judge_doc)
        target = args.out or args.report_json.with_suffix(".html")
        written = atomic_write_bytes(target.parent, target.name, html_text.encode("utf-8"))
    print(f"html_report={written}")
    return 0


__all__ = [
    "RUN_REPORT_HTML_NAME",
    "export_run_dir_html",
    "load_run_dir_report",
    "render_report_html",
    "render_report_html_from_payload",
]


if __name__ == "__main__":
    raise SystemExit(main(sys.argv[1:]))
