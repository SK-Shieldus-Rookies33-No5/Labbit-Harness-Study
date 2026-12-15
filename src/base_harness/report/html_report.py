"""Self-contained HTML report generator with bidirectional vulnerability ↔ evidence anchors.

Renders secret-masked, XSS-safe HTML from either an in-memory ``EngineRunResult``,
a published ``run-report.json`` payload, or a completed ``run_dir`` containing
``run.sqlite3`` (and optional ``judge/judge_assessment.json``).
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
    tier_html = f' <span class="tier-tag">{_esc(tier)}</span>' if tier else ""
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
                f"<summary>라운드별 토큰 사용량 ({len(round_rows)}개 라운드)</summary>"
                '<div class="table-wrap"><table class="data-table compact">'
                "<thead><tr>"
                "<th>라운드</th><th class=\"num\">플래너 입력/캐시</th><th class=\"num\">플래너 출력</th>"
                "<th class=\"num\">워커 입력/캐시</th><th class=\"num\">워커 출력</th>"
                "<th class=\"num\">합계</th>"
                "</tr></thead>"
                f"<tbody>{''.join(round_rows)}</tbody>"
                "</table></div></details>"
            )

    return (
        '<section id="sec-tokens" class="card">'
        "<h2>LLM 토큰 사용 통계</h2>"
        '<div class="table-wrap"><table class="data-table">'
        "<thead><tr>"
        "<th>구분</th><th class=\"num\">입력 토큰</th><th class=\"num\">캐시 읽기 (적중률)</th>"
        "<th class=\"num\">캐시 쓰기</th><th class=\"num\">출력 토큰</th><th class=\"num\">합계 (비중)</th>"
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

        # Collect linked evidence codes if the judge item cites transaction IDs present in snapshots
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
            f'<td><strong>{j_code}</strong></td>'
            f'<td>{_badge_html(cat, verdict, "judge")}</td>'
            f"<td><code>{_esc(check)}</code></td>"
            f"<td><code>{_esc(item_id)}</code></td>"
            f"<td>{ev_chips}</td>"
            f"<td>{_esc(confidence)} / <code>{_esc(reason_code)}</code></td>"
            f"<td>{_esc(rationale)}</td>"
            "</tr>"
        )

    body = (
        '<div class="table-wrap"><table class="data-table">'
        "<thead><tr>"
        "<th>번호</th><th>판정</th><th>점검 항목</th><th>항목 ID</th>"
        "<th>증거</th><th>신뢰도 / 사유</th><th>근거 요약</th>"
        "</tr></thead>"
        f"<tbody>{''.join(rows)}</tbody>"
        "</table></div>"
        if rows
        else '<p class="muted">기록된 사후 Judge 심사 결과가 없습니다.</p>'
    )

    section_html = (
        '<section id="sec-judge" class="card">'
        "<h2>Layer 3 · LLM 근거 기반 사후 판정 (참고용)</h2>"
        '<p class="notice">'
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
    """Render a self-contained, XSS-safe, secret-masked HTML report from a report JSON dict."""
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

    # Register any snapshot_ids referenced by vulnerabilities that weren't in evidence_snapshots
    for _orig_idx, v in sorted_vulns:
        for sid in v.get("snapshot_ids") or ():
            sid_str = str(sid)
            if sid_str and sid_str not in sid_to_code:
                _register_snapshot(sid_str, None)

    # 2. Build vulnerability rows, detail cards, and reverse evidence->vuln index
    ev_backrefs: dict[str, list[tuple[str, str, str]]] = defaultdict(list)
    counts = {"verified_fail": 0, "llm_fail": 0, "review": 0, "pass": 0, "other": 0}
    summary_rows_html: list[str] = []
    detail_cards_html: list[str] = []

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
            row_chips = '<span class="muted">없음</span>'
            card_chips = '<span class="muted">연결된 저장 HTTP 증거 없음</span>'

        badge = _badge_html(category, verdict, tier)
        summary_rows_html.append(
            f'<tr id="{row_anchor}" data-cat="{category}">'
            f'<td><a class="vuln-id-link" href="#{v_anchor}"><strong>{v_code}</strong></a></td>'
            f"<td>{badge}</td>"
            f"<td><code>{_esc(check)}</code></td>"
            f'<td class="cell-title"><a href="#{v_anchor}">{_esc(title)}</a>'
            f'<div class="cell-target"><code>{_esc(target)}</code></div></td>'
            f'<td class="cell-ev">{row_chips}</td>'
            f"<td><code>{_esc(reason_code) if reason_code else '-'}</code></td>"
            "</tr>"
        )

        # Detail card
        missing_ev = finding.get("missing_evidence")
        missing_html = ""
        if isinstance(missing_ev, list) and missing_ev:
            items = "".join(f"<li>{_esc(m)}</li>" for m in missing_ev)
            missing_html = f'<div class="kv"><h4>누락 증거</h4><ul>{items}</ul></div>'

        remediation_html = (
            f'<div class="kv"><h4>개선 권고</h4><p>{_esc(remediation)}</p></div>'
            if remediation
            else ""
        )

        detail_cards_html.append(
            f'<article id="{v_anchor}" class="vuln-card cat-{category}" data-cat="{category}">'
            '<header class="vuln-card-head">'
            '<div class="vuln-head-left">'
            f'<span class="vuln-num">{v_code}</span>'
            f"{badge}"
            f'<h3 class="vuln-title">{_esc(title)}</h3>'
            "</div>"
            '<div class="vuln-head-right">'
            f'<span class="ev-label">증거:</span> {card_chips}'
            f'<a class="mini-link" href="#{row_anchor}" title="요약 표로 이동">↑ 요약표</a>'
            "</div>"
            "</header>"
            '<div class="vuln-meta">'
            f"<span><strong>항목:</strong> <code>{_esc(check)}</code></span>"
            f"<span><strong>대상:</strong> <code>{_esc(target)}</code></span>"
            f"<span><strong>ID:</strong> <code>{_esc(vuln_id)}</code></span>"
            f"<span><strong>작업:</strong> <code>{_esc(intent_id)}</code></span>"
            f"<span><strong>상태/재검증:</strong> <code>{_esc(v_status)}</code> / <code>{_esc(reval_status)}</code></span>"
            + (f"<span><strong>사유 코드:</strong> <code>{_esc(reason_code)}</code></span>" if reason_code else "")
            + "</div>"
            f'<div class="kv"><h4>판정 근거</h4><p>{_esc(rationale) or "<span class=muted>기록 없음</span>"}</p></div>'
            f"{remediation_html}"
            f"{missing_html}"
            "</article>"
        )

    # 3. Render optional Layer 3 Judge section (adds any judge->evidence backrefs)
    judge_html, judge_fail_count = _render_judge_section(judge_masked, tx_to_ev_codes, ev_backrefs)

    # 4. Render Evidence Appendix with back-anchors to referencing vulnerabilities
    evidence_cards_html: list[str] = []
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

            http_line = (
                f'<div class="http-line">'
                f'<span class="http-method">{_esc(method or "HTTP")}</span> '
                f'<code class="http-url">{_esc(url or "(URL 기록 없음)")}</code>'
                + (f' <span class="http-status">→ {_esc(status_txt)}</span>' if status_txt else "")
                + "</div>"
            )

            cite_bits: list[str] = []
            if field:
                cite_bits.append(f"<span><strong>근거 필드:</strong> <code>{_esc(field)}</code></span>")
            if quote:
                cite_bits.append(f"<span><strong>인용:</strong> <code>{_esc(quote[:400])}</code></span>")
            if note:
                cite_bits.append(f"<span><strong>메모:</strong> {_esc(note)}</span>")
            cite_html = f'<div class="ev-cite">{" ".join(cite_bits)}</div>' if cite_bits else ""

            req_pre = ""
            if req_headers or req_body:
                trunc_tag = " (수집 중 잘림)" if req_trunc else ""
                req_text = "\n\n".join(p for p in (req_headers, req_body) if p)
                req_pre = (
                    '<details class="collapsible">'
                    f"<summary>요청 상세 (Request Headers / Body){trunc_tag}</summary>"
                    f'<pre class="code-box">{_esc(req_text)}</pre>'
                    "</details>"
                )
            resp_pre = ""
            if resp_headers or resp_body:
                trunc_tag = " (수집 중 잘림)" if resp_trunc else ""
                resp_text = "\n\n".join(p for p in (resp_headers, resp_body) if p)
                resp_pre = (
                    '<details class="collapsible">'
                    f"<summary>응답 상세 (Response Headers / Body){trunc_tag}</summary>"
                    f'<pre class="code-box">{_esc(resp_text)}</pre>'
                    "</details>"
                )

            meta_html = (
                '<div class="ev-meta">'
                f"<span><strong>snapshot_id:</strong> <code>{_esc(sid)}</code></span>"
                f"<span><strong>call_id:</strong> <code>{_esc(call_id)}</code></span>"
                f"<span><strong>transaction_id:</strong> <code>{_esc(tx_id)}</code></span>"
                "</div>"
            )
            body_html = f"{http_line}{meta_html}{cite_html}{req_pre}{resp_pre}"
        else:
            body_html = (
                '<div class="ev-meta">'
                f"<span><strong>snapshot_id:</strong> <code>{_esc(sid)}</code></span>"
                "</div>"
                '<p class="muted">저장된 HTTP 스냅샷 본문이 이 보고서에 포함되어 있지 않습니다.</p>'
            )

        evidence_cards_html.append(
            f'<article id="evidence-{code}" class="ev-card">'
            '<header class="ev-card-head">'
            f'<div class="ev-head-left"><span class="ev-num">{code}</span>'
            f'<code class="ev-sid">{_esc(sid)}</code></div>'
            '<div class="ev-head-right">'
            '<button type="button" class="btn-return hidden" data-return-btn '
            'title="방금 클릭한 취약점으로 돌아가기">↩ 방금 본 위치로</button>'
            f'<a class="mini-link" href="#sec-vulns">↑ 취약점 목록</a>'
            "</div>"
            "</header>"
            f'<div class="ev-backrefs"><span class="back-label">참조 취약점:</span> {back_links_html}</div>'
            f"{body_html}"
            "</article>"
        )

    final_synthesis = str(doc.get("final_synthesis") or "")
    token_section_html = _render_token_usage_section(doc)

    vuln_table_html = (
        '<div class="table-wrap"><table class="data-table" id="vuln-table">'
        "<thead><tr>"
        "<th>번호</th><th>판정</th><th>점검 항목</th><th>제목 / 대상</th>"
        "<th>증거 번호</th><th>사유 코드</th>"
        "</tr></thead>"
        f"<tbody>{''.join(summary_rows_html)}</tbody>"
        "</table></div>"
        if summary_rows_html
        else '<p class="muted">기록된 취약점이 없습니다.</p>'
    )

    detail_section_body = (
        "".join(detail_cards_html)
        if detail_cards_html
        else '<p class="muted">기록된 취약점 상세가 없습니다.</p>'
    )
    evidence_section_body = (
        "".join(evidence_cards_html)
        if evidence_cards_html
        else '<p class="muted">저장된 증거 스냅샷이 없습니다.</p>'
    )

    nav_judge = '<a href="#sec-judge">사후 Judge</a>' if judge_html else ""
    nav_tokens = '<a href="#sec-tokens">토큰 통계</a>' if token_section_html else ""

    return f"""<!DOCTYPE html>
<html lang="ko">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>보안 점검 보고서 · {_esc(run_id)}</title>
<style>
:root {{
  --bg: #f8fafc;
  --surface: #ffffff;
  --border: #e2e8f0;
  --text: #0f172a;
  --muted: #64748b;
  --primary: #2563eb;
  --primary-soft: #eff6ff;
  --fail: #dc2626;
  --fail-bg: #fef2f2;
  --llm-fail: #d97706;
  --llm-fail-bg: #fffbeb;
  --review: #4f46e5;
  --review-bg: #eef2ff;
  --pass: #15803d;
  --pass-bg: #f0fdf4;
  --mono: ui-monospace, SFMono-Regular, Menlo, Monaco, Consolas, monospace;
  --sans: -apple-system, BlinkMacSystemFont, "Segoe UI", "Noto Sans KR", Roboto, sans-serif;
}}
* {{ box-sizing: border-box; }}
html {{ scroll-behavior: smooth; }}
body {{
  margin: 0;
  font-family: var(--sans);
  background: var(--bg);
  color: var(--text);
  line-height: 1.55;
  font-size: 14px;
}}
a {{ color: var(--primary); text-decoration: none; }}
a:hover {{ text-decoration: underline; }}
code {{
  font-family: var(--mono);
  font-size: 0.88em;
  background: #f1f5f9;
  padding: 1px 5px;
  border-radius: 4px;
  word-break: break-all;
}}
.topbar {{
  position: sticky;
  top: 0;
  z-index: 50;
  background: rgba(255, 255, 255, 0.94);
  backdrop-filter: blur(8px);
  border-bottom: 1px solid var(--border);
  padding: 10px 20px;
  display: flex;
  flex-wrap: wrap;
  align-items: center;
  justify-content: space-between;
  gap: 12px;
}}
.topbar-title {{
  font-weight: 700;
  font-size: 15px;
  display: flex;
  align-items: center;
  gap: 8px;
}}
.topbar-nav {{
  display: flex;
  flex-wrap: wrap;
  align-items: center;
  gap: 12px;
  font-size: 13px;
}}
.btn-print {{
  border: 1px solid var(--border);
  background: var(--surface);
  color: var(--text);
  padding: 5px 10px;
  border-radius: 6px;
  cursor: pointer;
  font-size: 12px;
}}
.btn-print:hover {{ background: #f1f5f9; }}
.container {{
  max-width: 1240px;
  margin: 0 auto;
  padding: 20px;
  display: flex;
  flex-direction: column;
  gap: 18px;
}}
.card {{
  background: var(--surface);
  border: 1px solid var(--border);
  border-radius: 10px;
  padding: 18px 20px;
  scroll-margin-top: 68px;
}}
.card h2 {{
  margin: 0 0 12px;
  font-size: 17px;
  border-bottom: 1px solid var(--border);
  padding-bottom: 8px;
}}
.kpi-grid {{
  display: grid;
  grid-template-columns: repeat(auto-fit, minmax(150px, 1fr));
  gap: 12px;
  margin-bottom: 14px;
}}
.kpi {{
  border: 1px solid var(--border);
  border-radius: 8px;
  padding: 12px 14px;
  background: #f8fafc;
}}
.kpi-label {{ font-size: 12px; color: var(--muted); }}
.kpi-val {{ font-size: 24px; font-weight: 700; margin-top: 2px; }}
.kpi.fail {{ background: var(--fail-bg); border-color: #fecaca; color: var(--fail); }}
.kpi.llm-fail {{ background: var(--llm-fail-bg); border-color: #fde68a; color: var(--llm-fail); }}
.kpi.review {{ background: var(--review-bg); border-color: #c7d2fe; color: var(--review); }}
.kpi.pass {{ background: var(--pass-bg); border-color: #bbf7d0; color: var(--pass); }}
.meta-grid {{
  display: grid;
  grid-template-columns: repeat(auto-fit, minmax(220px, 1fr));
  gap: 8px 16px;
  font-size: 13px;
}}
.meta-item strong {{ color: var(--muted); font-weight: 600; margin-right: 4px; }}
.objective-box {{
  margin-top: 12px;
  padding: 10px 12px;
  background: #f8fafc;
  border: 1px solid var(--border);
  border-radius: 6px;
  font-size: 13px;
  white-space: pre-wrap;
}}
.filter-bar {{
  display: flex;
  flex-wrap: wrap;
  gap: 8px;
  margin-bottom: 12px;
}}
.filter-btn {{
  border: 1px solid var(--border);
  background: var(--surface);
  color: var(--text);
  padding: 5px 11px;
  border-radius: 999px;
  cursor: pointer;
  font-size: 12px;
  font-weight: 600;
}}
.filter-btn.active {{
  background: var(--primary);
  border-color: var(--primary);
  color: #ffffff;
}}
.table-wrap {{ overflow-x: auto; }}
.data-table {{
  width: 100%;
  border-collapse: collapse;
  font-size: 13px;
}}
.data-table th, .data-table td {{
  border-bottom: 1px solid var(--border);
  padding: 8px 10px;
  text-align: left;
  vertical-align: top;
}}
.data-table th {{
  background: #f8fafc;
  font-weight: 600;
  color: var(--muted);
  white-space: nowrap;
}}
.data-table .num {{ text-align: right; font-variant-numeric: tabular-nums; white-space: nowrap; }}
.data-table .row-total {{ background: #f8fafc; }}
.data-table tr:target {{
  background: #eff6ff;
  outline: 2px solid var(--primary);
}}
.cell-target {{ margin-top: 3px; font-size: 12px; color: var(--muted); }}
.cell-ev {{ white-space: nowrap; }}
.badge {{
  display: inline-block;
  padding: 2px 8px;
  border-radius: 999px;
  font-size: 11px;
  font-weight: 700;
  white-space: nowrap;
}}
.badge-fail {{ background: var(--fail-bg); color: var(--fail); border: 1px solid #fecaca; }}
.badge-llm-fail {{ background: var(--llm-fail-bg); color: var(--llm-fail); border: 1px solid #fde68a; }}
.badge-review {{ background: var(--review-bg); color: var(--review); border: 1px solid #c7d2fe; }}
.badge-pass {{ background: var(--pass-bg); color: var(--pass); border: 1px solid #bbf7d0; }}
.badge-muted {{ background: #f1f5f9; color: var(--muted); border: 1px solid var(--border); }}
.tier-tag {{
  display: inline-block;
  margin-left: 4px;
  font-size: 11px;
  color: var(--muted);
  font-family: var(--mono);
}}
.ev-chip {{
  display: inline-block;
  padding: 2px 7px;
  margin: 1px 3px 1px 0;
  border-radius: 5px;
  background: var(--primary-soft);
  border: 1px solid #bfdbfe;
  color: var(--primary);
  font-family: var(--mono);
  font-size: 12px;
  font-weight: 700;
  white-space: nowrap;
}}
.ev-chip:hover {{
  background: var(--primary);
  color: #ffffff;
  text-decoration: none;
}}
.back-chip {{
  display: inline-block;
  padding: 2px 8px;
  margin: 2px 4px 2px 0;
  border-radius: 5px;
  background: #f1f5f9;
  border: 1px solid #cbd5e1;
  color: #1e293b;
  font-size: 12px;
  font-weight: 600;
}}
.back-chip:hover {{
  background: #1e293b;
  color: #ffffff;
  text-decoration: none;
}}
.btn-return {{
  border: 1px solid #93c5fd;
  background: var(--primary-soft);
  color: var(--primary);
  padding: 3px 9px;
  border-radius: 5px;
  font-size: 12px;
  font-weight: 600;
  cursor: pointer;
}}
.btn-return:hover {{ background: var(--primary); color: #ffffff; }}
.hidden {{ display: none !important; }}
.vuln-card, .ev-card {{
  border: 1px solid var(--border);
  border-radius: 8px;
  padding: 14px 16px;
  margin-bottom: 12px;
  background: #ffffff;
  scroll-margin-top: 72px;
  transition: box-shadow 0.2s ease, outline-color 0.2s ease;
}}
.vuln-card.cat-verified_fail {{ border-left: 4px solid var(--fail); }}
.vuln-card.cat-llm_fail {{ border-left: 4px solid var(--llm-fail); }}
.vuln-card.cat-review {{ border-left: 4px solid var(--review); }}
.vuln-card.cat-pass {{ border-left: 4px solid var(--pass); }}
.ev-card {{ border-left: 4px solid var(--primary); }}
.vuln-card:target, .ev-card:target {{
  outline: 2px solid var(--primary);
  box-shadow: 0 0 0 4px rgba(37, 99, 235, 0.16);
}}
.vuln-card-head, .ev-card-head {{
  display: flex;
  flex-wrap: wrap;
  align-items: center;
  justify-content: space-between;
  gap: 8px;
  margin-bottom: 8px;
}}
.vuln-head-left, .ev-head-left {{
  display: flex;
  flex-wrap: wrap;
  align-items: center;
  gap: 8px;
}}
.vuln-head-right, .ev-head-right {{
  display: flex;
  flex-wrap: wrap;
  align-items: center;
  gap: 6px;
}}
.vuln-num, .ev-num {{
  font-family: var(--mono);
  font-weight: 700;
  font-size: 13px;
  padding: 2px 7px;
  border-radius: 5px;
  background: #0f172a;
  color: #ffffff;
}}
.ev-num {{ background: var(--primary); }}
.vuln-title {{ margin: 0; font-size: 15px; }}
.vuln-meta, .ev-meta {{
  display: flex;
  flex-wrap: wrap;
  gap: 6px 14px;
  font-size: 12px;
  color: var(--muted);
  margin-bottom: 8px;
}}
.ev-backrefs {{
  padding: 7px 10px;
  background: #f8fafc;
  border: 1px solid var(--border);
  border-radius: 6px;
  margin-bottom: 10px;
  font-size: 12px;
}}
.back-label, .ev-label {{ font-weight: 600; color: var(--muted); margin-right: 4px; }}
.mini-link {{ font-size: 12px; color: var(--muted); margin-left: 6px; }}
.kv {{ margin-top: 8px; }}
.kv h4 {{ margin: 0 0 4px; font-size: 12px; color: var(--muted); text-transform: uppercase; }}
.kv p {{ margin: 0; white-space: pre-wrap; }}
.kv ul {{ margin: 0; padding-left: 18px; }}
.http-line {{
  font-size: 13px;
  margin-bottom: 6px;
  display: flex;
  flex-wrap: wrap;
  align-items: center;
  gap: 6px;
}}
.http-method {{
  font-family: var(--mono);
  font-weight: 700;
  padding: 1px 6px;
  border-radius: 4px;
  background: #e2e8f0;
  color: #0f172a;
}}
.http-status {{ font-family: var(--mono); font-weight: 600; color: #334155; }}
.ev-cite {{
  font-size: 12px;
  background: #fefce8;
  border: 1px solid #fef08a;
  border-radius: 6px;
  padding: 6px 10px;
  margin-bottom: 8px;
  display: flex;
  flex-wrap: wrap;
  gap: 6px 14px;
}}
.collapsible {{
  margin-top: 8px;
  border: 1px solid var(--border);
  border-radius: 6px;
  padding: 6px 10px;
  background: #f8fafc;
}}
.collapsible summary {{
  cursor: pointer;
  font-weight: 600;
  font-size: 12px;
  color: #334155;
}}
.code-box {{
  margin: 8px 0 2px;
  padding: 10px;
  background: #0f172a;
  color: #e2e8f0;
  border-radius: 6px;
  font-family: var(--mono);
  font-size: 12px;
  overflow-x: auto;
  white-space: pre-wrap;
  word-break: break-all;
}}
.notice {{
  padding: 9px 12px;
  background: #f8fafc;
  border-left: 3px solid var(--primary);
  border-radius: 4px;
  font-size: 13px;
}}
.muted {{ color: var(--muted); }}
@media print {{
  .topbar, .filter-bar, .btn-return, .mini-link {{ display: none !important; }}
  .card {{ break-inside: avoid; border: 1px solid #cbd5e1; }}
}}
</style>
</head>
<body>
<header class="topbar">
  <div class="topbar-title">
    <span>보안 점검 보고서</span>
    <code>{_esc(run_id)}</code>
  </div>
  <nav class="topbar-nav">
    <a href="#sec-summary">요약</a>
    {nav_tokens}
    <a href="#sec-vulns">취약점 목록 ({len(sorted_vulns)})</a>
    <a href="#sec-details">취약점 상세</a>
    {nav_judge}
    <a href="#sec-evidence">증거 부록 ({len(sid_to_code)})</a>
    <button type="button" class="btn-print" onclick="window.print()">인쇄 / PDF</button>
  </nav>
</header>

<main class="container">
  <section id="sec-summary" class="card">
    <h2>실행 요약</h2>
    <div class="kpi-grid">
      <div class="kpi fail"><div class="kpi-label">확정 FAIL (검증기)</div><div class="kpi-val">{counts["verified_fail"]}</div></div>
      <div class="kpi llm-fail"><div class="kpi-label">LLM FAIL</div><div class="kpi-val">{counts["llm_fail"]}</div></div>
      <div class="kpi llm-fail"><div class="kpi-label">사후 Judge FAIL</div><div class="kpi-val">{judge_fail_count}</div></div>
      <div class="kpi review"><div class="kpi-label">REVIEW</div><div class="kpi-val">{counts["review"]}</div></div>
      <div class="kpi pass"><div class="kpi-label">PASS</div><div class="kpi-val">{counts["pass"]}</div></div>
      <div class="kpi"><div class="kpi-label">증거 스냅샷</div><div class="kpi-val">{len(sid_to_code)}</div></div>
    </div>
    <div class="meta-grid">
      <div class="meta-item"><strong>실행 ID:</strong> <code>{_esc(run_id)}</code></div>
      <div class="meta-item"><strong>상태 / 종료:</strong> <code>{_esc(status)}</code> / <code>{_esc(stop_reason)}</code></div>
      <div class="meta-item"><strong>목표 결과:</strong> <code>{_esc(objective_outcome)}</code></div>
      <div class="meta-item"><strong>탐색 라운드 / 작업:</strong> {_format_int(round_index)}R / {_format_int(intents_executed)}건</div>
      <div class="meta-item"><strong>단계 (계획기):</strong> {_format_int(steps_used)} ({_format_int(planner_steps)})</div>
      <div class="meta-item"><strong>도구 호출 (계획기):</strong> {_format_int(tool_calls_used)} ({_format_int(planner_tool_calls)})</div>
      <div class="meta-item"><strong>시작 시각:</strong> {_esc(started_at) or "-"}</div>
      <div class="meta-item"><strong>종료 시각:</strong> {_esc(ended_at) or "-"}</div>
    </div>
    <div class="objective-box"><strong>점검 목표:</strong> {_esc(objective_text) or "기록 없음"}</div>
    {f'<div class="objective-box"><strong>최종 요약:</strong> {_esc(final_synthesis)}</div>' if final_synthesis else ""}
  </section>

  {token_section_html}

  <section id="sec-vulns" class="card">
    <h2>취약점 요약 목록</h2>
    <div class="filter-bar" role="group" aria-label="판정 필터">
      <button type="button" class="filter-btn active" data-filter="all">전체 ({len(sorted_vulns)})</button>
      <button type="button" class="filter-btn" data-filter="verified_fail">확정 FAIL ({counts["verified_fail"]})</button>
      <button type="button" class="filter-btn" data-filter="llm_fail">LLM FAIL ({counts["llm_fail"]})</button>
      <button type="button" class="filter-btn" data-filter="review">REVIEW ({counts["review"]})</button>
      <button type="button" class="filter-btn" data-filter="pass">PASS ({counts["pass"]})</button>
    </div>
    {vuln_table_html}
  </section>

  <section id="sec-details" class="card">
    <h2>취약점 상세</h2>
    {detail_section_body}
  </section>

  {judge_html}

  <section id="sec-evidence" class="card">
    <h2>증거 스냅샷 부록 (Evidence Appendix)</h2>
    <p class="notice">
      취약점 옆의 증거 번호(<code>[E-001]</code> 등)를 클릭하면 해당 증거로 이동하며,
      각 증거 상단의 <strong>참조 취약점(↩ V-xxx)</strong> 또는 <strong>↩ 방금 본 위치로</strong> 버튼으로 원래 취약점으로 돌아갈 수 있습니다.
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
        description="Generate a standalone HTML report with bidirectional evidence anchors.",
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
