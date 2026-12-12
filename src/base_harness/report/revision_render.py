"""Render JSON and Markdown for one public report revision."""

from __future__ import annotations

import json
from collections.abc import Mapping

from base_harness.redaction import mask_text, sanitize_output, sanitize_output_text
from base_harness.types import (
    EngineRunResult,
    RevalidationStatus,
    Verdict,
    VulnerabilityRecord,
    VulnerabilityStatus,
    to_jsonable,
)
from base_harness.verdict_tiers import (
    bind_public_assurance,
    public_state_view,
    public_vulnerabilities_view,
    without_private_summary_fields,
)

from .checklist_matrix import checklist_lines, checklist_matrix
from .exporter import (
    _contract_lines,
    _evidence_text,
    contract_tally,
    escape_markdown_controls,
    mask_export_text,
    render_http_evidence_lines,
)
from .revalidation import RevalidationHistoryEntry, _mask_target_or_text
from .revision_types import (
    REFERENCE_KEY,
    REPORT_REVISION_SCHEMA_VERSION,
    EvidenceBindingOutcome,
    ReportHistory,
    VulnerabilityEvidenceOutcome,
    VulnerabilityEvidenceStatus,
)
from .summary import (
    FAIL_TALLY_LABEL,
    assessment_detail_lines,
    assurance_badge,
    assurance_header_rows,
    assurance_tally,
    current_target_summary_lines,
    denied_sqli_qualifier,
    detail_unavailable,
    fail_revalidation_summary,
    impact_lines,
    impact_scope,
    linked_http_evidence,
    markdown_findings,
    owned_snapshot,
    planner_diagnostic_rows,
    public_token_usage,
    publish_supersession,
    review_count_text,
    sqli_finding_evidence_notes,
    summarize_findings,
    token_usage_rows,
)


def _cell(value: object) -> str:
    return (
        sanitize_output_text(str(value))
        .replace("\\", "\\\\")
        .replace("|", "\\|")
        .replace("\r\n", "<br>")
        .replace("\r", "<br>")
        .replace("\n", "<br>")
    )


def _finding_owner(vuln: VulnerabilityRecord) -> tuple[str, str, str, str]:
    return vuln.run_id, vuln.vulnerability_id, vuln.worker_run_id, vuln.intent_id


def _revalidation_owner(entry: RevalidationHistoryEntry) -> tuple[str, str, str, str]:
    return entry.run_id, entry.vulnerability_id, entry.original_worker_run_id, entry.intent_id


def _render_revision_json(
    *,
    result: EngineRunResult,
    revision: int,
    created_at: str,
    note: str,
    binding_outcomes: tuple[EvidenceBindingOutcome, ...],
    vulnerability_outcomes: tuple[VulnerabilityEvidenceOutcome, ...] = (),
    revalidation_entries: tuple[RevalidationHistoryEntry, ...],
    history: ReportHistory,
    issues: tuple[str, ...],
    original_evidence: dict,
) -> str:
    base_payload = to_jsonable(result)
    for key in ("worker_artifacts", "reports", "exports", "events_path", "supersession"):
        base_payload.pop(key, None)
    if base_payload.get("contract", None) is None:
        # Legacy and non-contract runs keep their revision bytes: no "contract": null line.
        base_payload.pop("contract", None)
    if base_payload.get("assurance_policy", None) is None:
        # Runs written before verdict tiers keep their revision bytes too. Their summaries
        # still never publish a derived proof record.
        base_payload.pop("assurance_policy", None)
        base_payload["state"]["summaries"] = [
            without_private_summary_fields(item) for item in base_payload["state"]["summaries"]
        ]
    if base_payload.get("finding_detail", None) is None:
        base_payload.pop("finding_detail", None)
    if base_payload.get("checklist", None) is None:
        # Runs without a checklist PDF keep their revision bytes: no "checklist": null line.
        base_payload.pop("checklist", None)
    # Same object as the initial export; absent (no "token_usage": null line) when the run
    # counted no token, so those revisions keep their bytes.
    base_payload.pop("token_usage", None)
    if (token_usage := public_token_usage(result)) is not None:
        base_payload["token_usage"] = token_usage
    for vuln_payload in base_payload["vulnerabilities"]:
        if vuln_payload.get("assessment", None) is None:
            vuln_payload.pop("assessment", None)
    for summary in base_payload["state"]["summaries"]:
        summary.pop("final_text", None)
    recorded_spans = {
        sid: span for meta in history.revisions for sid, span in meta.quote_spans.items()
    }
    for snapshot in base_payload["evidence_snapshots"]:
        if snapshot["snapshot_id"] in recorded_spans:
            snapshot["quote_span"] = to_jsonable(recorded_spans[snapshot["snapshot_id"]])
    findings_summary = summarize_findings(result)
    status_counts = {
        s.value: sum(1 for vuln in result.vulnerabilities if vuln.status is s)
        for s in VulnerabilityStatus
    }
    reval_counts = {
        r.value: sum(1 for vuln in result.vulnerabilities if vuln.revalidation_status is r)
        for r in RevalidationStatus
    }
    masked_synthesis = mask_text(result.final_synthesis)
    if isinstance(base_payload.get("state"), dict):
        base_payload["state"]["final_synthesis"] = masked_synthesis
    payload = {
        "schema_version": REPORT_REVISION_SCHEMA_VERSION,
        "revision": revision,
        "generated_at": created_at,
        "note": note,
        **base_payload,
        "original_evidence": original_evidence,
        # Lifecycle `status` COMPLETED only means the engine settled; objective_outcome says
        # whether the objective was met (same semantics as the initial exporter report).
        "objective_outcome": result.objective_outcome.value,
        "exit_code": result.exit_code,
        "synthesis_status": result.synthesis_status.value,
        "final_synthesis": masked_synthesis,
        "impact_scope": impact_scope(result),
        "incomplete_work": to_jsonable(result.incomplete_work),
        "summary": {
            "objective_outcome": result.objective_outcome.value,
            "synthesis_status": result.synthesis_status.value,
            "incomplete_work_total": len(result.incomplete_work),
            "vulnerabilities_total": findings_summary.total_vulnerabilities,
            "confirmed_findings": findings_summary.confirmed_findings,
            "review_findings": findings_summary.review_findings,
            "authenticated_exploration_incomplete": (
                findings_summary.authenticated_exploration_incomplete
            ),
            "evidence_snapshots_total": len(result.evidence_snapshots),
            "verdicts": dict(findings_summary.verdict_counts),
            "vulnerability_statuses": status_counts,
            "revalidation_statuses": reval_counts,
            "binding_accepted": sum(1 for o in binding_outcomes if o.accepted),
            "binding_rejected": sum(1 for o in binding_outcomes if not o.accepted),
            "evidence_workflow_statuses": {
                st.value: sum(1 for o in vulnerability_outcomes if o.status is st)
                for st in VulnerabilityEvidenceStatus
            },
        },
        "binding_outcomes": to_jsonable(binding_outcomes),
        "vulnerability_outcomes": to_jsonable(vulnerability_outcomes),
        "revalidation_history": to_jsonable(revalidation_entries),
        "revision_history": to_jsonable(history.revisions),
        "issues": list(issues),
    }
    if payload.get("contract") is not None:
        # Contract runs only: the separate contract tally, as in the initial export.
        payload["summary"]["contract"] = contract_tally(payload["contract"])
    if payload.get("checklist") is not None:
        # Checklist runs only: the matrix over this revision's effective findings.
        payload["checklist_matrix"] = checklist_matrix(result)
    tally = assurance_tally(result)
    if tally is not None:
        # Tier-aware runs only; confirmed_findings keeps its legacy FAIL-verdict meaning.
        if tally.pop("finding_detail", None) is not None:
            # Restored from an abbreviated publication: no count is stated for rows that
            # are not in this document (the top-level marker says how many were recorded).
            for key in ("vulnerabilities_total", "confirmed_findings", "review_findings",
                        "verdicts", "evidence_snapshots_total", "vulnerability_statuses",
                        "revalidation_statuses"):
                payload["summary"][key] = None
        payload["summary"].update(tally)
    payload = sanitize_output(payload)
    if tally is not None:
        # Same public projection and binding as the initial export and the result API: state,
        # summaries, finding rows and the nested keys of each assessment are allowlisted.
        payload["state"] = public_state_view(payload["state"])
        payload["vulnerabilities"] = public_vulnerabilities_view(payload["vulnerabilities"])
        publish_supersession(result, payload)
        bind_public_assurance(payload)
    return json.dumps(payload, indent=2, ensure_ascii=False) + "\n"


def _render_workflow_lines(outcome: VulnerabilityEvidenceOutcome) -> list[str]:
    parts = [
        f"상태 `{outcome.status.value}`",
        f"검색={'예' if outcome.searched else '아니요'}",
        f"발견={outcome.discovered_count}",
        f"검색 제한={'예' if outcome.search_truncated else '아니요'}",
        f"수락={outcome.accepted_count}",
        f"거부={outcome.rejected_count}",
    ]
    if outcome.reason_codes:
        parts.append("사유 코드 " + ", ".join(f"`{c}`" for c in outcome.reason_codes))
    lines = [f"- **증거 처리:** {_cell('; '.join(parts))}"]
    if outcome.search is not None:
        search = outcome.search
        lines.append(
            f"  - 저장소: {search['storage']}, 검색 범위: {search['coverage']}, "
            f"검사 행: {search['scanned']}/{search['scan_limit']}, "
            f"응답 없는 거래: {search['no_response_count']}, "
            f"후보 수 제한: {'예' if search['candidate_limited'] else '아니요'}"
        )
        if search.get("next_action"):
            lines.append(
                f"  - 저장소 대기 사유: {_cell(search['reason'])}, "
                f"후속 조치: {_cell(search['next_action'])}"
            )
    if outcome.search_filters:
        filters = json.dumps(
            to_jsonable(outcome.search_filters), ensure_ascii=False, sort_keys=True
        )
        lines.append(f"  - 검색 조건: `{_cell(mask_text(filters))}`")
    if outcome.added_snapshot_ids:
        lines.append(f"  - 추가된 스냅샷: {', '.join(outcome.added_snapshot_ids)}")
    if outcome.status is VulnerabilityEvidenceStatus.NO_EVIDENCE:
        lines.append("  - 검증된 증거 없음")
    elif outcome.status is VulnerabilityEvidenceStatus.REJECTED:
        lines.append("  - 모든 후보 증거가 거부됨")
    if outcome.detail:
        lines.append(f"  - 세부 내용: {_cell(outcome.detail)}")
    return lines


def _render_revision_markdown(
    *,
    result: EngineRunResult,
    revision: int,
    created_at: str,
    note: str,
    binding_outcomes: tuple[EvidenceBindingOutcome, ...],
    vulnerability_outcomes: tuple[VulnerabilityEvidenceOutcome, ...] = (),
    revalidation_entries: tuple[RevalidationHistoryEntry, ...],
    history: ReportHistory,
    issues: tuple[str, ...],
    original_evidence: dict,
) -> str:
    findings_summary = summarize_findings(result)
    snaps_by_id = {s.snapshot_id: s for s in result.evidence_snapshots}
    recorded_spans = {
        sid: span
        for meta in history.revisions
        if meta.revision <= revision
        for sid, span in meta.quote_spans.items()
    }
    reval_by_owner: dict[tuple[str, str, str, str], list[RevalidationHistoryEntry]] = {}
    for entry in revalidation_entries:
        reval_by_owner.setdefault(_revalidation_owner(entry), []).append(entry)

    def shown(count: int) -> str:
        # A result restored from an abbreviated publication states no count of what it omits.
        return "미게시" if detail_unavailable(result) else str(count)

    lines: list[str] = [
        "# 반복 탐색 상세 보안 보고서",
        "",
        "| 항목 | 값 |",
        "| --- | --- |",
        f"| 실행 ID | `{_cell(result.run_id)}` |",
        f"| 개정 번호 | {revision} |",
        f"| 생성 시각 | {_cell(created_at)} |",
        f"| 실행 상태 | `{_cell(result.status.value)}` |",
        f"| 종료 사유 | `{_cell(result.stop_reason.value)}` |",
        f"| 목표 결과 | `{result.objective_outcome.value}` |",
        *([f"| 판정 | `{result.settlement['id']}` · `{result.settlement['assessment']}` · "
           f"{_cell(str(result.settlement['reason']))} |"] if result.settlement else []),
        f"| 목표 | {_cell(result.objective.objective)} |",
        f"| 탐색 라운드 | {result.state.round_index} |",
        *(f"| {label} | {value} |" for label, value in planner_diagnostic_rows(result)),
        f"| 실행한 작업 | {result.state.intents_executed} |",
        (
            f"| 총 단계 수 (계획기) | {result.state.steps_used} "
            f"({result.state.planner_steps_used}) |"
        ),
        (
            f"| 총 도구 호출 수 (계획기) | {result.state.tool_calls_used} "
            f"({result.state.planner_tool_calls_used}) |"
        ),
        *(f"| {label} | {value} |" for label, value in token_usage_rows(result)),
        f"| 취약점 | {shown(findings_summary.total_vulnerabilities)} |",
        f"| {FAIL_TALLY_LABEL} | {shown(findings_summary.confirmed_findings)} |",
        *(
            [f"| FAIL 재검증 상태 | {_cell(reval_summary)} |"]
            if (reval_summary := fail_revalidation_summary(result))
            else []
        ),
        "| 추가 확인 필요 (REVIEW) | "
        + review_count_text(result, findings_summary.review_findings,
                            shown(findings_summary.review_findings)) + " |",
        f"| 증거 스냅샷 | {shown(len(result.evidence_snapshots))} |",
    ]
    tally = assurance_tally(result)
    if tally is not None:
        lines.extend(
            f"| {label} | {_cell(value)} |" for label, value in assurance_header_rows(tally)
        )
    refs = ", ".join(f"`{value}`" for value in original_evidence["ids"]) or original_evidence.get(
        "reason", "제출 참조 없음"
    )
    lines.append(f"| 별도 보관 원본 참조 | {refs} |")
    if findings_summary.authenticated_exploration_incomplete:
        lines.append("| 인증 탐색 | 미완료 (브라우저 로그인 실패) |")
    if note:
        lines.append(f"| 개정 메모 | {_cell(note)} |")
    if result.error:
        lines.append(f"| 오류 | {_cell(result.error)} |")

    lines.extend(current_target_summary_lines(result))
    lines.extend(["", "## 요약", "", "| 분류 | 항목 | 개수 |", "| --- | --- | --- |"])
    for verdict in Verdict:
        count = findings_summary.verdict_counts[verdict.value]
        lines.append(f"| 판정 | {verdict.value} | {shown(count)} |")
    for rstatus in RevalidationStatus:
        count = sum(1 for v in result.vulnerabilities if v.revalidation_status is rstatus)
        lines.append(f"| 재검증 | {rstatus.value} | {shown(count)} |")
    lines.extend(impact_lines(result, _cell))

    lines.extend(
        [
            "",
            "> 실행 상태 `completed`는 엔진이 정상 종료됐다는 뜻입니다. "
            "목표 달성 여부는 목표 결과를 확인하세요.",
        ]
    )
    if result.incomplete_work:
        lines.extend(["", "## 미완료 작업", ""])
        for work in result.incomplete_work:
            lines.append(
                f"- 라운드 {work.round_index} `{_cell(work.intent_id)}` "
                f"({_cell(work.reason)}): {_cell(mask_text(work.detail))}"
                f"{denied_sqli_qualifier(result, work)}"
            )
    lines.extend(["", f"## 최종 요약 ({result.synthesis_status.value})", ""])
    if result.synthesis_status.value == "failed":
        lines.append("최종 합성 실패.")
    else:
        lines.append(
            _cell(mask_text(result.final_synthesis)) if result.final_synthesis else "기록 없음."
        )

    if issues:
        lines.extend(["", "## 문제 및 경고", ""])
        lines.extend(f"- {_cell(issue)}" for issue in issues)

    outcomes_by_vuln = {o.vulnerability_id: o for o in vulnerability_outcomes}
    lines.extend(_contract_lines(result, _cell))
    lines.extend(checklist_lines(result, _cell))
    lines.extend(["", "## 취약점 및 범위 내 증거", ""])
    if detail_unavailable(result):
        lines.append("Finding 상세가 이 게시본에 없습니다 (기록은 있으나 게시되지 않음).")
    elif not result.vulnerabilities:
        lines.append("기록된 취약점이 없습니다.")
    else:
        for before, vuln, after in markdown_findings(result, _cell):
            lines.extend(before)
            finding = vuln.finding
            badge = assurance_badge(vuln, show_tier=tally is not None)
            lines.extend(
                [
                    f"### `{_cell(vuln.vulnerability_id)}` {_cell(finding.title)} "
                    f"[{badge}]",
                    "",
                    "- **저장된 HTTP 증거:**",
                ]
            )
            if not vuln.snapshot_ids:
                lines.append("  - 이 판정에 연결된 저장 HTTP 증거 없음")
            owned_snaps = {
                sid: snap
                for sid in vuln.snapshot_ids
                if (snap := snaps_by_id.get(sid)) is not None
                and owned_snapshot(result, vuln, snap)
            }
            for sid in vuln.snapshot_ids:
                snap = owned_snaps.get(sid)
                span = recorded_spans.get(sid)
                lines.extend(
                    render_http_evidence_lines(
                        sid,
                        snap.masked_transaction if snap is not None else None,
                        field=snap.field if snap is not None else "",
                        quote=snap.quote if snap is not None else "",
                        quote_span=span
                        if isinstance(span, Mapping) and span.get("source") == "explicit"
                        else None,
                    )
                )
            lines.extend(
                [
                    f"- **점검 항목:** `{finding.check}`",
                    f"- **대상:** `{_mask_target_or_text(finding.target)}`",
                    f"- **상태:** `{vuln.status.value}`",
                    f"- **재검증 상태:** `{vuln.revalidation_status.value}`",
                    f"- **작업 / 워커 실행:** `{vuln.intent_id}` / `{vuln.worker_run_id}`",
                    f"- **판단 근거:** {_cell(finding.rationale)}",
                ]
            )
            if finding.reason_code:
                lines.append(f"- **사유 코드:** `{finding.reason_code}`")
            if tally is not None:
                lines.extend(f"- {line}" for line in assessment_detail_lines(vuln, _cell))
            if finding.check == "sqli" and finding.verdict is Verdict.FAIL:
                basis, attr_exp = sqli_finding_evidence_notes(
                    finding,
                    has_http=linked_http_evidence(result, vuln),
                )
                lines.append(f"- **관측 근거:** {_cell(basis)}")
                lines.append(f"- **귀속·노출 확인:** {_cell(attr_exp)}")
            if finding.remediation:
                lines.append(f"- **개선 방안:** {_cell(finding.remediation)}")
            if finding.missing_evidence:
                lines.append(
                    f"- **부족한 증거:** {_cell(', '.join(finding.missing_evidence))}"
                )
            lines.append(f"- **결합된 스냅샷 ID:** {', '.join(vuln.snapshot_ids) or '없음'}")
            workflow = outcomes_by_vuln.get(vuln.vulnerability_id)
            if workflow is not None:
                lines.extend(_render_workflow_lines(workflow))

            lines.append("- **결합된 증거 스냅샷:**")
            if not vuln.snapshot_ids:
                lines.append("  - 없음")
            else:
                for sid in vuln.snapshot_ids:
                    snap = owned_snaps.get(sid)
                    if snap is None:
                        lines.append(f"  - `{sid}` (스냅샷 세부 정보 없음)")
                        continue
                    tx = snap.masked_transaction
                    req = tx.get("request") if isinstance(tx, Mapping) else {}
                    resp = tx.get("response") if isinstance(tx, Mapping) else None
                    req_line = (
                        f"{req.get('method', '')} {req.get('url', '')}".strip()
                        if isinstance(req, Mapping)
                        else ""
                    )
                    resp_status = (
                        f"{resp.get('status', '')} {resp.get('reason', '')}".strip()
                        if isinstance(resp, Mapping)
                        else "응답 기록 없음"
                    )
                    lines.append(
                        f"  - `{snap.snapshot_id}` (트랜잭션=`{snap.transaction_id}`, "
                        f"워커=`{snap.worker_run_id}`): "
                        f"{_evidence_text(req_line)} -> {_evidence_text(resp_status)}"
                    )
                    ref = tx.get(REFERENCE_KEY) if isinstance(tx, Mapping) else None
                    if isinstance(ref, Mapping):
                        lines.append(
                            "    - **기존 수집 기록 참조 (새 요청 아님):** "
                            f"원본 워커 `{_cell(str(ref.get('source_worker_run_id', '')))}`, "
                            f"작업 `{_cell(str(ref.get('source_intent_id', '')))}`, "
                            f"트랜잭션 `{_cell(str(ref.get('source_transaction_id', '')))}`"
                        )
                    if snap.note:
                        lines.append(f"    - 메모: {_cell(mask_export_text(snap.note))}")
                    if snap.field or snap.quote:
                        lines.append(f"    - 필드 경로 `{_cell(snap.field)}`")
            vuln_revals = reval_by_owner.get(_finding_owner(vuln), [])
            if vuln_revals:
                lines.append(
                    "- **독립 재검증 이력 "
                    "(새 확인 요청, 기존 증거 보존):**"
                )
                for rev_entry in vuln_revals:
                    fresh_id = (
                        rev_entry.fresh_snapshot.snapshot_id
                        if rev_entry.fresh_snapshot is not None
                        else "없음"
                    )
                    lines.append(
                        f"  - `{rev_entry.entry_id}` [{rev_entry.status.value} / "
                        f"{rev_entry.reason_code}] 기록 시각 `{rev_entry.recorded_at}` "
                        f"(새 스냅샷=`{fresh_id}`): {_cell(rev_entry.detail)}"
                    )
            lines.append("")
            lines.extend(after)

    if binding_outcomes:
        lines.extend(
            [
                "## 증거 결합 검증",
                "",
                "| 취약점 | 트랜잭션 | 수락 | 사유 코드 | 스냅샷 | 세부 내용 |",
                "| --- | --- | --- | --- | --- | --- |",
            ]
        )
        for out in binding_outcomes:
            lines.append(
                f"| `{_cell(out.vulnerability_id)}` | `{_cell(out.transaction_id)}` | "
                f"{'예' if out.accepted else '아니요'} | `{_cell(out.reason_code)}` | "
                f"`{_cell(out.snapshot_id or '-')}` | {_cell(out.detail)} |"
            )
        lines.append("")

    lines.extend(["## 작업별 요약", ""])
    if not result.state.summaries:
        lines.append("기록된 작업 요약이 없습니다.")
    else:
        for summary in result.state.summaries:
            lines.append(
                f"- 라운드 {summary.round_index} `{summary.intent_id}` "
                f"(`{summary.worker_run_id}`, {summary.stop_reason.value})"
            )

    if history.revisions:
        lines.extend(
            [
                "",
                "## 개정 이력",
                "",
                "| 개정 번호 | 생성 시각 | 취약점 | 스냅샷 | 메모 |",
                "| --- | --- | --- | --- | --- |",
            ]
        )
        for rev in history.revisions:
            lines.append(
                f"| {rev.revision} | {_cell(rev.created_at)} | {rev.vulnerabilities_count} | "
                f"{rev.evidence_snapshots_count} | {_cell(rev.note)} |"
            )

    return escape_markdown_controls("\n".join(lines).rstrip() + "\n")
