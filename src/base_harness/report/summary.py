"""Shared public summary fields for an engine run."""

from __future__ import annotations

from collections import defaultdict
from collections.abc import Callable, Iterator, Mapping
from dataclasses import dataclass, replace
from typing import Any

from base_harness.supersession import SUPERSESSION_RULE
from base_harness.types import (
    CONTEXT_MODE_INTENT_LINEAGE,
    EngineRunResult,
    EvidenceSnapshot,
    Finding,
    IncompleteWork,
    RevalidationStatus,
    SupersessionLink,
    Verdict,
    VulnerabilityRecord,
    freeze_mapping,
    token_usage_report,
)
from base_harness.verdict_tiers import (
    ABSENCE_CONTAINER,
    impact_is_witnessed,
    public_policy,
    read_assurance_tier,
    tier_matrix,
)

from .target_summary import AI_CANDIDATE, is_ai_candidate, target_summary_lines

FAIL_TALLY_LABEL = "FAIL 판정 수 (Finding verdict 집계)"


def fail_revalidation_summary(result: EngineRunResult) -> str:
    fails = [v for v in result.vulnerabilities if v.finding.verdict is Verdict.FAIL]
    return ", ".join(
        f"{status.value}={count}"
        for status in RevalidationStatus
        if (count := sum(v.revalidation_status is status for v in fails))
    )


def has_http_response(
    transaction: object, *, worker_run_id: str, transaction_id: str,
) -> bool:
    return (
        isinstance(transaction, Mapping)
        and isinstance(transaction.get("response"), Mapping)
        and bool(transaction["response"])
        and transaction.get("run_id", worker_run_id) == worker_run_id
        and transaction.get("transaction_id", transaction_id) == transaction_id
    )


def owned_snapshot_transaction(
    result: EngineRunResult, vuln: VulnerabilityRecord, snap: EvidenceSnapshot,
) -> bool:
    """Check the ownership of a transaction linked through the Finding's snapshot IDs."""
    tx = snap.masked_transaction
    return (
        snap.snapshot_id in vuln.snapshot_ids
        and snap.run_id == vuln.run_id == result.run_id
        and snap.intent_id == vuln.intent_id
        and snap.worker_run_id == vuln.worker_run_id
        and snap.finding_check == vuln.finding.check
        and snap.finding_target == vuln.finding.target
        and isinstance(tx, Mapping)
        and tx.get("transaction_id", snap.transaction_id) == snap.transaction_id
        and (
            tx.get("run_id", snap.worker_run_id) == snap.worker_run_id
            # Proxy records carry the enclosing run and both correlation IDs.
            or (
                tx.get("run_id") == snap.run_id
                and tx.get("worker_run_id") == snap.worker_run_id
                and tx.get("intent_id") == snap.intent_id
            )
        )
        and sum(item.snapshot_id == snap.snapshot_id for item in result.evidence_snapshots) == 1
    )


def owned_snapshot(
    result: EngineRunResult, vuln: VulnerabilityRecord, snap: EvidenceSnapshot,
) -> bool:
    """Check that a Finding cites the stored snapshot independently of response availability."""
    return any(ref.call_id == snap.call_id for ref in vuln.finding.evidence) and (
        owned_snapshot_transaction(result, vuln, snap)
    )


def linked_http_evidence(result: EngineRunResult, vuln: VulnerabilityRecord) -> bool:
    return any(
        owned_snapshot(result, vuln, snap)
        and has_http_response(
            snap.masked_transaction,
            worker_run_id=snap.worker_run_id, transaction_id=snap.transaction_id,
        )
        for snap in result.evidence_snapshots
    )


def sqli_finding_evidence_notes(finding: Finding, *, has_http: bool = False) -> tuple[str, str]:
    if has_http:
        basis = "연결된 저장 HTTP 응답"
        if (
            finding.check == "sqli"
            and finding.verdict is Verdict.FAIL
            and finding.reason_code == "BOOLEAN_BLIND_SQLI_STABLE_TRUE_FALSE_DIFFERENTIAL"
        ):
            basis += " (기록된 판정 사유: 불리언 참·거짓 응답 차이)"
    else:
        basis = "증거 참조 있음 (HTTP 여부 미확인)" if finding.evidence else "저장 HTTP 근거 미확인"
    return basis, "FAIL 판정만으로 소스 결함 귀속이나 직접 정보 노출을 확정하지 않습니다."


def denied_sqli_qualifier(result: EngineRunResult, work: IncompleteWork) -> str:
    tasks = [
        task for decision in result.state.decisions
        if decision.round_index == work.round_index
        for task in decision.intents if task.id == work.intent_id
    ]
    has_finding = any(
        v.intent_id == work.intent_id and v.finding.check == "sqli"
        for v in result.vulnerabilities
    ) or any(
        s.intent_id == work.intent_id and any(f.check == "sqli" for f in s.findings)
        for s in result.state.summaries
    )
    if (
        work.reason == "permission_denied"
        and len(tasks) == 1
        and tasks[0].profile_id == "sqli_proof"
        and not has_finding
    ):
        return " · SQLi 증명 작업 권한 거부 (SQLi Finding 없음; 실행 미완료)"
    return ""


def planner_diagnostic_rows(result: EngineRunResult) -> list[tuple[str, str | int]]:
    rows: list[tuple[str, str | int]] = []
    if result.rounds_started is not None:
        rows.append(("시작한 플래너 라운드", result.rounds_started))
    if result.rounds_decided is not None:
        rows.append(("결정을 기록한 플래너 라운드", result.rounds_decided))
    if failure := result.planner_failure:
        rows.append(
            (
                "플래너 세부 종료 사유",
                f"`{failure.code}` · 라운드 {failure.round_index} "
                f"· 설정 {failure.configured_limit} · 유효 {failure.effective_limit} "
                f"· 시도 {failure.attempt_limit} "
                f"· `{failure.limited_by}`",
            )
        )
    return rows


def public_token_usage(result: EngineRunResult) -> dict[str, dict[str, int]] | None:
    """The `token_usage` object a report publishes, or None when the run counted no token."""
    return token_usage_report(getattr(result, "token_usage", None))


def token_usage_rows(result: EngineRunResult) -> list[tuple[str, str]]:
    """One 실행 정보 row for the LLM token counts; no row when none were observed."""
    usage = public_token_usage(result)
    if usage is None:
        return []

    def part(label: str, bucket: Mapping[str, int]) -> str:
        return (
            f"{label} {bucket['total_tokens']:,} "
            f"(입력 {bucket['prompt_tokens']:,} · 출력 {bucket['completion_tokens']:,})"
        )

    total = usage["total"]
    parts = [
        part("합계", total), part("계획기", usage["planner"]), part("워커", usage["workers"]),
    ]
    # Cache counts are parts of the input tokens above, shown only when a provider counted any.
    if total.get("cached_tokens"):
        parts.append(f"캐시 읽기 {total['cached_tokens']:,}")
    if total.get("cache_creation_tokens"):
        parts.append(f"캐시 쓰기 {total['cache_creation_tokens']:,}")
    return [("LLM 토큰 사용량 (계획기 + 워커)", " · ".join(parts))]


def public_token_usage_by_round(
    result: EngineRunResult,
) -> dict[str, dict[str, dict[str, int]]] | None:
    """Per-round `token_usage_by_round` mapping, or None when absent."""
    raw = getattr(result, "token_usage_by_round", None)
    if not isinstance(raw, Mapping) or not raw:
        return None
    out: dict[str, dict[str, dict[str, int]]] = {}
    sortable: list[tuple[int, str, Any]] = []
    for k, v in raw.items():
        try:
            idx = int(k)
        except (TypeError, ValueError):
            continue
        if idx < 0:
            continue
        sortable.append((idx, str(idx), v))
    for _idx, key, val in sorted(sortable):
        rep = token_usage_report(val)
        if rep is not None:
            out[key] = rep
    return out or None


def _cache_hit_text(bucket: Mapping[str, int]) -> str:
    prompt = bucket.get("prompt_tokens", 0)
    cached = bucket.get("cached_tokens", 0)
    if prompt <= 0 or cached <= 0:
        return f"{cached:,}" if cached > 0 else "0"
    return f"{cached:,} ({cached / prompt * 100.0:.1f}%)"


def _round_input_cell(bucket: Mapping[str, int]) -> str:
    prompt = bucket.get("prompt_tokens", 0)
    cached = bucket.get("cached_tokens", 0)
    if prompt <= 0:
        return "0"
    if cached > 0:
        return f"{prompt:,} ({cached / prompt * 100.0:.0f}%)"
    return f"{prompt:,}"


def token_usage_section_lines(result: EngineRunResult) -> list[str]:
    """Render `## LLM 토큰 사용 통계` tables (role summary + per-round breakdown)."""
    usage = public_token_usage(result)
    if usage is None:
        return []
    total_all = usage["total"]["total_tokens"]

    def share(bucket: Mapping[str, int]) -> str:
        tot = bucket["total_tokens"]
        if total_all <= 0:
            return f"{tot:,}"
        return f"{tot:,} ({tot / total_all * 100.0:.1f}%)"

    lines = [
        "",
        "## LLM 토큰 사용 통계",
        "",
        "| 구분 | 입력 토큰 | 캐시 읽기 (적중률) | 캐시 쓰기 | 출력 토큰 | 합계 (비중) |",
        "| --- | ---: | ---: | ---: | ---: | ---: |",
    ]
    for label, key in (("전체", "total"), ("계획기", "planner"), ("워커", "workers")):
        b = usage[key]
        lines.append(
            f"| {label} | {b['prompt_tokens']:,} | {_cache_hit_text(b)} | "
            f"{b.get('cache_creation_tokens', 0):,} | {b['completion_tokens']:,} | {share(b)} |"
        )
    by_round = public_token_usage_by_round(result)
    if by_round:
        lines.extend([
            "",
            "### 라운드별 토큰 사용량",
            "",
            (
                "| 라운드 | 계획기 입력 (캐시%) | 계획기 출력 "
                "| 워커 입력 (캐시%) | 워커 출력 | 라운드 합계 |"
            ),
            "| --- | ---: | ---: | ---: | ---: | ---: |",
        ])
        for rnd, rep in by_round.items():
            p = rep["planner"]
            w = rep["workers"]
            t = rep["total"]
            lines.append(
                f"| R{rnd} | {_round_input_cell(p)} | {p['completion_tokens']:,} | "
                f"{_round_input_cell(w)} | {w['completion_tokens']:,} | {t['total_tokens']:,} |"
            )
    return lines


def impact_scope(result: EngineRunResult) -> dict[str, list[dict[str, str]]]:
    groups: dict[str, list[dict[str, str]]] = {"confirmed": [], "potential": []}
    tiered = result.assurance_policy is not None
    if tiered:
        # Tier-aware runs: an impact is confirmed only when its own assertion has a witness
        # independent of the submitted claim (a verifier proof record stating that impact,
        # written into the finalized scope by the host) and the stored HTTP evidence is
        # linked. A digest of the submitted text is not such a witness.
        groups["assessed"] = []
    for vuln in result.vulnerabilities:
        f = vuln.finding
        entry = {"vulnerability_id": vuln.vulnerability_id, "target": f.target}
        if (
            f.confirmed_impact and f.verdict is Verdict.FAIL and f.evidence
            and vuln.revalidation_status not in (
                RevalidationStatus.REFUTED, RevalidationStatus.INCONCLUSIVE
            )
        ):
            key = (
                "assessed"
                if tiered and not (
                    impact_is_witnessed(f, vuln.assessment)
                    and linked_http_evidence(result, vuln)
                )
                else "confirmed"
            )
            groups[key].append({
                **entry, "impact": f.confirmed_impact,
                "evidence_refs": ", ".join(ref.call_id for ref in f.evidence),
            })
        if f.potential_impact:
            groups["potential"].append({**entry, "impact": f.potential_impact})
    return groups


def impact_lines(result: EngineRunResult, cell: Callable[[str], str]) -> list[str]:
    groups = impact_scope(result)
    lines = []
    for key, label in (
        ("confirmed", "확인된 영향 범위"),
        ("assessed", "평가된 영향 (미확정)"),
        ("potential", "그 외 가능성 (미확인)"),
    ):
        if key not in groups:
            continue
        lines.extend(["", f"## {label}", ""])
        for item in groups[key]:
            refs = f" (근거: {cell(item['evidence_refs'])})" if "evidence_refs" in item else ""
            lines.append(
                f"- {cell(item['vulnerability_id'])} · {cell(item['target'])}: "
                f"{cell(item['impact'])}{refs}"
            )
        if not groups[key]:
            lines.append("별도로 기록된 내용 없음.")
    return lines


@dataclass(frozen=True, slots=True)
class FindingsSummary:
    """Finding verdict tallies separated from authenticated-exploration completeness."""

    total_vulnerabilities: int
    verdict_counts: Mapping[str, int]
    confirmed_findings: int
    review_findings: int
    authenticated_exploration_incomplete: bool

    def __post_init__(self) -> None:
        object.__setattr__(
            self,
            "verdict_counts",
            freeze_mapping({str(k): int(v) for k, v in self.verdict_counts.items()}),
        )


def summarize_findings(result: EngineRunResult) -> FindingsSummary:
    """Compute canonical finding counts and authentication completeness for a run."""
    verdict_counts = {
        verdict.value: sum(
            1 for vuln in result.vulnerabilities if vuln.finding.verdict is verdict
        )
        for verdict in Verdict
    }
    return FindingsSummary(
        total_vulnerabilities=len(result.vulnerabilities),
        verdict_counts=verdict_counts,
        confirmed_findings=verdict_counts[Verdict.FAIL.value],
        review_findings=verdict_counts[Verdict.REVIEW.value],
        authenticated_exploration_incomplete=any(
            work.reason == "authentication_failed" for work in result.incomplete_work
        ),
    )


def detail_unavailable(result: EngineRunResult) -> bool:
    """Whether this result was restored from a publication that omitted the finding detail."""
    detail = result.finding_detail
    return detail is not None and detail.get("available") is False


def report_links(result: EngineRunResult) -> tuple[SupersessionLink, ...]:
    """Use terminal publication pairs. A disputed result reopens its review."""
    if (not result.supersession or result.assurance_policy is None or detail_unavailable(result)
            or result.objective.constraints.context_mode != CONTEXT_MODE_INTENT_LINEAGE):
        return ()
    disputed = {r.vulnerability_id for r in result.vulnerabilities
                if r.revalidation_status in (RevalidationStatus.REFUTED,
                                             RevalidationStatus.INCONCLUSIVE)}
    return tuple(link for link in result.supersession
                 if link.relation != "settled" or link.by_id not in disputed)


def publish_supersession(result: EngineRunResult, payload: dict[str, Any]) -> None:
    if result.supersession_unavailable:
        payload["supersession_unavailable"] = True
        return
    links = report_links(result)
    if not links:
        return
    # IDs in the public rows have already passed through this renderer's redaction.
    rows = {record.vulnerability_id: row
            for record, row in zip(result.vulnerabilities, payload["vulnerabilities"], strict=True)}
    for link in links:
        rows[link.superseded_id]["supersession"] = {
            "relation": link.relation, "by": rows[link.by_id]["vulnerability_id"],
            "match": link.match,
            "rule": SUPERSESSION_RULE,
        }
    settled = sum(link.relation == "settled" for link in links)
    summary = payload["summary"]
    summary["open_review_findings"] = summary["review_findings"] - settled
    summary["supersession"] = {
        "rule": SUPERSESSION_RULE,
        "superseded_review_findings": settled,
        "restated_review_findings": len(links) - settled,
        "open_review_findings": summary["open_review_findings"],
    }


def review_count_text(result: EngineRunResult, raw: int, shown: str) -> str:
    links = report_links(result)
    if not links:
        return shown
    settled = sum(link.relation == "settled" for link in links)
    return f"{shown} (후속 판정으로 대체 {settled} · 미해결 {raw - settled})"


def current_target_summary_lines(result: EngineRunResult) -> list[str]:
    folded = {link.superseded_id for link in report_links(result)}
    if folded:
        result = replace(result, vulnerabilities=tuple(
            row for row in result.vulnerabilities if row.vulnerability_id not in folded))
    return target_summary_lines(result)


def markdown_findings(
    result: EngineRunResult, cell: Callable[[str], str],
) -> Iterator[tuple[list[str], VulnerabilityRecord, list[str]]]:
    links = {link.superseded_id: link for link in report_links(result)}
    attempts = defaultdict(list)
    settled = []
    for row in result.vulnerabilities:
        link = links.get(row.vulnerability_id)
        if link is not None:
            if link.relation == "restated":
                attempts[link.by_id].append(row)
            else:
                settled.append((row, link))
    for row in result.vulnerabilities:
        if row.vulnerability_id in links:
            continue
        yield [], row, []
        group = attempts.get(row.vulnerability_id, ())
        for i, earlier in enumerate(group):
            before = ["", f"<details><summary>이전 시도 {len(group)}건</summary>", ""]
            after = ["", "</details>", ""] if i + 1 == len(group) else []
            yield before if i == 0 else [], earlier, after
    for i, (row, link) in enumerate(settled):
        before = ["", "## 대체된 REVIEW", ""] if i == 0 else []
        before.append(f"후속 판정: `{cell(link.by_id)}`")
        yield before, row, []


def assurance_tally(result: EngineRunResult) -> dict[str, Any] | None:
    """Tier counts of a tier-aware run; None for a run written before tiers (no new keys).

    `confirmed_findings` keeps its legacy meaning (every FAIL verdict). `by_assurance` is the
    finding-tier x verdict matrix over exactly the four issued tiers; its cells sum to the
    number of finding rows. The reader-only `not_recorded` state is never written: a
    tier-aware result whose record has no assessment, or an impossible verdict/tier pair, is
    refused. Contract items are not finding rows and are counted only under
    `summary.contract`.
    """
    policy = result.assurance_policy
    if policy is None:
        return None
    if detail_unavailable(result):
        # Restored from an abbreviated publication: the rows were recorded but are not here.
        # No count is stated, so an omitted finding never reads as a known zero.
        return {
            "assurance_policy": public_policy(policy),
            "finding_detail": dict(result.finding_detail or {}),
        }
    if any(vuln.assessment is None for vuln in result.vulnerabilities):
        raise ValueError("tier-aware result holds a finding without a host assessment")
    matrix = tier_matrix(
        (vuln.assessment.assurance_tier, vuln.finding.verdict.value)
        for vuln in result.vulnerabilities
    )
    confirmed = disputed = llm_failures = 0
    for vuln in result.vulnerabilities:
        tier = read_assurance_tier(vuln)
        if vuln.finding.verdict is not Verdict.FAIL:
            continue
        if tier == "specialist_verifier":
            if vuln.revalidation_status in _DISPUTED:
                disputed += 1
            elif linked_http_evidence(result, vuln):
                confirmed += 1
        elif tier == "llm_assessed":
            llm_failures += 1
    return {
        "by_assurance": matrix,
        "verifier_confirmed_findings": confirmed,
        "verifier_disputed_findings": disputed,
        "llm_assessed_failures": llm_failures,
        "assurance_policy": public_policy(policy),
    }


_DISPUTED = (RevalidationStatus.REFUTED, RevalidationStatus.INCONCLUSIVE)


def assurance_badge(vuln: VulnerabilityRecord, *, show_tier: bool = True) -> str:
    """Verdict and tier side by side, e.g. `FAIL · specialist_verifier`."""
    if is_ai_candidate(vuln):
        return AI_CANDIDATE
    if show_tier:
        return f"{vuln.finding.verdict.value} · {read_assurance_tier(vuln)}"
    return vuln.finding.verdict.value


def assurance_header_rows(tally: Mapping[str, Any]) -> list[tuple[str, str]]:
    """Header rows of a tier-aware report. No label starts with a decision-row label."""
    policy = tally["assurance_policy"]
    families = ", ".join(policy["reserved_families"]) or "없음"
    if (detail := tally.get("finding_detail")) is not None:
        return [
            (
                "검증 등급 정책",
                f"`{policy['policy_version']}` · 검증기 예약 계열 {families} · "
                f"계약 모드 {'켜짐' if policy['contract_mode'] else '꺼짐'} · "
                f"LLM 심사 `{policy['judge_mode']}`",
            ),
            (
                "Finding 상세",
                "이 게시본에 없음 (판정 집계 미게시) · 기록된 취약점 "
                f"{detail.get('recorded_vulnerabilities', '?')}건 · 기록된 증거 스냅샷 "
                f"{detail.get('recorded_evidence_snapshots', '?')}건 · "
                f"사유 `{detail.get('reason', '')}`",
            ),
        ]
    matrix = "; ".join(
        f"`{tier}` " + " · ".join(f"{verdict} {count}" for verdict, count in row.items())
        for tier, row in tally["by_assurance"].items()
    )
    return [
        (
            "검증 등급 정책",
            f"`{policy['policy_version']}` · 검증기 예약 계열 {families} · "
            f"계약 모드 {'켜짐' if policy['contract_mode'] else '꺼짐'} · "
            f"LLM 심사 `{policy['judge_mode']}`",
        ),
        ("검증 등급별 Finding", matrix),
        ("검증기 확인 FAIL", str(tally["verifier_confirmed_findings"])),
        ("검증기 이의 FAIL (재검증 반박·불확정)", str(tally["verifier_disputed_findings"])),
        ("LLM 평가 FAIL (검증기 미확인)", str(tally["llm_assessed_failures"])),
        (
            "검증 등급 무결성",
            "등급은 판정과 같은 게시 기록에 담기며 판정과 같은 무결성을 가집니다.",
        ),
    ]


def assessment_detail_lines(vuln: VulnerabilityRecord, cell: Callable[[str], str]) -> list[str]:
    """Indented detail lines of one finding row in a tier-aware report."""
    assessment = vuln.assessment
    if assessment is None:
        return ["판정 등급 미기록 (`not_recorded`)"]
    lines = [
        f"검증 등급: `{assessment.assurance_tier}` · 생산자 `{assessment.producer_kind}` "
        f"(`{cell(assessment.producer_tool)}`) · 호스트 사유 `{cell(assessment.reason_code)}`"
    ]
    if vuln.finding.verdict is Verdict.REVIEW:
        lines.append("REVIEW: 판정 없음 · 추가 확인 필요")
    if assessment.proposed_verdict:
        lines.append(f"제안 판정: `{assessment.proposed_verdict}` (호스트 미채택)")
    if assessment.observation_form:
        absence = (
            " · 부재 주장 · 호스트 미검증"
            if assessment.observation_form == ABSENCE_CONTAINER else ""
        )
        lines.append(f"관측 형태: `{assessment.observation_form}`{absence}")
    anchors = assessment.derived_scope.get("anchors") or ()
    if anchors:
        # The opaque context handle tells two authorized contexts on one resource apart.
        scope = "; ".join(
            cell(
                f"{a.get('method', '')} {a.get('origin', '')}{a.get('path', '')}".strip()
                + (f" [문맥 {a['context_ref']}]" if a.get("context_ref") else "")
            )
            for a in anchors
        )
        claim = assessment.derived_scope.get("claim_scope", "")
        lines.append(f"호스트 도출 범위: {scope}" + (f" (`{cell(claim)}`)" if claim else ""))
    return lines
