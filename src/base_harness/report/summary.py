"""Shared public summary fields for an engine run."""

from __future__ import annotations

from collections.abc import Callable, Mapping
from dataclasses import dataclass

from base_harness.types import (
    EngineRunResult,
    EvidenceSnapshot,
    Finding,
    IncompleteWork,
    RevalidationStatus,
    Verdict,
    VulnerabilityRecord,
    freeze_mapping,
)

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


def impact_scope(result: EngineRunResult) -> dict[str, list[dict[str, str]]]:
    groups: dict[str, list[dict[str, str]]] = {"confirmed": [], "potential": []}
    for vuln in result.vulnerabilities:
        f = vuln.finding
        entry = {"vulnerability_id": vuln.vulnerability_id, "target": f.target}
        if (
            f.confirmed_impact and f.verdict is Verdict.FAIL and f.evidence
            and vuln.revalidation_status not in (
                RevalidationStatus.REFUTED, RevalidationStatus.INCONCLUSIVE
            )
        ):
            groups["confirmed"].append({
                **entry, "impact": f.confirmed_impact,
                "evidence_refs": ", ".join(ref.call_id for ref in f.evidence),
            })
        if f.potential_impact:
            groups["potential"].append({**entry, "impact": f.potential_impact})
    return groups


def impact_lines(result: EngineRunResult, cell: Callable[[str], str]) -> list[str]:
    groups = impact_scope(result)
    lines = []
    for key, label in (("confirmed", "확인된 영향 범위"), ("potential", "그 외 가능성 (미확인)")):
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
