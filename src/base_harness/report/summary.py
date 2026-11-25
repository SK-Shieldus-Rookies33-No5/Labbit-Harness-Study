"""Shared public summary fields for an engine run."""

from __future__ import annotations

from collections.abc import Callable, Mapping
from dataclasses import dataclass

from base_harness.types import EngineRunResult, RevalidationStatus, Verdict, freeze_mapping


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
