"""Shared verdict counts and authentication-completeness summary for an engine run."""

from __future__ import annotations

from collections.abc import Mapping
from dataclasses import dataclass

from base_harness.types import EngineRunResult, Verdict, freeze_mapping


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
