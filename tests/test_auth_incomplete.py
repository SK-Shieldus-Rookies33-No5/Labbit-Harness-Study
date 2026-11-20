"""A failed login remains visible after an otherwise useful worker intent."""

import json

from base_harness.engine.runtime import _RunAccumulator
from base_harness.report import FindingsSummary, summarize_findings
from base_harness.report.exporter import render_report_json, render_report_markdown
from base_harness.report.reporter import (
    ReportHistory,
    _render_revision_json,
    _render_revision_markdown,
)
from base_harness.types import (
    EngineRunResult,
    EngineStopReason,
    Finding,
    IncompleteWork,
    IntentExecutionSummary,
    IntentTask,
    ObjectiveSpec,
    RunLifecycleStatus,
    StopReason,
    ToolActivitySummary,
    ToolStatus,
    Verdict,
    VulnerabilityRecord,
    VulnerabilityStatus,
)


def _vuln(vid: str, verdict: Verdict) -> VulnerabilityRecord:
    return VulnerabilityRecord(
        vulnerability_id=vid,
        run_id="run",
        intent_id="inspect",
        worker_run_id="worker",
        finding=Finding(
            check="file-download",
            verdict=verdict,
            title=f"Title {vid}",
            target="https://example.test/download",
            rationale="Observed behavior",
        ),
        status=VulnerabilityStatus.OPEN,
    )


def test_failed_login_is_incomplete_even_when_other_tool_succeeds() -> None:
    objective = ObjectiveSpec("Inspect authenticated downloads")
    accumulator = _RunAccumulator("run", objective)
    intent = IntentTask(
        "inspect", "Inspect board", "Inspect board", "Inspect public and private boards",
        ("http_request", "browser_login"), 2, 2, target="https://example.test",
    )
    summary = IntentExecutionSummary(
        intent_id="inspect",
        worker_run_id="worker",
        round_index=1,
        intent="Inspect board",
        target="https://example.test",
        stop_reason=StopReason.COMPLETED,
        final_text="Public board inspected",
        steps=1,
        tool_calls=2,
        tool_activities=(
            ToolActivitySummary("public", "http_request", ToolStatus.OK),
            ToolActivitySummary(
                "login", "browser_login", ToolStatus.ERROR,
                preview="Browser login failed at dependency: Playwright is not installed",
            ),
        ),
        tool_error_count=1,
    )
    accumulator.record_summary(intent, summary)
    result = EngineRunResult(
        run_id="run",
        objective=objective,
        status=RunLifecycleStatus.COMPLETED,
        stop_reason=EngineStopReason.PLANNER_COMPLETED,
        state=accumulator.build_state(),
    )
    assert result.objective_outcome.value == "achieved"
    assert any(work.reason == "authentication_failed" for work in result.incomplete_work)
    assert summarize_findings(result) == FindingsSummary(
        total_vulnerabilities=0,
        verdict_counts={"PASS": 0, "FAIL": 0, "REVIEW": 0},
        confirmed_findings=0,
        review_findings=0,
        authenticated_exploration_incomplete=True,
    )
    assert "Authenticated Exploration:** Incomplete" in render_report_markdown(result)
    assert '"authenticated_exploration_incomplete": true' in render_report_json(result)


def test_summarize_findings_separates_verdicts_and_auth_completeness() -> None:
    objective = ObjectiveSpec("Inspect authenticated downloads")
    acc = _RunAccumulator("run", objective)
    acc.add_incomplete("inspect", 1, "tool_errors", "non-auth error")
    result = EngineRunResult(
        run_id="run",
        objective=objective,
        status=RunLifecycleStatus.COMPLETED,
        stop_reason=EngineStopReason.PLANNER_COMPLETED,
        state=acc.build_state(),
        vulnerabilities=(
            _vuln("v1", Verdict.FAIL),
            _vuln("v2", Verdict.REVIEW),
            _vuln("v3", Verdict.REVIEW),
            _vuln("v4", Verdict.PASS),
        ),
    )
    assert summarize_findings(result) == FindingsSummary(
        total_vulnerabilities=4,
        verdict_counts={"PASS": 1, "FAIL": 1, "REVIEW": 2},
        confirmed_findings=1,
        review_findings=2,
        authenticated_exploration_incomplete=False,
    )


def test_all_four_renderers_share_findings_summary() -> None:
    objective = ObjectiveSpec("Inspect authenticated downloads")
    acc = _RunAccumulator("run", objective)
    acc.incomplete_work.append(
        IncompleteWork(
            "inspect", 1, "authentication_failed", "Browser login failed at origin_check"
        )
    )
    result = EngineRunResult(
        run_id="run",
        objective=objective,
        status=RunLifecycleStatus.COMPLETED,
        stop_reason=EngineStopReason.PLANNER_COMPLETED,
        state=acc.build_state(),
        vulnerabilities=(
            _vuln("v1", Verdict.FAIL),
            _vuln("v2", Verdict.REVIEW),
            _vuln("v3", Verdict.REVIEW),
            _vuln("v4", Verdict.PASS),
        ),
    )
    summary = summarize_findings(result)

    export_json = json.loads(render_report_json(result))
    export_md = render_report_markdown(result)
    rev_json = json.loads(
        _render_revision_json(
            result=result,
            revision=1,
            created_at="2026-11-20T00:00:00+00:00",
            note="check",
            binding_outcomes=(),
            vulnerability_outcomes=(),
            revalidation_entries=(),
            history=ReportHistory(run_id=result.run_id),
            issues=(),
        )
    )
    rev_md = _render_revision_markdown(
        result=result,
        revision=1,
        created_at="2026-11-20T00:00:00+00:00",
        note="check",
        binding_outcomes=(),
        vulnerability_outcomes=(),
        revalidation_entries=(),
        history=ReportHistory(run_id=result.run_id),
        issues=(),
    )

    for payload in (export_json, rev_json):
        assert payload["summary"]["confirmed_findings"] == summary.confirmed_findings == 1
        assert payload["summary"]["review_findings"] == summary.review_findings == 2
        assert (
            payload["summary"]["authenticated_exploration_incomplete"]
            is summary.authenticated_exploration_incomplete
            is True
        )
    assert rev_json["summary"]["vulnerabilities_total"] == summary.total_vulnerabilities == 4
    assert rev_json["summary"]["verdicts"] == dict(summary.verdict_counts)

    assert "- **Vulnerabilities Recorded:** 4" in export_md
    assert "- **Confirmed Findings (FAIL):** 1" in export_md
    assert "- **Needs Review (REVIEW):** 2" in export_md
    assert "- **Authenticated Exploration:** Incomplete (browser login failed)" in export_md

    assert "| Vulnerabilities | 4 |" in rev_md
    assert "| Confirmed Findings (FAIL) | 1 |" in rev_md
    assert "| Needs Review (REVIEW) | 2 |" in rev_md
    assert "| Authenticated Exploration | Incomplete (browser login failed) |" in rev_md
    assert "| Verdict | FAIL | 1 |" in rev_md
    assert "| Verdict | REVIEW | 2 |" in rev_md
    assert "| Verdict | PASS | 1 |" in rev_md
