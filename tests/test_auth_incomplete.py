"""A failed login remains visible after an otherwise useful worker intent."""

from base_harness.engine.runtime import _RunAccumulator
from base_harness.report.exporter import render_report_json, render_report_markdown
from base_harness.types import (
    EngineRunResult,
    EngineStopReason,
    IntentExecutionSummary,
    IntentTask,
    ObjectiveSpec,
    RunLifecycleStatus,
    StopReason,
    ToolActivitySummary,
    ToolStatus,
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
    assert "Authenticated Exploration:** Incomplete" in render_report_markdown(result)
    assert '"authenticated_exploration_incomplete": true' in render_report_json(result)
