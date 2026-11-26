"""Worker guidance reflects approved HTTP bounds without granting more requests."""

from base_harness.engine import ExplorationEngine
from base_harness.types import (
    IntentExecutionSummary,
    IntentTask,
    ObjectiveSpec,
    PlannerAction,
    PlannerDecision,
    RunConstraints,
    RunResult,
    StopReason,
    WorkerExecutionArtifact,
)


def test_worker_receives_only_its_approved_method_path_and_shared_call_count():
    first = IntentTask(
        "first", "inspect", "inspect", "Use the HTTP tool", ("http_request",), 2, 2
    )
    second = IntentTask(
        "second", "summarize", "summarize", "Summarize", (), 2, 0
    )

    class Planner:
        def decide(self, *_args, **_kwargs):
            return PlannerDecision(
                1,
                PlannerAction.CONTINUE,
                "inspect",
                (first, second),
                permission_requests=({
                    "tool": "http_request",
                    "method": "GET",
                    "url": "https://allowed.test/notices",
                    "max_calls": 1,
                },),
                permission_intents={0: ("first",)},
            )

    class Worker:
        def __init__(self):
            self.instructions = {}

        def execute_intent(self, item, *, run_id, round_index, **_kwargs):
            self.instructions[item.id] = item.instructions
            result = RunResult(
                f"worker-{item.id}", item.task, StopReason.COMPLETED,
                "Completed", (), 1, 0, "", "",
            )
            summary = IntentExecutionSummary(
                item.id, result.run_id, round_index, item.intent, "",
                StopReason.COMPLETED, result.final_text, 1, 0, progressed=True,
            )
            return WorkerExecutionArtifact(
                item.id, result.run_id, result, "", "", summary=summary
            )

    reviewed = []
    worker = Worker()
    engine = ExplorationEngine(
        Planner(), worker, permission_gate=lambda requests: reviewed.append(requests) or True
    )
    engine.run(
        ObjectiveSpec("inspect", constraints=RunConstraints(max_rounds=1, max_total_steps=8)),
        run_id="approved-scope",
    )

    assert len(reviewed) == 1
    assert worker.instructions["second"] == "Summarize"
    instructions = worker.instructions["first"]
    assert '"method":"GET"' in instructions
    assert '"url":"https://allowed.test/notices"' in instructions
    assert '"max_calls":1' in instructions
    assert "shared across all mapped workers" in instructions
    assert "Do not make a duplicate GET or switch to HEAD" in instructions
    assert '"method":"HEAD"' not in instructions
