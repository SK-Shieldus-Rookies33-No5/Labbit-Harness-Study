"""Worker guidance reflects approved HTTP bounds without granting more requests."""

from base_harness.config import Approval
from base_harness.engine import ExplorationEngine
from base_harness.policy.approvals import interactive_permission_url_matches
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
    assert "scheme, host and path with varying query values" in instructions
    assert "each marker or planned probe GET spends one approved call" in instructions
    assert "execution scope may further restrict query parameter names" in instructions
    assert "Do not needlessly repeat an identical GET" in instructions
    assert "GET approval matches only that exact URL" not in instructions
    assert '"method":"HEAD"' not in instructions

    # The worker guidance must agree with the policy gate: the same approved
    # GET path accepts distinct marker/probe values, but a different path does not.
    grant = Approval("RUN-GET", "http_request", "GET", "https://allowed.test/notices", 2)
    assert interactive_permission_url_matches(
        grant, "http_request", "https://allowed.test/notices?keyword=MARKER123"
    )
    assert interactive_permission_url_matches(
        grant, "http_request", "https://allowed.test/notices?keyword=PROBE456"
    )
    assert not interactive_permission_url_matches(
        grant, "http_request", "https://allowed.test/notices/other?keyword=MARKER123"
    )


def test_one_bola_candidate_permission_denial_keeps_other_workers() -> None:
    intents = tuple(
        IntentTask(
            f"intent-{number}", f"candidate-{number}", "inspect",
            "Use approved GETs", ("http_request",), 2, 2,
            profile_id="bola_idor", bola_candidate_id=f"candidate-{number}",
        ) for number in range(3)
    )

    class Planner:
        def decide(self, *_args, **_kwargs):
            requests = tuple(
                {
                    "tool": "http_request", "method": "GET",
                    "url": f"https://allowed.test/api/items/{number}",
                    "max_calls": 1,
                }
                for number in range(3)
            )
            return PlannerDecision(
                1, PlannerAction.CONTINUE, "inspect", intents,
                permission_requests=requests,
                permission_intents={index: (f"intent-{index}",)
                                    for index in range(3)},
            )

    class Worker:
        def __init__(self):
            self.started = set()

        def execute_intent(self, item, *, run_id, round_index, **_kwargs):
            self.started.add(item.id)
            result = RunResult(
                f"worker-{item.id}", item.task, StopReason.COMPLETED,
                "Completed", (), 1, 0, "", "",
            )
            summary = IntentExecutionSummary(
                item.id, result.run_id, round_index, item.intent, "",
                StopReason.COMPLETED, result.final_text, 1, 0, progressed=True,
            )
            return WorkerExecutionArtifact(
                item.id, result.run_id, result, "", "", summary=summary,
            )

    reviewed = []
    def gate(requests, mapping):
        reviewed.append((requests, mapping))
        return next(iter(mapping.values())) != ("intent-1",)

    worker = Worker()
    engine = ExplorationEngine(Planner(), worker, permission_gate=gate)
    outcome = engine.run(
        ObjectiveSpec("inspect", constraints=RunConstraints(
            max_rounds=1, max_total_steps=8, max_concurrency=3,
        )),
        run_id="partial-bola-approval",
    )
    assert len(reviewed) == 3
    assert all(len(requests) == 1 and len(mapping) == 1
               for requests, mapping in reviewed)
    assert worker.started == {"intent-0", "intent-2"}
    assert "intent-1" in outcome.skipped_intent_ids
