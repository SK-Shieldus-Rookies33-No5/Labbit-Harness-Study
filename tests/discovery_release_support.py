"""Shared fixtures of the Iter43 slice C tests (`docs/engineering/iter43-rfc.md`, 3.3 and 6.2).

Expected values are literal: a marker string chosen here, an ID computed by the one public
`discovery_id`, the fixed texts of `discovery_release`. Nothing is re-derived through the code
under test.
"""

from __future__ import annotations

import json
from collections.abc import Callable, Sequence
from dataclasses import dataclass, field
from threading import Lock
from typing import Any

from base_harness.discovery_release import DiscoveryReleasePolicy
from base_harness.engine import ExplorationEngine
from base_harness.tools.transactions import TransactionStore
from base_harness.types import (
    Discovery,
    EngineEvent,
    EngineRunResult,
    ExplorationState,
    IntentExecutionSummary,
    IntentTask,
    ObjectiveSpec,
    PlannerAction,
    PlannerDecision,
    RunConstraints,
    RunResult,
    StopReason,
    WorkerExecutionArtifact,
    discovery_id,
    to_jsonable,
)

RUN = "run-disc-1"


def policy(store: TransactionStore | None = None, secrets: Sequence[str] = ()) -> tuple[
    DiscoveryReleasePolicy, TransactionStore
]:
    store = store if store is not None else TransactionStore()
    known = list(secrets)
    made = DiscoveryReleasePolicy(store, RUN, known_secrets=lambda: tuple(known))
    made.test_known = known  # type: ignore[attr-defined]
    return made, store


def record(
    value: str, *, kind: str = "url", note: str = "", intent: str = "i1", worker: str = "w1",
    call: str = "c1", in_scope: bool | None = None,
) -> Discovery:
    return Discovery(
        discovery_id=discovery_id(kind, value), kind=kind, value=value,
        source_intent_id=intent, source_worker_run_id=worker, source_call_id=call,
        note=note, in_scope=in_scope,
    )


def intent(
    intent_id: str, *, discovery_ids: tuple[str, ...] = (), depends_on: tuple[str, ...] = (),
) -> IntentTask:
    return IntentTask(
        intent_id, f"work {intent_id}", f"task {intent_id}", "do", (), 3, 2,
        discovery_ids=discovery_ids, depends_on=depends_on,
    )


def continue_(round_index: int, summary: str, *intents: IntentTask) -> PlannerDecision:
    return PlannerDecision(round_index, PlannerAction.CONTINUE, summary, tuple(intents))


def complete(round_index: int, summary: str = "done") -> PlannerDecision:
    return PlannerDecision(
        round_index, PlannerAction.COMPLETE, summary, proposed_outcome="achieved"
    )


def abort(round_index: int, summary: str, stop_reason: str) -> PlannerDecision:
    return PlannerDecision(
        round_index, PlannerAction.ABORT, summary, stop_reason=stop_reason,
        proposed_outcome="incomplete",
    )


class ScriptPlanner:
    """Returns one decision per round; a callable decision receives the state first."""

    def __init__(
        self, decisions: Sequence[PlannerDecision | Callable[[ExplorationState], PlannerDecision]]
    ) -> None:
        self._decisions = list(decisions)
        self.states: list[ExplorationState] = []

    def decide(self, spec: ObjectiveSpec, state: ExplorationState, **kwargs: Any):
        self.states.append(state)
        item = self._decisions[min(len(self.states), len(self._decisions)) - 1]
        return item(state) if callable(item) else item


@dataclass
class ScriptWorker:
    """Returns a summary carrying the records configured for an intent."""

    records: dict[str, tuple[Discovery, ...]] = field(default_factory=dict)
    before_return: dict[str, Callable[[], None]] = field(default_factory=dict)
    fail: dict[str, str] = field(default_factory=dict)
    received: dict[str, tuple[tuple[str, str], ...]] = field(default_factory=dict)
    lock: Lock = field(default_factory=Lock)

    def execute_intent(self, item: IntentTask, *, run_id: str, round_index: int, **kwargs):
        with self.lock:
            self.received[item.id] = tuple(kwargs.get("prerequisite_outputs", ()))
        hook = self.before_return.get(item.id)
        if hook is not None:
            hook()
        worker = f"w-{item.id}"
        error = self.fail.get(item.id, "")
        stop = StopReason.ERROR if error else StopReason.COMPLETED
        result = RunResult(worker, item.task, stop, "done", (), 1, 1, "", "", error=error)
        summary = IntentExecutionSummary(
            item.id, worker, round_index, item.intent, item.target, stop, "done", 1, 1,
            discoveries=self.records.get(item.id, ()), progressed=True, error=error,
        )
        return WorkerExecutionArtifact(item.id, worker, result, "", "", summary=summary)


@dataclass
class Observed:
    result: EngineRunResult
    events: list[EngineEvent]
    snapshots: list[ExplorationState]


def run(
    planner: ScriptPlanner, worker: ScriptWorker, release: DiscoveryReleasePolicy | None,
    *, max_rounds: int = 6, stop_on_worker_failure: bool = False,
) -> Observed:
    events: list[EngineEvent] = []
    snapshots: list[ExplorationState] = []
    engine = ExplorationEngine(planner, worker, discovery_release=release)
    spec = ObjectiveSpec(
        "find things",
        constraints=RunConstraints(
            max_rounds=max_rounds, stop_on_worker_failure=stop_on_worker_failure,
        ),
    )
    result = engine.run(
        spec, run_id=RUN, on_event=events.append,
        on_state=lambda state, *_: snapshots.append(state),
    )
    return Observed(result, events, snapshots)


def dumps(value: Any) -> str:
    return json.dumps(to_jsonable(value), ensure_ascii=False, sort_keys=True)


# ------------------------------------------------------------------ the application path


def text_reply(value: str):
    from base_harness.types import FinishReason, Message, ModelResponse

    return ModelResponse(Message("assistant", value), FinishReason.STOP)


def call_reply(*items: tuple[str, str, dict[str, Any]]):
    from base_harness.types import FinishReason, Message, ModelResponse, ToolCall

    return ModelResponse(
        Message("assistant", tool_calls=tuple(ToolCall(c, n, a) for c, n, a in items)),
        FinishReason.TOOL_CALLS,
    )


def decision_text(
    action: str, summary: str, intents: Sequence[dict[str, Any]] = (), *, stop_reason: str = "",
) -> str:
    body: dict[str, Any] = {"action": action, "summary": summary, "intents": list(intents)}
    if stop_reason:
        body["stop_reason"] = stop_reason
    if action != "continue":
        body["proposed_outcome"] = "achieved" if action == "complete" else "incomplete"
    return json.dumps(body)


def intent_body(intent_id: str, *, discovery_ids: Sequence[str] = ()) -> dict[str, Any]:
    body: dict[str, Any] = {
        "id": intent_id, "intent": f"Explore {intent_id}", "task": f"Execute {intent_id}",
        "instructions": "Specialist instructions", "profile_id": "general",
        "max_steps": 4, "max_tool_calls": 3, "target": "",
    }
    if discovery_ids:
        body["discovery_ids"] = list(discovery_ids)
    return body


class AppModel:
    """One scripted model for the planner and every worker of an application run.

    Planner replies are taken in order (a callable is called first, for a side effect such
    as registering a run secret); a worker's step `n` is `workers[intent][n]`, and an
    exception instance is raised. Anything else (the final synthesis) gets a fixed text.
    """

    FINAL = '{"summary":"done","objective_outcome":"incomplete"}'

    def __init__(self, planner: Sequence[Any], workers: dict[str, Sequence[Any]]) -> None:
        self._planner = list(planner)
        self._workers = {key: list(value) for key, value in workers.items()}
        self._lock = Lock()
        self.planner_requests: list[list[Any]] = []

    def complete(self, messages, tools, **kwargs):
        system = messages[0].content
        with self._lock:
            if "iterative exploration planner" in system:
                index = len(self.planner_requests)
                self.planner_requests.append(list(messages))
                reply = self._planner[min(index, len(self._planner) - 1)]
                reply = reply() if callable(reply) else reply
                return text_reply(reply)
            for intent_id, steps in self._workers.items():
                if any(f"Execute {intent_id}" in m.content for m in messages[1:2]):
                    step = sum(1 for m in messages if m.role == "assistant")
                    reply = steps[min(step, len(steps) - 1)]
                    if isinstance(reply, BaseException):
                        raise reply
                    return reply
        return text_reply(self.FINAL)
