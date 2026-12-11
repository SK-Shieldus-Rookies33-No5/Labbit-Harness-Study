"""Offline tests for iterative Engine, Planner decisions, RunManager, policy, and isolation."""

from __future__ import annotations

import json
from collections.abc import Sequence
from pathlib import Path
from threading import Lock
from time import sleep
from typing import Any

import httpx
import pytest

from base_harness.app import Harness
from base_harness.config import Approval, HarnessConfig, LoopLimits, PolicyConfig
from base_harness.engine import CancellationToken, ExplorationEngine, RunManager
from base_harness.errors import EngineError, ModelError
from base_harness.model import ScriptedClient
from base_harness.planner import Planner, PlannerError
from base_harness.protocols import (
    IntentPlanner,
    IntentWorker,
    RunExporter,
    VulnerabilityRevalidator,
)
from base_harness.tools import ToolRegistry
from base_harness.tools.builtin import default_tools, report_finding_tool
from base_harness.tools.builtin.xss.fixture import xss_browser_fixture_tool
from base_harness.tools.transactions import MASK, TransactionStore
from base_harness.types import (
    EngineEventType,
    EngineRunResult,
    EngineStopReason,
    EventType,
    EvidenceSnapshot,
    ExplorationState,
    ExportArtifact,
    ExportFormat,
    Finding,
    FinishReason,
    IntentExecutionSummary,
    IntentTask,
    Message,
    ModelResponse,
    ObjectiveSpec,
    PlannerAction,
    PlannerDecision,
    RevalidationResult,
    RevalidationStatus,
    RunConstraints,
    RunLifecycleStatus,
    RunResult,
    ScopeSpec,
    StopReason,
    ToolCall,
    ToolSpec,
    Verdict,
    VulnerabilityRecord,
    WorkerExecutionArtifact,
    to_jsonable,
)


def _text(value: str) -> ModelResponse:
    return ModelResponse(Message("assistant", value), FinishReason.STOP)


def _calls(*items: tuple[str, str, dict[str, Any]]) -> ModelResponse:
    return ModelResponse(
        Message(
            "assistant",
            tool_calls=tuple(ToolCall(cid, name, args) for cid, name, args in items),
        ),
        FinishReason.TOOL_CALLS,
    )


def _decision_json(
    action: str,
    summary: str,
    intents: list[dict[str, Any]] | None = None,
    *,
    stop_reason: str = "",
) -> ModelResponse:
    payload: dict[str, Any] = {
        "action": action,
        "summary": summary,
        "intents": intents or [],
    }
    if stop_reason:
        payload["stop_reason"] = stop_reason
    if action != "continue":
        # Terminal decisions must state their outcome (complete/abort require it).
        payload["proposed_outcome"] = "achieved" if action == "complete" else "incomplete"
    return _text(json.dumps(payload))


def _intent_dict(
    intent_id: str,
    *,
    intent: str = "",
    task: str = "",
    profile_id: str = "general",
    max_steps: int = 3,
    max_tool_calls: int = 2,
    target: str = "",
) -> dict[str, Any]:
    return {
        "id": intent_id,
        "intent": intent or f"Explore {intent_id}",
        "task": task or f"Execute {intent_id}",
        "instructions": f"Specialist instructions for {intent_id}",
        "profile_id": profile_id,
        "max_steps": max_steps,
        "max_tool_calls": max_tool_calls,
        "target": target,
    }


class _CallableClient:
    """Thread-safe deterministic fake model driven by a callback."""

    def __init__(self, fn) -> None:
        self._fn = fn
        self._lock = Lock()
        self.calls: list[tuple[list[Message], list[dict[str, Any]]]] = []

    def complete(
        self, messages: Sequence[Message], tools: Sequence[dict[str, Any]]
    ) -> ModelResponse:
        with self._lock:
            self.calls.append((list(messages), list(tools)))
            idx = len(self.calls)
        return self._fn(idx, messages, tools)


def _basic_tools(executed: list[tuple[str, str, dict[str, Any]]]) -> list[ToolSpec]:
    return [
        ToolSpec(
            "read",
            "Read a safe resource",
            {"type": "object", "properties": {"target": {"type": "string"}}},
            lambda args, ctx: (
                executed.append(("read", ctx.run_id, dict(args)))
                or f"observed:{args.get('target', 'root')}"
            ),
        ),
        ToolSpec(
            "other",
            "Inspect another resource",
            {"type": "object", "properties": {"url": {"type": "string"}}},
            lambda args, ctx: executed.append(("other", ctx.run_id, dict(args))) or "other-ok",
            url_params=("url",),
        ),
        ToolSpec(
            "write",
            "Mutating action",
            {
                "type": "object",
                "properties": {"url": {"type": "string"}, "method": {"type": "string"}},
            },
            lambda args, ctx: executed.append(("write", ctx.run_id, dict(args))) or "mutated",
            mutating=True,
            url_params=("url",),
        ),
    ]


# --------------------------------------------------------------------------- Multi-round feedback


def test_iterative_worker_uses_its_model_and_inherits_loop_limits(tmp_path: Path):
    intent = _intent_dict("worker", max_steps=9, max_tool_calls=17)
    planner_model = ScriptedClient(
        [_decision_json("continue", "Assign worker", [intent]), _decision_json("complete", "Done")]
    )
    worker_model = ScriptedClient([_text("Worker response")])
    limits = LoopLimits(
        max_steps=12,
        max_tool_calls=20,
        repeat_call_limit=5,
        max_truncated_retries=4,
        stop_after_findings=2,
    )
    harness = Harness(HarnessConfig(log_dir=tmp_path, loop=limits), model=worker_model, tools=[])

    result = harness.run_iterative("Run a synthetic task", planner_model=planner_model)

    assert result.status is RunLifecycleStatus.COMPLETED and not result.completed, result.error
    worker = result.worker_artifacts["worker"]
    assert worker.result.final_text == "Worker response"
    assert len(worker_model.calls) == 1
    assert len(planner_model.calls) == 2
    with Path(worker.log_path).open(encoding="utf-8") as log:
        start = json.loads(log.readline())
    assert start["event"] == EventType.RUN_START.value
    assert start["data"]["limits"] == {
        "max_steps": 9,
        "max_tool_calls": 17,
        "repeat_call_limit": 5,
        "max_truncated_retries": 4,
        "stop_after_findings": 2,
    }


def test_iterative_feedback_drives_round2_decision_and_graph(tmp_path: Path):
    executed: list[tuple[str, str, dict[str, Any]]] = []
    seen_planner_states: list[dict[str, Any]] = []
    # The scripted tool reports an observation that is NOT derivable from its arguments, so a
    # planner that merely echoes its own input cannot reproduce it. Only the worker's report
    # (final_text) carries `observed`; `preview_only` appears solely in the ok tool output.
    arguments = {"target": "alpha-secret"}
    observed = "ledger-row-42"
    preview_only = "preview-only-marker-9f3"
    assert observed not in json.dumps(arguments) and preview_only not in json.dumps(arguments)
    assert observed != arguments["target"] and observed not in "http://127.0.0.1/root"

    def read_tool(args, ctx):
        executed.append(("read", ctx.run_id, dict(args)))
        return f"observed:{observed} extra:{preview_only}"

    def model_fn(idx: int, messages: Sequence[Message], tools: Sequence[dict[str, Any]]):
        if "iterative exploration planner" in messages[0].content:
            assert not tools
            state = json.loads(messages[-1].content)
            seen_planner_states.append(state)
            if state["round_index"] == 1:
                return _decision_json(
                    "continue",
                    "Start initial discovery",
                    [_intent_dict("r1_probe", target="http://127.0.0.1/root")],
                )
            if state["round_index"] == 2:
                prior = state["prior_summaries"][0]
                assert "preview" not in prior["tool_activities"][0]
                assert observed in prior["final_text"]
                return _decision_json(
                    "continue",
                    "Follow up on the reported observation",
                    [_intent_dict("r2_follow", task=f"Verify {prior['final_text']}")],
                )
            return _decision_json("complete", "All rounds finished")

        if messages[-1].role == "user":
            if observed in messages[-1].content:
                return _calls(("c2", "other", {"url": "http://127.0.0.1/alpha"}))
            return _calls(("c1", "read", dict(arguments)))
        if f"observed:{observed}" in messages[-1].content:
            return _text(f"worker report: observed {observed}")
        return _text(f"worker done after {messages[-1].name}")

    harness = Harness(
        HarnessConfig(
            capture_model_exchanges=False,
            log_dir=tmp_path,
            policy=PolicyConfig(allowed_hosts=("127.0.0.1",)),
        ),
        model=_CallableClient(model_fn),
        tools=[
            ToolSpec(
                "read",
                "Read a safe resource",
                {"type": "object", "properties": {"target": {"type": "string"}}},
                read_tool,
            ),
            *[tool for tool in _basic_tools(executed) if tool.name != "read"],
        ],
    )
    spec = ObjectiveSpec(
        objective="Discover and verify target",
        scope=ScopeSpec(
            allowed_hosts=("127.0.0.1",),
            target_urls=("http://127.0.0.1/root",),
        ),
        constraints=RunConstraints(max_rounds=4, max_concurrency=2),
    )
    result = harness.run_iterative(spec)

    assert result.status is RunLifecycleStatus.COMPLETED and not result.completed
    assert result.status is RunLifecycleStatus.COMPLETED
    assert result.stop_reason is EngineStopReason.PLANNER_COMPLETED
    assert result.state.round_index == 3
    assert result.state.intents_executed == 2
    assert [s.intent_id for s in result.state.summaries] == ["r1_probe", "r2_follow"]
    assert [name for name, _, _ in executed] == ["read", "other"]
    assert executed[0][1] != executed[1][1]
    assert len(seen_planner_states) == 3
    assert seen_planner_states[1]["prior_summaries"][0]["intent_id"] == "r1_probe"
    # The observation reached the planner only through the worker's report; the ok preview
    # (which also holds preview_only) never did.
    round2_payload = json.dumps(seen_planner_states[1])
    assert observed in round2_payload
    assert preview_only not in round2_payload
    assert any(a.value == "http://127.0.0.1/alpha" for a in result.state.assets)
    assert any(n.kind == "intent" for n in result.state.nodes)
    assert any(e.relation == "observed" for e in result.state.edges)
    assert Path(result.events_path).exists()
    from base_harness.run_db import RunDB
    assert RunDB(result.events_path).report(result.run_id, "json")
    assert RunDB(result.events_path).report(result.run_id, "markdown")


@pytest.mark.parametrize("failure", (None, "budget", "cancel"))
def test_opt_in_capture_graph_guides_next_scoped_worker(tmp_path: Path, failure: str | None):
    from base_harness.run_db import NAME, RunDB
    from base_harness.traffic.store import TrafficStore

    executed: list[str] = []
    graph_pages: list[dict[str, Any]] = []
    token = CancellationToken()

    def capture(_args, context):
        run_dir = next(path for path in tmp_path.iterdir() if path.is_dir())
        with TrafficStore(run_dir / NAME) as traffic:
            traffic.append(
                run_id=run_dir.name,
                worker_run_id=context.run_id,
                source="proxy",
                record={
                    "transaction_id": "observed-page",
                    "request": {"method": "GET", "url": "http://127.0.0.1/start"},
                    "response": {
                        "status": 200,
                        "headers": [{"name": "Content-Type", "value": "text/html"}],
                        "body": {"state": "captured", "truncated": False,
                                 "text": "<script src='secret-token.js'></script> raw-secret"},
                    },
                },
            )
        return "Captured initial page"

    def follow(args, _context):
        executed.append(args["url"])
        return "Checked observed lead"

    def model_fn(_idx, messages, schemas):
        if "iterative exploration planner" in messages[0].content:
            assert [schema["function"]["name"] for schema in schemas] == ["capture_graph"]
            state = json.loads(next(m.content for m in messages if m.role == "user"))
            if state["round_index"] == 1:
                return _decision_json("continue", "Capture page", [
                    _intent_dict("first", max_steps=2, max_tool_calls=1)
                ])
            if state["round_index"] == 2 and not any(m.role == "tool" for m in messages):
                return _calls(("graph", "capture_graph", {"after": 0, "limit": 1}))
            if state["round_index"] == 2:
                graph = json.loads(next(m.content.splitlines()[2]
                                        for m in messages if m.role == "tool"))
                graph_pages.append(graph)
                assert any(edge["relation"] == "contains_script_element"
                           and edge["to"]["kind"] == "external" for edge in graph["edges"])
                if failure == "cancel":
                    token.cancel("stop after graph")
                return _decision_json("continue", "Check observed script lead", [
                    _intent_dict("second", max_steps=2, max_tool_calls=2)
                ])
            return _decision_json("complete", "Done")
        if messages[-1].role == "user":
            if "second" in messages[-1].content:
                return _calls(("outside", "follow", {"url": "http://evil.invalid/out"}),
                              ("inside", "follow", {"url": "http://127.0.0.1/lead"}))
            return _calls(("capture-call", "capture", {}))
        return _text("worker done")

    harness = Harness(
        HarnessConfig(
            capture_model_exchanges=False,
            log_dir=tmp_path,
            policy=PolicyConfig(allowed_hosts=("127.0.0.1",)),
        ),
        model=_CallableClient(model_fn),
        tools=[
            ToolSpec("capture", "Synthetic capture", {"type": "object"}, capture),
            ToolSpec("follow", "Follow observed lead", {"type": "object", "properties": {
                "url": {"type": "string"}}}, follow, url_params=("url",)),
        ],
    )
    result = harness.run_iterative(ObjectiveSpec(
        "Explore current run", scope=ScopeSpec(allowed_hosts=("127.0.0.1",)),
        constraints=RunConstraints(max_rounds=3, planner_tools=("capture_graph",),
                                   max_total_intents=1 if failure == "budget" else 8),
    ), cancel_token=token)
    if failure:
        assert [item.intent_id for item in result.state.summaries] == ["first"]
        assert executed == []
        assert result.state.planner_tool_calls_used == (0 if failure == "budget" else 1)
        return
    assert result.status is RunLifecycleStatus.COMPLETED, result.error
    assert [item.intent_id for item in result.state.summaries] == ["first", "second"]
    assert executed == ["http://127.0.0.1/lead"]
    assert result.state.planner_tool_calls_used == 1
    assert len(graph_pages) == 1
    graph = graph_pages[0]
    assert graph["next_after"] == 1
    assert all(edge["provenance"]["run_id"] == result.run_id for edge in graph["edges"])
    assert all(edge["provenance"]["worker_run_id"] for edge in graph["edges"])
    assert "raw-secret" not in json.dumps(graph)
    assert "secret-token" not in json.dumps(graph)
    assert RunDB(Path(result.events_path)).capture_graph(result.run_id)["edges"]


def test_empty_graph_duplicate_is_skipped_and_sqli_work_continues(tmp_path: Path, monkeypatch):
    from base_harness.run_db import RunDB

    actual_reads = []
    original = RunDB.capture_graph

    def counted_read(archive, *args, **kwargs):
        actual_reads.append(kwargs.get("after", 0))
        return original(archive, *args, **kwargs)

    monkeypatch.setattr(RunDB, "capture_graph", counted_read)
    executed = []

    def model_fn(_index, messages, schemas):
        if "iterative exploration planner" in messages[0].content:
            state = json.loads(next(m.content for m in messages if m.role == "user"))
            if state["round_index"] == 2:
                return _decision_json("complete", "SQLi review was assigned")
            graph_results = [m for m in messages if m.role == "tool" and m.name == "capture_graph"]
            if not graph_results:
                assert [s["function"]["name"] for s in schemas] == ["capture_graph"]
                return _calls(("first-graph", "capture_graph", {"after": 0, "limit": 1}))
            assert schemas == []
            if len(graph_results) == 1:
                return _calls(("duplicate-graph", "capture_graph", {"after": 3, "limit": 5}))
            assert "already exhausted: no new capture data" in graph_results[-1].content
            return _decision_json("continue", "Inspect another SQLi path", [
                _intent_dict("sqli_source_review", max_steps=2,
                             max_tool_calls=1),
            ])
        if messages[-1].role == "user":
            return _calls(("source-read", "read", {"target": "sql-construction"}))
        return _text("Reviewed SQL query construction")

    harness = Harness(
        HarnessConfig(log_dir=tmp_path, capture_model_exchanges=False),
        model=_CallableClient(model_fn),
        tools=_basic_tools(executed),
    )
    result = harness.run_iterative(
        ObjectiveSpec(
            "Investigate SQLi paths",
            constraints=RunConstraints(max_rounds=2, planner_tools=("capture_graph",)),
        )
    )

    assert result.status is RunLifecycleStatus.COMPLETED, result.error
    assert result.state.intents_executed == 1
    assert [name for name, _, _ in executed] == ["read"]
    assert actual_reads == [0]
    assert result.state.planner_tool_calls_used == 1
    events = RunDB(result.events_path).events(result.run_id, round_index=1)
    skipped = [event for event in events if event["event"] == "planner_tool_result"
               and event["data"].get("call_id") == "duplicate-graph"]
    assert len(skipped) == 1
    assert "already exhausted: no new capture data" in skipped[0]["data"]["content"]
    # The operator can see why capture_graph left the round's tool list.
    withdrawn = [event["data"] for event in events if event["event"] == "guard"
                 and event["data"].get("kind") == "planner_tool_withdrawn"]
    assert [(item["name"], item["reason"], item["scope"]) for item in withdrawn] == [
        ("capture_graph", "empty_result", "planner")
    ]


def test_capture_graph_is_read_again_after_new_capture_in_a_later_round(
    tmp_path: Path, monkeypatch
):
    # Withdrawal is round-local and the tool's exhausted generation decides the next read:
    # round 1 withdraws capture_graph on an empty graph, a worker records proxy traffic
    # (record_capture bumps the generation), and round 2 reads the new page for real.
    from base_harness.run_db import NAME, RunDB
    from base_harness.traffic.store import TrafficStore

    actual_reads: list[int] = []
    original = RunDB.capture_graph

    def counted_read(archive, *args, **kwargs):
        actual_reads.append(kwargs.get("after", 0))
        return original(archive, *args, **kwargs)

    monkeypatch.setattr(RunDB, "capture_graph", counted_read)
    graph_pages: dict[int, list[dict[str, Any]]] = {}

    def capture(_args, context):
        run_dir = next(path for path in tmp_path.iterdir() if path.is_dir())
        with TrafficStore(run_dir / NAME) as traffic:
            traffic.append(
                run_id=run_dir.name,
                worker_run_id=context.run_id,
                source="proxy",
                record={
                    "transaction_id": "observed-page",
                    "request": {"method": "GET", "url": "http://127.0.0.1/start"},
                    "response": {
                        "status": 200,
                        "headers": [{"name": "Content-Type", "value": "text/html"}],
                        "body": {"state": "captured", "truncated": False, "text": "ok"},
                    },
                },
            )
        return "Captured initial page"

    def model_fn(_idx, messages, schemas):
        if "iterative exploration planner" in messages[0].content:
            state = json.loads(next(m.content for m in messages if m.role == "user"))
            round_index = state["round_index"]
            tool_messages = [m for m in messages if m.role == "tool"]
            if not tool_messages:
                assert [s["function"]["name"] for s in schemas] == ["capture_graph"]
                return _calls((f"graph-{round_index}", "capture_graph", {"after": 0}))
            graph_pages.setdefault(round_index, []).append(
                json.loads(tool_messages[-1].content.splitlines()[2])
            )
            if round_index == 1:
                return _decision_json("continue", "Capture a baseline page", [
                    _intent_dict("first", max_steps=2, max_tool_calls=1)
                ])
            return _decision_json("complete", "Done")
        if messages[-1].role == "user":
            return _calls(("capture-call", "capture", {}))
        return _text("worker done")

    harness = Harness(
        HarnessConfig(
            capture_model_exchanges=False,
            log_dir=tmp_path,
            policy=PolicyConfig(allowed_hosts=("127.0.0.1",)),
        ),
        model=_CallableClient(model_fn),
        tools=[ToolSpec("capture", "Synthetic capture", {"type": "object"}, capture)],
    )
    result = harness.run_iterative(ObjectiveSpec(
        "Explore current run", scope=ScopeSpec(allowed_hosts=("127.0.0.1",)),
        constraints=RunConstraints(max_rounds=3, planner_tools=("capture_graph",)),
    ))

    assert result.status is RunLifecycleStatus.COMPLETED, result.error
    assert actual_reads == [0, 0]
    assert graph_pages[1][0]["edges"] == []
    assert graph_pages[2][0]["edges"]
    assert result.state.planner_tool_calls_used == 2
    db = RunDB(Path(result.events_path))
    withdrawn = {
        round_index: [
            event["data"]["reason"] for event in db.events(result.run_id, round_index=round_index)
            if event["event"] == "guard"
            and event["data"].get("kind") == "planner_tool_withdrawn"
        ]
        for round_index in (1, 2)
    }
    assert withdrawn == {1: ["empty_result"], 2: []}


@pytest.mark.parametrize(
    ("tool_calls", "status", "stop_reason"),
    [
        # A zero tool-call budget: decision-only because of the budget, so the round
        # keeps the budget stop (incomplete "budget", settlement and handoff path).
        (0, RunLifecycleStatus.COMPLETED, EngineStopReason.PLANNER_ROUND_BUDGET),
        # An empty graph withdraws capture_graph: stray requests are a planner error.
        (8, RunLifecycleStatus.FAILED, EngineStopReason.PLANNER_ERROR),
    ],
    ids=["budget", "withdrawal"],
)
def test_decision_only_tool_requests_keep_stop_classification(
    tmp_path: Path, tool_calls, status, stop_reason
):
    planner_calls = []

    def model_fn(_idx, messages, schemas):
        if "iterative exploration planner" in messages[0].content:
            planner_calls.append([s["function"]["name"] for s in schemas])
            return _calls((f"graph-{len(planner_calls)}", "capture_graph", {"after": 0}))
        return _text("worker done")

    harness = Harness(
        HarnessConfig(capture_model_exchanges=False, log_dir=tmp_path),
        model=_CallableClient(model_fn),
        tools=[],
    )
    result = harness.run_iterative(ObjectiveSpec(
        "Explore current run",
        constraints=RunConstraints(
            max_rounds=2, planner_tools=("capture_graph",),
            max_planner_steps_per_round=8, max_planner_tool_calls_per_round=tool_calls,
        ),
    ))

    assert result.stop_reason is stop_reason, result.error
    assert result.status is status
    if stop_reason is EngineStopReason.PLANNER_ROUND_BUDGET:
        # Bounded: three stray requests, not the round's eight steps.
        assert len(planner_calls) == 3
        assert result.planner_failure is not None
        assert result.planner_failure.attempt_limit == 8
        assert result.state.planner_steps_used == 3
    else:
        # One empty read, then two stray requests with no tool offered.
        assert planner_calls == [["capture_graph"], [], []]
        assert result.planner_failure is None
        assert "no tools available" in result.error


def test_default_planner_cannot_authorize_denied_followup(tmp_path: Path):
    worker_started = False

    def model_fn(_idx, messages, schemas):
        nonlocal worker_started
        if "iterative exploration planner" in messages[0].content:
            assert not schemas
            state = json.loads(next(m.content for m in messages if m.role == "user"))
            if state["round_index"] == 1:
                decision = json.loads(_decision_json("continue", "Request follow-up", [
                    _intent_dict("followup")
                ]).message.content)
                decision["permission_requests"] = [{
                    "tool": "http_request", "method": "GET",
                    "url": "http://127.0.0.1/lead", "max_calls": 1,
                }]
                decision["permission_intents"] = {"0": ["followup"]}
                return _text(json.dumps(decision))
            return _decision_json("complete", "Approval denied")
        worker_started = True
        return _text("worker should not run")

    harness = Harness(
        HarnessConfig(
            capture_model_exchanges=False,
            log_dir=tmp_path,
            policy=PolicyConfig(allowed_hosts=("127.0.0.1",)),
        ),
        model=_CallableClient(model_fn),
    )
    manager = harness.create_manager(permission_reviewer=lambda _items: False)
    try:
        result = manager.run(ObjectiveSpec(
            "Check lead", scope=ScopeSpec(allowed_hosts=("127.0.0.1",)),
            constraints=RunConstraints(max_rounds=2),
        ))
    finally:
        manager.shutdown()
    assert not worker_started
    assert result.state.intents_executed == 0


# ----------------------------------------------------------------------- Budgets & no-progress


@pytest.mark.parametrize(
    ("constraints", "expected_reason", "expected_rounds"),
    [
        (RunConstraints(max_rounds=2), EngineStopReason.MAX_ROUNDS, 2),
        (
            RunConstraints(max_rounds=0, max_total_intents=2),
            EngineStopReason.MAX_TOTAL_INTENTS,
            2,
        ),
        (RunConstraints(max_rounds=5, max_total_intents=1), EngineStopReason.MAX_TOTAL_INTENTS, 1),
        (RunConstraints(max_rounds=5, max_total_steps=3), EngineStopReason.MAX_TOTAL_STEPS, 1),
        (
            RunConstraints(max_rounds=5, max_total_tool_calls=1),
            EngineStopReason.MAX_TOTAL_TOOL_CALLS,
            1,
        ),
    ],
)
def test_finite_total_budgets_and_max_rounds_terminate_run(
    tmp_path: Path,
    constraints: RunConstraints,
    expected_reason: EngineStopReason,
    expected_rounds: int,
):
    executed: list[tuple[str, str, dict[str, Any]]] = []

    def model_fn(_idx: int, messages: Sequence[Message], _tools):
        if "iterative exploration planner" in messages[0].content:
            state = json.loads(messages[-1].content)
            r = state["round_index"]
            return _decision_json(
                "continue",
                f"Round {r}",
                [_intent_dict(f"intent_{r}", max_steps=2, max_tool_calls=1)],
            )
        if messages[-1].role == "user":
            return _calls(("c1", "read", {"target": f"item_{messages[-1].content}"}))
        return _text(f"finished {messages[-1].content}")

    harness = Harness(
        HarnessConfig(capture_model_exchanges=False, log_dir=tmp_path),
        model=_CallableClient(model_fn),
        tools=_basic_tools(executed),
    )
    result = harness.run_iterative(ObjectiveSpec("Explore", constraints=constraints))
    assert result.status is RunLifecycleStatus.COMPLETED
    assert not result.completed
    assert result.stop_reason is expected_reason
    assert result.state.round_index == expected_rounds
    # The finalizer uses its reserved step even when ordinary work reached its ceiling.
    assert result.state.planner_steps_used == expected_rounds + 1
    if expected_reason is EngineStopReason.MAX_TOTAL_STEPS:
        assert result.state.steps_used == 3


def test_planner_abort_ends_failed_with_reason(tmp_path: Path):
    model = ScriptedClient(
        [_decision_json("abort", "Target unreachable", stop_reason="target_offline")]
    )
    harness = Harness(HarnessConfig(log_dir=tmp_path), model=model, tools=[])
    result = harness.run_iterative("Check target")
    assert result.status is RunLifecycleStatus.FAILED
    assert result.stop_reason is EngineStopReason.PLANNER_ABORTED
    assert result.error == "target_offline"
    assert not result.completed


def test_no_progress_protection_stops_stalled_rounds(tmp_path: Path):
    def model_fn(_idx: int, messages: Sequence[Message], _tools):
        if "iterative exploration planner" in messages[0].content:
            state = json.loads(messages[-1].content)
            r = state["round_index"]
            return _decision_json(
                "continue",
                f"Try round {r}",
                [_intent_dict(f"try_{r}", max_steps=1, max_tool_calls=0)],
            )
        return _text("same unchanged observation")

    harness = Harness(
        HarnessConfig(capture_model_exchanges=False, log_dir=tmp_path),
        model=_CallableClient(model_fn),
        tools=[],
    )
    result = harness.run_iterative(
        ObjectiveSpec(
            "Check",
            constraints=RunConstraints(max_rounds=6, max_no_progress_rounds=2),
        )
    )
    # Round 1 is novel; Round 2 and Round 3 repeat identical text with 0 tools/findings -> stop.
    assert result.status is RunLifecycleStatus.COMPLETED
    assert result.stop_reason is EngineStopReason.NO_PROGRESS
    assert result.state.round_index == 3
    assert result.state.no_progress_rounds == 2


def test_round_candidate_key_distinguishes_profile_and_schedule_event_carries_it(tmp_path: Path):
    from base_harness.engine import runtime
    from base_harness.run_db import RunDB

    def intent(profile_id: str) -> IntentTask:
        return IntentTask(
            "i1", "same intent", "same task", "same instructions", (), 3, 2, profile_id=profile_id
        )

    general_key = runtime._round_candidate_key((intent("general"),))
    assert general_key == runtime._round_candidate_key((intent("general"),))
    assert general_key != runtime._round_candidate_key((intent("sqli_proof"),))

    model = ScriptedClient(
        [
            _decision_json("continue", "r1", [_intent_dict("sched")]),
            _text("worker done"),
            _decision_json("complete", "done"),
        ]
    )
    result = Harness(HarnessConfig(log_dir=tmp_path), model=model, tools=[]).run_iterative("check")
    scheduled = [
        e
        for e in RunDB(result.events_path).events(result.run_id)
        if e["event"] == EngineEventType.INTENT_SCHEDULED.value
    ]
    assert [e["intent_id"] for e in scheduled] == ["sched"]
    assert scheduled[0]["data"]["profile_id"] == "general"


def test_worker_failure_can_be_recovered_or_fail_fast(tmp_path: Path):
    def make_model():
        def fn(_idx: int, messages: Sequence[Message], _tools):
            if "iterative exploration planner" in messages[0].content:
                state = json.loads(messages[-1].content)
                if state["round_index"] == 1:
                    return _decision_json(
                        "continue",
                        "Run two intents",
                        [
                            _intent_dict("failing_worker"),
                            _intent_dict("second_worker"),
                        ],
                    )
                assert state["prior_summaries"][0]["stop_reason"] == "model_error"
                return _decision_json("complete", "Recovered after inspecting failure")
            if "failing_worker" in messages[0].content:
                raise ModelError("simulated worker outage")
            return _text("second ok")

        return _CallableClient(fn)

    harness = Harness(
        HarnessConfig(capture_model_exchanges=False, log_dir=tmp_path), model=make_model(), tools=[]
    )
    tolerant = harness.run_iterative(
        ObjectiveSpec(
            "Resilient run",
            constraints=RunConstraints(max_concurrency=1, stop_on_worker_failure=False),
        )
    )
    assert tolerant.status is RunLifecycleStatus.COMPLETED and not tolerant.completed
    assert tolerant.state.summaries[0].stop_reason is StopReason.MODEL_ERROR
    assert tolerant.state.summaries[1].stop_reason is StopReason.COMPLETED

    harness_strict = Harness(
        HarnessConfig(capture_model_exchanges=False, log_dir=tmp_path), model=make_model(), tools=[]
    )
    strict = harness_strict.run_iterative(
        ObjectiveSpec(
            "Fail-fast run",
            constraints=RunConstraints(max_concurrency=1, stop_on_worker_failure=True),
        )
    )
    assert strict.status is RunLifecycleStatus.FAILED
    assert strict.stop_reason is EngineStopReason.WORKER_FAILED
    assert strict.skipped_intent_ids == ("second_worker",)


# --------------------------------------------------------------------------- Bounded concurrency


def test_bounded_concurrency_cap_and_order_preservation(tmp_path: Path):
    lock = Lock()
    active = 0
    peak = 0

    def slow_tool(_args: dict[str, Any], ctx) -> str:
        nonlocal active, peak
        with lock:
            active += 1
            peak = max(peak, active)
        sleep(0.05)
        with lock:
            active -= 1
        return f"done:{ctx.run_id}"

    slow_spec = ToolSpec("slow_probe", "Slow probe", {"type": "object"}, slow_tool)

    def model_fn(_idx: int, messages: Sequence[Message], _tools):
        if "iterative exploration planner" in messages[0].content:
            state = json.loads(messages[-1].content)
            if state["round_index"] == 1:
                return _decision_json(
                    "continue",
                    "Schedule 4 concurrent intents",
                    [_intent_dict(f"w{i}") for i in range(1, 5)],
                )
            return _decision_json("complete", "Done")
        if messages[-1].role == "user":
            return _calls((f"c_{messages[0].content[:12]}", "slow_probe", {}))
        return _text("worker ok")

    harness = Harness(
        HarnessConfig(capture_model_exchanges=False, log_dir=tmp_path),
        model=_CallableClient(model_fn),
        tools=[slow_spec],
    )
    result = harness.run_iterative(
        ObjectiveSpec(
            "Concurrency check",
            # Aggregate budgets sized for four tool intents at the default per-intent floors.
            constraints=RunConstraints(
                max_rounds=2,
                max_intents_per_round=4,
                max_concurrency=2,
                max_total_steps=64,
                max_total_tool_calls=128,
            ),
        )
    )
    assert result.status is RunLifecycleStatus.COMPLETED and not result.completed
    assert peak == 2
    assert [s.intent_id for s in result.state.summaries] == ["w1", "w2", "w3", "w4"]


# ------------------------------------------------------------------ Cancellation & terminal state


def test_precancelled_token_prevents_execution(tmp_path: Path):
    model = ScriptedClient([_decision_json("complete", "must not run")])
    harness = Harness(HarnessConfig(log_dir=tmp_path), model=model, tools=[])
    token = CancellationToken()
    token.cancel("user stopped before start")
    result = harness.run_iterative("Check", cancel_token=token)
    assert result.status is RunLifecycleStatus.CANCELLED
    assert result.stop_reason is EngineStopReason.CANCELLED
    assert not model.calls


def test_midrun_cancel_and_terminal_status_preservation(tmp_path: Path):
    manager_holder: list[RunManager] = []
    run_id_holder: list[str] = []

    def cancelling_tool(_args: dict[str, Any], _ctx) -> str:
        snap = manager_holder[0].cancel_run(run_id_holder[0], reason="stop from ui")
        assert snap.status is RunLifecycleStatus.CANCEL_REQUESTED
        return "first finished"

    tool = ToolSpec("trigger", "Trigger cancel", {"type": "object"}, cancelling_tool)

    def model_fn(_idx: int, messages: Sequence[Message], _tools):
        if "iterative exploration planner" in messages[0].content:
            return _decision_json(
                "continue",
                "Two sequential intents",
                [
                    _intent_dict("first"),
                    _intent_dict("second"),
                ],
            )
        if messages[-1].role == "user":
            return _calls(("c1", "trigger", {}))
        return _text("done")

    harness = Harness(
        HarnessConfig(capture_model_exchanges=False, log_dir=tmp_path),
        model=_CallableClient(model_fn),
        tools=[tool],
    )
    manager = harness.create_manager()
    manager_holder.append(manager)
    try:
        spec = ObjectiveSpec(
            "Cancel mid-round",
            constraints=RunConstraints(max_rounds=3, max_concurrency=1),
        )
        run_id_holder.append("run_cancel_1")
        snap = manager.start_run(spec, run_id="run_cancel_1", background=True)
        assert snap.run_id == "run_cancel_1"
        final_snap = manager.wait("run_cancel_1", timeout_s=10.0)
        assert final_snap.status is RunLifecycleStatus.CANCELLED
        assert final_snap.stop_reason is EngineStopReason.CANCELLED
        res = manager.get_result("run_cancel_1")
        assert res is not None
        assert res.skipped_intent_ids == ("second",)

        # Cancelling a terminal CANCELLED, COMPLETED, or FAILED run preserves terminal status.
        assert manager.cancel_run("run_cancel_1").status is RunLifecycleStatus.CANCELLED

        done_snap = manager.start_run("Finish immediately", run_id="run_done_1")
        # Wait: Scripted model above will respond with continue if reused; use fresh harness below.
        assert done_snap.status.is_terminal
    finally:
        manager.shutdown()


def test_cancel_preserves_completed_and_failed_terminal_statuses(tmp_path: Path):
    completed_harness = Harness(
        HarnessConfig(log_dir=tmp_path / "c"),
        model=ScriptedClient([_decision_json("complete", "done")]),
        tools=[],
    )
    cm = completed_harness.create_manager()
    failed_harness = Harness(
        HarnessConfig(log_dir=tmp_path / "f"),
        model=ScriptedClient([_decision_json("abort", "fatal", stop_reason="aborted")]),
        tools=[],
    )
    fm = failed_harness.create_manager()
    try:
        c_snap = cm.start_run("ok", run_id="c1")
        assert c_snap.status is RunLifecycleStatus.COMPLETED
        assert cm.cancel_run("c1").status is RunLifecycleStatus.COMPLETED

        f_snap = fm.start_run("bad", run_id="f1")
        assert f_snap.status is RunLifecycleStatus.FAILED
        assert fm.cancel_run("f1").status is RunLifecycleStatus.FAILED
    finally:
        cm.shutdown()
        fm.shutdown()


# --------------------------------------------------------------------------- Malformed decisions


@pytest.mark.parametrize(
    "response",
    [
        _text("{"),
        # A single outer fence is now stripped (test_planner_intent_repair.py); garbage after
        # the fence is not.
        _text('```json\n{"action":"complete","proposed_outcome":"achieved","summary":"x",'
              '"intents":[]}\n``` trailing'),
        _text('{"action":"complete","action":"abort","summary":"x","intents":[]}'),
        ModelResponse(
            Message("assistant", json.dumps({"action": "complete", "proposed_outcome": "achieved",
                "summary": "x", "intents": []})),
            FinishReason.LENGTH,
        ),
        _calls(("c1", "read", {})),
        ModelError("planner offline"),
        _decision_json("continue", "no intents", []),
        _decision_json("complete", "has intents", [_intent_dict("x")]),
        _decision_json("abort", "has intents", [_intent_dict("x")]),
        _decision_json(
            "continue",
            "dup ids",
            [_intent_dict("dup"), _intent_dict("dup")],
        ),
        _decision_json(
            "continue",
            "bool budget",
            [_intent_dict("x", max_steps=True)],  # type: ignore[arg-type]
        ),
    ],
)
def test_malformed_planner_decisions_raise_and_fail_cleanly(tmp_path: Path, response):
    registry = ToolRegistry()
    registry.register_all(_basic_tools([]))
    with pytest.raises(PlannerError):
        Planner(ScriptedClient([response]), registry).decide("check")

    harness = Harness(
        HarnessConfig(log_dir=tmp_path),
        model=ScriptedClient([response]),
        tools=_basic_tools([]),
    )
    res = harness.run_iterative("check")
    assert res.status is RunLifecycleStatus.FAILED
    assert res.stop_reason is EngineStopReason.PLANNER_ERROR


def test_planner_rejects_reused_intent_id_across_rounds(tmp_path: Path):
    model = ScriptedClient(
        [
            _decision_json("continue", "r1", [_intent_dict("same_id")]),
            _text("r1 done"),
            _decision_json("continue", "r2", [_intent_dict("same_id")]),
        ]
    )
    harness = Harness(HarnessConfig(log_dir=tmp_path), model=model, tools=[])
    res = harness.run_iterative("check")
    assert res.status is RunLifecycleStatus.FAILED
    assert res.stop_reason is EngineStopReason.PLANNER_ERROR
    assert "already used" in res.error


def test_planner_corrects_reused_id_and_records_rejection(tmp_path: Path):
    model = ScriptedClient(
        [
            _decision_json("continue", "r1", [_intent_dict("same_id")]),
            _text("r1 done"),
            _decision_json("continue", "r2 invalid", [_intent_dict("same_id")]),
            _decision_json("continue", "r2 corrected", [_intent_dict("new_id")]),
            _text("r2 done"),
            _decision_json("complete", "done", []),
        ]
    )
    spec = ObjectiveSpec(
        "check",
        constraints=RunConstraints(max_rounds=3, max_planner_steps_per_round=2),
    )
    res = Harness(HarnessConfig(log_dir=tmp_path), model=model, tools=[]).run_iterative(spec)
    assert res.stop_reason is EngineStopReason.PLANNER_COMPLETED
    assert res.state.planner_steps_used == 4
    assert [item.intent_id for item in res.state.summaries] == ["same_id", "new_id"]
    from base_harness.run_db import RunDB
    events = RunDB(res.events_path).events(res.run_id)
    rejected = [e for e in events if e["event"] == "model_error"]
    assert len(rejected) == 1
    assert "already used" in rejected[0]["data"]["error"]
    assert rejected[0]["data"]["retrying"] is True


# ----------------------------------------------------------------- Restrictions, scope & policy


def test_worker_and_planner_tools_enforce_restrictions_and_policy(tmp_path: Path):
    executed: list[tuple[str, str, dict[str, Any]]] = []

    def model_fn(idx: int, messages: Sequence[Message], tools: Sequence[dict[str, Any]]):
        if "iterative exploration planner" in messages[0].content:
            # Step 1 (idx 1): planner tries unallowed "other", blocked "write", and allowed "read"
            if idx == 1:
                assert [t["function"]["name"] for t in tools] == ["read", "write"]
                return _calls(
                    ("p1", "other", {"url": "http://127.0.0.1/"}),
                    ("p2", "write", {"url": "http://127.0.0.1/mut", "method": "POST"}),
                    ("p3", "read", {"target": "planner-ctx"}),
                )
            if idx == 2:
                tool_msgs = [m.content for m in messages if m.role == "tool"]
                assert "not allowed for this planned task" in tool_msgs[0]
                assert "blocked by policy" in tool_msgs[1]
                assert "<<<UNTRUSTED_TOOL_OUTPUT" in tool_msgs[2]
                assert "observed:planner-ctx" in tool_msgs[2]
                return _decision_json(
                    "continue",
                    "Spawn worker",
                    [_intent_dict("w1", max_tool_calls=3)],
                )
            return _decision_json("complete", "Done")

        if messages[-1].role == "user":
            return _calls(
                ("w_unallowed", "other", {"url": "http://127.0.0.1/"}),
                ("w_out_of_scope", "write", {"url": "http://evil.invalid/x", "method": "POST"}),
                ("w_ok", "read", {"target": "worker-ctx"}),
            )
        worker_tools_seen = [m.content for m in messages if m.role == "tool"]
        # The general worker is unrestricted when custom tools are injected, so "other" runs.
        assert "other-ok" in worker_tools_seen[0]
        assert "blocked by policy" in worker_tools_seen[1]
        assert "observed:worker-ctx" in worker_tools_seen[2]
        return _text("worker verified")

    harness = Harness(
        HarnessConfig(
            capture_model_exchanges=False,
            log_dir=tmp_path,
            policy=PolicyConfig(allowed_hosts=("127.0.0.1",)),
        ),
        model=_CallableClient(model_fn),
        tools=_basic_tools(executed),
    )
    spec = ObjectiveSpec(
        objective="Enforce planner & worker policy",
        constraints=RunConstraints(
            planner_tools=("read", "write"),
            max_planner_steps_per_round=2,
            max_planner_tool_calls_per_round=3,
        ),
    )
    result = harness.run_iterative(spec)
    assert result.status is RunLifecycleStatus.COMPLETED and not result.completed
    assert [name for name, _, _ in executed] == ["read", "other", "read"]
    assert result.state.planner_steps_used == 3
    assert result.state.planner_tool_calls_used == 3
    assert result.state.tool_calls_used == 6


def test_synthetic_fixture_is_activity_only_for_planner_and_worker(tmp_path: Path):
    fixture = xss_browser_fixture_tool({"sample": {"probe_executed": True}})
    report = report_finding_tool()
    tool_names = [fixture.name, report.name]
    args = {"fixture_id": "sample"}
    finding = {
        "check": "XSS",
        "verdict": "FAIL",
        "target": "sample",
        "title": "test",
        "rationale": "test",
        "evidence": [{"call_id": "lookup"}],
    }
    model = ScriptedClient(
        [
            _calls(("lookup", fixture.name, args), ("report", report.name, finding)),
            _decision_json("continue", "Check fixture", [_intent_dict("sample")]),
            _calls(
                ("lookup", fixture.name, args),
                ("report", report.name, {**finding, "verdict": "PASS"}),
            ),
            _text("Fixture checked"),
            _decision_json("complete", "Done"),
            _text("Done"),
        ]
    )
    result = Harness(
        HarnessConfig(log_dir=tmp_path), model=model, tools=[fixture, report]
    ).run_iterative(
        ObjectiveSpec(
            "Check fixture",
            constraints=RunConstraints(
                planner_tools=tuple(tool_names),
                max_planner_tool_calls_per_round=2,
            ),
        )
    )
    assert result.status is RunLifecycleStatus.COMPLETED and not result.completed
    for messages, _ in (model.calls[1], model.calls[3]):
        report_message = next(m for m in messages if m.tool_call_id == "report")
        assert "unknown evidence call_id: lookup" in report_message.content
    (summary,) = result.state.summaries
    assert [(a.tool_name, a.status.value) for a in summary.tool_activities] == [
        (fixture.name, "ok"),
        (report.name, "error"),
    ]
    assert summary.evidence_ids == summary.transaction_ids == summary.findings == ()


def test_scope_narrows_policy_and_rejects_widening(tmp_path: Path):
    executed: list[tuple[str, str, dict[str, Any]]] = []
    config = HarnessConfig(
        log_dir=tmp_path,
        policy=PolicyConfig(
            allowed_hosts=("127.0.0.1:8080", "localhost:8080"),
            allowed_paths=(str(tmp_path / "allowed"),),
        ),
    )
    harness = Harness(config, model=ScriptedClient([]), tools=_basic_tools(executed))

    with pytest.raises(PlannerError, match="outside configured allowed_hosts"):
        harness.run_iterative(
            ObjectiveSpec("Bad host", scope=ScopeSpec(allowed_hosts=("evil.example.com",)))
        )
    with pytest.raises(PlannerError, match="outside configured allowed_paths"):
        harness.run_iterative(
            ObjectiveSpec("Bad path", scope=ScopeSpec(allowed_paths=(str(tmp_path),)))
        )
    with pytest.raises(PlannerError, match="unsupported scope allowed_hosts"):
        harness.run_iterative(
            ObjectiveSpec("Wildcard host", scope=ScopeSpec(allowed_hosts=("*.127.0.0.1",)))
        )
    with pytest.raises(PlannerError, match="unsupported scope allowed_hosts"):
        harness.run_iterative(
            ObjectiveSpec("Scheme host", scope=ScopeSpec(allowed_hosts=("http://127.0.0.1:8080",)))
        )
    with pytest.raises(PlannerError, match="outside configured allowed_hosts"):
        harness.run_iterative(
            ObjectiveSpec(
                "Bad target URL", scope=ScopeSpec(target_urls=("http://evil.example.com/api",))
            )
        )

    # Narrow via target_urls alone when allowed_hosts is omitted: localhost:8080 must be blocked.
    model = ScriptedClient(
        [
            _decision_json("continue", "probe", [_intent_dict("w1")]),
            _calls(("c1", "other", {"url": "http://localhost:8080/api"})),
            _text("blocked as expected"),
            _decision_json("complete", "done"),
        ]
    )
    narrowed_harness = Harness(config, model=model, tools=_basic_tools(executed))
    res = narrowed_harness.run_iterative(
        ObjectiveSpec("Narrowed", scope=ScopeSpec(target_urls=("http://127.0.0.1:8080/api",)))
    )
    assert res.status is RunLifecycleStatus.COMPLETED and not res.completed
    assert not executed
    assert res.state.summaries[0].tool_activities[0].status.value == "blocked"


def test_dynamic_tool_discovery_from_injected_catalog():
    registry = ToolRegistry()
    registry.register_all(
        [ToolSpec("injected_scanner", "Scan custom asset", {"type": "object"}, lambda a, c: "ok")]
    )
    model = ScriptedClient(
        [
            _decision_json(
                "continue", "use injected", [_intent_dict("i1")]
            )
        ]
    )
    decision = Planner(model, registry).decide("Scan custom asset")
    # The planner no longer selects or sees worker tools; the harness derives them per profile.
    assert decision.intents[0].tools == ()
    assert decision.intents[0].profile_id == "general"
    assert "injected_scanner" not in model.calls[0][0][0].content


# ----------------------------------------------------------------- Isolation, snapshots, events


def test_evidence_isolation_snapshots_and_concurrent_runs(tmp_path: Path):
    def transport_handler(request: httpx.Request) -> httpx.Response:
        return httpx.Response(
            200,
            headers={"Set-Cookie": "session=secret-cookie-val; HttpOnly"},
            json={"token": "ok", "host": str(request.url.host)},
        )

    config = HarnessConfig(
        capture_model_exchanges=False,
        log_dir=tmp_path,
        policy=PolicyConfig(
            allowed_hosts=("127.0.0.1:18081", "localhost:18082"),
            approvals=(
                Approval(
                    approval_ref="apr-1",
                    tool="http_send",
                    method="POST",
                    url="http://127.0.0.1:18081/orders",
                    max_calls=1,
                ),
            ),
        ),
    )

    # First verify cross-intent call_id citation is blocked and snapshots retain masked HTTP data.
    def isolation_model_fn(_idx: int, messages: Sequence[Message], _tools):
        if "iterative exploration planner" in messages[0].content:
            state = json.loads(messages[-1].content)
            if state["round_index"] == 1:
                return _decision_json(
                    "continue",
                    "Fetch baseline",
                    [_intent_dict("w_fetch")],
                )
            if state["round_index"] == 2:
                r1_call = state["prior_summaries"][0]["evidence_ids"][0]
                return _decision_json(
                    "continue",
                    "Try cross-run citation then valid citation",
                    [
                        _intent_dict(
                            "w_report",
                            task=f"Use {r1_call}",
                            max_steps=4,
                            max_tool_calls=4,
                        )
                    ],
                )
            return _decision_json("complete", "done")

        last = messages[-1]
        if "w_fetch" in messages[0].content:
            if last.role == "user":
                return _calls(
                    (
                        "tx_r1",
                        "http_request",
                        {
                            "url": "http://127.0.0.1:18081/items",
                            "headers": {"Authorization": "Bearer secret-token"},
                        },
                    )
                )
            return _text("fetched")

        if last.role == "user":
            return _calls(
                (
                    "forged_report",
                    "report_finding",
                    {
                        "check": "headers",
                        "verdict": "FAIL",
                        "title": "Forged",
                        "target": "http://127.0.0.1:18081/items",
                        "rationale": "Cross run",
                        "evidence": [{"call_id": "tx_r1", "note": "stolen"}],
                    },
                ),
                ("tx_r2", "http_request", {"url": "http://127.0.0.1:18081/items"}),
            )
        if last.role == "tool" and last.tool_call_id == "tx_r2":
            return _calls(
                (
                    "valid_report",
                    "report_finding",
                    {
                        "check": "headers",
                        "verdict": "FAIL",
                        "title": "Real finding",
                        "target": "http://127.0.0.1:18081/items",
                        "rationale": "Observed cookie/header",
                        "evidence": [
                            {
                                "call_id": "tx_r2",
                                "note": "verified",
                                "field": "/response/body/text",
                                "quote": "ok",
                            }
                        ],
                    },
                )
            )
        return _text("reported")

    store = TransactionStore()
    tools = default_tools(store, config.tools, transport=httpx.MockTransport(transport_handler))
    harness = Harness(config, model=_CallableClient(isolation_model_fn), tools=tools, store=store)
    res = harness.run_iterative("Check isolation")

    assert res.status is RunLifecycleStatus.COMPLETED and not res.completed
    # Forged cross-run citation was rejected by report_finding; only valid finding was recorded.
    r2_activities = res.state.summaries[1].tool_activities
    assert r2_activities[0].status.value == "error"
    assert "unknown evidence call_id" in r2_activities[0].preview
    assert len(res.vulnerabilities) == 1
    assert len(res.evidence_snapshots) == 1
    snap = res.evidence_snapshots[0]
    assert snap.transaction_id == "tx_r2"
    set_cookies = [
        h["value"]
        for h in snap.masked_transaction["response"]["headers"]
        if h["name"].lower() == "set-cookie"
    ]
    assert set_cookies and MASK in set_cookies[0] and "secret-cookie-val" not in set_cookies[0]
    # TransactionStore discarded live run records after worker finished.
    assert store.ids(res.state.summaries[0].worker_run_id) == []


def test_run_manager_concurrent_runs_cursor_events_and_extensions(tmp_path: Path):
    def run_model_fn(_idx: int, messages: Sequence[Message], _tools):
        if "iterative exploration planner" in messages[0].content:
            state = json.loads(messages[-1].content)
            if state["round_index"] == 1:
                sleep(0.03)
                return _decision_json(
                    "continue",
                    "Run probe",
                    [_intent_dict("p1")],
                )
            return _decision_json("complete", "Done")
        if messages[-1].role == "user":
            return _calls(("c1", "read", {"target": "asset-1"}))
        return _text("ok")

    class _Revalidator:
        def revalidate(
            self, record: VulnerabilityRecord, snapshots: Sequence[EvidenceSnapshot]
        ) -> RevalidationResult:
            return RevalidationResult(
                record.vulnerability_id, RevalidationStatus.CONFIRMED, "checked"
            )

    class _CsvExporter:
        def supported_formats(self) -> tuple[ExportFormat, ...]:
            return (ExportFormat.CSV,)

        def export(
            self, result: EngineRunResult, fmt: ExportFormat, out_dir: Any
        ) -> ExportArtifact:
            path = Path(out_dir) / "vulns.csv"
            path.write_text("id,status\n", encoding="utf-8")
            return ExportArtifact(fmt, str(path), "CSV export")

    assert isinstance(_Revalidator(), VulnerabilityRevalidator)
    assert isinstance(_CsvExporter(), RunExporter)

    harness = Harness(
        HarnessConfig(capture_model_exchanges=False, log_dir=tmp_path),
        model=_CallableClient(run_model_fn),
        tools=_basic_tools([]),
    )
    manager = harness.create_manager(
        max_concurrent_runs=2,
        revalidator=_Revalidator(),
        exporter=_CsvExporter(),
    )
    try:
        manager.start_run("Objective A", run_id="run_a", background=True)
        manager.start_run("Objective B", run_id="run_b", background=True)
        assert {s.run_id for s in manager.list_runs()} == {"run_a", "run_b"}
        f1 = manager.wait("run_a", timeout_s=10.0)
        f2 = manager.wait("run_b", timeout_s=10.0)
        assert f1.status is RunLifecycleStatus.COMPLETED
        assert f2.status is RunLifecycleStatus.COMPLETED
        assert f1.out_dir != f2.out_dir

        # Ordered cursor pagination & intent filtering
        all_events = []
        cursor = 0
        while True:
            page = manager.get_events("run_a", after_seq=cursor, limit=3)
            all_events.extend(page.events)
            if not page.has_more:
                break
            cursor = page.next_cursor

        seqs = [e.seq for e in all_events]
        assert seqs == list(range(1, len(all_events) + 1))
        assert all(e.run_id == "run_a" for e in all_events)
        assert all_events[0].event == EngineEventType.ENGINE_RUN_STARTED.value
        assert all_events[-1].event == EngineEventType.ENGINE_RUN_FINISHED.value

        filtered = manager.get_events("run_a", intent_id="p1")
        assert filtered.events and all(e.intent_id == "p1" for e in filtered.events)

        # Round-trip JSON serialization
        artifacts = manager.get_artifacts("run_a")
        round_tripped = json.loads(json.dumps(to_jsonable(artifacts)))
        assert round_tripped["run_id"] == "run_a"

        csv_artifact = manager.export_run("run_a", ExportFormat.CSV)
        assert Path(csv_artifact.path).exists()
        with pytest.raises(NotImplementedError):
            manager.export_run("run_a", ExportFormat.EVIDENCE_ZIP)
        with pytest.raises(EngineError):
            manager.get_snapshot("missing_run")
    finally:
        manager.shutdown()


def test_protocols_and_revalidator_integration_with_fake_worker():
    class _FakePlanner:
        def decide(self, spec: ObjectiveSpec, state: ExplorationState, **kwargs) -> PlannerDecision:
            if state.round_index == 0:
                return PlannerDecision(
                    1,
                    PlannerAction.CONTINUE,
                    "round 1",
                    (IntentTask("i1", "check", "task", "inst", ("t",), 2, 1, target="/x"),),
                )
            return PlannerDecision(2, PlannerAction.COMPLETE, "done")

    class _FakeWorker:
        def execute_intent(self, intent: IntentTask, *, run_id: str, round_index: int, **kwargs):
            finding = Finding("sqli", Verdict.FAIL, "SQLi", "/x", "error", ())
            result = RunResult(
                "w1", intent.task, StopReason.COMPLETED, "done", (finding,), 1, 1, "", ""
            )
            summary = IntentExecutionSummary(
                intent.id,
                "w1",
                round_index,
                intent.intent,
                intent.target,
                StopReason.COMPLETED,
                "done",
                1,
                1,
                findings=(finding,),
                progressed=True,
            )
            return WorkerExecutionArtifact(intent.id, "w1", result, "", "", summary=summary)

    class _Revalidator:
        def revalidate(self, record: VulnerabilityRecord, snapshots: Sequence[EvidenceSnapshot]):
            return RevalidationResult(record.vulnerability_id, RevalidationStatus.CONFIRMED)

    planner, worker = _FakePlanner(), _FakeWorker()
    assert isinstance(planner, IntentPlanner)
    assert isinstance(worker, IntentWorker)
    res = ExplorationEngine(planner, worker, revalidator=_Revalidator()).run("obj")
    assert res.status is RunLifecycleStatus.COMPLETED and not res.completed
    assert len(res.vulnerabilities) == 1
    assert res.vulnerabilities[0].revalidation_status is RevalidationStatus.CONFIRMED
    # Verify ExplorationState snapshots and VulnerabilityRecord remain JSON-serializable.
    round_trip = json.loads(json.dumps(to_jsonable(res)))
    assert round_trip["vulnerabilities"][0]["revalidation_status"] == "confirmed"


def test_concurrent_runs_isolate_approval_ledger_and_builtin_exports(tmp_path: Path):
    executed: list[tuple[str, str, dict[str, Any]]] = []
    config = HarnessConfig(
        capture_model_exchanges=False,
        log_dir=tmp_path,
        policy=PolicyConfig(
            allowed_hosts=("127.0.0.1",),
            approvals=(
                Approval(
                    approval_ref="apr-once",
                    tool="write",
                    method="POST",
                    url="http://127.0.0.1/act",
                    max_calls=1,
                ),
            ),
        ),
    )

    def fn(_idx: int, messages: Sequence[Message], _tools):
        if "iterative exploration planner" in messages[0].content:
            state = json.loads(messages[-1].content)
            if state["round_index"] == 1:
                return _decision_json("continue", "mutate", [_intent_dict("m1")])
            return _decision_json("complete", "done")
        if messages[-1].role == "user":
            return _calls(("c1", "write", {"url": "http://127.0.0.1/act", "method": "POST"}))
        return _text("mutated")

    harness = Harness(config, model=_CallableClient(fn), tools=_basic_tools(executed))
    manager = harness.create_manager(max_concurrent_runs=2)
    try:
        manager.start_run("Run 1", run_id="r1", background=True)
        manager.start_run("Run 2", run_id="r2", background=True)
        manager.wait("r1", timeout_s=10.0)
        manager.wait("r2", timeout_s=10.0)
        r1 = manager.get_result("r1")
        r2 = manager.get_result("r2")
        assert r1 is not None and r2 is not None
        assert r1.state.summaries[0].tool_activities[0].status.value == "ok"
        assert r2.state.summaries[0].tool_activities[0].status.value == "ok"
        assert len(executed) == 2
        json_art = manager.export_run("r1", ExportFormat.JSON)
        md_art = manager.export_run("r1", ExportFormat.MARKDOWN)
        assert Path(json_art.path).exists() and Path(md_art.path).exists()
    finally:
        manager.shutdown()


def test_contract_validation_planner_guards_and_manager_error_paths(tmp_path: Path):
    with pytest.raises(ValueError, match="objective"):
        ObjectiveSpec("   ")
    with pytest.raises(ValueError, match="max_rounds"):
        RunConstraints(max_rounds=True)  # type: ignore[arg-type]
    with pytest.raises(ValueError, match="max_planner_tool_calls_per_round"):
        RunConstraints(max_planner_tool_calls_per_round=-1)
    with pytest.raises(ValueError, match="unique"):
        RunConstraints(planner_tools=("read", "read"))

    registry = ToolRegistry()
    registry.register_all(_basic_tools([]))
    spec_with_tools = ObjectiveSpec(
        "Use planner tool",
        constraints=RunConstraints(
            planner_tools=("read",),
            max_planner_steps_per_round=2,
            max_planner_tool_calls_per_round=1,
        ),
    )
    # No unguarded path: calling decide with planner_tools and no executor must raise PlannerError.
    with pytest.raises(PlannerError, match="ToolExecutor"):
        Planner(ScriptedClient([]), registry).decide(spec_with_tools)

    # Exceeding max_planner_steps_per_round fails explicitly.
    looping_planner = Planner(
        ScriptedClient([_calls(("p1", "read", {})), _calls(("p2", "read", {}))]),
        registry,
    )
    from base_harness.policy import DefaultPolicyGuard
    from base_harness.tools import DefaultToolExecutor

    executor = DefaultToolExecutor(
        registry, DefaultPolicyGuard(PolicyConfig()), HarnessConfig().tools
    )
    with pytest.raises(PlannerError, match="max_planner_steps_per_round"):
        looping_planner.decide(spec_with_tools, executor=executor)

    # validate_decision rejects invalid constructed decisions.
    bad_decision = PlannerDecision(
        1,
        PlannerAction.CONTINUE,
        "bad",
        (IntentTask("i1", "intent", "task", "inst", (), 2, 1, profile_id="no_such_profile"),),
    )
    with pytest.raises(PlannerError, match=r"intents\.0\.profile_id"):
        Planner(ScriptedClient([]), registry).validate_decision("obj", bad_decision)

    # Manager error paths and background scope failure settle cleanly.
    harness = Harness(
        HarnessConfig(log_dir=tmp_path, policy=PolicyConfig(allowed_hosts=("127.0.0.1",))),
        model=ScriptedClient([]),
        tools=[],
    )
    manager = harness.create_manager()
    try:
        bad_scope = ObjectiveSpec("bad", scope=ScopeSpec(allowed_hosts=("evil.invalid",)))
        manager.start_run(bad_scope, run_id="bad_bg", background=True)
        snap = manager.wait("bad_bg", timeout_s=5.0)
        assert snap.status is RunLifecycleStatus.FAILED
        assert snap.stop_reason is EngineStopReason.PLANNER_ERROR

        with pytest.raises(EngineError, match="already exists"):
            manager.start_run(bad_scope, run_id="bad_bg")
        with pytest.raises(ValueError, match="after_seq"):
            manager.get_events("bad_bg", after_seq=-1)
        with pytest.raises(ValueError, match="limit"):
            manager.get_events("bad_bg", limit=0)
    finally:
        manager.shutdown()

    with pytest.raises(EngineError, match="shut down"):
        manager.start_run("after shutdown")


def test_pre_schedule_budget_reservation_blocks_concurrent_overshoot():
    worker_calls: list[str] = []

    class _GreedyPlanner:
        def decide(self, spec: ObjectiveSpec, state: ExplorationState, **kwargs) -> PlannerDecision:
            return PlannerDecision(
                1,
                PlannerAction.CONTINUE,
                "overshoot",
                (
                    IntentTask("a", "i", "t", "inst", (), 3, 1),
                    IntentTask("b", "i", "t", "inst", (), 3, 1),
                ),
            )

    class _SpyWorker:
        def execute_intent(self, intent: IntentTask, *, run_id: str, round_index: int, **kwargs):
            worker_calls.append(intent.id)
            res = RunResult("w", intent.task, StopReason.COMPLETED, "ok", (), 1, 0, "", "")
            return WorkerExecutionArtifact(intent.id, "w", res, "", "")

    engine = ExplorationEngine(_GreedyPlanner(), _SpyWorker())
    spec = ObjectiveSpec(
        "Check reservation",
        constraints=RunConstraints(max_total_steps=5, max_concurrency=2),
    )
    result = engine.run(spec)
    # Five total steps reserve one for finalization: after the planner, a fits and b is dropped.
    assert result.status is RunLifecycleStatus.COMPLETED
    assert worker_calls[0] == "a"
    assert "b" not in worker_calls
    assert result.state.steps_used <= 5


def test_no_progress_with_repeated_ok_tool_observations(tmp_path: Path):
    executed: list[tuple[str, str, dict[str, Any]]] = []

    def model_fn(_idx: int, messages: Sequence[Message], _tools):
        if "iterative exploration planner" in messages[0].content:
            state = json.loads(messages[-1].content)
            r = state["round_index"]
            return _decision_json(
                "continue",
                f"Round {r}",
                [_intent_dict(f"repeat_{r}", target="same")],
            )
        if messages[-1].role == "user":
            return _calls((f"c_{messages[0].content[:10]}", "read", {"target": "same"}))
        return _text(f"unique text {messages[-1].tool_call_id}")

    harness = Harness(
        HarnessConfig(capture_model_exchanges=False, log_dir=tmp_path),
        model=_CallableClient(model_fn),
        tools=_basic_tools(executed),
    )
    result = harness.run_iterative(
        ObjectiveSpec(
            "Check",
            constraints=RunConstraints(max_rounds=6, max_no_progress_rounds=2),
        )
    )
    assert result.status is RunLifecycleStatus.COMPLETED
    assert result.stop_reason is EngineStopReason.NO_PROGRESS
    assert result.state.round_index == 3
    assert result.state.no_progress_rounds == 2


def test_ui_events_redact_secrets_and_manager_returns_defensive_copies(tmp_path: Path):
    long_body = "X" * 1000

    def transport_handler(_request: httpx.Request) -> httpx.Response:
        return httpx.Response(
            200,
            headers={"Set-Cookie": "sid=super-secret-cookie; HttpOnly"},
            text=long_body,
        )

    def model_fn(_idx: int, messages: Sequence[Message], _tools):
        if "iterative exploration planner" in messages[0].content:
            state = json.loads(messages[-1].content)
            if state["round_index"] == 1:
                return _decision_json(
                    "continue",
                    "Fetch endpoint",
                    [_intent_dict("w_http")],
                )
            return _decision_json("complete", "done")
        if messages[-1].role == "user":
            return _calls(
                (
                    "tx1",
                    "http_request",
                    {
                        "url": "http://127.0.0.1:18081/secret",
                        "headers": {"Authorization": "Bearer top-secret-jwt"},
                    },
                )
            )
        return _text("fetched")

    config = HarnessConfig(
        capture_model_exchanges=False,
        log_dir=tmp_path, policy=PolicyConfig(allowed_hosts=("127.0.0.1:18081",))
    )
    store = TransactionStore()
    tools = default_tools(store, config.tools, transport=httpx.MockTransport(transport_handler))
    harness = Harness(config, model=_CallableClient(model_fn), tools=tools, store=store)
    manager = harness.create_manager()
    try:
        snap = manager.start_run("Redact check", run_id="red1")
        assert snap.status is RunLifecycleStatus.COMPLETED
        events = manager.get_events("red1").events
        serialized_events = json.dumps(to_jsonable(events))
        assert "top-secret-jwt" not in serialized_events
        assert "super-secret-cookie" not in serialized_events
        assert "X" * 600 not in serialized_events
        # Public worker events omit payloads entirely (including masking markers).
        public_workers = [to_jsonable(e.data) for e in events if e.event == "worker_event"]
        assert {"tool_call", "tool_result"} <= {d["worker_event"]["event"] for d in public_workers}
        for data in public_workers:
            assert set(data) == {"worker_event"}
            worker = data["worker_event"]
            assert worker["run_id"]
            assert set(worker) <= {"seq", "event", "ts", "run_id"}
        persisted = manager.archive("red1").events("red1")
        assert [event["seq"] for event in persisted] == list(range(1, len(events) + 1))
        assert [event["event"] for event in persisted] == [event.event for event in events]
        assert all(event["run_id"] == "red1" for event in persisted)
        persisted_text = json.dumps(persisted)
        for secret in ("top-secret-jwt", "super-secret-cookie", "X" * 600):
            assert secret not in persisted_text
        assert [e["data"] for e in persisted if e["event"] == "worker_event"] == public_workers

        state = manager.get_state("red1")
        assert "super-secret-cookie" not in state.summaries[0].tool_activities[0].preview

        with pytest.raises(TypeError):
            events[0].data["injected"] = True  # type: ignore[index]
        artifacts = manager.get_artifacts("red1")
        with pytest.raises(TypeError):
            artifacts["run_id"] = "tampered"  # type: ignore[index]
        assert manager.get_artifacts("red1")["run_id"] == "red1"
    finally:
        manager.shutdown()


def test_model_clients_thread_safety_under_concurrency():
    from concurrent.futures import ThreadPoolExecutor
    from types import SimpleNamespace

    from base_harness.config import ModelConfig
    from base_harness.model.responses import ResponsesAdapter

    responses = [_text(f"resp-{i}") for i in range(16)]
    scripted = ScriptedClient(responses)

    def call_scripted(i: int) -> str:
        return scripted.complete([Message("user", f"msg-{i}")], []).message.content

    with ThreadPoolExecutor(max_workers=4) as pool:
        outputs = list(pool.map(call_scripted, range(16)))
    assert len(outputs) == 16 and len(scripted.calls) == 16

    adapter = ResponsesAdapter(ModelConfig(), None)
    fake_raw = SimpleNamespace(
        status="completed",
        output=[
            SimpleNamespace(
                type="function_call",
                call_id="call_1",
                name="read",
                arguments="{}",
            )
        ],
        usage=None,
        model="fake",
    )

    def norm(_i: int) -> str:
        return adapter.normalize(fake_raw, 0.0).message.tool_calls[0].id

    with ThreadPoolExecutor(max_workers=4) as pool:
        call_ids = list(pool.map(norm, range(20)))
    assert len(set(call_ids)) == 20


def test_engine_passes_required_work_ids_to_worker():
    from test_time_budgets import FakePlanner, FakeWorker, _continue, _task

    seen: dict[str, Any] = {}

    class _RecordingWorker(FakeWorker):
        def execute_intent(self, intent, *, run_id, round_index, **kwargs):
            seen[intent.id] = kwargs.get("required_work_ids")
            return super().execute_intent(
                intent, run_id=run_id, round_index=round_index, **kwargs
            )

    # The planner names intents; only the engine-owned spec decides membership.
    planner = FakePlanner([
        _continue(_task("a1"), _task("b1"), _task("free")),
        PlannerDecision(0, PlannerAction.COMPLETE, "done"),
    ])
    spec = ObjectiveSpec(
        "obj", required_work={"work_a": ("a1", "a2"), "work_b": ("b1",)},
    )
    ExplorationEngine(planner, _RecordingWorker()).run(spec)
    # Intents outside required_work get no keyword (compatible with older worker doubles).
    assert seen == {"a1": ("work_a",), "b1": ("work_b",), "free": None}


def test_engine_passes_masked_bounded_prerequisite_outputs_without_mutating_instructions():
    from test_time_budgets import FakePlanner, FakeWorker, _continue, _task

    secret_and_long = (
        "Authorization: Bearer super-secret-jwt-value\n"
        "token=inline_leak_999\n"
        + ("X" * 5000)
    )
    seen_instructions: dict[str, str] = {}
    seen_prereqs: dict[str, Any] = {}
    strict_called: list[str] = []

    class _DependencyWorker(FakeWorker):
        def execute_intent(self, intent, *, run_id, round_index, **kwargs):
            seen_instructions[intent.id] = intent.instructions
            if "prerequisite_outputs" in kwargs:
                seen_prereqs[intent.id] = kwargs["prerequisite_outputs"]
            else:
                strict_called.append(intent.id)
            artifact = super().execute_intent(
                intent, run_id=run_id, round_index=round_index, **kwargs
            )
            if intent.id == "A":
                result = RunResult(
                    artifact.worker_run_id,
                    intent.task,
                    StopReason.COMPLETED,
                    secret_and_long,
                    (),
                    1,
                    0,
                    "",
                    "",
                )
                summary = IntentExecutionSummary(
                    intent.id,
                    artifact.worker_run_id,
                    round_index,
                    intent.intent,
                    "",
                    StopReason.COMPLETED,
                    secret_and_long,
                    1,
                    0,
                    progressed=True,
                )
                return WorkerExecutionArtifact(
                    intent.id, artifact.worker_run_id, result, "", "", summary=summary
                )
            return artifact

    upstream = IntentTask("A", "collect", "collect task", "A instr", (), 2, 0)
    downstream = IntentTask(
        "C", "analyze", "analyze task", "C instr", (), 2, 0, depends_on=("A",)
    )
    independent = _task("D")
    planner = FakePlanner([
        _continue(upstream, downstream, independent),
        PlannerDecision(0, PlannerAction.COMPLETE, "done"),
    ])
    spec = ObjectiveSpec(
        "obj",
        constraints=RunConstraints(max_intents_per_round=3, max_total_intents=4),
    )
    result = ExplorationEngine(planner, _DependencyWorker()).run(spec)
    assert result.stop_reason is EngineStopReason.PLANNER_COMPLETED
    assert seen_instructions["C"] == "C instr"
    assert "Verified prerequisite outputs" not in seen_instructions["C"]
    assert set(strict_called) == {"A", "D"}
    assert "A" not in seen_prereqs and "D" not in seen_prereqs
    ((dep_id, dep_text),) = seen_prereqs["C"]
    assert dep_id == "A"
    assert len(dep_text) <= 4096
    assert "super-secret-jwt-value" not in dep_text
    assert "inline_leak_999" not in dep_text
    assert MASK in dep_text
    assert dep_text.endswith("\n...[truncated]")



def _dependency_producer_artifact(intent, artifact, round_index, outcome):
    """Producer A's artifact for the BUG-15 depends_on readiness cases."""
    from base_harness.types import ToolActivitySummary, ToolStatus

    error_then_ok = (
        ToolActivitySummary(
            "c0", "http_request", ToolStatus.ERROR,
            preview="AuthContextError: identity GET is required before account reuse",
        ),
        ToolActivitySummary("c1", "http_request", ToolStatus.OK),
    )
    all_errors = (
        ToolActivitySummary("c0", "http_request", ToolStatus.ERROR, preview="refused"),
        ToolActivitySummary("c1", "http_request", ToolStatus.ERROR, preview="refused"),
    )
    # Unsuccessful without being counted as tool errors: blocked by policy, timed out.
    all_unsuccessful = (
        ToolActivitySummary("c0", "http_request", ToolStatus.BLOCKED, preview="blocked"),
        ToolActivitySummary("c1", "http_request", ToolStatus.TIMEOUT, preview="timed out"),
    )
    stop, activities, errors = {
        "recovered": (StopReason.COMPLETED, error_then_ok, 1),
        "clean": (StopReason.COMPLETED, (error_then_ok[1],), 0),
        "clean_no_activity_rows": (StopReason.COMPLETED, (), 0),
        "only_tool_errors": (StopReason.COMPLETED, all_errors, 2),
        "errors_with_finding": (StopReason.COMPLETED, all_errors, 2),
        "all_unsuccessful": (StopReason.COMPLETED, all_unsuccessful, 0),
        "errors_unrecorded": (StopReason.COMPLETED, (), 1),
        "timed_out": (StopReason.TIMEOUT, error_then_ok, 1),
        "aborted": (StopReason.MAX_TOOL_CALLS, error_then_ok, 1),
    }[outcome]
    findings = (
        (Finding("file_download", Verdict.REVIEW, "lead", "/files/report.pdf", "seen"),)
        if outcome == "errors_with_finding" else ()
    )
    text = "A found /files/report.pdf"
    result = RunResult(
        artifact.worker_run_id, intent.task, stop, text, (), 2, len(activities), "", "",
    )
    summary = IntentExecutionSummary(
        intent.id, artifact.worker_run_id, round_index, intent.intent, "", stop, text, 2,
        len(activities), tool_activities=activities, tool_error_count=errors, progressed=True,
        findings=findings,
    )
    return WorkerExecutionArtifact(intent.id, artifact.worker_run_id, result, "", "",
                                   summary=summary)


@pytest.mark.parametrize(
    ("outcome", "runs", "detail"),
    [
        ("clean", True, ""),
        # BUG-15: one recovered tool error (an expired lease, then revalidate) no longer
        # strands every dependent intent.
        ("recovered", True, ""),
        # A completed producer with no activity rows and no tool errors is a clean completion.
        ("clean_no_activity_rows", True, ""),
        ("only_tool_errors", False, "dependency not ready: only_tool_errors"),
        # BUG-15 review: all-unsuccessful activity is refused whatever else the producer
        # reports: a finding does not stand in for a successful call, blocked or timed-out
        # calls are not successes, and an error count with no activity rows is no evidence.
        ("errors_with_finding", False, "dependency not ready: only_tool_errors"),
        ("all_unsuccessful", False, "dependency not ready: only_tool_errors"),
        ("timed_out", False, "dependency not ready: stopped:timeout"),
        ("aborted", False, "dependency not ready: stopped:max_tool_calls"),
    ],
)
def test_depends_on_accepts_a_completed_producer_that_recovered_from_a_tool_error(
    outcome, runs, detail,
):
    from test_time_budgets import FakePlanner, FakeWorker, _continue, _task

    started: list[str] = []
    prerequisites: dict[str, Any] = {}

    class _ProducerWorker(FakeWorker):
        def execute_intent(self, intent, *, run_id, round_index, **kwargs):
            started.append(intent.id)
            if "prerequisite_outputs" in kwargs:
                prerequisites[intent.id] = kwargs["prerequisite_outputs"]
            artifact = super().execute_intent(
                intent, run_id=run_id, round_index=round_index, **kwargs
            )
            if intent.id == "A":
                return _dependency_producer_artifact(intent, artifact, round_index, outcome)
            return artifact

    producer = IntentTask("A", "collect", "collect task", "A instr", (), 2, 2)
    dependent = IntentTask("C", "download", "download task", "C instr", (), 2, 0,
                           depends_on=("A",))
    independent = _task("D")
    planner = FakePlanner([
        _continue(producer, dependent, independent),
        PlannerDecision(0, PlannerAction.COMPLETE, "done"),
    ])
    spec = ObjectiveSpec(
        "obj", constraints=RunConstraints(max_intents_per_round=3, max_total_intents=4),
    )
    result = ExplorationEngine(planner, _ProducerWorker()).run(spec)

    assert ("C" in started) is runs
    assert "D" in started  # an independent intent is never held back by A
    skipped = [w for w in result.incomplete_work if w.intent_id == "C"]
    if runs:
        assert prerequisites["C"] == (("A", "A found /files/report.pdf"),)
        assert "C" not in result.skipped_intent_ids
        assert skipped == []
    else:
        assert "C" in result.skipped_intent_ids
        assert [(w.reason, w.detail) for w in skipped] == [("input_unavailable", detail)]


def test_fail_fast_records_why_a_dependent_was_not_ready():
    """BUG-15 review: when stop_on_worker_failure ends an ordered round, a dependent whose
    producer failed is input_unavailable with the same "dependency not ready: <code>" detail
    as the ordinary gate; one whose producer completed is skipped as before, without it."""
    from test_time_budgets import FakePlanner, FakeWorker, _continue, _task

    started: list[str] = []

    class _FailingProducerWorker(FakeWorker):
        def execute_intent(self, intent, *, run_id, round_index, **kwargs):
            started.append(intent.id)
            artifact = super().execute_intent(
                intent, run_id=run_id, round_index=round_index, **kwargs
            )
            if intent.id == "A":
                return _dependency_producer_artifact(intent, artifact, round_index, "aborted")
            return artifact

    producer = IntentTask("A", "collect", "collect task", "A instr", (), 2, 2)
    dependent = IntentTask("C", "download", "download task", "C instr", (), 2, 0,
                           depends_on=("A",))
    independent = _task("D")
    ready_dependent = IntentTask("E", "follow", "follow task", "E instr", (), 2, 0,
                                 depends_on=("D",))
    planner = FakePlanner([
        # D is listed first so it completes before A fails and ends the wave (fail-fast).
        _continue(independent, producer, dependent, ready_dependent),
        PlannerDecision(0, PlannerAction.COMPLETE, "done"),
    ])
    spec = ObjectiveSpec(
        "obj", constraints=RunConstraints(
            max_intents_per_round=4, max_total_intents=5, stop_on_worker_failure=True,
        ),
    )
    result = ExplorationEngine(planner, _FailingProducerWorker()).run(spec)

    assert result.stop_reason is EngineStopReason.WORKER_FAILED
    assert "D" in started  # E's producer ran and completed
    assert "C" not in started and "E" not in started
    recorded = {
        w.intent_id: (w.reason, w.detail) for w in result.incomplete_work
        if w.intent_id in {"C", "E"}
    }
    assert recorded == {
        "C": ("input_unavailable", "dependency not ready: stopped:max_tool_calls"),
        "E": ("skipped", ""),
    }


def test_dependency_unmet_reason_refuses_tool_errors_without_activity_rows():
    """BUG-15 review: an error count with no activity rows is missing evidence, not success.
    The engine recounts errors from activity rows, so this branch is checked directly; the
    paired clean case (no rows, no errors) is a call-free completion and stays ready."""
    from dataclasses import replace

    from base_harness.intent_context import dependency_unmet_reason

    intent = IntentTask("A", "collect", "collect task", "A instr", (), 2, 2)
    base = WorkerExecutionArtifact(
        "A", "w", RunResult("w", "t", StopReason.COMPLETED, "", (), 0, 0, "", ""), "", "",
    )
    clean = _dependency_producer_artifact(intent, base, 0, "clean_no_activity_rows")
    assert dependency_unmet_reason(clean) == ""
    unrecorded = replace(clean, summary=replace(clean.summary, tool_error_count=1))
    assert dependency_unmet_reason(unrecorded) == "only_tool_errors"

