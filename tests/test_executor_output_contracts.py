"""Slice 0: audit the cut, do not echo invalid arguments or cite an acknowledgement."""

import json
from dataclasses import replace

import pytest

from base_harness import types
from base_harness.app import _summarize_worker
from base_harness.config import LoopLimits, PolicyConfig, ToolLimits
from base_harness.loop import AgentLoop
from base_harness.policy import DefaultPolicyGuard
from base_harness.tools import DefaultToolExecutor, ToolRegistry
from base_harness.types import (
    Discovery,
    EventType,
    ExplorationState,
    IntentExecutionSummary,
    IntentTask,
    StopReason,
    ToolCall,
    ToolContext,
    ToolSpec,
    ToolStatus,
    discovery_records,
    to_jsonable,
)
from base_harness.verdict_tiers import public_state_view
from tests.test_loop import ScriptedModel, Sink, response


@pytest.mark.parametrize("name", ["run_api_inventory", "record_discovery", "other"])
def test_invalid_arguments_show_only_declared_path_and_keyword_for_quiet_tools(name):
    registry = ToolRegistry()
    schema = {"type": "object", "properties": {"value": {"type": "string", "maxLength": 2}}}
    registry.register(ToolSpec(name, "test", schema, lambda *_: "ok"))
    executor = DefaultToolExecutor(registry, DefaultPolicyGuard(PolicyConfig()), ToolLimits())
    ctx = ToolContext("worker", "one")
    result = executor.execute(ToolCall("one", name, {"value": "PRIVATE"}), ctx)
    assert result.status is ToolStatus.INVALID_ARGS
    assert result.content == (
        "invalid arguments: value: 'PRIVATE' is too long"
        if name == "other" else "invalid arguments: value: maxLength"
    )
    assert executor.execute(ToolCall("one", name, {"value": "ok"}), ctx).ok


def test_one_cut_guard_and_only_observations_are_citable():
    calls = [
        ToolCall("read", "http_request", {}),
        ToolCall("note", "record_discovery", {}),
        ToolCall("next", "probe", {}),
    ]
    contexts = []

    def handler(_, ctx):
        contexts.append(ctx)
        return "x" * 513 if ctx.call_id == "read" else "ok"

    registry = ToolRegistry()
    for call in calls:
        registry.register(ToolSpec(call.name, "test", {"type": "object"}, handler))
    executor = DefaultToolExecutor(
        registry, DefaultPolicyGuard(PolicyConfig()), ToolLimits(max_output_chars=512)
    )
    model = ScriptedModel([response(*calls), response(text="done")])
    sink = Sink()
    loop = AgentLoop(model, registry, executor, sink, LoopLimits())
    result = loop.run("test", run_id="worker")
    assert [e for e in sink.data(EventType.GUARD) if e.get("kind") == "tool_output_cut"] == [
        {"kind": "tool_output_cut", "step": 1, "call_id": "read", "name": "http_request"}
    ]
    assert [ctx.call_id for ctx in contexts] == ["read", "note", "next"]
    assert contexts[-1].evidence_ids == {"read"}
    summary = _summarize_worker(
        intent=IntentTask("i", "test", "task", "", (), 5, 5),
        worker_run_id="worker", round_index=1, result=result, masked_transactions={},
        records=[{"event": event.value, "data": data} for event, data in sink.events],
    )
    assert summary.evidence_ids == ("read", "next")


def test_release_filter_is_private_and_preserves_first_occurrence():
    state = ExplorationState("run")
    # Compact to_jsonable bytes recorded on 2e33d75.
    assert json.dumps(to_jsonable(state), separators=(",", ":")) == (
        '{"run_id":"run","round_index":0,"steps_used":0,"tool_calls_used":0,'
        '"planner_steps_used":0,"planner_tool_calls_used":0,"intents_executed":0,'
        '"no_progress_rounds":0,"decisions":[],"summaries":[],"assets":[],"nodes":[],'
        '"edges":[],"activity":[],"findings":[],"incomplete_work":[],"final_synthesis":"",'
        '"synthesis_status":"not_attempted","assessed_outcome":null,"input_candidates":[],'
        '"candidate_assessments":[],"bola_candidates":[],"e2e_observations":[]}'
    )
    a = Discovery("a", "path", "/a", "i", "worker", "read")
    b = replace(a, discovery_id="b", value="/b")
    summary = IntentExecutionSummary(
        "i", "worker", 1, "test", "", StopReason.COMPLETED, "", 1, 1, discoveries=(a, b)
    )
    second = replace(summary, discoveries=(replace(b, note="2"),))
    state = replace(state, summaries=(summary, second))
    assert discovery_records(state) == (a, b)
    release = types.DiscoveryReleaseState(withheld_ids=frozenset({"a"}), withdrawals=1)
    state = replace(state, discovery_release=release, discovery_withheld_count=1)
    assert discovery_records(state) == types.released_discoveries(state, summary) == (b,)
    private = to_jsonable(state)
    assert private["discovery_withheld_count"] == 1
    assert "discovery_release" not in public_state_view(private)
    state = replace(state, discovery_release=replace(release, suspended=True))
    assert types.released_discoveries(state, summary) == discovery_records(state) == ()
    assert types.EngineEventType.DISCOVERY_RELEASE_CHANGED.value == "discovery_release_changed"
