"""Worker-recorded discoveries: the tool, the worker summary, planner input and hand-off."""

from __future__ import annotations

import json
from dataclasses import replace
from types import SimpleNamespace

import pytest
from test_planner_conditional_guidance import NEUTRAL, _decision, _payload, _state, _summary
from test_planner_worker_tool_catalog import _default_registry

from base_harness.app import _worker_discoveries
from base_harness.config import PolicyConfig
from base_harness.engine.runtime import _prerequisite_outputs_for
from base_harness.model import ScriptedClient
from base_harness.planner import Planner, PlannerError
from base_harness.tools import ToolRegistry
from base_harness.tools.builtin import record_discovery_tool
from base_harness.types import (
    Discovery,
    IntentTask,
    ObjectiveSpec,
    ToolActivitySummary,
    ToolContext,
    ToolSpec,
    ToolStatus,
    discovery_id,
)

POLICY = PolicyConfig(allowed_hosts=("t.test",))
IN = Discovery(
    discovery_id=discovery_id("url", "https://t.test/admin"), kind="url",
    value="https://t.test/admin", source_intent_id="i1", source_worker_run_id="w1",
    source_call_id="c1", note="linked from the footer", in_scope=True,
)
OUT = Discovery(
    discovery_id=discovery_id("host", "other.test"), kind="host", value="other.test",
    source_intent_id="i1", source_worker_run_id="w1", source_call_id="c1", in_scope=False,
)


def _call(arguments, evidence=("c1",)):
    context = ToolContext("run", "c9", evidence_ids=frozenset(evidence))
    return record_discovery_tool().handler(arguments, context)


def test_tool_returns_a_stable_id_and_is_in_the_default_catalog():
    args = {"kind": "url", "value": "https://t.test/admin", "source_call_id": "c1"}
    out = _call(args)
    assert not out.is_error
    assert out.content == f"discovery recorded: {IN.discovery_id}"
    assert _call(args).content == out.content
    assert "record_discovery" in _default_registry().names()


def test_planner_prompt_tells_it_to_instruct_workers_to_record_discoveries():
    from test_planner_conditional_guidance import _BASE_SYSTEM

    assert (
        "Instruct a discovery worker to call record_discovery when it surfaces hosts, paths "
        "or parameters beyond its assignment." in _BASE_SYSTEM
    )
    # The general worker profile actually carries the tool the planner is told to rely on.
    from base_harness.worker_profiles import load_snapshot

    assert "record_discovery" in load_snapshot().profiles["general"].allowed_tools


@pytest.mark.parametrize(
    "arguments",
    [
        {"kind": "url", "value": "https://t.test/a", "source_call_id": "not-mine"},
        {"kind": "secret", "value": "x", "source_call_id": "c1"},
        {"kind": "url", "value": "  ", "source_call_id": "c1"},
        {"kind": "url", "value": "a\nb", "source_call_id": "c1"},
        {"kind": "url", "value": "https://t.test/a", "source_call_id": "c1", "note": "n" * 301},
    ],
)
def test_tool_rejects_unsourced_or_malformed_records(arguments):
    assert _call(arguments).is_error


def _activity(call_id, name, status=ToolStatus.OK):
    return ToolActivitySummary(call_id=call_id, tool_name=name, status=status)


def test_worker_summary_keeps_only_accepted_records_and_judges_scope():
    calls = {
        "d1": {"kind": "url", "value": "https://t.test/admin", "source_call_id": "c1",
               "note": "footer link"},
        "d2": {"kind": "host", "value": "other.test", "source_call_id": "c1"},
        "d3": {"kind": "path", "value": "/api/v2", "source_call_id": "c1"},
        "d4": {"kind": "url", "value": "https://t.test/late", "source_call_id": "c5"},
        "d5": {"kind": "url", "value": "https://t.test/failed", "source_call_id": "c1"},
        "d6": {"kind": "url", "value": "https://t.test/admin", "source_call_id": "c1"},
    }
    activities = [
        _activity("c1", "http_request"),
        _activity("d1", "record_discovery"),
        _activity("d2", "record_discovery"),
        _activity("d3", "record_discovery"),
        _activity("d4", "record_discovery"),  # cites a call that has not happened yet
        _activity("d5", "record_discovery", ToolStatus.ERROR),
        _activity("d6", "record_discovery"),  # duplicate of d1
        _activity("c5", "http_request"),
    ]
    found = _worker_discoveries(
        intent_id="i1", worker_run_id="w1", activities=activities,
        discovery_calls=calls, policy=POLICY,
    )
    assert [(d.kind, d.value, d.in_scope) for d in found] == [
        ("url", "https://t.test/admin", True),
        ("host", "other.test", False),
        ("path", "/api/v2", None),
    ]
    assert found[0] == replace(IN, note="footer link")
    unjudged = _worker_discoveries(
        intent_id="i1", worker_run_id="w1", activities=activities[:2],
        discovery_calls=calls, policy=None,
    )
    assert unjudged[0].in_scope is None


def test_planner_receives_structured_fields_without_the_worker_note():
    spec = ObjectiveSpec(NEUTRAL)
    summary = replace(_summary("http_request"), discoveries=(IN, OUT))
    payload = _payload(spec, _state(summaries=(summary,)))
    assert payload["discoveries"] == [
        {"discovery_id": IN.discovery_id, "kind": "url", "value": IN.value, "in_scope": True,
         "source_intent_id": "i1", "source_call_id": "c1", "followed_by_intent_ids": []},
        {"discovery_id": OUT.discovery_id, "kind": "host", "value": "other.test",
         "in_scope": False, "source_intent_id": "i1", "source_call_id": "c1",
         "followed_by_intent_ids": []},
    ]
    assert payload["unfollowed_discovery_ids"] == [IN.discovery_id]
    assert payload["unfollowed_discovery_count"] == 1
    assert payload["discovery_omitted_count"] == 0
    assert "linked from the footer" not in json.dumps(payload)

    followed = _state(
        summaries=(summary,), decisions=(_decision(discovery_ids=(IN.discovery_id,)),)
    )
    payload = _payload(spec, followed)
    assert payload["discoveries"][0]["followed_by_intent_ids"] == ["i1"]
    assert payload["unfollowed_discovery_ids"] == []


def _parse(state, *ids):
    registry = ToolRegistry()
    registry.register(ToolSpec(
        name="read", description="read", parameters={"type": "object", "properties": {}},
        handler=lambda args: None,
    ))
    intent = {
        "id": "i2", "profile_id": "general", "intent": "Explore i2", "task": "Execute i2",
        "instructions": "Specialist instructions for i2", "max_steps": 3, "max_tool_calls": 2,
        "target": "", "discovery_ids": list(ids),
    }
    content = json.dumps({"action": "continue", "summary": "next", "intents": [intent]})
    return Planner(ScriptedClient([]), registry).parse_decision(
        ObjectiveSpec("offline"), content, state
    )


def test_planner_may_follow_only_known_in_scope_discoveries():
    state = _state(summaries=(replace(_summary("http_request"), discoveries=(IN, OUT)),))
    assert _parse(state, IN.discovery_id).intents[0].discovery_ids == (IN.discovery_id,)
    with pytest.raises(PlannerError, match="unknown discovery"):
        _parse(state, "disc_000000000000")
    with pytest.raises(PlannerError, match="outside the allowed hosts"):
        _parse(state, OUT.discovery_id)


def test_following_worker_receives_the_record_as_a_prerequisite():
    summary = replace(_summary("http_request"), discoveries=(IN,))
    acc = SimpleNamespace(summaries=[summary], worker_artifacts={})
    intent = IntentTask(
        id="i2", intent="follow", task="follow", instructions="do", tools=(), max_steps=2,
        max_tool_calls=2, discovery_ids=(IN.discovery_id, "disc_000000000000"),
    )
    outputs = _prerequisite_outputs_for(intent, acc)
    assert [label for label, _ in outputs] == [f"discovery:{IN.discovery_id}"]
    assert json.loads(outputs[0][1]) == {
        "kind": "url", "value": "https://t.test/admin", "note": "linked from the footer",
        "source_intent_id": "i1", "source_worker_run_id": "w1", "source_call_id": "c1",
    }
    plain = replace(intent, discovery_ids=())
    assert _prerequisite_outputs_for(plain, acc) == ()
