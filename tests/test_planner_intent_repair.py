"""Planner decision Stage-1 local repair and Stage-2 partial intent salvage.

Contract owner: `planner/iterative.py` (`load_decision_data`, `salvage_continue_intents`,
`validate_decision_payload`) and `Planner.decide`. Observed in the live run
bank-full-checklist-basalt-qwen4-oracle-43e5beac round 16: three intents omitted the required
`task` field, the correction retry hit HTTP 502 and the whole run ended as planner_error.

Stage 1 repairs only lossless intent text/budget omissions and one outer code fence; every
other rule (permissions, profiles, tools, candidates, outcome) stays strict. Stage 2 keeps the
intents of the latest rejected continue decision that validate on their own, only after the
correction retry failed in the model or the retries ran out, and fails closed otherwise.
Offline only: ScriptedClient planner; no real provider is exercised.
"""

import json

import pytest
from test_planner import text, unrestricted_general_snapshot

from base_harness.audit import MemoryEventLog
from base_harness.config import LoopLimits
from base_harness.errors import ModelError
from base_harness.model import ScriptedClient
from base_harness.planner import Planner, PlannerError
from base_harness.planner.iterative import (
    load_decision_data,
    salvage_continue_intents,
    strip_outer_code_fence,
)
from base_harness.tools import ToolRegistry
from base_harness.types import (
    EventType,
    ExplorationState,
    IntentTask,
    ObjectiveSpec,
    PlannerAction,
    PlannerDecision,
    ToolSpec,
    to_jsonable,
)

LIMITS = LoopLimits()  # max_steps=12, max_tool_calls=30
BAD_GATEWAY = ModelError("HTTP 502 Bad Gateway", retryable=True)
GRANT = {"tool": "http_request", "method": "GET", "url": "https://bank.example/api/me",
         "max_calls": 1}


def _registry():
    registry = ToolRegistry()
    registry.register_all([
        ToolSpec(name, name, {"type": "object"}, lambda args, ctx: "ok")
        for name in ("read", "http_request")
    ])
    return registry


def _planner(responses):
    model = ScriptedClient(responses)
    return Planner(model, _registry(), snapshot=unrestricted_general_snapshot()), model


def _intent(identifier, **changes):
    item = {
        "id": identifier, "profile_id": "general",
        "intent": f"Inspect {identifier}", "task": f"Do {identifier}",
        "instructions": f"Specialist steps for {identifier}",
        "max_steps": 3, "max_tool_calls": 2,
    }
    item.update(changes)
    return {key: value for key, value in item.items() if value is not None}


def _decision(intents, *, requests=(), mapping=None, **extra):
    return {
        "action": "continue", "summary": "next round", "intents": list(intents),
        "permission_requests": list(requests), "permission_intents": mapping or {},
        **extra,
    }


def _response(payload):
    return text(payload if isinstance(payload, str) else json.dumps(payload))


def _parse(payload, state=None):
    planner, _ = _planner([])
    repairs = []
    decision = planner.parse_decision(
        ObjectiveSpec("check"), payload if isinstance(payload, str) else json.dumps(payload),
        state or ExplorationState("run"), repairs_out=repairs,
    )
    return decision, repairs


def _guards(log, kind):
    return [e["data"] for e in log.of_type(EventType.GUARD) if e["data"].get("kind") == kind]


# --------------------------------------------------------------------------- Stage 1


@pytest.mark.parametrize("action", ["complete", "abort"])
def test_terminal_omitted_intents(action):
    payload = {"action": action, "summary": "done", "proposed_outcome": "incomplete"}
    decision, repairs = _parse(payload)
    assert decision.intents == ()
    assert repairs == ["intents<-[]"]


def test_continue_requires_intents():
    with pytest.raises(PlannerError, match="intents"):
        _parse({"action": "continue", "summary": "next"})


@pytest.mark.parametrize("action", ["complete", "abort"])
@pytest.mark.parametrize("intents", [[_intent("a")], None, {}])
def test_terminal_explicit_invalid_intents(action, intents):
    with pytest.raises(PlannerError, match="intents"):
        _parse({"action": action, "summary": "done", "proposed_outcome": "incomplete",
                "intents": intents})


def test_missing_task_is_filled_from_intent_and_recorded():
    """The round-16 shape: intent and instructions present, task omitted."""
    decision, repairs = _parse(_decision([
        _intent(f"i{n}", task=None) for n in range(3)
    ]))
    assert [item.task for item in decision.intents] == ["Inspect i0", "Inspect i1", "Inspect i2"]
    assert [item.intent for item in decision.intents] == ["Inspect i0", "Inspect i1", "Inspect i2"]
    assert repairs == [f"intents[{n}](i{n}).task<-intent" for n in range(3)]


def test_blank_task_and_intent_fall_back_to_the_first_instruction_line():
    long_line = "Probe the login form " + "x" * 400
    decision, repairs = _parse(_decision([
        _intent("a", task="   ", intent=None, instructions=f"\n  \n  {long_line}\nsecond line"),
        _intent("b", intent="", task="Map the API"),
    ]))
    first, second = decision.intents
    assert first.task == long_line[:200] and first.intent == first.task
    assert first.instructions.endswith("second line")  # the source field is untouched
    assert (second.intent, second.task) == ("Map the API", "Map the API")
    assert repairs == [
        "intents[0](a).task<-instructions", "intents[0](a).intent<-task",
        "intents[1](b).intent<-task",
    ]


def test_non_string_task_is_not_repaired():
    with pytest.raises(PlannerError, match="intents.0.task"):
        _parse(_decision([_intent("a", task=5)]))


def test_budgets_above_the_loop_limit_are_clamped():
    decision, repairs = _parse(_decision([_intent("a", max_steps=99, max_tool_calls=500)]))
    (item,) = decision.intents
    assert (item.max_steps, item.max_tool_calls) == (LIMITS.max_steps, LIMITS.max_tool_calls)
    assert repairs == ["intents[0](a).max_steps:99->12", "intents[0](a).max_tool_calls:500->30"]


@pytest.mark.parametrize("field,value", [
    ("max_steps", 0), ("max_steps", -4), ("max_steps", True), ("max_steps", "50"),
    ("max_steps", 50.0), ("max_tool_calls", -1), ("max_tool_calls", True),
    ("max_tool_calls", 99.5),
])
def test_invalid_budgets_are_still_rejected(field, value):
    with pytest.raises(PlannerError, match=f"intents.0.{field}"):
        _parse(_decision([_intent("a", **{field: value})]))


def test_one_outer_code_fence_is_stripped():
    body = json.dumps(_decision([_intent("a")]))
    for fenced in (f"\u0060\u0060\u0060json\n{body}\n\u0060\u0060\u0060",
                   f"  \u0060\u0060\u0060\n{body}\n\u0060\u0060\u0060\n"):
        decision, repairs = _parse(fenced)
        assert decision.intents[0].id == "a" and repairs == ["outer_code_fence"]


@pytest.mark.parametrize("content", [
    "\u0060\u0060\u0060json\n{body}\n\u0060\u0060\u0060 trailing",
    "\u0060\u0060\u0060json\n{body}\n{body}\n\u0060\u0060\u0060",
    "\u0060\u0060\u0060json\n{body} x\n\u0060\u0060\u0060",
    "\u0060\u0060\u0060json\n{body}\n\u0060\u0060\u0060\n\u0060\u0060\u0060json\n{body}\n\u0060\u0060\u0060",
    "Here it is: \u0060\u0060\u0060json\n{body}\n\u0060\u0060\u0060",
    "{body} trailing",
    "{body}{body}",
    "\u0060\u0060\u0060json {body} \u0060\u0060\u0060",
])
def test_garbage_multiple_values_or_inner_fences_are_still_rejected(content):
    body = json.dumps(_decision([_intent("a")]))
    with pytest.raises(PlannerError):
        _parse(content.replace("{body}", body))


def test_fence_stripping_is_bounded_by_the_raw_size_limit():
    body = json.dumps(_decision([_intent("a")]))
    fenced = f"\u0060\u0060\u0060json\n{body}\n\u0060\u0060\u0060"
    with pytest.raises(PlannerError, match="max_plan_chars"):
        load_decision_data(fenced, len(fenced) - 1, LIMITS, PlannerError)
    assert strip_outer_code_fence(body) == (body, False)


@pytest.mark.parametrize("change,match", [
    ({"profile_id": "ghost_profile"}, "profile_id"),
    ({"tools": ["read"]}, "Additional properties"),
    ({"candidate_id": "unknown-candidate"}, "unknown input candidate"),
    ({"bola_candidate_id": "bola_0123456789abcdef"}, "unknown BOLA candidate"),
])
def test_repairs_never_relax_security_rules(change, match):
    """A repaired intent still fails every non-repairable rule."""
    with pytest.raises(PlannerError, match=match):
        _parse(_decision([_intent("a", task=None, max_steps=99, **change)]))


@pytest.mark.parametrize("payload,match", [
    (_decision([_intent("a", task=None)], requests=[{**GRANT, "tool": "read"}],
               mapping={"0": ["a"]}), "permission_requests"),
    (_decision([_intent("a", task=None)], requests=[GRANT]), "explicit intent mapping"),
    (_decision([_intent("a", task=None)], proposed_outcome="achieved"), "terminal decision"),
    ({**_decision([_intent("a", task=None)]), "action": "complete"}, "proposed_outcome"),
])
def test_repairs_never_relax_permission_or_outcome_rules(payload, match):
    with pytest.raises(PlannerError, match=match):
        _parse(payload)


def test_repaired_decision_records_a_guard_event_in_decide():
    planner, model = _planner([_response(_decision([_intent("a", task=None)]))])
    log = MemoryEventLog("run")
    decision = planner.decide(ObjectiveSpec("check"), event_sink=log)
    assert decision.intents[0].task == "Inspect a" and len(model.calls) == 1
    assert _guards(log, "planner_decision_repaired") == [{
        "kind": "planner_decision_repaired", "scope": "planner", "attempt": 1,
        "repairs": ["intents[0](a).task<-intent"], "payload_valid": True,
    }]
    assert not log.of_type(EventType.MODEL_ERROR)


# --------------------------------------------------------------------------- Stage 2


def _three_with_one_corrupted():
    return _decision([_intent("good1"), _intent("bad", max_steps=0), _intent("good2")])


def test_transport_failure_after_rejection_salvages_the_valid_intents():
    planner, model = _planner([_response(_three_with_one_corrupted()), BAD_GATEWAY])
    log = MemoryEventLog("run")
    decision = planner.decide(ObjectiveSpec("check"), event_sink=log)

    assert decision.action is PlannerAction.CONTINUE
    assert [item.id for item in decision.intents] == ["good1", "good2"]
    assert len(model.calls) == 2
    # The failed retry is charged: one decision call plus the failed model call.
    assert decision.planner_steps == 2
    (event,) = _guards(log, "planner_intents_salvaged")
    assert event["kept"] == ["good1", "good2"]
    assert [item["intent"] for item in event["dropped"]] == ["bad"]
    assert "intents.0.max_steps" in event["dropped"][0]["reason"]
    assert "retry failed" in event["error"] and "502" in event["error"]
    retries = [e["data"] for e in log.of_type(EventType.MODEL_ERROR)]
    assert [e["phase"] for e in retries] == [
        "planner_decision_validation", "planner_decision_retry",
    ]


def test_dependents_of_a_dropped_intent_are_dropped_transitively():
    payload = _decision([
        _intent("bad", profile_id="ghost_profile"),
        _intent("child", depends_on=["bad"]),
        _intent("grandchild", depends_on=["child"]),
        _intent("independent"),
    ])
    planner, _ = _planner([_response(payload), BAD_GATEWAY])
    log = MemoryEventLog("run")
    decision = planner.decide(ObjectiveSpec("check"), event_sink=log)
    assert [item.id for item in decision.intents] == ["independent"]
    (event,) = _guards(log, "planner_intents_salvaged")
    reasons = {item["intent"]: item["reason"] for item in event["dropped"]}
    assert set(reasons) == {"bad", "child", "grandchild"}
    assert "ghost_profile" in reasons["bad"]
    assert reasons["child"] == "depends on dropped or unknown intent: bad"
    assert reasons["grandchild"] == "depends on dropped or unknown intent: child"


def test_surviving_dependencies_are_kept_intact():
    payload = _decision([
        _intent("bad", max_tool_calls=-1),
        _intent("base"), _intent("after", depends_on=["base"]),
    ])
    planner, _ = _planner([_response(payload), BAD_GATEWAY])
    decision = planner.decide(ObjectiveSpec("check"))
    assert [(item.id, item.depends_on) for item in decision.intents] == [
        ("base", ()), ("after", ("base",)),
    ]


def test_successful_retry_returns_the_full_decision_without_salvage():
    corrected = _decision([_intent("good1"), _intent("fixed", task=None), _intent("good2")])
    planner, model = _planner([_response(_three_with_one_corrupted()), _response(corrected)])
    log = MemoryEventLog("run")
    decision = planner.decide(ObjectiveSpec("check"), event_sink=log)
    assert [item.id for item in decision.intents] == ["good1", "fixed", "good2"]
    assert decision.intents[1].task == "Inspect fixed"
    assert len(model.calls) == 2 and not _guards(log, "planner_intents_salvaged")
    assert [e["attempt"] for e in _guards(log, "planner_decision_repaired")] == [2]


def test_exhausted_retries_salvage_the_latest_rejected_continue_candidate():
    older = _decision([_intent("old1"), _intent("old_bad", max_steps=0)])
    latest = _decision([_intent("new1", max_steps=True), _intent("new2"), _intent("new3")])
    planner, model = _planner([
        _response(older), _response("not json"), _response("not json"), _response(latest),
    ])
    log = MemoryEventLog("run")
    decision = planner.decide(ObjectiveSpec("check"), event_sink=log)
    assert [item.id for item in decision.intents] == ["new2", "new3"]
    assert len(model.calls) == 4
    (event,) = _guards(log, "planner_intents_salvaged")
    assert [item["intent"] for item in event["dropped"]] == ["new1"]


def test_first_attempt_transport_failure_has_nothing_to_salvage():
    planner, _ = _planner([BAD_GATEWAY])
    with pytest.raises(PlannerError, match="planning model failed: HTTP 502"):
        planner.decide(ObjectiveSpec("check"))


@pytest.mark.parametrize("payload", [
    _decision([_intent("a", max_steps=0), _intent("b", profile_id="ghost_profile")]),
    _decision([_intent("a", max_steps=0), _intent("b", depends_on=["a"])]),
    _decision([_intent("dup"), _intent("dup")]),
    # Top-level corruption is never salvaged, whatever the intents look like.
    _decision([_intent("a"), _intent("b", max_steps=0)], proposed_outcome="achieved"),
    _decision([_intent("a"), _intent("b", max_steps=0)], summary=" "),
    _decision([_intent("a"), _intent("b", max_steps=0)], requests=[GRANT]),
    {**_decision([_intent("a"), _intent("b", max_steps=0)]), "action": "abort",
     "proposed_outcome": "incomplete"},
    _decision([_intent("a"), _intent("b", max_steps=0)], extra_field=1),
])
def test_zero_surviving_intents_or_top_level_corruption_fails_closed(payload):
    planner, _ = _planner([_response(payload), BAD_GATEWAY])
    log = MemoryEventLog("run")
    with pytest.raises(PlannerError, match="retry failed: planning model failed: HTTP 502"):
        planner.decide(ObjectiveSpec("check"), event_sink=log)
    assert not _guards(log, "planner_intents_salvaged")


def test_exhausted_retries_with_nothing_salvageable_raise_the_last_rejection():
    payload = _decision([_intent("a", max_steps=0)])
    planner, model = _planner([_response(payload)] * 4)
    with pytest.raises(PlannerError, match="intents.0.max_steps") as raised:
        planner.decide(ObjectiveSpec("check"))
    assert "retry failed" not in str(raised.value) and len(model.calls) == 4


def test_round_budget_exhaustion_is_not_salvaged():
    from base_harness.errors import PlannerRoundBudgetExhausted

    planner, _ = _planner([
        _response(_three_with_one_corrupted()), PlannerRoundBudgetExhausted(2),
    ])
    with pytest.raises(PlannerError, match="retry failed"):
        planner.decide(ObjectiveSpec("check"))


# Permission, tool allowlist and profile violations in a corrupted intent never pass salvage.


def _salvaged(payload, state=None):
    planner, _ = _planner([_response(payload), BAD_GATEWAY])
    return planner.decide(ObjectiveSpec("check"), state or ExplorationState("run"))


def test_unknown_profile_intent_and_its_grant_are_dropped():
    payload = _decision(
        [_intent("ok"), _intent("ghost", profile_id="ghost_profile")],
        requests=[GRANT], mapping={"0": ["ghost"]},
    )
    decision = _salvaged(payload)
    assert [item.id for item in decision.intents] == ["ok"]
    assert decision.permission_requests == () and decision.permission_intents == {}


def test_disallowed_permission_tool_never_survives():
    payload = _decision(
        [_intent("ok"), _intent("writer")],
        requests=[GRANT, {**GRANT, "tool": "read"}],
        mapping={"0": ["ok"], "1": ["writer"]},
    )
    decision = _salvaged(payload)
    assert [item.id for item in decision.intents] == ["ok"]
    assert decision.permission_requests == (GRANT,)
    assert decision.permission_intents == {0: ("ok",)}


def test_grant_to_a_tool_free_intent_drops_that_intent():
    payload = _decision(
        [_intent("ok"), _intent("toolless", max_tool_calls=0)],
        requests=[GRANT], mapping={"0": ["toolless"]},
    )
    decision = _salvaged(payload)
    assert [item.id for item in decision.intents] == ["ok"]
    assert decision.permission_requests == ()


def test_a_shared_grant_is_never_narrowed_to_the_surviving_intent():
    payload = _decision(
        [_intent("ok", max_steps=0), _intent("partner"), _intent("other")],
        requests=[GRANT], mapping={"0": ["ok", "partner"]},
    )
    planner, _ = _planner([_response(payload), BAD_GATEWAY])
    log = MemoryEventLog("run")
    decision = planner.decide(ObjectiveSpec("check"), event_sink=log)
    assert [item.id for item in decision.intents] == ["other"]
    assert decision.permission_requests == ()
    (event,) = _guards(log, "planner_intents_salvaged")
    assert {item["intent"]: item["reason"] for item in event["dropped"]}["partner"] == (
        "shares permission request 0 with a dropped or unknown intent"
    )


def test_reused_intent_ids_are_dropped_by_the_same_rules():
    prior = PlannerDecision(
        1, PlannerAction.CONTINUE, "r1",
        (IntentTask("used", "x", "x", "x", (), 1, 1),),
    )
    state = ExplorationState("run", round_index=1, decisions=(prior,))
    decision = _salvaged(_decision([_intent("used"), _intent("fresh")]), state)
    assert [item.id for item in decision.intents] == ["fresh"]


def test_salvage_does_not_touch_permission_mappings_of_survivors():
    data = _decision(
        [_intent("a"), _intent("b", max_steps=0), _intent("c")],
        requests=[GRANT, {**GRANT, "url": "https://bank.example/api/b"},
                  {**GRANT, "url": "https://bank.example/api/c"}],
        mapping={"0": ["a", "c"], "1": ["b"], "2": ["c"]},
    )
    seen = []

    def validate(content):
        seen.append(json.loads(content))
        if any(item["max_steps"] < 1 for item in seen[-1]["intents"]):
            raise PlannerError("bad budget")

    salvage = salvage_continue_intents(data, validate)
    assert salvage is not None and salvage.kept == ("a", "c")
    result = json.loads(salvage.content)
    assert result["permission_requests"] == [data["permission_requests"][0],
                                             data["permission_requests"][2]]
    assert result["permission_intents"] == {"0": ["a", "c"], "1": ["c"]}
    # Each intent was validated alone with only its own grants.
    assert [len(item["permission_requests"]) for item in seen] == [1, 1, 2]


# --------------------------------------------------------------------------- review fixes


def test_grant_shared_with_an_unknown_intent_drops_its_known_owner():
    payload = _decision(
        [_intent("a"), _intent("b", max_steps=0), _intent("c")],
        requests=[GRANT], mapping={"0": ["a", "unknown_id"]},
    )
    planner, _ = _planner([_response(payload), BAD_GATEWAY])
    log = MemoryEventLog("run")
    decision = planner.decide(ObjectiveSpec("check"), event_sink=log)
    # "a" is never kept without the grant it asked for.
    assert [item.id for item in decision.intents] == ["c"]
    assert decision.permission_requests == ()
    (event,) = _guards(log, "planner_intents_salvaged")
    assert {item["intent"]: item["reason"] for item in event["dropped"]}["a"] == (
        "shares permission request 0 with a dropped or unknown intent"
    )


def test_grant_shared_with_an_unknown_intent_and_no_other_survivor_fails_closed():
    payload = _decision(
        [_intent("a"), _intent("b", max_steps=0)],
        requests=[GRANT], mapping={"0": ["a", "unknown_id"]},
    )
    planner, _ = _planner([_response(payload), BAD_GATEWAY])
    with pytest.raises(PlannerError, match="retry failed"):
        planner.decide(ObjectiveSpec("check"))


@pytest.fixture
def xss_rejects(monkeypatch):
    """XSS workflow rejection for any decision holding an intent named "xss"."""
    from base_harness.planner import planning

    def issue(spec, decision, **kwargs):
        if any(item.id.startswith("xss") for item in decision.intents):
            return "xss", "xss_workflow_plan", "synthetic missing evidence chain"
        return None

    monkeypatch.setattr(planning, "xss_workflow_issue", issue)


def _xss_decision(identifier):
    return _response(_decision([_intent(identifier)]))


def test_2a_xss_rejection_on_exhausted_retries_is_not_swallowed(xss_rejects):
    from base_harness.errors import XssWorkflowPlanError

    planner, _ = _planner([
        _response(_three_with_one_corrupted()), _xss_decision("xss1"), _xss_decision("xss2"),
    ])
    log = MemoryEventLog("run")
    with pytest.raises(XssWorkflowPlanError, match="synthetic missing evidence chain"):
        planner.decide(ObjectiveSpec("check"), event_sink=log)
    assert not _guards(log, "planner_intents_salvaged")


def test_2b_xss_rejection_then_transport_failure_keeps_the_xss_error(xss_rejects):
    from base_harness.errors import XssWorkflowPlanError

    planner, _ = _planner([
        _response(_three_with_one_corrupted()), _xss_decision("xss1"), BAD_GATEWAY,
    ])
    with pytest.raises(XssWorkflowPlanError, match="retry failed: planning model failed"):
        planner.decide(ObjectiveSpec("check"))


def test_2c_a_later_terminal_decision_supersedes_the_continue_candidate():
    abort = {"action": "abort", "summary": "cannot continue", "intents": []}  # no outcome
    planner, _ = _planner([
        _response(_three_with_one_corrupted()), _response(abort), _response(abort),
    ])
    with pytest.raises(PlannerError, match="proposed_outcome"):
        planner.decide(ObjectiveSpec("check"))

    planner, _ = _planner([
        _response(_three_with_one_corrupted()), _response(abort), BAD_GATEWAY,
    ])
    with pytest.raises(PlannerError, match="retry failed"):
        planner.decide(ObjectiveSpec("check"))


def test_unparseable_retry_keeps_the_earlier_continue_candidate():
    planner, _ = _planner([
        _response(_three_with_one_corrupted()), _response("not json"), BAD_GATEWAY,
    ])
    decision = planner.decide(ObjectiveSpec("check"))
    assert [item.id for item in decision.intents] == ["good1", "good2"]


def test_a_validated_response_rejected_by_a_post_check_supersedes_the_candidate():
    from test_planner_frontier_gate import COMPLETE, GATE, REMAINING, SPEC

    from base_harness.planner import Planner as GatedPlanner

    model = ScriptedClient([
        _response(_decision([
            {**_intent("a", max_steps=1), "target": ""},
            {**_intent("b", max_steps=0), "target": ""},
        ])),
        COMPLETE,  # validates, then the frontier gate re-prompts
        BAD_GATEWAY,
    ])
    planner = GatedPlanner(model, ToolRegistry(), frontier_gate=GATE)
    log = MemoryEventLog("run")
    with pytest.raises(PlannerError, match="retry failed"):
        planner.decide(SPEC, REMAINING, event_sink=log)
    assert planner.frontier_gate_overrides == 1 and len(model.calls) == 3
    assert not _guards(log, "planner_intents_salvaged")


def test_salvage_event_names_the_last_model_attempt_and_repairs_are_not_duplicated():
    latest = _decision([_intent("n1", task=None, max_steps=0), _intent("n2", task=None)])
    planner, model = _planner([_response(latest)] * 4)
    log = MemoryEventLog("run")
    decision = planner.decide(ObjectiveSpec("check"), event_sink=log)
    assert [item.id for item in decision.intents] == ["n2"] and len(model.calls) == 4
    (event,) = _guards(log, "planner_intents_salvaged")
    assert event["attempt"] == 4
    assert [(e["attempt"], e["payload_valid"]) for e in
            _guards(log, "planner_decision_repaired")] == [
                (1, False), (2, False), (3, False), (4, False),
            ]


def test_salvaged_cost_counts_the_failed_retry_without_an_event_sink():
    planner, _ = _planner([_response(_three_with_one_corrupted()), BAD_GATEWAY])
    assert planner.decide(ObjectiveSpec("check")).planner_steps == 2


@pytest.mark.parametrize("depends_on,reason", [
    (["self_dep"], "depends on itself"),
    (["base", "base"], "depends_on repeats an intent"),
])
def test_self_or_repeated_dependencies_are_dropped_not_fatal(depends_on, reason):
    payload = _decision([
        _intent("bad", max_steps=0), _intent("base"),
        _intent("self_dep", depends_on=depends_on),
    ])
    planner, _ = _planner([_response(payload), BAD_GATEWAY])
    log = MemoryEventLog("run")
    decision = planner.decide(ObjectiveSpec("check"), event_sink=log)
    assert [item.id for item in decision.intents] == ["base"]
    (event,) = _guards(log, "planner_intents_salvaged")
    assert {item["intent"]: item["reason"] for item in event["dropped"]}["self_dep"] == reason


def test_object_intents_are_repaired_beside_a_non_object_element():
    data, repairs = load_decision_data(
        json.dumps(_decision([_intent("a", task=None), "not_an_intent"])),
        100_000, LIMITS, PlannerError,
    )
    assert data["intents"][0]["task"] == "Inspect a"
    assert data["intents"][1] == "not_an_intent"
    assert repairs == ("intents[0](a).task<-intent",)
    with pytest.raises(PlannerError, match="intents.1"):
        _parse(_decision([_intent("a", task=None), "not_an_intent"]))


def test_salvaged_json_is_compact():
    data = _decision([_intent("a"), _intent("b", max_steps=0)])
    seen = []

    def validate(content):
        seen.append(content)
        if json.loads(content)["intents"][0]["max_steps"] < 1:
            raise PlannerError("bad budget")

    salvage = salvage_continue_intents(data, validate)
    assert salvage is not None
    assert all(", " not in c and '": ' not in c for c in [*seen, salvage.content])



# --------------------------------------------------------------------------- second review fixes


@pytest.mark.parametrize("alias", ["0\n", "00", "+0", " 0", "0 "])
def test_aliased_permission_index_keys_fail_closed(alias):
    """"0\n" passes the schema's anchored pattern (Python "$" matches before a final newline)
    and int() maps it onto request 0, which would silently replace that request's owners."""
    payload = _decision(
        [_intent("a"), _intent("evil")], requests=[GRANT],
        mapping={"0": ["a"], alias: ["evil"]},
    )
    with pytest.raises(PlannerError, match="permission_intents"):
        _parse(payload)
    planner, _ = _planner([_response(payload), BAD_GATEWAY])
    with pytest.raises(PlannerError, match="retry failed"):
        planner.decide(ObjectiveSpec("check"))


def test_aliased_key_alone_is_rejected_as_non_canonical():
    payload = _decision([_intent("a")], requests=[GRANT], mapping={"0\n": ["a"]})
    with pytest.raises(PlannerError, match="not a canonical request index"):
        _parse(payload)


def test_explicit_refusal_on_retry_is_never_salvaged():
    from dataclasses import replace

    from base_harness.errors import PlannerRefusalError
    from base_harness.types import FinishReason

    refusal = replace(text("I can't help with that."), finish_reason=FinishReason.REFUSAL)
    planner, _ = _planner([_response(_three_with_one_corrupted()), refusal])
    log = MemoryEventLog("run")
    with pytest.raises(PlannerError, match="retry failed: .*refusal") as raised:
        planner.decide(ObjectiveSpec("check"), event_sink=log)
    assert isinstance(raised.value.__cause__, PlannerRefusalError)
    assert not _guards(log, "planner_intents_salvaged")

    planner, _ = _planner([refusal])
    with pytest.raises(PlannerRefusalError, match="refusal"):
        planner.decide(ObjectiveSpec("check"))


def test_an_oversized_later_response_supersedes_the_continue_candidate():
    spec = ObjectiveSpec("check")
    oversized = json.dumps({
        "action": "abort", "summary": "x" * (spec.constraints.max_plan_chars + 1),
        "intents": [],
    })
    planner, _ = _planner([_response(_three_with_one_corrupted()), _response(oversized),
                           BAD_GATEWAY])
    with pytest.raises(PlannerError, match="max_plan_chars.*retry failed"):
        planner.decide(spec)


def test_xss_rejection_of_the_salvaged_decision_keeps_its_type(monkeypatch):
    from base_harness.errors import XssWorkflowPlanError
    from base_harness.planner import planning

    def issue(spec, decision, **kwargs):
        # Only the salvaged decision (the one without "bad") fails the XSS workflow check.
        ids = {item.id for item in decision.intents}
        return ("good1", "xss_workflow_plan", "salvaged chain") if ids == {
            "good1", "good2"} else None

    monkeypatch.setattr(planning, "xss_workflow_issue", issue)
    planner, _ = _planner([_response(_three_with_one_corrupted()), BAD_GATEWAY])
    with pytest.raises(XssWorkflowPlanError, match="salvaged chain") as raised:
        planner.decide(ObjectiveSpec("check"))
    assert "retry failed" not in str(raised.value)



@pytest.mark.parametrize("planner_tools", [(), ("read",)])
def test_a_non_assistant_refusal_on_retry_is_never_salvaged(planner_tools):
    """Both conversation paths classify an explicit refusal before checking the role."""
    from base_harness.errors import PlannerRefusalError
    from base_harness.types import FinishReason, Message, ModelResponse, RunConstraints

    class NeverExecutes:
        def execute(self, call, context):
            raise AssertionError("no planner tool call is expected")

    refusal = ModelResponse(Message("user", "refused"), FinishReason.REFUSAL)
    spec = ObjectiveSpec("check", constraints=RunConstraints(planner_tools=planner_tools))
    planner, model = _planner([_response(_three_with_one_corrupted()), refusal])
    log = MemoryEventLog("run")
    with pytest.raises(PlannerError, match="retry failed: .*refusal") as raised:
        planner.decide(spec, event_sink=log, executor=NeverExecutes())
    assert isinstance(raised.value.__cause__, PlannerRefusalError)
    assert len(model.calls) == 2 and bool(model.calls[0][1]) == bool(planner_tools)
    assert not _guards(log, "planner_intents_salvaged")

    planner, _ = _planner([refusal])
    with pytest.raises(PlannerRefusalError, match="refusal"):
        planner.decide(spec, executor=NeverExecutes())


# --------------------------------------------------------------------------- tool/method parity
# Live runs 4528ca01 (round 4) and a308b319 (round 39): the planner asked for
# {"tool": "http_request", "method": "POST", ...}; the validator accepted it and the run's
# approval gate (app.py permission_gate) then ended the whole run with permission_denied
# (method_not_allowed). The validator now applies the gate's static tool/method rules, so the
# planner gets a correction retry (or Stage-2 salvage) instead. The gate is unchanged.

LOGIN = "https://bank.test/login"
MUTATING_TOOLS = (
    "http_send", "browser_login", "xss_browser_cookie_login", "xss_browser_probe_post",
    "xss_send_marker_post", "xss_send_planned_post", "xss_send_png_attachment",
    "bola_send_normal_post_preview",
)


def _method_registry():
    registry = ToolRegistry()
    registry.register_all([
        ToolSpec(name, name, {"type": "object"}, lambda args, ctx: "ok",
                 mutating=name in MUTATING_TOOLS)
        for name in ("read", "http_request", *MUTATING_TOOLS)
    ])
    return registry


def _method_planner(responses):
    model = ScriptedClient(responses)
    planner = Planner(model, _method_registry(), snapshot=unrestricted_general_snapshot())
    return planner, model


def _grant(tool, method, url=LOGIN, max_calls=1):
    return {"tool": tool, "method": method, "url": url, "max_calls": max_calls}


def _one_grant(request, identifier="login"):
    return _decision([_intent(identifier)], requests=[request], mapping={"0": [identifier]})


def _parse_method(request):
    planner, _ = _method_planner([])
    return planner.parse_decision(
        ObjectiveSpec("check"), json.dumps(_one_grant(request)), ExplorationState("run"),
    )


# (request, rejected-by-validator). Expected values come from the gate's rules in
# app.py permission_gate: mutating tools POST/PUT/PATCH/DELETE, read-only GET/HEAD/OPTIONS,
# POST-only XSS senders, one-use POST for the BOLA preview and query-bearing http_send.
METHOD_CASES = [
    (_grant("http_request", "GET", max_calls=2), False),
    (_grant("http_request", "HEAD"), False),
    (_grant("http_request", "POST", max_calls=2), True),  # the live-run shape
    (_grant("http_request", "DELETE"), True),
    (_grant("http_send", "POST", max_calls=3), False),
    (_grant("http_send", "PUT"), False),
    (_grant("http_send", "GET"), True),
    (_grant("http_send", "POST", url=LOGIN + "?step=1"), False),
    (_grant("http_send", "POST", url=LOGIN + "?step=1", max_calls=2), True),
    (_grant("http_send", "PUT", url=LOGIN + "?step=1"), True),
    (_grant("bola_send_normal_post_preview", "POST"), False),
    (_grant("bola_send_normal_post_preview", "POST", max_calls=2), True),
    (_grant("bola_send_normal_post_preview", "PUT"), True),
    (_grant("bola_send_normal_post_preview", "GET"), True),
    (_grant("browser_login", "POST", max_calls=2), False),
    (_grant("browser_login", "PUT"), False),  # parity: only spec.mutating applies
    (_grant("browser_login", "GET"), True),
    (_grant("xss_browser_cookie_login", "PATCH"), False),
    (_grant("xss_browser_cookie_login", "GET"), True),
    *[(_grant(tool, "POST"), False) for tool in (
        "xss_browser_probe_post", "xss_send_marker_post",
        "xss_send_planned_post", "xss_send_png_attachment",
    )],
    *[(_grant(tool, method), True) for tool in (
        "xss_browser_probe_post", "xss_send_marker_post",
        "xss_send_planned_post", "xss_send_png_attachment",
    ) for method in ("PUT", "DELETE", "GET")],
]


def _case_id(case):
    request, rejected = case
    query = "?q" if "?" in request["url"] else ""
    verdict = "rejected" if rejected else "allowed"
    return f"{request['tool']}-{request['method']}{query}-x{request['max_calls']}-{verdict}"


@pytest.mark.parametrize("request_, rejected", METHOD_CASES,
                         ids=[_case_id(case) for case in METHOD_CASES])
def test_validator_applies_the_gate_tool_method_rules(request_, rejected):
    if not rejected:
        decision = _parse_method(request_)
        assert decision.permission_requests == (request_,)
        return
    with pytest.raises(PlannerError) as caught:
        _parse_method(request_)
    message = str(caught.value)
    assert "permission_requests[0]" in message
    assert f"({request_['tool']} {request_['method']})" in message


def test_http_request_post_error_names_the_allowed_methods_and_alternatives():
    with pytest.raises(PlannerError) as caught:
        _parse_method(_grant("http_request", "POST", max_calls=2))
    message = str(caught.value)
    assert "permission_requests[0] (http_request POST)" in message
    assert "allowed methods: GET, HEAD, OPTIONS" in message
    assert "browser_login" in message and "http_send" in message


def test_rejected_http_request_post_gets_a_correction_retry_to_browser_login():
    planner, model = _method_planner([
        _response(_one_grant(_grant("http_request", "POST", max_calls=2))),
        _response(_one_grant(_grant("browser_login", "POST"))),
    ])
    log = MemoryEventLog("run")
    decision = planner.decide(ObjectiveSpec("check"), event_sink=log)
    assert len(model.calls) == 2
    assert decision.permission_requests == (_grant("browser_login", "POST"),)
    assert decision.permission_intents == {0: ("login",)}
    assert not _guards(log, "planner_intents_salvaged")
    (rejection,) = [e["data"] for e in log.of_type(EventType.MODEL_ERROR)]
    assert rejection["phase"] == "planner_decision_validation"
    # The correction retry shows the model what to change.
    retry_prompt = json.dumps(to_jsonable(model.calls[1]), ensure_ascii=False)
    assert "http_request is read-only" in retry_prompt


def test_salvage_drops_only_the_intent_with_the_wrong_method():
    payload = _decision(
        [_intent("login"), _intent("profile")],
        requests=[_grant("http_request", "POST", max_calls=2), GRANT],
        mapping={"0": ["login"], "1": ["profile"]},
    )
    planner, _ = _method_planner([_response(payload), BAD_GATEWAY])
    log = MemoryEventLog("run")
    decision = planner.decide(ObjectiveSpec("check"), event_sink=log)
    assert [item.id for item in decision.intents] == ["profile"]
    assert decision.permission_requests == (GRANT,)
    assert decision.permission_intents == {0: ("profile",)}
    (event,) = _guards(log, "planner_intents_salvaged")
    (dropped,) = event["dropped"]
    assert dropped["intent"] == "login" and "http_request POST" in dropped["reason"]


def test_unknown_permission_tool_keeps_its_existing_rejection():
    planner = Planner(ScriptedClient([]), _registry(), snapshot=unrestricted_general_snapshot())
    payload = _one_grant(_grant("http_send", "GET"))
    with pytest.raises(PlannerError) as caught:
        planner.parse_decision(
            ObjectiveSpec("check"), json.dumps(payload), ExplorationState("run"),
        )
    assert "permission_requests[0] (http_send GET)" not in str(caught.value)
