"""Planner-declared xss_chain: the harness derives each XSS chain's tools and validates it."""

import json
from dataclasses import replace

import pytest

from base_harness.config import LoopLimits
from base_harness.planner import Planner
from base_harness.planner.iterative import XSS_CHAINS, decision_schema
from base_harness.tools import ToolRegistry
from base_harness.types import (
    ExplorationState,
    IntentTask,
    ObjectiveSpec,
    PlannerAction,
    PlannerDecision,
    ScopeSpec,
    ToolSpec,
    XssInputCandidate,
)
from base_harness.worker_profiles import load_snapshot
from base_harness.xss_workflow import CHAIN_TOOLS, xss_workflow_issue

TARGET = "https://example.test/search"
SPEC = ObjectiveSpec(
    "Confirm XSS", scope=ScopeSpec(target_urls=(TARGET,)),
    metadata={"goal_kind": "xss_execution"},
)
ALL_XSS_TOOLS = sorted(
    set().union(*CHAIN_TOOLS.values())
    | {"xss_probe_feedback", "http_extract", "report_finding", "xss_capability_plan",
       "xss_fire_issue", "xss_fire_bind", "xss_fire_poll", "xss_surface_map"}
)


def _planner(mutating: frozenset[str] = frozenset()) -> Planner:
    registry = ToolRegistry()
    for name in ALL_XSS_TOOLS:
        registry.register(ToolSpec(
            name, name, {"type": "object"}, lambda *_: "ok", mutating=name in mutating,
        ))
    return Planner(None, registry)


def _post_candidate(location: str = "form_body", parameter: str = "q", url: str = TARGET):
    return XssInputCandidate(
        candidate_id="post-q", method="POST", url=url, location=location, parameter=parameter,
        requires_approval=True, observed_in=("html_form",), evidence_call_ids=("seed",),
    )


def _get_perm(url: str = TARGET, calls: int = 2) -> dict:
    return {"tool": "http_request", "method": "GET", "url": url, "max_calls": calls}


def _post_perms(*tools: str, url: str = TARGET) -> list[dict]:
    return [{"tool": tool, "method": "POST", "url": url, "max_calls": 1} for tool in tools]


def _intent(
    chain: str, *, candidate: str = "", steps: int = 8, calls: int = 7, target: str = TARGET,
) -> IntentTask:
    return IntentTask(
        id="proof", intent="Prove XSS", task="Prove", instructions="Run the chain", tools=(),
        target=target, candidate_id=candidate, profile_id="xss_proof", max_steps=steps,
        max_tool_calls=calls, xss_chain=chain,
    )


def _decision(intent: IntentTask, requests: list[dict]) -> PlannerDecision:
    return PlannerDecision(
        round_index=1, action=PlannerAction.CONTINUE, summary="s", intents=(intent,),
        permission_requests=tuple(requests),
        permission_intents={index: (intent.id,) for index in range(len(requests))},
    )


# (chain, candidate, requests, intent overrides) that each pass the workflow check unchanged.
_STORED_WRITE = "https://example.test/profile/save"
_NICK_WRITE = "https://example.test/api/profile/A1/nickname"
CASES = {
    "reflected_get": (None, [_get_perm()], {"steps": 6, "calls": 5}),
    "dom_get": (None, [_get_perm()], {"steps": 6, "calls": 5}),
    "reflected_form_post": (
        _post_candidate(),
        [_get_perm(calls=1)] + _post_perms(
            "xss_send_marker_post", "xss_send_planned_post", "xss_browser_probe_post",
            "xss_browser_probe_post",
        ),
        {"steps": 8, "calls": 7},
    ),
    "reflected_raw_post": (
        _post_candidate(),
        _post_perms(
            "http_send", "xss_send_planned_post", "xss_browser_probe_post",
            "xss_browser_probe_post",
        ),
        {"steps": 7, "calls": 6},
    ),
    "stored_post": (
        _post_candidate(url=_STORED_WRITE),
        [_get_perm("https://example.test/profile")] + _post_perms("http_send", url=_STORED_WRITE),
        {"steps": 7, "calls": 6},
    ),
    "stored_nickname_post": (
        _post_candidate("json_body", "nickname", _NICK_WRITE),
        [_get_perm("https://example.test/api/profile")]
        + _post_perms("http_send", url=_NICK_WRITE),
        {"steps": 6, "calls": 5, "target": _NICK_WRITE},
    ),
    "stored_get": (None, [], {"steps": 7, "calls": 6}),
    "api_spa_get": (None, [_get_perm()], {"steps": 7, "calls": 6}),
    "delayed_fire": (None, [], {"steps": 8, "calls": 8}),
}


def test_chain_tools_cover_exactly_the_schema_enum() -> None:
    assert set(CHAIN_TOOLS) == set(XSS_CHAINS) == set(CASES)


@pytest.mark.parametrize("chain", XSS_CHAINS)
def test_each_declared_chain_passes_workflow_check_without_listed_tools(chain: str) -> None:
    candidate, requests, overrides = CASES[chain]
    intent = _intent(chain, candidate=candidate.candidate_id if candidate else "", **overrides)
    assert intent.tools == ()
    state = ExplorationState(
        run_id="r", input_candidates=(candidate,) if candidate else (),
    )
    assert xss_workflow_issue(
        SPEC, _decision(intent, requests), state=state, available_tools=ALL_XSS_TOOLS,
    ) is None


def test_incomplete_chain_budget_is_still_rejected() -> None:
    candidate, requests, _ = CASES["reflected_raw_post"]
    intent = _intent("reflected_raw_post", candidate="post-q", steps=3, calls=2)
    state = ExplorationState(run_id="r", input_candidates=(candidate,))
    issue = xss_workflow_issue(SPEC, _decision(intent, requests), state=state)
    assert issue is not None and issue[1] == "xss_workflow_budget"


def test_round_two_discovery_on_xss_proof_with_existing_candidates_passes() -> None:
    intent = _intent("", candidate="", steps=4, calls=3)
    state = ExplorationState(run_id="r", input_candidates=(_post_candidate(),))
    assert xss_workflow_issue(SPEC, _decision(intent, []), state=state) is None


def test_delayed_fire_intent_passes_and_keeps_whole_profile() -> None:
    assert CHAIN_TOOLS["delayed_fire"] == frozenset()
    intent = _intent("delayed_fire", steps=8, calls=8)
    state = ExplorationState(run_id="r")
    assert xss_workflow_issue(
        SPEC, _decision(intent, []), state=state, available_tools=ALL_XSS_TOOLS,
    ) is None


def test_dom_get_on_post_candidate_is_unlinked() -> None:
    candidate, requests, _ = CASES["reflected_form_post"]
    intent = _intent("dom_get", candidate="post-q", steps=8, calls=7)
    state = ExplorationState(run_id="r", input_candidates=(candidate,))
    issue = xss_workflow_issue(SPEC, _decision(intent, requests), state=state)
    assert issue is not None and issue[1] == "xss_post_dom_unlinked"


@pytest.mark.parametrize("tool", ["xss_send_marker_post", "xss_send_planned_post",
                                  "xss_browser_probe_post"])
def test_undeclared_intent_with_mapped_post_permission_is_rejected(tool: str) -> None:
    candidate, _, _ = CASES["reflected_form_post"]
    intent = _intent("", candidate="post-q", steps=8, calls=7)
    state = ExplorationState(run_id="r", input_candidates=(candidate,))
    issue = xss_workflow_issue(SPEC, _decision(intent, _post_perms(tool)), state=state)
    assert issue is not None
    assert issue[1] == "xss_workflow_plan"
    assert "declare xss_chain" in issue[2]


def _payload(chain: str | None, *, profile: str = "xss_proof", **extra) -> str:
    item = {
        "id": "proof", "profile_id": profile, "intent": "i", "task": "t", "instructions": "i",
        "max_steps": 8, "max_tool_calls": 7, "target": TARGET, **extra,
    }
    if chain is not None:
        item["xss_chain"] = chain
    return json.dumps({"action": "continue", "summary": "s", "intents": [item]})


@pytest.mark.parametrize("chain", [name for name in XSS_CHAINS if name != "delayed_fire"])
def test_declared_chain_stamps_sorted_chain_and_support_tools(chain: str) -> None:
    decision = _planner().parse_decision(
        ObjectiveSpec("Goal"), _payload(chain), ExplorationState(run_id="r"),
    )
    (intent,) = decision.intents
    expected = sorted(
        CHAIN_TOOLS[chain]
        | {"xss_probe_feedback", "http_extract", "report_finding", "http_request"}
    )
    assert intent.tools == tuple(expected)
    assert "xss_capability_plan" not in intent.tools
    assert intent.xss_chain == chain


def test_api_spa_chain_supplies_the_spa_tools_dom_get_lacks() -> None:
    # Run 7bf1258c: xss_notices_r9/r10/r11 were asked for the JSON API to SPA chain, but the
    # only chain the planner could declare (dom_get) stamped no SPA tool, and all three ended
    # REVIEW XSS_SPA_TOOLS_UNAVAILABLE.
    spa = {"xss_spa_inspect", "xss_api_spa_plan", "xss_api_spa_verify"}
    planner, state = _planner(), ExplorationState(run_id="r")
    (dom,) = planner.parse_decision(ObjectiveSpec("Goal"), _payload("dom_get"), state).intents
    (api,) = planner.parse_decision(ObjectiveSpec("Goal"), _payload("api_spa_get"), state).intents
    assert not spa & set(dom.tools)
    assert spa <= set(api.tools) and "http_request" in api.tools
    # The reflected/DOM browser probe is not part of this chain.
    assert not {"xss_browser_probe", "xss_verify_dom", "xss_probe_plan"} & set(api.tools)


def test_api_spa_chain_takes_the_optional_js_discovery_tool_when_registered() -> None:
    registry = ToolRegistry()
    for name in [*ALL_XSS_TOOLS, "xss_js_discover_inputs"]:
        registry.register(ToolSpec(name, name, {"type": "object"}, lambda *_: "ok"))
    state = ExplorationState(run_id="r")
    (api,) = Planner(None, registry).parse_decision(
        ObjectiveSpec("Goal"), _payload("api_spa_get"), state
    ).intents
    (dom,) = Planner(None, registry).parse_decision(
        ObjectiveSpec("Goal"), _payload("dom_get"), state
    ).intents
    assert "xss_js_discover_inputs" in api.tools
    assert "xss_js_discover_inputs" not in dom.tools


def test_api_spa_chain_without_a_browser_is_unavailable_not_dispatched() -> None:
    intent = replace(_intent("api_spa_get"), tools=("http_request", "report_finding"))
    issue = xss_workflow_issue(
        SPEC, _decision(intent, [_get_perm()]), state=ExplorationState(run_id="r"),
        available_tools={"http_request", "report_finding"},
    )
    assert issue is not None and issue[1] == "xss_chain_unavailable"
    assert "xss_spa_inspect" in issue[2]


def test_delayed_fire_and_undeclared_intents_are_not_stamped() -> None:
    planner = _planner()
    for chain in ("delayed_fire", None):
        (intent,) = planner.parse_decision(
            ObjectiveSpec("Goal"), _payload(chain), ExplorationState(run_id="r"),
        ).intents
        assert intent.tools == ()


def test_permission_outside_the_stamped_chain_is_rejected() -> None:
    """A grant mapped to a chain intent must use a tool that chain's worker holds."""
    send = {"tool": "http_send", "method": "POST", "url": TARGET, "max_calls": 1}
    payload = json.loads(_payload("stored_get"))
    payload["permission_requests"] = [send]
    payload["permission_intents"] = {"0": ["proof"]}
    with pytest.raises(ValueError, match=r"outside the tools of xss_chain stored_get"):
        _planner().parse_decision(
            ObjectiveSpec("Goal"), json.dumps(payload), ExplorationState(run_id="r"),
        )
    payload = json.loads(_payload("stored_post"))
    payload["permission_requests"] = [send]
    payload["permission_intents"] = {"0": ["proof"]}
    # http_send is mutating in the real registry; the validator applies the approval gate's
    # tool/method rules, so a read-only stub could not take this POST grant.
    (intent,) = _planner(mutating=frozenset({"http_send"})).parse_decision(
        ObjectiveSpec("Goal"), json.dumps(payload), ExplorationState(run_id="r"),
    ).intents
    assert "http_send" in intent.tools


def test_xss_chain_on_non_xss_profile_is_rejected() -> None:
    with pytest.raises(ValueError, match="xss_chain is only valid on an xss_proof intent"):
        _planner().parse_decision(
            ObjectiveSpec("Goal"), _payload("reflected_get", profile="general"),
            ExplorationState(run_id="r"),
        )


def test_xss_chain_schema_is_present_only_with_xss_proof_in_snapshot() -> None:
    registry = _planner().catalog
    full = load_snapshot()
    assert "xss_proof" in full.profiles
    props = decision_schema(registry, LoopLimits(), None, full)["properties"]["intents"][
        "items"]["properties"]
    assert props["xss_chain"]["enum"] == list(XSS_CHAINS)
    reduced = replace(
        full, profiles={k: v for k, v in full.profiles.items() if k != "xss_proof"},
    )
    props = decision_schema(registry, LoopLimits(), None, reduced)["properties"]["intents"][
        "items"]["properties"]
    assert "xss_chain" not in props
