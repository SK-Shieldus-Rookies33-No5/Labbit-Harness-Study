"""BUG-32: one tool contract for the stored_post XSS chain.

Contract owner: `xss_workflow.CHAIN_TOOLS` / `CHAIN_OPTIONAL_TOOLS` (what a chain's worker is
stamped with), the planner parser that rejects a grant the stamped worker cannot use, and
`xss_probe_plan` in stored mode (the write tool it tells the worker to call).

What a user saw when they disagreed (run `bank-full-checklist-basalt-qwen4-c1-coverage-0acb0156`):
R15 planner decision rejected with "permission request 5 (xss_send_planned_post) is outside the
tools of xss_chain stored_post" and no hint of the right tool; r11/r15/r16 stored_post workers
ended REVIEW because their stamped tools had no `auth_context_handoff` for the logged-in write;
the stored-flow fallback hint sent workers to the reflected-only `xss_send_planned_post`.

Expected values come from the chain contract written out here (stored POST writes with
http_send; xss_send_marker_post / xss_send_planned_post / xss_browser_probe_post /
xss_browser_probe / xss_verify_reflected / xss_verify_dom are reflected/DOM only).
"""

from __future__ import annotations

import json
from dataclasses import replace

import pytest

from base_harness.config import LoopLimits
from base_harness.planner import Planner
from base_harness.tools import ToolRegistry
from base_harness.types import (
    PERMISSION_REQUEST_TOOLS,
    ExplorationState,
    ObjectiveSpec,
    PlannerAction,
    PlannerDecision,
    ToolSpec,
)
from base_harness.xss_workflow import (
    _REFLECTED_DOM_PROOF_TOOLS,
    CHAIN_OPTIONAL_TOOLS,
    CHAIN_TOOLS,
    STORED_CHAINS,
    STORED_POST_WRITE_TOOL,
    UnknownXssChainError,
    chain_allowed_tools,
    chain_contract_issue,
    chain_permission_tools,
    chain_worker_tools,
    without_unavailable_xss_chains,
    xss_workflow_issue,
)
from tests.test_xss_chain import (
    ALL_XSS_TOOLS,
    CASES,
    SPEC,
    _decision,
    _intent,
    _payload,
    _post_perms,
)
from tests.test_xss_stored_multipart import _plan

ORIGIN = "https://bank.example"
WRITE = ORIGIN + "/api/inquiries"
READ = ORIGIN + "/api/inquiries"
IDENTITY = ORIGIN + "/api/users/me"
REFLECTED_POST_TOOLS = ("xss_send_marker_post", "xss_send_planned_post", "xss_browser_probe_post")
# The XSS-relevant permission tools a planner can request in these tests.
XSS_PERMISSION_TOOLS = sorted(PERMISSION_REQUEST_TOOLS & set(ALL_XSS_TOOLS))


def _registry_planner(*extra: str) -> Planner:
    registry = ToolRegistry()
    for name in sorted({*ALL_XSS_TOOLS, *extra}):
        registry.register(ToolSpec(
            name, name, {"type": "object"}, lambda *_: "ok",
            mutating=name in PERMISSION_REQUEST_TOOLS - {"http_request"},
        ))
    return Planner(None, registry)


def _r15_payload(*, chain: str = "stored_post", extra: tuple[dict, ...] = ()) -> str:
    """The R15 shape: identity GET, list GET (baseline + follow-up), one http_send write."""
    payload = json.loads(_payload(chain, target=WRITE))
    requests = [
        {"tool": "http_request", "method": "GET", "url": IDENTITY, "max_calls": 2},
        {"tool": "http_request", "method": "GET", "url": READ, "max_calls": 2},
        {"tool": "http_send", "method": "POST", "url": WRITE, "max_calls": 1},
        *extra,
    ]
    payload["permission_requests"] = requests
    payload["permission_intents"] = {str(index): ["proof"] for index in range(len(requests))}
    return json.dumps(payload)


def _parse(content: str, *extra: str):
    return _registry_planner(*extra).parse_decision(
        ObjectiveSpec("Goal"), content, ExplorationState(run_id="r"),
    )


# ------------------------------------------------------------------ the chain contract itself


def test_stored_plan_names_a_write_tool_the_stored_post_worker_holds() -> None:
    # xss_probe_plan(mode=stored, POST) is the producer of the write the chain must send.
    result, _ = _plan(
        location="json_body", content_type="application/json",
        body='{"title": "MARKER_XSS_2468", "category": "general"}',
    )
    (probe,) = result["probes"]
    assert probe["request_tool"] == STORED_POST_WRITE_TOOL == "http_send"
    assert probe["request_tool"] in result["next_tools"]
    assert set(result["next_tools"]) <= CHAIN_TOOLS["stored_post"]


@pytest.mark.parametrize("chain", sorted(STORED_CHAINS))
def test_no_stored_chain_holds_a_reflected_or_dom_proof_tool(chain: str) -> None:
    held = CHAIN_TOOLS[chain] | CHAIN_OPTIONAL_TOOLS.get(chain, frozenset())
    assert not held & _REFLECTED_DOM_PROOF_TOOLS
    assert not held & set(REFLECTED_POST_TOOLS)
    assert "auth_context_handoff" in CHAIN_OPTIONAL_TOOLS[chain]


def test_reflected_post_chains_still_own_the_planned_post_replay() -> None:
    for chain in ("reflected_form_post", "reflected_raw_post"):
        assert "xss_send_planned_post" in CHAIN_TOOLS[chain]
        assert "auth_context_handoff" not in CHAIN_OPTIONAL_TOOLS.get(chain, frozenset())


# ------------------------------------------------------------------ planner parse and stamping


def test_r15_stored_post_decision_parses_and_stamps_the_authenticated_write_chain() -> None:
    decision = _parse(_r15_payload(), "auth_context_handoff")
    (intent,) = decision.intents
    assert intent.xss_chain == "stored_post"
    assert {"http_send", "xss_probe_plan", "xss_browser_observe_stored_generic",
            "xss_verify_stored_generic", "auth_context_handoff"} <= set(intent.tools)
    assert not set(intent.tools) & _REFLECTED_DOM_PROOF_TOOLS
    assert [request["tool"] for request in decision.permission_requests] == [
        "http_request", "http_request", "http_send",
    ]


def test_stored_chain_runs_without_auth_handoff_when_the_run_lacks_it() -> None:
    (intent,) = _parse(_r15_payload()).intents
    assert "auth_context_handoff" not in intent.tools
    assert "http_send" in intent.tools


def test_reflected_chain_is_not_stamped_with_auth_handoff() -> None:
    (intent,) = _parse(_payload("reflected_form_post"), "auth_context_handoff").intents
    assert "auth_context_handoff" not in intent.tools


@pytest.mark.parametrize("tool", REFLECTED_POST_TOOLS)
def test_r15_reflected_post_grant_on_stored_post_is_rejected_with_the_chain_tools(
    tool: str,
) -> None:
    extra = {"tool": tool, "method": "POST", "url": WRITE, "max_calls": 1}
    with pytest.raises(ValueError) as caught:
        _parse(_r15_payload(extra=(extra,)), "auth_context_handoff")
    message = str(caught.value)
    assert f"permission request 3 ({tool}) is outside the tools of xss_chain stored_post" in (
        message
    )
    assert "that chain's permission tools are http_request, http_send" in message


def test_reflected_form_post_takes_the_planned_post_grant_the_stored_chain_refuses() -> None:
    # The allow twin of the rejection above: the same grant on the reflected chain parses.
    payload = json.loads(_payload("reflected_form_post"))
    payload["permission_requests"] = [
        {"tool": "xss_send_planned_post", "method": "POST", "url": WRITE, "max_calls": 1},
    ]
    payload["permission_intents"] = {"0": ["proof"]}
    (intent,) = _parse(json.dumps(payload)).intents
    assert "xss_send_planned_post" in intent.tools


@pytest.mark.parametrize("chain", [name for name in CHAIN_TOOLS if CHAIN_TOOLS[name]])
@pytest.mark.parametrize("tool", XSS_PERMISSION_TOOLS)
def test_parser_and_workflow_agree_on_each_chain_permission_tool(chain: str, tool: str) -> None:
    """chain_permission_tools is exactly what the parser accepts on a stamped intent."""
    method = "GET" if tool == "http_request" else "POST"
    payload = json.loads(_payload(chain))
    payload["permission_requests"] = [
        {"tool": tool, "method": method, "url": WRITE, "max_calls": 1},
    ]
    payload["permission_intents"] = {"0": ["proof"]}
    accepted = tool in chain_permission_tools(chain)
    if accepted:
        (intent,) = _parse(json.dumps(payload), "auth_context_handoff").intents
        assert tool in chain_permission_tools(chain, intent.tools)
    else:
        with pytest.raises(ValueError, match="outside the tools of xss_chain"):
            _parse(json.dumps(payload), "auth_context_handoff")


# ------------------------------------------------------------------ workflow check


def test_stored_post_workflow_accepts_the_http_send_chain_with_auth_handoff() -> None:
    candidate, requests, overrides = CASES["stored_post"]
    intent = _intent("stored_post", candidate=candidate.candidate_id, **overrides)
    stamped = replace(intent, tools=tuple(sorted(
        CHAIN_TOOLS["stored_post"] | {"auth_context_handoff", "report_finding"}
    )))
    state = ExplorationState(run_id="r", input_candidates=(candidate,))
    for item in (intent, stamped):
        assert xss_workflow_issue(
            SPEC, _decision(item, requests), state=state, available_tools=ALL_XSS_TOOLS,
        ) is None


@pytest.mark.parametrize("tool", REFLECTED_POST_TOOLS)
def test_stored_post_workflow_rejects_a_mapped_reflected_post_grant(tool: str) -> None:
    # Before BUG-32 the workflow check counted only the http_send write and passed this
    # decision; the parser alone caught it, so a decision built without the parser slipped by.
    candidate, requests, overrides = CASES["stored_post"]
    intent = _intent("stored_post", candidate=candidate.candidate_id, **overrides)
    state = ExplorationState(run_id="r", input_candidates=(candidate,))
    write_url = requests[-1]["url"]
    issue = xss_workflow_issue(
        SPEC, _decision(intent, [*requests, *_post_perms(tool, url=write_url)]), state=state,
        available_tools=ALL_XSS_TOOLS,
    )
    assert issue is not None
    assert issue[:2] == ("proof", "xss_workflow_plan")
    assert f"({tool}) is outside the tools of xss_chain stored_post" in issue[2]
    assert "http_request, http_send" in issue[2]


@pytest.mark.parametrize("tool", [
    "xss_browser_probe", "xss_browser_probe_post", "xss_verify_reflected", "xss_verify_dom",
    "xss_send_marker_post", "xss_send_planned_post",
])
def test_stored_post_worker_listing_a_reflected_or_dom_tool_is_rejected(tool: str) -> None:
    candidate, requests, overrides = CASES["stored_post"]
    intent = _intent("stored_post", candidate=candidate.candidate_id, **overrides)
    mixed = replace(intent, tools=tuple(sorted(CHAIN_TOOLS["stored_post"] | {tool})))
    state = ExplorationState(run_id="r", input_candidates=(candidate,))
    issue = xss_workflow_issue(
        SPEC, _decision(mixed, requests), state=state, available_tools=ALL_XSS_TOOLS,
    )
    assert issue is not None and issue[1] == "xss_workflow_plan"
    assert "separate workers for stored and reflected/DOM" in issue[2]


# ------------------------------------------------- fail-closed dispatch and replay (review P1)
#
# `effective_tools` hands an empty tool list the whole registered profile, so a stored intent
# that reached dispatch unstamped (built directly or replayed) used to receive every reflected
# POST and browser-probe tool of xss_proof, and a supplied list was trusted as is.

XSS_PROFILE_NAMES = tuple(sorted(
    set(ALL_XSS_TOOLS) | {"auth_context_handoff", "xss_capability_plan", "xss_fire_issue",
                          "xss_send_png_attachment", "http_send"}
))


def _dispatched(intent) -> set[str]:
    from base_harness.app_worker import WorkerProfile
    from base_harness.worker_profiles import effective_tools, load_snapshot

    profile = load_snapshot().profiles["xss_proof"]
    names = WorkerProfile.general(model=None, intent=intent, limits=LoopLimits()).allowed_tool_names
    return set(effective_tools(profile, names, XSS_PROFILE_NAMES))


@pytest.mark.parametrize("chain", sorted(STORED_CHAINS))
def test_unstamped_stored_intent_dispatches_only_its_chain_not_the_whole_profile(
    chain: str,
) -> None:
    received = _dispatched(_intent(chain))
    assert received, "a declared chain never dispatches an empty tool list"
    assert received <= chain_allowed_tools(chain)
    assert not received & _REFLECTED_DOM_PROOF_TOOLS
    assert not received & {"xss_capability_plan", "xss_fire_issue", "xss_send_png_attachment"}


@pytest.mark.parametrize("extra", [
    "xss_send_planned_post", "xss_browser_probe", "xss_verify_reflected", "xss_capability_plan",
    "xss_send_png_attachment",
])
def test_stored_intent_with_supplied_extra_tool_never_receives_it(extra: str) -> None:
    intent = replace(_intent("stored_post"), tools=("http_send", extra, "xss_probe_plan"))
    received = _dispatched(intent)
    assert extra not in received
    assert received <= chain_allowed_tools("stored_post")
    assert {"http_send", "xss_probe_plan"} <= received


def test_undeclared_and_delayed_fire_intents_keep_the_profile_path() -> None:
    # The allow twin: only a stamped chain is narrowed; delayed_fire and discovery keep the
    # whole xss_proof profile as before.
    for chain in ("", "delayed_fire"):
        received = _dispatched(_intent(chain))
        assert {"xss_send_planned_post", "xss_capability_plan", "xss_fire_issue"} <= received


@pytest.mark.parametrize("extra", ["xss_capability_plan", "xss_fire_issue"])
def test_replayed_stored_intent_listing_an_extra_profile_tool_is_rejected(extra: str) -> None:
    candidate, requests, overrides = CASES["stored_post"]
    intent = _intent("stored_post", candidate=candidate.candidate_id, **overrides)
    replayed = replace(intent, tools=tuple(sorted(CHAIN_TOOLS["stored_post"] | {extra})))
    state = ExplorationState(run_id="r", input_candidates=(candidate,))
    issue = xss_workflow_issue(
        SPEC, _decision(replayed, requests), state=state, available_tools=ALL_XSS_TOOLS,
    )
    assert issue is not None and issue[:2] == ("proof", "xss_workflow_plan")
    assert f"intent tools {extra} are outside xss_chain stored_post" in issue[2]


def test_replayed_stored_intent_with_extra_tool_and_its_mapped_grant_is_rejected() -> None:
    candidate, requests, overrides = CASES["stored_post"]
    intent = _intent("stored_post", candidate=candidate.candidate_id, **overrides)
    replayed = replace(intent, tools=tuple(sorted(
        CHAIN_TOOLS["stored_post"] | {"xss_send_png_attachment"}
    )))
    grant = _post_perms("xss_send_png_attachment", url=requests[-1]["url"])
    state = ExplorationState(run_id="r", input_candidates=(candidate,))
    issue = xss_workflow_issue(
        SPEC, _decision(replayed, [*requests, *grant]), state=state,
        available_tools=ALL_XSS_TOOLS,
    )
    assert issue is not None and issue[1] == "xss_workflow_plan"
    assert "xss_send_png_attachment" in issue[2] and "outside xss_chain stored_post" in issue[2]


@pytest.mark.parametrize("tool", REFLECTED_POST_TOOLS)
def test_replayed_unstamped_stored_intent_with_reflected_grant_is_rejected(tool: str) -> None:
    candidate, requests, overrides = CASES["stored_post"]
    intent = _intent("stored_post", candidate=candidate.candidate_id, **overrides)
    assert intent.tools == ()
    state = ExplorationState(run_id="r", input_candidates=(candidate,))
    issue = xss_workflow_issue(
        SPEC, _decision(intent, [*requests, *_post_perms(tool, url=requests[-1]["url"])]),
        state=state, available_tools=ALL_XSS_TOOLS,
    )
    assert issue is not None and issue[1] == "xss_workflow_plan"
    assert tool in issue[2]


# ---------------------------------------- every objective, and unknown chains (review round 2)
#
# Round 2 of the review: chain_contract_issue ran only inside xss_workflow_issue, i.e. only for
# goal_kind=xss_execution, so a checklist/mixed run sent an unusable grant on a declared chain
# to permission review; and an unknown non-empty xss_chain was treated like "no chain", so an
# unstamped intent naming one received the whole xss_proof profile.

UNKNOWN_CHAIN = "stored_bogus"


def _mixed_run_decisions(proof):
    from tests.test_planner_defects import _complete, _task

    other = replace(_task("other"), tools=("http_request",))
    requests = (
        {"tool": "http_request", "method": "GET", "url": READ, "max_calls": 2},
        {"tool": "http_send", "method": "POST", "url": WRITE, "max_calls": 1},
        {"tool": "xss_send_planned_post", "method": "POST", "url": WRITE, "max_calls": 1},
        {"tool": "http_request", "method": "GET", "url": IDENTITY, "max_calls": 1},
    )
    first = PlannerDecision(
        1, PlannerAction.CONTINUE, "go", (proof, other), permission_requests=requests,
        permission_intents={0: ("proof",), 1: ("proof",), 2: ("proof",), 3: ("other",)},
    )
    return [first, _complete()]


def _mixed_run(proof):
    from base_harness.engine import ExplorationEngine
    from tests.test_planner_defects import _FakeWorker
    from tests.test_xss_runtime_availability import ENGINE_LIMITS, _CatalogPlanner

    reviewed: list[tuple[str, ...]] = []

    def gate(requests, mapping):
        reviewed.append(tuple(request["tool"] for request in requests))
        return True

    worker = _FakeWorker()
    names = set(ALL_XSS_TOOLS) | {"auth_context_handoff"}
    result = ExplorationEngine(
        _CatalogPlanner(_mixed_run_decisions(proof), names), worker, permission_gate=gate,
    ).run(ObjectiveSpec("Checklist audit", constraints=ENGINE_LIMITS))
    return result, worker, [tool for batch in reviewed for tool in batch]


def _stamped_stored_post():
    return replace(
        _intent("stored_post", target=WRITE),
        tools=tuple(sorted(chain_allowed_tools("stored_post") & set(ALL_XSS_TOOLS))),
    )


def test_checklist_run_drops_a_chain_intent_with_an_outside_grant_before_review() -> None:
    result, worker, reviewed = _mixed_run(_stamped_stored_post())
    assert "xss_send_planned_post" not in reviewed
    assert "http_send" not in reviewed  # mapped only to the dropped intent
    assert [intent.id for intent in worker.executed] == ["other"]
    assert [(item.intent_id, item.reason) for item in result.incomplete_work] == [
        ("proof", "xss_chain_unavailable")
    ]
    detail = result.incomplete_work[0].detail
    assert "(xss_send_planned_post) is outside the tools of xss_chain stored_post" in detail


def test_checklist_run_keeps_a_chain_intent_whose_grants_fit_its_chain() -> None:
    # Allow twin: without the reflected grant the same stored intent is reviewed and runs.
    from base_harness.engine import ExplorationEngine
    from tests.test_planner_defects import _complete, _FakeWorker
    from tests.test_xss_runtime_availability import ENGINE_LIMITS, _CatalogPlanner

    proof = _stamped_stored_post()
    decision = PlannerDecision(
        1, PlannerAction.CONTINUE, "go", (proof,),
        permission_requests=(
            {"tool": "http_request", "method": "GET", "url": READ, "max_calls": 2},
            {"tool": "http_send", "method": "POST", "url": WRITE, "max_calls": 1},
        ),
        permission_intents={0: ("proof",), 1: ("proof",)},
    )
    reviewed: list[str] = []
    worker = _FakeWorker()
    ExplorationEngine(
        _CatalogPlanner([decision, _complete()], set(ALL_XSS_TOOLS)), worker,
        permission_gate=lambda requests, _m: reviewed.extend(r["tool"] for r in requests)
        or True,
    ).run(ObjectiveSpec("Checklist audit", constraints=ENGINE_LIMITS))
    assert sorted(reviewed) == ["http_request", "http_send"]
    assert [intent.id for intent in worker.executed] == ["proof"]


def test_without_unavailable_chains_drops_contract_breaks_in_any_objective() -> None:
    proof = _stamped_stored_post()
    decision = _mixed_run_decisions(proof)[0]
    kept, dropped = without_unavailable_xss_chains(decision, ALL_XSS_TOOLS)
    assert [item.id for item in kept.intents] == ["other"]
    assert [request["tool"] for request in kept.permission_requests] == ["http_request"]
    assert kept.permission_intents == {0: ("other",)}
    assert [intent_id for intent_id, _ in dropped] == ["proof"]


def test_unknown_chain_is_rejected_at_validation_in_every_objective() -> None:
    intent = _intent(UNKNOWN_CHAIN)
    assert intent.tools == ()
    detail = chain_contract_issue(_decision(intent, []), intent)
    assert detail is not None and f"unknown xss_chain {UNKNOWN_CHAIN!r}" in detail
    issue = xss_workflow_issue(
        SPEC, _decision(intent, []), state=ExplorationState(run_id="r"),
        available_tools=ALL_XSS_TOOLS,
    )
    assert issue is not None and issue[:2] == ("proof", "xss_workflow_plan")
    kept, dropped = without_unavailable_xss_chains(_decision(intent, []), ALL_XSS_TOOLS)
    assert kept.intents == () and [intent_id for intent_id, _ in dropped] == ["proof"]
    assert chain_allowed_tools(UNKNOWN_CHAIN) == frozenset()
    assert chain_permission_tools(UNKNOWN_CHAIN) == ()


def test_unknown_chain_is_refused_at_dispatch_never_given_the_whole_profile() -> None:
    from base_harness.app_worker import WorkerProfile

    for tools in ((), ("http_send", "xss_send_planned_post")):
        intent = replace(_intent(UNKNOWN_CHAIN), tools=tools)
        with pytest.raises(UnknownXssChainError):
            chain_worker_tools(intent.xss_chain, intent.tools)
        with pytest.raises(UnknownXssChainError):
            WorkerProfile.general(model=None, intent=intent, limits=LoopLimits())


def test_checklist_run_never_dispatches_an_unknown_chain() -> None:
    result, worker, reviewed = _mixed_run(replace(_intent(UNKNOWN_CHAIN), tools=()))
    assert [intent.id for intent in worker.executed] == ["other"]
    assert "xss_send_planned_post" not in reviewed and "http_send" not in reviewed
    assert [(item.intent_id, item.reason) for item in result.incomplete_work] == [
        ("proof", "xss_chain_unavailable")
    ]
