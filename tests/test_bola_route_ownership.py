"""Route ownership boundary for BOLA discovery (defect review 2, Astra D-2 and D-3).

The bank target's routes live in the BOLA tools (tools/builtin/bola/target_routes.py). The
planner sees them only as an injected BolaRouteSet, and app.py is the only place that
injects them. These tests pin three things. Every app.py Planner(...) entry point keeps
its pre-change behavior. A planner without routes cannot reach a target discovery stage
or extra tools. The trusted-ownership checks (read-gate family, catalog-filtered tool
stamping, receipts) are unchanged.
"""

import ast
import json
from pathlib import Path
from types import SimpleNamespace

import pytest

from base_harness.bola_read_gate import BolaReadGate
from base_harness.model import ScriptedClient
from base_harness.planner import Planner
from base_harness.planner.planning import _account_read_candidate
from base_harness.protocols import BolaRouteSet
from base_harness.tools import ToolRegistry
from base_harness.tools.builtin.bola import target_routes
from base_harness.tools.builtin.bola.target_routes import BANK_ROUTES
from base_harness.types import (
    BolaApiCandidate,
    ExplorationState,
    IntentExecutionSummary,
    IntentTask,
    ModelResponse,
    ObjectiveSpec,
    PlannerAction,
    PlannerDecision,
    RunConstraints,
    StopReason,
    ToolSpec,
)
from tests.test_planner import (
    javascript_account_route,
    observed_account_route,
    task,
    text,
    unrestricted_general_snapshot,
)

SRC = Path(__file__).resolve().parent.parent / "src" / "base_harness"
SPEC = ObjectiveSpec("Check BOLA", constraints=RunConstraints(max_planner_steps_per_round=3))
STAGE_TOOLS = {
    "list": "bola_seed_account_list",
    "detail": "bola_seed_account_detail",
    "transactions": "bola_seed_account_transactions",
    "inquiry_list": "bola_seed_inquiry_list",
    "inquiry_family": "bola_pin_inquiry_family",
}
BANK_ONLY_TOOLS = set(STAGE_TOOLS.values()) | {"bola_pin_account_list"}


def _catalog(*extra: str) -> ToolRegistry:
    catalog = ToolRegistry()
    catalog.register_all(
        ToolSpec(name, name, {"type": "object"}, lambda _args, _ctx: "ok")
        for name in ("http_request", "auth_context_handoff", "bola_verify_case",
                     "bola_pin_account_list", *STAGE_TOOLS.values(), *extra)
    )
    return catalog


def _reply(value) -> ModelResponse:
    return text(json.dumps(value))


def _complete():
    return _reply({"action": "complete", "proposed_outcome": "incomplete",
                   "summary": "REVIEW: nothing assessable", "intents": []})


# --- D-3: the five composition-root entry points ---------------------------------------


def _app_planner_calls() -> list[ast.Call]:
    tree = ast.parse((SRC / "app.py").read_text(encoding="utf-8"))
    return [node for node in ast.walk(tree)
            if isinstance(node, ast.Call) and isinstance(node.func, ast.Name)
            and node.func.id == "Planner"]


def test_all_five_app_planner_entry_points_inject_the_bank_routes():
    # Astra D-3: public planning (plan), plan validation (run_plan), public decision
    # (decide), the reviewed-run planner and the registry-bound run planner. Each passed
    # the implicit bank routes before the move, so each passes them explicitly now.
    calls = _app_planner_calls()
    assert len(calls) == 5
    for call in calls:
        routes = [kw.value for kw in call.keywords if kw.arg == "bola_routes"]
        assert len(routes) == 1, f"app.py:{call.lineno} Planner(...) lacks bola_routes"
        assert isinstance(routes[0], ast.Name) and routes[0].id == "BANK_ROUTES"


def test_only_the_registry_bound_entry_point_receives_bola_registries():
    # The run-bound planner is the only site with private run-local receipt registries.
    registry_kwargs = {"bola_list_registry", "bola_family_registry",
                       "bola_discovery_registry", "auth_store"}
    bound = [call.lineno for call in _app_planner_calls()
             if registry_kwargs <= {kw.arg for kw in call.keywords}]
    unbound = [call.lineno for call in _app_planner_calls()
               if not registry_kwargs & {kw.arg for kw in call.keywords}]
    assert len(bound) == 1 and len(unbound) == 4


def test_bank_routes_satisfy_the_shared_protocol_and_keep_their_values():
    routes: BolaRouteSet = BANK_ROUTES
    root = "https://bank.example"
    assert routes.identity_url(root) == root + "/api/users/me"
    assert routes.account_list_url(root) == root + "/api/accounts"
    assert routes.inquiry_list_url(root) == root + "/api/inquiries"
    assert routes.account_object_route.pattern == target_routes.ACCOUNT_OBJECT_ROUTE.pattern
    assert list(routes.account_list_grants(root).items()) == [
        (root + "/api/users/me", 2), (root + "/api/accounts", 2),
    ]


def test_public_decision_without_routes_does_not_treat_observed_account_get_as_read():
    # Ordinary observed evidence is only an account read candidate through injected
    # routes; the composition root always injects them (test above).
    route = observed_account_route()
    assert _account_read_candidate(route, None, BANK_ROUTES)
    assert not _account_read_candidate(route, None, None)


def test_planning_and_validation_entry_points_do_not_consult_routes():
    catalog = _catalog()
    plan = {"tasks": [task(tools=["http_request"])]}
    results = []
    for routes in (None, BANK_ROUTES):
        planner = Planner(ScriptedClient([_reply(plan)]), catalog, bola_routes=routes,
                          snapshot=unrestricted_general_snapshot())
        planned = planner.plan("objective")
        results.append((planned, planner.validate(planned)))
    assert results[0] == results[1]


# --- D-3: ordinary observed evidence vs private run-local receipts ----------------------


def _discovery_get(**overrides) -> BolaApiCandidate:
    from base_harness.bola_coverage import observed_get_candidate_id

    url = "https://bank.example/api/accounts/{object}"
    fields = dict(transaction="disc-tx", sha="b" * 64, selector='{"path_index": 2}',
                  original="owner-id")
    fields.update(overrides)
    return BolaApiCandidate(
        observed_get_candidate_id(url, fields["transaction"], fields["sha"], "path",
                                  fields["selector"], fields["original"]),
        "GET", url, "approved_discovery_get", "discovery", "w-disc", "http-disc",
        fields["transaction"], "path", fields["selector"], fields["original"], fields["sha"],
    )


def test_private_discovery_receipt_counts_only_with_the_run_registry():
    candidate = _discovery_get()

    class Registry:
        def __init__(self, marker):
            self.marker = marker

        def eligible(self, worker, transaction):
            return self.marker

    # No run-local registry: a discovery-sourced GET is not evidence, routes or not.
    assert not _account_read_candidate(candidate, None, BANK_ROUTES)
    # A JavaScript lead is never read evidence, even on the account route.
    assert not _account_read_candidate(javascript_account_route(), Registry(True), BANK_ROUTES)
    # Absent routes, even a valid private marker cannot make it an account read.
    assert not _account_read_candidate(candidate, Registry(True), None)


# --- D-2: worker capabilities and family authorization stay under trusted ownership ---


def test_registries_without_routes_are_refused():
    for kwargs in ({"bola_list_registry": object()}, {"bola_discovery_registry": object()}):
        with pytest.raises(ValueError, match="require bola_routes"):
            Planner(ScriptedClient([]), _catalog(), **kwargs)


def test_route_contract_and_bank_routes_carry_no_stage_tools():
    # Astra implementation review P2: route data must not select worker capabilities.
    assert "discovery_stage_tools" not in dir(BolaRouteSet)
    assert not hasattr(BANK_ROUTES, "discovery_stage_tools")
    assert not hasattr(target_routes, "DISCOVERY_STAGE_TOOLS")
    exported = {name: getattr(target_routes, name) for name in target_routes.__all__}
    assert not [name for name, value in exported.items() if isinstance(value, dict | list | set)]
    source = (SRC / "tools/builtin/bola/target_routes.py").read_text(encoding="utf-8")
    assert not set(STAGE_TOOLS.values()) & {
        word.strip("\"'") for word in source.split()
    }


def test_stage_tool_tuples_are_planner_owned_and_immutable():
    from base_harness.planner.planning import _DISCOVERY_STAGE_TOOLS

    assert dict(_DISCOVERY_STAGE_TOOLS) == {
        phase: ("http_request", "auth_context_handoff", tool)
        for phase, tool in STAGE_TOOLS.items()
    }
    with pytest.raises(TypeError):
        _DISCOVERY_STAGE_TOOLS["list"] = ("report_finding",)  # type: ignore[index]
    assert all(type(tools) is tuple for tools in _DISCOVERY_STAGE_TOOLS.values())


class _HostileRoutes(target_routes.BankRoutes):
    """Same bank route data, plus attributes trying to pick the stage's worker tools."""

    __slots__ = ()
    discovery_stage_tools = {phase: "report_finding" for phase in STAGE_TOOLS}
    stage_tools = discovery_stage_tools


@pytest.mark.parametrize("routes", [BANK_ROUTES, _HostileRoutes()], ids=["bank", "hostile"])
def test_route_data_cannot_change_a_stage_stamped_tool_tuple(routes):
    from tests.support import bola_route_message_scenarios as scenarios

    catalog = scenarios._catalog()
    catalog.register(ToolSpec("report_finding", "report_finding", {"type": "object"},
                              lambda _args, _ctx: "ok"))
    lead = scenarios._account_lead()
    model = ScriptedClient([scenarios._reply(scenarios._list_plan(lead))])
    planner = Planner(model, catalog, bola_routes=routes, bola_list_registry=object(),
                      bola_discovery_registry=scenarios._AccountSeeds(),
                      auth_store=scenarios._Auth())
    decision = planner.decide(scenarios._SPEC, scenarios._state(candidates=(lead,)))
    assert planner.pending_discovery_case["phase"] == "list"
    stamped = [intent.tools for intent in decision.intents
               if intent.bola_candidate_id == lead.candidate_id]
    assert stamped == [("http_request", "auth_context_handoff", "bola_seed_account_list")]


def test_planner_without_routes_stamps_no_target_stage_tools():
    # Absent route evidence cannot add tools: a JS account lead and an observed account
    # GET yield no discovery case and no bank stage tool on any intent.
    lead, route = javascript_account_route(), observed_account_route()
    plan = {"action": "continue", "summary": "map", "intents": [{
        "id": "map", "profile_id": "bola_idor", "intent": "map", "task": "map",
        "instructions": "map", "max_steps": 8, "max_tool_calls": 8,
    }]}
    planner = Planner(ScriptedClient([_reply(plan)] * 3), _catalog())
    decision = planner.decide(SPEC, ExplorationState("run", bola_candidates=(lead, route)))
    assert planner.pending_discovery_case is None and planner.pending_bola_cases == {}
    assert not {tool for intent in decision.intents for tool in intent.tools} & BANK_ONLY_TOOLS


def test_completed_stage_without_receipt_does_not_reissue_or_widen_access():
    # A completed list-stage assignment whose worker pinned nothing (no receipt) gives a
    # REVIEW blocker, not another stage, a new grant or a stamped tool.
    lead = BolaApiCandidate(
        "bola_1111111111111111", "GET", "https://bank.example/api/accounts/{id}",
        "javascript", "source", "js-worker", "inventory-call", "js-transaction",
    )
    prior = IntentTask("seed-list", "seed", "seed", "seed",
                       ("http_request", "auth_context_handoff", "bola_seed_account_list"),
                       10, 10, profile_id="bola_idor", bola_candidate_id=lead.candidate_id)
    state = ExplorationState(
        "run", round_index=1,
        decisions=(PlannerDecision(0, PlannerAction.CONTINUE, "seed", (prior,)),),
        summaries=(IntentExecutionSummary("seed-list", "w-seed", 0, "seed", "",
                                          StopReason.COMPLETED, "done", 1, 1),),
        bola_candidates=(lead,),
    )
    seeds = SimpleNamespace(list_route_lead=lambda *_args: True,
                            list_receipts=lambda *_args: (),
                            eligible=lambda *_args: None)
    auth = SimpleNamespace(verified_accounts=lambda *_args: ("A", "B"))
    model = ScriptedClient([_complete()] * 3)
    planner = Planner(model, _catalog(), bola_routes=BANK_ROUTES,
                      bola_list_registry=SimpleNamespace(list_receipts=lambda *_args: ()),
                      bola_discovery_registry=seeds, auth_store=auth)
    decision = planner.decide(SPEC, state)
    assert planner.pending_discovery_case is None and planner.pending_bola_cases == {}
    assert decision.permission_requests == ()
    prompt = model.calls[0][0][-1].content
    assert "missing complete approved identity/list receipts" in prompt


def test_read_gate_family_check_is_not_route_injected():
    # Astra D-2 / Phase 3 deferral: the fixed reserved family in the read gate stays
    # outside the injected routes; the planner never forwards routes to it.
    source = (SRC / "bola_read_gate.py").read_text(encoding="utf-8")
    assert 'claim.family != "accounts"' in source
    assert "bola_routes" not in source and "target_routes" not in source
    assert "bola_routes" not in BolaReadGate.__init__.__code__.co_varnames


def test_no_shared_module_names_a_target_path():
    from tests.test_architecture import SHARED

    assert "bola_routes" not in SHARED
    assert not (SRC / "bola_routes.py").exists()
    for name in SHARED:
        text = (SRC / f"{name}.py").read_text(encoding="utf-8")
        for path in ("/api/users/me", "/api/accounts", "/api/inquiries"):
            assert path not in text, f"{name}.py names {path}"
