"""Offline behavior contracts for model plans and isolated, policy-protected loops."""

import json
from dataclasses import replace
from types import SimpleNamespace

import httpx
import pytest

from base_harness.app import Harness
from base_harness.audit import MemoryEventLog, read_events
from base_harness.config import HarnessConfig, LoopLimits, PolicyConfig
from base_harness.deadline import Deadline, DeadlineExceeded, deadline_scope
from base_harness.errors import ModelError, PermissionRequestDenied
from base_harness.model import ScriptedClient
from base_harness.planner import Plan, PlannedTask, Planner, PlannerError, PlannerLimits
from base_harness.planner.iterative import build_decision_messages, compute_budgets
from base_harness.tools import ToolRegistry
from base_harness.types import (
    BolaApiCandidate,
    BolaReadVerification,
    EventType,
    ExplorationState,
    FinishReason,
    IntentExecutionSummary,
    IntentTask,
    Message,
    ModelResponse,
    ObjectiveSpec,
    PlannerAction,
    PlannerDecision,
    RunConstraints,
    StopReason,
    ToolActivitySummary,
    ToolCall,
    ToolResult,
    ToolSpec,
    ToolStatus,
)


def text(value):
    return ModelResponse(Message("assistant", value), FinishReason.STOP)


def calls(*names):
    return ModelResponse(
        Message(
            "assistant", tool_calls=tuple(ToolCall(str(i), n, {}) for i, n in enumerate(names))
        ),
        FinishReason.TOOL_CALLS,
    )


def task(id="first", tools=None, **changes):
    return {
        "id": id,
        "task": f"Do {id}",
        "instructions": f"Specialist for {id}",
        "tools": ["read"] if tools is None else tools,
        "max_steps": 3,
        "max_tool_calls": 2,
        **changes,
    }


def specs(executed):
    return [
        ToolSpec(
            name,
            f"Test {name}",
            {"type": "object"},
            lambda args, ctx, name=name: executed.append((name, ctx.run_id)) or name,
            mutating=name == "write",
        )
        for name in ("read", "other", "write")
    ]


def planner(responses=(), **kwargs):
    registry = ToolRegistry()
    registry.register_all(specs([]))
    return Planner(ScriptedClient(responses), registry, **kwargs)


def test_selected_get_two_round_list_then_receipt_urls():
    route = BolaApiCandidate(
        "bola_aaaaaaaaaaaaaaaa", "GET", "https://bank.example/api/accounts/{object}",
        "javascript", "discover", "w-discover", "inventory", "bundle",
    )
    seen = []
    def respond(request):
        seen.append(str(request.url))
        if request.url.path == "/api/accounts":
            return httpx.Response(200, json={"accounts": [{"id": "owner-id"}]})
        return httpx.Response(200, json={"id": "11111111-1111-4111-8111-111111111111"})
    with httpx.Client(transport=httpx.MockTransport(respond)) as client:
        assert client.get("https://bank.example/api/users/me").status_code == 200
        listing = client.get("https://bank.example/api/accounts").json()
        assert listing["accounts"][0]["id"] == "owner-id"
    assert seen == ["https://bank.example/api/users/me", "https://bank.example/api/accounts"]

    class Receipts:
        def __init__(self):
            self.available = ()
        def list_receipts(self, run_id, candidate_id):
            assert (run_id, candidate_id) == ("run", route.candidate_id)
            return self.available
        def derive_pair(self, run_id, candidate_id, template, owner_id, requester_id):
            assert template == route.url
            assert (owner_id, requester_id) == ("blr_owner", "blr_requester")
            return (template.replace("{object}", "owner-id"),
                    template.replace("{object}", "requester-id"))

    receipts = Receipts()
    registry = ToolRegistry()
    registry.register_all(ToolSpec(
        name, name, {"type": "object"}, lambda _args, _ctx: "ok",
    ) for name in ("http_request", "auth_context_handoff", "bola_pin_account_list",
                   "bola_verify_case"))
    collect = {
        "action": "continue", "summary": "collect pinned lists", "intents": [{
            "id": "collect", "profile_id": "bola_idor", "intent": "collect lists",
            "task": "Collect lists", "instructions": "Use observed /api/accounts/{object} route",
            "tools": ["http_request", "auth_context_handoff", "bola_pin_account_list"],
            "max_steps": 8, "max_tool_calls": 8, "bola_candidate_id": route.candidate_id,
        }],
        "permission_requests": [
            {"tool": "http_request", "method": "GET",
             "url": "https://bank.example/api/users/me", "max_calls": 2},
            {"tool": "http_request", "method": "GET",
             "url": "https://bank.example/api/accounts", "max_calls": 2},
        ],
        "permission_intents": {"0": ["collect"], "1": ["collect"]},
    }
    spec = ObjectiveSpec("Check BOLA", constraints=RunConstraints(
        max_planner_steps_per_round=3,
    ))
    first = Planner(ScriptedClient([text(json.dumps(collect))]), registry,
                    bola_list_registry=receipts).decide(
        spec, ExplorationState("run", bola_candidates=(route,)),
    )
    assert first.intents[0].bola_candidate_id == route.candidate_id
    assert "does not complete object" in first.intents[0].instructions
    assert route.url in first.intents[0].instructions

    summary = IntentExecutionSummary(
        "collect", "w-collect", 1, "collect lists", "", StopReason.COMPLETED,
        "Pinned two lists", 8, 8,
        transaction_ids=("owner_list", "requester_list"),
        tool_activities=(ToolActivitySummary(
            "owner_list", "http_request", ToolStatus.OK,
            "https://bank.example/api/accounts",
        ),),
    )
    state = ExplorationState("run", round_index=1, decisions=(first,),
                             summaries=(summary,), bola_candidates=(route,))
    receipts.available = (
        SimpleNamespace(receipt_id="blr_owner", account_id="A"),
        SimpleNamespace(receipt_id="blr_requester", account_id="B"),
    )
    case = {
        "action": "continue", "summary": "verify selected GET", "intents": [{
            "id": "case", "profile_id": "bola_idor", "intent": "verify object",
            "task": "Collect read case",
            "instructions": "Use observed /api/accounts/{object} route",
            "tools": ["http_request", "auth_context_handoff", "bola_verify_case"],
            "max_steps": 8, "max_tool_calls": 8, "bola_candidate_id": route.candidate_id,
        }],
        "permission_requests": [
            {"tool": "http_request", "method": "GET",
             "url": "https://bank.example/api/accounts/owner-id", "max_calls": 2},
            {"tool": "http_request", "method": "GET",
             "url": "https://bank.example/api/accounts/requester-id", "max_calls": 1},
        ],
        "permission_intents": {"0": ["case"], "1": ["case"]},
    }
    second_planner = Planner(ScriptedClient([text(json.dumps(case))]), registry,
                             bola_list_registry=receipts)
    second = second_planner.decide(spec, state)
    assert second_planner.pending_read_case == {
        "candidate_id": route.candidate_id, "template": route.url,
        "owner_receipt_id": "blr_owner", "requester_receipt_id": "blr_requester",
        "owner_url": "https://bank.example/api/accounts/owner-id",
        "requester_url": "https://bank.example/api/accounts/requester-id",
        "owner_account_id": "A", "requester_account_id": "B",
        "intent_id": "case", "run_id": "run",
    }
    assert "owner=blr_owner" in second.intents[0].instructions
    assert route.url in second.intents[0].instructions

    receipts.available = ()
    missing = Planner(ScriptedClient([text(json.dumps(case))] * 3), registry,
                      bola_list_registry=receipts).decide(spec, state)
    assert missing.action is PlannerAction.COMPLETE
    assert missing.proposed_outcome == "incomplete"
    assert "REVIEW" in missing.summary


@pytest.mark.parametrize("extra_inventory_tool", [False, True])
def test_initial_get_replays_run08ce_list_plan_shape(extra_inventory_tool):
    """The saved planner plans named a candidate but copied only its relative route."""
    route = BolaApiCandidate(
        "bola_93c68ddd4f24772c", "GET",
        "https://bank.example/api/accounts/{object}",
        "javascript", "discover", "w-discover", "inventory", "bundle",
    )
    names = ("http_request", "auth_context_handoff", "bola_pin_account_list",
             "api_inventory")
    executed = []
    registry = ToolRegistry()
    registry.register_all(ToolSpec(
        name, name, {"type": "object"},
        lambda _args, _ctx, name=name: executed.append(name),
    ) for name in names)

    class NoReceipts:
        def list_receipts(self, _run_id, _candidate_id):
            return ()

    tools = list(names[:3]) + (["api_inventory"] if extra_inventory_tool else [])
    decision = {
        "action": "continue", "summary": "collect accounts for selected GET",
        "intents": [{
            "id": "collect", "profile_id": "bola_idor", "intent": "pin account lists",
            "task": "Collect owner and requester account lists",
            "instructions": "Use observed /api/accounts/{object}; pin both lists",
            "tools": tools, "max_steps": 12, "max_tool_calls": 10,
            "bola_candidate_id": route.candidate_id,
        }],
        "permission_requests": [
            {"tool": "http_request", "method": "GET",
             "url": "https://bank.example/api/accounts", "max_calls": 2},
            {"tool": "http_request", "method": "GET",
             "url": "https://bank.example/api/users/me", "max_calls": 2},
        ],
        "permission_intents": {"0": ["collect"], "1": ["collect"]},
    }
    model = ScriptedClient([text(json.dumps(decision))])
    result = Planner(model, registry, bola_list_registry=NoReceipts()).decide(
        ObjectiveSpec("Check BOLA", constraints=RunConstraints(
            max_planner_steps_per_round=3,
        )), ExplorationState("run", bola_candidates=(route,)),
    )
    assert result.action is PlannerAction.CONTINUE
    assert len(model.calls) == 1
    assert result.intents[0].bola_candidate_id == route.candidate_id
    assert route.url in result.intents[0].instructions
    assert result.permission_requests == tuple(decision["permission_requests"])
    assert executed == []  # planning grants no HTTP execution or approval


@pytest.mark.parametrize("invalid", [
    "unknown_candidate", "wrong_profile", "missing_pin_tool", "post",
    "wildcard", "extra_grant", "duplicate_grant", "over_limit",
])
def test_initial_get_relative_route_keeps_structured_permission_checks(invalid):
    route = BolaApiCandidate(
        "bola_93c68ddd4f24772c", "GET",
        "https://bank.example/api/accounts/{object}",
        "javascript", "discover", "w-discover", "inventory", "bundle",
    )
    registry = ToolRegistry()
    registry.register_all(ToolSpec(
        name, name, {"type": "object"}, lambda _args, _ctx: "unused",
    ) for name in ("http_request", "auth_context_handoff", "bola_pin_account_list"))

    class NoReceipts:
        def list_receipts(self, _run_id, _candidate_id):
            return ()

    valid = {
        "action": "continue", "summary": "pin accounts", "intents": [{
            "id": "collect", "profile_id": "bola_idor", "intent": "pin lists",
            "task": "Collect lists", "instructions": "Use /api/accounts/{object}",
            "tools": ["http_request", "auth_context_handoff", "bola_pin_account_list"],
            "max_steps": 12, "max_tool_calls": 10,
            "bola_candidate_id": route.candidate_id,
        }],
        "permission_requests": [
            {"tool": "http_request", "method": "GET",
             "url": "https://bank.example/api/accounts", "max_calls": 2},
            {"tool": "http_request", "method": "GET",
             "url": "https://bank.example/api/users/me", "max_calls": 2},
        ],
        "permission_intents": {"0": ["collect"], "1": ["collect"]},
    }
    bad = json.loads(json.dumps(valid))
    if invalid == "unknown_candidate":
        bad["intents"][0]["bola_candidate_id"] = "bola_0000000000000000"
    elif invalid == "wrong_profile":
        bad["intents"][0]["profile_id"] = "general"
    elif invalid == "missing_pin_tool":
        bad["intents"][0]["tools"].remove("bola_pin_account_list")
    elif invalid == "post":
        bad["permission_requests"][0]["method"] = "POST"
    elif invalid == "wildcard":
        bad["permission_requests"][0]["url"] = "https://bank.example/api/*"
    elif invalid == "extra_grant":
        bad["permission_requests"].append({
            "tool": "http_request", "method": "GET",
            "url": "https://bank.example/api/extra", "max_calls": 1,
        })
        bad["permission_intents"]["2"] = ["collect"]
    elif invalid == "duplicate_grant":
        bad["permission_requests"].append(dict(bad["permission_requests"][0]))
        bad["permission_intents"]["2"] = ["collect"]
    elif invalid == "over_limit":
        bad["permission_requests"][0]["max_calls"] = 99
    model = ScriptedClient([text(json.dumps(bad)), text(json.dumps(valid))])
    result = Planner(model, registry, bola_list_registry=NoReceipts()).decide(
        ObjectiveSpec("Check BOLA", constraints=RunConstraints(
            max_planner_steps_per_round=3,
        )), ExplorationState("run", bola_candidates=(route,)),
    )
    assert len(model.calls) == 2, invalid
    assert result.action is PlannerAction.CONTINUE
    assert result.intents[0].bola_candidate_id == route.candidate_id
    assert route.url in result.intents[0].instructions


def test_read_case_operator_denial_prevents_claim_and_worker_arm(tmp_path, monkeypatch):
    from base_harness.bola_read_gate import BolaReadGate
    from base_harness.tools.builtin.bola.list_receipts import BolaListReceiptRegistry

    claimed = []
    armed = []
    monkeypatch.setattr(BolaListReceiptRegistry, "claim_pair",
                        lambda self, *args, **kwargs: claimed.append(args))
    monkeypatch.setattr(BolaReadGate, "arm",
                        lambda self, *args: armed.append(args))
    harness = Harness(HarnessConfig(
        log_dir=tmp_path, capture_model_exchanges=False,
        policy=PolicyConfig(allowed_hosts=("bank.example",)),
    ), model=ScriptedClient([]))
    engine = harness._build_engine(
        ObjectiveSpec("Check BOLA"), tmp_path, planner_model=None,
        revalidator=None, exporter=None, permission_reviewer=lambda _items: False,
    )
    assert "bola_pin_account_list" in engine._worker._registry.names()
    engine._planner.pending_read_case = {
        "run_id": "run", "candidate_id": "bola_aaaaaaaaaaaaaaaa",
        "intent_id": "case", "template": "https://bank.example/api/accounts/{object}",
        "owner_receipt_id": "blr_owner", "requester_receipt_id": "blr_requester",
        "owner_url": "https://bank.example/api/accounts/owner-id",
        "requester_url": "https://bank.example/api/accounts/requester-id",
    }
    grants = (
        {"tool": "http_request", "method": "GET",
         "url": "https://bank.example/api/accounts/owner-id", "max_calls": 2},
        {"tool": "http_request", "method": "GET",
         "url": "https://bank.example/api/accounts/requester-id", "max_calls": 1},
    )
    with pytest.raises(PermissionRequestDenied, match="reviewer_declined"):
        engine._permission_gate(grants)
    assert claimed == armed == []


def test_read_case_failed_permission_commit_does_not_claim(tmp_path, monkeypatch):
    from base_harness.tools.builtin.bola.list_receipts import BolaListReceiptRegistry

    claims = []
    approvals = []
    monkeypatch.setattr(BolaListReceiptRegistry, "claim_pair",
                        lambda self, *args: claims.append(args))
    harness = Harness(HarnessConfig(
        log_dir=tmp_path, capture_model_exchanges=False,
        policy=PolicyConfig(allowed_hosts=("bank.example",)),
    ), model=ScriptedClient([]))
    engine = harness._build_engine(
        ObjectiveSpec("Check BOLA"), tmp_path, planner_model=None,
        revalidator=None, exporter=None,
        permission_reviewer=lambda items: approvals.append(
            tuple(item.approval_ref for item in items)
        ) or True,
    )
    engine._planner.pending_read_case = {
        "run_id": "run", "candidate_id": "bola_aaaaaaaaaaaaaaaa",
        "intent_id": "case", "template": "https://bank.example/api/accounts/{object}",
        "owner_receipt_id": "blr_owner", "requester_receipt_id": "blr_requester",
        "owner_url": "https://bank.example/api/accounts/owner-id",
        "requester_url": "https://bank.example/api/accounts/requester-id",
    }
    grants = (
        {"tool": "http_request", "method": "GET",
         "url": "https://bank.example/api/accounts/owner-id", "max_calls": 2},
        {"tool": "http_request", "method": "GET",
         "url": "https://bank.example/api/accounts/requester-id", "max_calls": 1},
    )
    with pytest.raises(PermissionRequestDenied, match="gate_unavailable"):
        engine._permission_recovery_gate(grants, lambda _grant: False, None)
    assert len(approvals) == 1 and not claims
    assert engine._permission_recovery_gate(
        grants, lambda grant: (grant(), True)[1], None,
    )
    assert len(approvals) == 2 and approvals[0] != approvals[1]
    assert len(claims) == 1 and claims[0][3] == approvals[1][0]
    assert claims[0][8] == (
        ("https://bank.example/api/accounts/owner-id", "GET", 2, approvals[1][0]),
        ("https://bank.example/api/accounts/requester-id", "GET", 1, approvals[1][1]),
    )


def test_prior_selected_list_only_can_collect_pinned_lists_once():
    route = BolaApiCandidate(
        "bola_bbbbbbbbbbbbbbbb", "GET", "https://bank.example/api/accounts/{object}",
        "javascript", "discover", "w-discover", "inventory", "bundle",
    )
    prior = IntentTask(
        "old_list", "inspect", "Fetch list", "Use observed list", ("http_request",),
        3, 2, bola_candidate_id=route.candidate_id,
    )
    old_summary = IntentExecutionSummary(
        "old_list", "w-old", 11, "inspect", "", StopReason.COMPLETED,
        "List only", 2, 2, transaction_ids=("list",),
        tool_activities=(ToolActivitySummary(
            "list", "http_request", ToolStatus.OK,
            "https://bank.example/api/accounts",
        ),),
    )
    state = ExplorationState(
        "run", round_index=11,
        decisions=(PlannerDecision(11, PlannerAction.CONTINUE, "list", (prior,)),),
        summaries=(old_summary,), bola_candidates=(route,),
    )
    class EmptyReceipts:
        def list_receipts(self, _run_id, _candidate_id):
            return ()
    registry = ToolRegistry()
    registry.register_all(ToolSpec(
        name, name, {"type": "object"}, lambda _args, _ctx: "ok",
    ) for name in ("http_request", "auth_context_handoff", "bola_pin_account_list"))
    collect = {
        "action": "continue", "summary": "collect pinned lists", "intents": [{
            "id": "pin_lists", "profile_id": "bola_idor", "intent": "pin lists",
            "task": "Pin lists", "instructions": route.url,
            "tools": ["http_request", "auth_context_handoff", "bola_pin_account_list"],
            "max_steps": 8, "max_tool_calls": 8, "bola_candidate_id": route.candidate_id,
        }],
        "permission_requests": [
            {"tool": "http_request", "method": "GET",
             "url": "https://bank.example/api/users/me", "max_calls": 2},
            {"tool": "http_request", "method": "GET",
             "url": "https://bank.example/api/accounts", "max_calls": 2},
        ],
        "permission_intents": {"0": ["pin_lists"], "1": ["pin_lists"]},
    }
    spec = ObjectiveSpec("Check BOLA", constraints=RunConstraints(
        max_planner_steps_per_round=3,
    ))
    planner = Planner(ScriptedClient([
        text('{"action":"complete","summary":"done","intents":[]}'),
        text(json.dumps(collect)),
    ]), registry, bola_list_registry=EmptyReceipts())
    next_round = planner.decide(spec, state)
    assert next_round.action is PlannerAction.CONTINUE
    assert next_round.intents[0].bola_candidate_id == route.candidate_id
    assert "bola_pin_account_list" in next_round.intents[0].tools
    assert planner.pending_read_case is None

    pinned_summary = replace(old_summary, intent_id="pin_lists", worker_run_id="w-pin",
                             round_index=12, transaction_ids=(), tool_activities=())
    after_pin = replace(state, round_index=12,
                        decisions=state.decisions + (next_round,),
                        summaries=state.summaries + (pinned_summary,))
    review = Planner(ScriptedClient([text(json.dumps({
        "action": "complete", "summary": (
            f"REVIEW {route.candidate_id}: missing pinned account-list receipts"
        ), "intents": [],
    }))]), registry, bola_list_registry=EmptyReceipts()).decide(spec, after_pin)
    assert review.action is PlannerAction.COMPLETE
    assert review.proposed_outcome == "incomplete"


def test_selected_get_list_only_receives_one_case_specific_continuation():
    route = BolaApiCandidate(
        "bola_1111111111111111", "GET", "https://bank.example/api/accounts/{object}",
        "javascript", "discover", "w-discover", "inventory", "bundle",
    )
    selected = IntentTask(
        "list_only", "inspect", "Fetch list", "Use observed list", ("http_request",),
        3, 2, bola_candidate_id=route.candidate_id,
    )
    summary = IntentExecutionSummary(
        "list_only", "w-list", 11, "inspect", "", StopReason.COMPLETED,
        "Owner id owner-id; requester id own-id, from normal account lists", 2, 2,
        transaction_ids=("owner_list", "requester_list"),
        tool_activities=(
            ToolActivitySummary("owner_list", "http_request", ToolStatus.OK,
                                "https://bank.example/api/accounts"),
            ToolActivitySummary("requester_list", "http_request", ToolStatus.OK,
                                "https://bank.example/api/accounts"),
        ),
    )
    prior_objects = IntentExecutionSummary(
        "prior_objects", "w-prior", 10, "normal account navigation", "",
        StopReason.COMPLETED, "Two object URLs captured in normal navigation", 2, 2,
        transaction_ids=("owner_object", "own_object"),
        tool_activities=(
            ToolActivitySummary("owner_object", "http_request", ToolStatus.OK,
                                "https://bank.example/api/accounts/owner-id"),
            ToolActivitySummary("own_object", "http_request", ToolStatus.OK,
                                "https://bank.example/api/accounts/own-id"),
        ),
    )
    state = ExplorationState(
        "r", round_index=11, decisions=(PlannerDecision(
            11, PlannerAction.CONTINUE, "list", (selected,),
        ),), summaries=(prior_objects, summary), bola_candidates=(route,),
    )
    registry = ToolRegistry()
    registry.register_all(ToolSpec(
        name, name, {"type": "object"}, lambda _args, _ctx: "ok",
    ) for name in ("http_request", "auth_context_handoff", "bola_verify_case"))
    continuation = {
        "action": "continue", "summary": "verify selected GET", "intents": [{
            "id": "verify_accounts", "profile_id": "bola_idor",
            "intent": "verify account object", "task": "Check selected GET",
            "instructions": (
                            "Use observed /api/accounts/{object} "
                            "with observed IDs owner-id and own-id from owner_list "
                            "and requester_list only; "
                            "acquire owner and requester, capture baselines and cross GET, "
                            "then call bola_verify_case or report REVIEW."),
            "tools": ["http_request", "auth_context_handoff", "bola_verify_case"],
            "max_steps": 8, "max_tool_calls": 8,
            "bola_candidate_id": route.candidate_id,
        }],
        "permission_requests": [
            {"tool": "http_request", "method": "GET",
             "url": "https://bank.example/api/accounts/owner-id", "max_calls": 2},
            {"tool": "http_request", "method": "GET",
             "url": "https://bank.example/api/accounts/own-id", "max_calls": 1},
        ],
        "permission_intents": {"0": ["verify_accounts"], "1": ["verify_accounts"]},
    }
    model = ScriptedClient([
        text('{"action":"complete","summary":"done","intents":[]}'),
        text(json.dumps(continuation)),
    ])
    spec = ObjectiveSpec("Check BOLA", constraints=RunConstraints(
        max_planner_steps_per_round=3,
    ))
    result = Planner(model, registry).decide(spec, state)
    assert result.action is PlannerAction.CONTINUE
    assert result.intents[0].bola_candidate_id == route.candidate_id
    assert all(request["method"] == "GET" for request in result.permission_requests)
    assert route.url in result.intents[0].instructions
    assert route.url in model.calls[1][0][-1].content
    assert "Never guess IDs" in model.calls[1][0][-1].content

    unrelated = {"action": "continue", "summary": "browse more", "intents": [{
        "id": "unrelated", "intent": "browse", "task": "Browse", "instructions": "Browse",
        "tools": [], "max_steps": 1, "max_tool_calls": 0,
    }]}
    retry_model = ScriptedClient([text(json.dumps(unrelated)), text(json.dumps(continuation))])
    retry = Planner(retry_model, registry).decide(spec, state)
    assert retry.intents[0].bola_candidate_id == route.candidate_id
    assert "unrelated intent" in retry_model.calls[1][0][-1].content.lower()

    wrong_order = dict(continuation)
    wrong_order["intents"] = unrelated["intents"] + continuation["intents"]
    order_model = ScriptedClient([
        text(json.dumps(wrong_order)), text(json.dumps(continuation)),
    ])
    ordered = Planner(order_model, registry).decide(spec, state, remaining_intents=1)
    assert ordered.intents[0].bola_candidate_id == route.candidate_id
    assert "must be first" in order_model.calls[1][0][-1].content

    overbroad = dict(continuation)
    overbroad["permission_requests"] = [{
        "tool": "http_request", "method": "GET",
        "url": "https://bank.example/*", "max_calls": 3,
    }]
    overbroad["permission_intents"] = {"0": ["verify_accounts"]}
    narrow_model = ScriptedClient([
        text(json.dumps(overbroad)), text(json.dumps(continuation)),
    ])
    narrowed = Planner(narrow_model, registry).decide(spec, state)
    assert narrowed.intents[0].bola_candidate_id == route.candidate_id
    assert "exact route" in narrow_model.calls[1][0][-1].content

    mixed = dict(continuation)
    mixed["permission_requests"] = continuation["permission_requests"] + [{
        "tool": "http_request", "method": "GET",
        "url": "https://bank.example/*", "max_calls": 1,
    }]
    mixed["permission_intents"] = {
        "0": ["verify_accounts"], "1": ["verify_accounts"], "2": ["verify_accounts"],
    }
    mixed_model = ScriptedClient([text(json.dumps(mixed)), text(json.dumps(continuation))])
    assert Planner(mixed_model, registry).decide(spec, state).action is PlannerAction.CONTINUE
    assert "overbroad" in mixed_model.calls[1][0][-1].content

    owner_only = dict(continuation)
    owner_only["permission_requests"] = continuation["permission_requests"][:1]
    owner_only["permission_intents"] = {"0": ["verify_accounts"]}
    pair_model = ScriptedClient([
        text(json.dumps(owner_only)), text(json.dumps(continuation)),
    ])
    assert Planner(pair_model, registry).decide(spec, state).action is PlannerAction.CONTINUE
    assert "two distinct" in pair_model.calls[1][0][-1].content

    # Prose claiming IDs from lists cannot establish transmitted object URLs.
    unattested = replace(state, summaries=(summary,))
    guessed_model = ScriptedClient([text(json.dumps(continuation)) for _ in range(3)])
    guessed = Planner(guessed_model, registry).decide(spec, unattested)
    assert guessed.action is PlannerAction.COMPLETE
    assert guessed.proposed_outcome == "incomplete"
    assert "REVIEW" in guessed.summary

    ignored = ScriptedClient([text(json.dumps(unrelated)) for _ in range(3)])
    bounded = Planner(ignored, registry).decide(spec, state)
    assert bounded.action is PlannerAction.COMPLETE
    assert bounded.proposed_outcome == "incomplete"
    assert route.candidate_id in bounded.summary and "REVIEW" in bounded.summary
    assert len(ignored.calls) == 3

    verified = replace(summary, intent_id="verify_accounts", worker_run_id="w-verify",
        transaction_ids=("owner", "own", "cross"),
        bola_read_verifications=(BolaReadVerification(
            "verify", ("owner", "own", "cross"),
            ("https://bank.example/api/accounts/owner-id",
             "https://bank.example/api/accounts/own-id",
             "https://bank.example/api/accounts/owner-id"),
        ),))
    done_state = replace(state, round_index=12,
        decisions=state.decisions + (result,), summaries=state.summaries + (verified,))
    done_model = ScriptedClient([
        text('{"action":"complete","summary":"verified","intents":[]}'),
    ])
    assert Planner(done_model, registry).decide(spec, done_state).action is PlannerAction.COMPLETE
    assert len(done_model.calls) == 1


def test_selected_get_with_no_object_evidence_stops_after_one_correction():
    route = BolaApiCandidate(
        "bola_2222222222222222", "GET", "https://bank.example/api/accounts/{object}",
        "javascript", "discover", "w-discover", "inventory", "bundle",
    )
    selected = IntentTask("list_only", "inspect", "Fetch list", "Inspect", (), 2, 1,
                          bola_candidate_id=route.candidate_id)
    summary = IntentExecutionSummary(
        "list_only", "w-list", 1, "inspect", "", StopReason.COMPLETED,
        "No object IDs returned", 1, 1,
        tool_activities=(ToolActivitySummary(
            "list", "http_request", ToolStatus.OK, "https://bank.example/api/accounts",
        ),),
    )
    state = ExplorationState("r", round_index=1,
        decisions=(PlannerDecision(1, PlannerAction.CONTINUE, "list", (selected,)),),
        summaries=(summary,), bola_candidates=(route,))
    model = ScriptedClient([
        text('{"action":"complete","summary":"done","intents":[]}'),
        text(json.dumps({"action": "complete",
                         "summary": ("REVIEW bola_2222222222222222: no observed owner "
                                     "or requester object IDs"),
                         "intents": []})),
    ])
    result = Planner(model, ToolRegistry()).decide(
        ObjectiveSpec("Check BOLA", constraints=RunConstraints(max_planner_steps_per_round=3)),
        state,
    )
    assert result.action is PlannerAction.COMPLETE
    assert "no observed owner" in result.summary
    assert len(model.calls) == 2


def test_form_inspection_cannot_request_post_permission():
    registry = ToolRegistry()
    registry.register_all(
        [
            ToolSpec(name, name, {"type": "object"}, lambda _args, _ctx: "ok")
            for name in ("prepare_e2e_body", "http_request")
        ]
    )
    decision = {
        "action": "continue",
        "summary": "inspect rendered login form",
        "intents": [
            {
                "id": "inspect_login",
                "intent": "inspect form",
                "task": "Find rendered fields",
                "instructions": "Use inspect mode",
                "tools": ["prepare_e2e_body"],
                "max_steps": 3,
                "max_tool_calls": 2,
            }
        ],
        "permission_requests": [
            {
                "tool": "prepare_e2e_body",
                "method": "POST",
                "url": "https://example.test/auth/login/password",
                "max_calls": 1,
            }
        ],
    }
    with pytest.raises(PlannerError, match="invalid decision at permission_requests"):
        Planner(ScriptedClient([]), registry).parse_decision(
            ObjectiveSpec("Inspect form"), json.dumps(decision)
        )


def test_worker_budget_floor_prevents_underallocated_tool_intent():
    spec = ObjectiveSpec(
        "Explore one page",
        constraints=RunConstraints(min_intent_steps=40, min_intent_tool_calls=60),
    )
    decision = planner(loop_limits=LoopLimits(max_steps=80, max_tool_calls=100)).parse_decision(
        spec,
        json.dumps(
            {
                "action": "continue",
                "summary": "inspect page",
                "intents": [task(intent="read page", max_steps=5, max_tool_calls=3)],
            }
        ),
    )
    assert decision.intents[0].max_steps == 40
    assert decision.intents[0].max_tool_calls == 60


def test_bola_candidate_selection_must_name_observed_ledger_entry():
    candidate = BolaApiCandidate(
        "bola_1111111111111111", "GET", "https://bank.example/api/accounts/{object}",
        "javascript", "discover", "worker", "inventory", "bundle",
    )
    base = {
        "action": "continue", "summary": "assess observed route",
        "intents": [task(
            intent="assess BOLA route", tools=[],
            bola_candidate_id="bola_2222222222222222",
        )],
    }
    with pytest.raises(PlannerError, match="unknown BOLA candidate"):
        planner().parse_decision(
            ObjectiveSpec("Check BOLA"), json.dumps(base),
            ExplorationState("run", bola_candidates=(candidate,)),
        )
    base["intents"][0]["bola_candidate_id"] = candidate.candidate_id
    decision = planner().parse_decision(
        ObjectiveSpec("Check BOLA"), json.dumps(base),
        ExplorationState("run", bola_candidates=(candidate,)),
    )
    assert decision.intents[0].bola_candidate_id == candidate.candidate_id


def test_plan_runs_different_isolated_loops_and_preserves_artifacts(tmp_path):
    executed = []
    model = ScriptedClient(
        [
            text(json.dumps({"tasks": [task(), task("second", ["other"])]})),
            calls("read"),
            text("first result"),
            calls("other"),
            text("second result"),
        ]
    )
    harness = Harness(HarnessConfig(log_dir=tmp_path), model=model, tools=specs(executed))
    result = harness.run_planned("Two independent checks")
    assert result.completed and not result.skipped_task_ids
    assert list(result.outputs) == ["first", "second"]
    assert [o.result.final_text for o in result.outputs.values()] == [
        "first result",
        "second result",
    ]
    assert [n for n, _ in executed] == ["read", "other"]
    assert executed[0][1] != executed[1][1]
    assert model.calls[0][1] == []  # planning cannot invoke tools
    for index, name, id in ((1, "read", "first"), (3, "other", "second")):
        messages, schemas = model.calls[index]
        assert len(messages) == 2
        assert f"Specialist for {id}" in messages[0].content
        assert messages[1].content == f"Do {id}"
        assert [s["function"]["name"] for s in schemas] == [name]
        output = result.outputs[id]
        assert output.log_path.exists() and output.transactions_path.exists()
        assert all(p.exists() for p in output.reports.values())
        start = next(e for e in read_events(output.log_path) if e["event"] == "run_start")
        assert start["data"]["limits"]["max_steps"] == 3


def test_unadvertised_tool_is_blocked_and_allowed_tool_still_passes_policy(tmp_path):
    executed = []
    model = ScriptedClient([calls("other", "write", "read"), text("done")])
    harness = Harness(HarnessConfig(log_dir=tmp_path), model=model, tools=specs(executed))
    plan = planner().parse(
        "check", json.dumps({"tasks": [task(tools=["read", "write"], max_tool_calls=3)]})
    )
    output = harness.run_plan(plan)
    assert output.completed
    assert [n for n, _ in executed] == ["read"]
    messages = model.calls[1][0]
    blocked = [m.content for m in messages if m.role == "tool"]
    assert "not allowed for this planned task" in blocked[0]
    assert "blocked by policy" in blocked[1]
    assert "status=ok" in blocked[2]


def test_plan_profile_narrows_tools_and_appends_skill(tmp_path, monkeypatch):
    from base_harness import worker_profiles

    profile_dir = tmp_path / "profiles" / "workers"
    skill_dir = tmp_path / "skills"
    profile_dir.mkdir(parents=True)
    skill_dir.mkdir()
    (skill_dir / "read.md").write_text("Read only the assigned evidence.", encoding="utf-8")
    (profile_dir / "reader.json").write_text(
        json.dumps({
            "schema_version": 1,
            "id": "reader",
            "allowed_tools": ["read"],
            "skill_paths": ["read.md"],
        }),
        encoding="utf-8",
    )
    monkeypatch.setattr(worker_profiles, "ROOT", tmp_path)
    executed = []
    model = ScriptedClient([text("done")])
    harness = Harness(HarnessConfig(log_dir=tmp_path), model=model, tools=specs(executed))
    plan = planner().parse(
        "check", json.dumps({"tasks": [task(tools=["read", "other"], profile_id="reader")]})
    )
    assert harness.run_plan(plan).completed
    messages, schemas = model.calls[0]
    assert "Specialist for first" in messages[0].content
    assert "Read only the assigned evidence." in messages[0].content
    assert [s["function"]["name"] for s in schemas] == ["read"]


@pytest.mark.parametrize(
    "tasks",
    [
        [],
        [task(), task()],
        [task(tools=["missing"])],
        [task(tools=["read", "read"])],
        [task(max_steps=0)],
        [task(max_steps=13)],
        [task(max_steps=True)],
        [task(max_steps=1.0)],
        [task(max_tool_calls=-1)],
        [task(max_tool_calls=31)],
        [task(instructions=" ")],
        [task(depends_on=["missing"])],
        [task(id="../escape")],
        [task(str(i)) for i in range(5)],
        [task(str(i), max_steps=12) for i in range(3)],
        [task(str(i), max_tool_calls=30) for i in range(3)],
    ],
)
def test_invalid_plan_rejected_before_any_execution(tmp_path, tasks):
    executed = []
    model = ScriptedClient([text(json.dumps({"tasks": tasks}))])
    harness = Harness(HarnessConfig(log_dir=tmp_path), model=model, tools=specs(executed))
    with pytest.raises(PlannerError):
        harness.run_planned("check")
    assert len(model.calls) == 1 and not executed
    assert list(tmp_path.iterdir()) == []


@pytest.mark.parametrize(
    "response",
    [
        text("{"),
        text('```json\n{"tasks": []}\n```'),
        text('{"tasks":[],"tasks":[]}'),
        ModelResponse(Message("assistant", json.dumps({"tasks": [task()]})), FinishReason.LENGTH),
        calls("read"),
        ModelError("offline failure"),
        text("null"),
    ],
)
def test_malformed_or_failed_model_plan_is_explicit(response):
    with pytest.raises(PlannerError):
        planner([response]).plan("check")


@pytest.mark.parametrize(
    ("responses", "changes", "reason"),
    [
        ([ModelError("offline failure")], {}, StopReason.MODEL_ERROR),
        ([calls("read")], {"max_steps": 1}, StopReason.MAX_STEPS),
        ([calls("read", "other")], {"max_tool_calls": 1}, StopReason.MAX_TOOL_CALLS),
        (
            [ModelResponse(Message("assistant", "partial"), FinishReason.LENGTH)],
            {},
            StopReason.OUTPUT_TRUNCATED,
        ),
    ],
)
def test_incomplete_loop_preserved_and_remaining_tasks_skipped(
    tmp_path, responses, changes, reason
):
    executed = []
    model = ScriptedClient(responses)
    harness = Harness(HarnessConfig(log_dir=tmp_path), model=model, tools=specs(executed))
    plan = planner().parse("check", json.dumps({"tasks": [task(**changes), task("second")]}))
    output = harness.run_plan(plan)
    assert not output.completed
    assert output.skipped_task_ids == ("second",)
    assert output.outputs["first"].result.stop_reason is reason
    assert len(model.calls) == 1
    if reason is StopReason.MODEL_ERROR:
        assert output.outputs["first"].result.error == "offline failure"


def test_empty_catalog_text_task_and_zero_tool_budget(tmp_path):
    planning_model = ScriptedClient(
        [text(json.dumps({"tasks": [task(tools=[], max_tool_calls=0)]}))]
    )
    model = ScriptedClient([text("reasoned answer")])
    harness = Harness(HarnessConfig(log_dir=tmp_path), model=model, tools=[])
    result = harness.run_planned("think", planner_model=planning_model)
    assert result.completed and model.calls[0][1] == []


def test_caller_constructed_plan_revalidated_in_full(tmp_path):
    model = ScriptedClient([text("must not run")])
    harness = Harness(HarnessConfig(log_dir=tmp_path), model=model, tools=specs([]))
    first = PlannedTask("first", "task", "instructions", ("read",), 2, 1)
    invalid = replace(first, id="second", tools=("missing",))
    with pytest.raises(PlannerError):
        harness.run_plan(Plan("check", (first, invalid)))
    assert not model.calls


def test_custom_caps_and_plan_size_are_enforced():
    with pytest.raises(PlannerError, match="total step"):
        planner(limits=PlannerLimits(max_total_steps=1)).parse(
            "check", json.dumps({"tasks": [task()]})
        )
    with pytest.raises(PlannerError, match="max_plan_chars"):
        planner(limits=PlannerLimits(max_plan_chars=5)).parse("check", " " * 6)
    with pytest.raises(PlannerError):
        planner(loop_limits=LoopLimits(max_steps=1)).parse("check", json.dumps({"tasks": [task()]}))
    with pytest.raises(ValueError):
        PlannerLimits(max_tasks=True)


def test_zero_tool_budget_blocks_even_selected_tools(tmp_path):
    executed = []
    model = ScriptedClient([calls("read")])
    harness = Harness(HarnessConfig(log_dir=tmp_path), model=model, tools=specs(executed))
    plan = planner().parse("check", json.dumps({"tasks": [task(max_tool_calls=0)]}))
    output = harness.run_plan(plan)
    assert not executed
    assert output.outputs["first"].result.stop_reason is StopReason.MAX_TOOL_CALLS
    assert output.outputs["first"].result.tool_calls == 0


def test_planner_discovers_injected_tool_without_builtin_names():
    registry = ToolRegistry()
    registry.register_all(
        [
            ToolSpec(
                "custom_review",
                "Review custom evidence",
                {"type": "object"},
                lambda args, ctx: "reviewed",
            ),
        ]
    )
    model = ScriptedClient([text(json.dumps({"tasks": [task(tools=["custom_review"])]}))])
    plan = Planner(model, registry).plan("custom check")
    assert plan.tasks[0].tools == ("custom_review",)
    assert "Review custom evidence" in model.calls[0][0][0].content
    assert model.calls[0][1] == []


def test_iterative_decision_prompt_forbids_markdown_and_retains_strict_validation():
    registry = ToolRegistry()
    registry.register_all(specs([]))
    state = ExplorationState(run_id="r1")

    spec_no_tools = ObjectiveSpec("check")
    budgets = compute_budgets(spec_no_tools, state, None, None, None)
    msgs_no_tools = build_decision_messages(
        spec_no_tools, state, registry, LoopLimits(), 1, budgets
    )
    assert "without markdown" in msgs_no_tools[0].content

    spec_with_tools = ObjectiveSpec("check", constraints=RunConstraints(planner_tools=("read",)))
    msgs_with_tools = build_decision_messages(
        spec_with_tools, state, registry, LoopLimits(), 1, budgets
    )
    assert "without markdown" in msgs_with_tools[0].content

    for bad_response in (
        text('```json\n{"action":"complete","summary":"done","intents":[]}\n```'),
        text(""),
        text("Here is the plan: {\"action\":\"complete\",\"summary\":\"done\",\"intents\":[]}"),
        ModelResponse(
            Message("assistant", json.dumps({"action": "complete", "summary": "x", "intents": []})),
            FinishReason.LENGTH,
        ),
    ):
        with pytest.raises(PlannerError):
            Planner(ScriptedClient([bad_response]), registry).decide("check")


def test_invalid_decision_is_logged_and_corrected_within_planner_step_budget():
    registry = ToolRegistry()
    registry.register_all(specs([]))
    prior = IntentTask("used", "inspect", "inspect", "inspect", ("read",), 2, 1)
    state = ExplorationState(
        run_id="r1",
        round_index=1,
        decisions=(PlannerDecision(1, PlannerAction.CONTINUE, "prior", (prior,)),),
    )

    def decision(intent_id):
        return text(
            json.dumps(
                {
                    "action": "continue",
                    "summary": "inspect",
                    "intents": [
                        {
                            "id": intent_id,
                            "intent": "inspect",
                            "task": "inspect",
                            "instructions": "inspect",
                            "tools": ["read"],
                            "max_steps": 2,
                            "max_tool_calls": 1,
                        }
                    ],
                }
            )
        )

    model = ScriptedClient([decision("used"), decision("new")])
    log = MemoryEventLog("r1")
    spec = ObjectiveSpec("check", constraints=RunConstraints(max_planner_steps_per_round=2))
    result = Planner(model, registry).decide(spec, state, event_sink=log)
    assert result.intents[0].id == "new"
    assert result.planner_steps == 2
    assert len(model.calls) == 2
    assert "intent IDs already used" in model.calls[1][0][-1].content
    errors = log.of_type(EventType.MODEL_ERROR)
    assert len(errors) == 1
    assert errors[0]["data"]["retrying"] is True

    three_attempt_model = ScriptedClient([decision("used"), decision("used"), decision("new")])
    three_attempt_log = MemoryEventLog("r1")
    three_steps = ObjectiveSpec("check", constraints=RunConstraints(max_planner_steps_per_round=3))
    result = Planner(three_attempt_model, registry).decide(
        three_steps, state, event_sink=three_attempt_log
    )
    assert result.intents[0].id == "new"
    assert result.planner_steps == 3
    assert len(three_attempt_model.calls) == 3
    assert [
        event["data"]["retrying"]
        for event in three_attempt_log.of_type(EventType.MODEL_ERROR)
    ] == [
        True, True
    ]

    exhausted_model = ScriptedClient([decision("used")] * 4)
    exhausted_log = MemoryEventLog("r1")
    with pytest.raises(PlannerError, match="intent IDs already used"):
        Planner(exhausted_model, registry).decide(three_steps, state, event_sink=exhausted_log)
    assert len(exhausted_model.calls) == 3
    assert [
        event["data"]["retrying"]
        for event in exhausted_log.of_type(EventType.MODEL_ERROR)
    ] == [
        True, True, False
    ]

    one_step_log = MemoryEventLog("r1")
    one_step = ObjectiveSpec("check", constraints=RunConstraints(max_planner_steps_per_round=1))
    with pytest.raises(PlannerError, match="intent IDs already used"):
        Planner(ScriptedClient([decision("used")]), registry).decide(
            one_step, state, event_sink=one_step_log
        )
    assert one_step_log.of_type(EventType.MODEL_ERROR)[0]["data"]["retrying"] is False


def test_repeated_capture_graph_requires_tool_free_decision_without_extra_budget():
    registry = ToolRegistry(allow_run_archive=True)
    registry.register_all(
        [ToolSpec("capture_graph", "Read graph", {"type": "object"}, lambda _a, _c: "")]
    )
    executed: list[dict[str, int] | None] = []

    class Executor:
        def execute(self, call: ToolCall, _context):
            executed.append(call.arguments)
            return ToolResult(
                call.id,
                call.name,
                ToolStatus.OK,
                '{"edges":[{"id":"edge"}],"next_after":1,"script_elements_omitted":0}',
            )

    def graph_call(call_id: str, after: int = 0) -> ModelResponse:
        return ModelResponse(
            Message(
                "assistant",
                tool_calls=(ToolCall(call_id, "capture_graph", {"after": after, "limit": 5}),),
            ),
            FinishReason.TOOL_CALLS,
        )

    decision = text('{"action":"complete","summary":"No more work","intents":[]}')
    spec = ObjectiveSpec(
        "Inspect input",
        constraints=RunConstraints(
            planner_tools=("capture_graph",),
            max_planner_steps_per_round=3,
            max_planner_tool_calls_per_round=2,
        ),
    )
    model = ScriptedClient([graph_call("g1"), graph_call("g2"), decision])
    log = MemoryEventLog("r1")
    result = Planner(model, registry).decide(spec, executor=Executor(), event_sink=log)

    assert result.action is PlannerAction.COMPLETE
    assert (result.planner_steps, result.planner_tool_calls) == (3, 1)
    assert executed == [{"after": 0, "limit": 5}]
    assert model.calls[2][1] == []
    assert "same capture_graph page" in model.calls[2][0][-1].content
    assert len(log.of_type(EventType.TOOL_CALL)) == 1

    different = ScriptedClient([graph_call("g3"), graph_call("g4", after=1), decision])
    executed.clear()
    different_spec = replace(
        spec,
        constraints=replace(spec.constraints, max_planner_tool_calls_per_round=3),
    )
    result = Planner(different, registry).decide(different_spec, executor=Executor())
    assert (result.planner_steps, result.planner_tool_calls) == (3, 2)
    assert executed == [{"after": 0, "limit": 5}, {"after": 1, "limit": 5}]
    assert different.calls[1][1]  # Distinct graph pages remain available before the final step.
    assert different.calls[2][1] == []  # The final step is reserved for a decision.

    two_steps = replace(
        spec,
        constraints=replace(spec.constraints, max_planner_steps_per_round=2),
    )
    exhausted = ScriptedClient([graph_call("g5"), graph_call("g6")])
    executed.clear()
    with pytest.raises(PlannerError, match="max_planner_steps_per_round"):
        Planner(exhausted, registry).decide(two_steps, executor=Executor())
    assert len(exhausted.calls) == 2
    assert executed == [{"after": 0, "limit": 5}]
    assert exhausted.calls[1][1] == []


def test_failed_capture_graph_repeat_is_skipped_and_followed_by_decision():
    registry = ToolRegistry(allow_run_archive=True)
    registry.register_all(
        [ToolSpec("capture_graph", "Read graph", {"type": "object"}, lambda _a, _c: "")]
    )
    executed: list[dict[str, int] | None] = []

    class Executor:
        def execute(self, call: ToolCall, _context):
            executed.append(call.arguments)
            return ToolResult(call.id, call.name, ToolStatus.ERROR, '{"status":"unavailable"}')

    def graph_call(call_id: str, after: int = 0) -> ModelResponse:
        return ModelResponse(
            Message(
                "assistant",
                tool_calls=(ToolCall(call_id, "capture_graph", {"after": after, "limit": 5}),),
            ),
            FinishReason.TOOL_CALLS,
        )

    model = ScriptedClient(
        [
            graph_call("failed"),
            graph_call("repeated"),
            text('{"action":"complete","summary":"Graph unavailable","intents":[]}'),
        ]
    )
    spec = ObjectiveSpec(
        "Inspect target",
        constraints=RunConstraints(
            planner_tools=("capture_graph",),
            max_planner_steps_per_round=4,
            max_planner_tool_calls_per_round=3,
        ),
    )
    log = MemoryEventLog("r1")
    result = Planner(model, registry).decide(spec, executor=Executor(), event_sink=log)

    assert result.action is PlannerAction.COMPLETE
    assert (result.planner_steps, result.planner_tool_calls) == (3, 1)
    assert executed == [{"after": 0, "limit": 5}]
    assert model.calls[2][1] == []
    assert "failed capture_graph request was skipped" in model.calls[2][0][-1].content
    assert any(
        message.role == "tool"
        and message.tool_call_id == "repeated"
        and "status=skipped" in message.content
        and "without treating the failed graph as an empty graph" in message.content
        for message in model.calls[2][0]
    )
    assert len(log.of_type(EventType.TOOL_CALL)) == 1


def test_planner_tool_budget_exhaustion_forces_decision_before_step_limit():
    registry = ToolRegistry(allow_run_archive=True)
    registry.register_all(
        [ToolSpec("capture_graph", "Read graph", {"type": "object"}, lambda _a, _c: "")]
    )
    executed: list[str] = []

    class Executor:
        def execute(self, call: ToolCall, _context):
            executed.append(call.id)
            return ToolResult(
                call.id,
                call.name,
                ToolStatus.OK,
                '{"edges":[{"id":"edge"}],"next_after":1,"script_elements_omitted":0}',
            )

    graph_call = ModelResponse(
        Message(
            "assistant",
            tool_calls=(ToolCall("page", "capture_graph", {"after": 0, "limit": 5}),),
        ),
        FinishReason.TOOL_CALLS,
    )
    model = ScriptedClient(
        [graph_call, text('{"action":"complete","summary":"Done","intents":[]}')]
    )
    spec = ObjectiveSpec(
        "Inspect target",
        constraints=RunConstraints(
            planner_tools=("capture_graph",),
            max_planner_steps_per_round=4,
            max_planner_tool_calls_per_round=1,
        ),
    )
    result = Planner(model, registry).decide(spec, executor=Executor())

    assert result.action is PlannerAction.COMPLETE
    assert (result.planner_steps, result.planner_tool_calls) == (2, 1)
    assert executed == ["page"]
    assert model.calls[1][1] == []
    assert "tool-call budget is exhausted" in model.calls[1][0][-1].content


def test_empty_capture_graph_bootstraps_worker_decision_within_existing_budget():
    registry = ToolRegistry(allow_run_archive=True)
    registry.register_all(
        [
            ToolSpec("capture_graph", "Read graph", {"type": "object"}, lambda _a, _c: ""),
            ToolSpec("read", "Read target", {"type": "object"}, lambda _a, _c: ""),
        ]
    )
    executed: list[dict[str, int]] = []

    class Executor:
        def execute(self, call: ToolCall, _context):
            executed.append(call.arguments)
            return ToolResult(
                call.id,
                call.name,
                ToolStatus.OK,
                '{"edges":[],"next_after":0,"script_elements_omitted":0}',
            )

    graph_call = ModelResponse(
        Message(
            "assistant",
            tool_calls=(ToolCall("empty", "capture_graph", {"after": 0, "limit": 5}),),
        ),
        FinishReason.TOOL_CALLS,
    )
    worker_decision = text(
        json.dumps(
            {
                "action": "continue",
                "summary": "Inspect seed target",
                "intents": [task(id="baseline", intent="Collect baseline", tools=["read"])],
            }
        )
    )
    spec = ObjectiveSpec(
        "Inspect the scoped target",
        constraints=RunConstraints(
            planner_tools=("capture_graph",),
            max_planner_steps_per_round=2,
            max_planner_tool_calls_per_round=1,
        ),
    )
    model = ScriptedClient([graph_call, worker_decision])
    result = Planner(model, registry).decide(spec, executor=Executor())

    assert result.action is PlannerAction.CONTINUE
    assert result.intents[0].id == "baseline"
    assert (result.planner_steps, result.planner_tool_calls) == (2, 1)
    assert executed == [{"after": 0, "limit": 5}]
    assert model.calls[1][1] == []
    assert "valid empty page" in model.calls[1][0][-1].content
    assert "plan a worker" in model.calls[1][0][-1].content

    one_step = replace(
        spec,
        constraints=replace(spec.constraints, max_planner_steps_per_round=1),
    )
    one_step_model = ScriptedClient([graph_call])
    executed.clear()
    with pytest.raises(PlannerError, match="max_planner_steps_per_round"):
        Planner(one_step_model, registry).decide(one_step, executor=Executor())
    assert executed == []


def test_capture_graph_empty_followup_stray_call_recovers_without_execution():
    registry = ToolRegistry(allow_run_archive=True)
    registry.register_all(
        [ToolSpec("capture_graph", "Read graph", {"type": "object"}, lambda _a, _c: "")]
    )
    executed: list[str] = []

    class Executor:
        def execute(self, call: ToolCall, _context):
            executed.append(call.id)
            if call.arguments["after"] == 0:
                page = '{"edges":[{"id":"edge-1"}],"next_after":1,"script_elements_omitted":0}'
            else:
                page = '{"edges":[],"next_after":1,"script_elements_omitted":0}'
            return ToolResult(
                call.id,
                call.name,
                ToolStatus.OK,
                page,
            )

    def graph_call(call_id: str, after: int) -> ModelResponse:
        return ModelResponse(
            Message(
                "assistant",
                tool_calls=(ToolCall(call_id, "capture_graph", {"after": after, "limit": 5}),),
            ),
            FinishReason.TOOL_CALLS,
        )

    model = ScriptedClient(
        [
            graph_call("page1", 0),
            graph_call("empty", 1),
            graph_call("stray", 1),
            text('{"action":"complete","summary":"No more work","intents":[]}'),
        ]
    )
    spec = ObjectiveSpec(
        "Inspect one target",
        constraints=RunConstraints(
            planner_tools=("capture_graph",),
            max_planner_steps_per_round=4,
            max_planner_tool_calls_per_round=2,
        ),
    )
    events = MemoryEventLog("r1")
    result = Planner(model, registry).decide(spec, executor=Executor(), event_sink=events)

    assert result.action is PlannerAction.COMPLETE
    assert (result.planner_steps, result.planner_tool_calls) == (4, 2)
    assert executed == ["page1", "empty"]
    assert model.calls[1][1]  # A nonempty graph page can be followed by another page.
    assert model.calls[2][1] == model.calls[3][1] == []
    recovery_messages = model.calls[3][0]
    assert any(
        message.role == "tool"
        and message.tool_call_id == "stray"
        and "status=skipped" in message.content
        for message in recovery_messages
    )
    assert len(events.of_type(EventType.TOOL_CALL)) == 2


def test_empty_capture_graph_recovery_respects_step_and_time_limits():
    registry = ToolRegistry(allow_run_archive=True)
    registry.register_all(
        [ToolSpec("capture_graph", "Read graph", {"type": "object"}, lambda _a, _c: "")]
    )
    executed: list[str] = []

    class Executor:
        def execute(self, call: ToolCall, _context):
            executed.append(call.id)
            return ToolResult(
                call.id,
                call.name,
                ToolStatus.OK,
                '{"edges":[],"next_after":0,"script_elements_omitted":0}',
            )

    def graph_call(call_id: str) -> ModelResponse:
        return ModelResponse(
            Message(
                "assistant",
                tool_calls=(ToolCall(call_id, "capture_graph", {"after": 0, "limit": 5}),),
            ),
            FinishReason.TOOL_CALLS,
        )

    spec = ObjectiveSpec(
        "Inspect one target",
        constraints=RunConstraints(
            planner_tools=("capture_graph",),
            max_planner_steps_per_round=3,
            max_planner_tool_calls_per_round=1,
        ),
    )
    repeated = ScriptedClient([graph_call("empty"), graph_call("stray1"), graph_call("stray2")])
    with pytest.raises(PlannerError, match="max_planner_steps_per_round"):
        Planner(repeated, registry).decide(spec, executor=Executor())
    assert len(repeated.calls) == 3
    assert all(tools == [] for _messages, tools in repeated.calls[1:])
    assert executed == ["empty"]

    now = [0.0]

    class ExpiringClient(ScriptedClient):
        def complete(self, messages, tools):
            response = super().complete(messages, tools)
            if len(self.calls) == 2:
                now[0] = 10.0
            return response

    expired = ExpiringClient([graph_call("empty2"), graph_call("stray3")])
    with (
        deadline_scope(Deadline(10.0, clock=lambda: now[0], label="planner")),
        pytest.raises(DeadlineExceeded, match="before planner step 3"),
    ):
        Planner(expired, registry).decide(spec, executor=Executor())
    assert len(expired.calls) == 2
    assert executed == ["empty", "empty2"]
