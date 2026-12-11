"""Offline behavior contracts for model plans and isolated, policy-protected loops."""

import json
from dataclasses import replace
from types import SimpleNamespace

import httpx
import pytest

from base_harness.app import Harness, _extract_bola_api_candidates
from base_harness.audit import MemoryEventLog, read_events
from base_harness.bola_coverage import (
    approved_discovery_get_source_ready,
    observed_get_candidate_id,
)
from base_harness.config import HarnessConfig, LoopLimits, PolicyConfig
from base_harness.deadline import Deadline, DeadlineExceeded, deadline_scope
from base_harness.errors import ModelError, PermissionRequestDenied, PlannerRoundBudgetExhausted
from base_harness.model import ScriptedClient
from base_harness.planner import Plan, PlannedTask, Planner, PlannerError, PlannerLimits
from base_harness.planner.iterative import build_decision_messages, compute_budgets
from base_harness.tools import ToolRegistry
from base_harness.tools.builtin.bola.target_routes import BANK_ROUTES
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
    XssInputCandidate,
)
from base_harness.worker_profiles import load_snapshot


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


def intent_item(id="first", **changes):
    """An iterative decision intent: the profile, not the planner, supplies the tools."""
    item = task(id, **changes)
    item.pop("tools")
    item.setdefault("profile_id", "general")
    item.setdefault("intent", f"Inspect {id}")
    return item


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


def unrestricted_general_snapshot():
    """Disk capability files with `general` unrestricted, as a Harness(tools=[...]) run has."""
    snapshot = load_snapshot()
    if "general" not in snapshot.profiles:
        return snapshot
    general = replace(snapshot.profiles["general"], allowed_tools=None)
    return replace(snapshot, profiles={**snapshot.profiles, "general": general})


def planner(responses=(), **kwargs):
    registry = ToolRegistry()
    registry.register_all(specs([]))
    kwargs.setdefault("snapshot", unrestricted_general_snapshot())
    # app.py injects the bank target routes into every production Planner.
    kwargs.setdefault("bola_routes", BANK_ROUTES)
    return Planner(ScriptedClient(responses), registry, **kwargs)


def observed_account_route():
    url = "https://bank.example/api/accounts/{object}"
    transaction_id = "normal-owner-detail"
    request_hash = "a" * 64
    selector = '{"path_index": 2}'
    original_id = "owner-id"
    return BolaApiCandidate(
        observed_get_candidate_id(url, transaction_id, request_hash,
                                  "path", selector, original_id),
        "GET", url, "observed_get", "normal", "w-normal", "http-normal",
        transaction_id, "path", selector, original_id, request_hash,
    )


def javascript_account_route():
    return BolaApiCandidate(
        "bola_1111111111111111", "GET", "https://bank.example/api/accounts/{object}",
        "javascript", "source", "js-worker", "inventory-call", "js-transaction",
    )


def test_js_transactions_discovery_uses_two_exact_own_get_grants():
    lead = BolaApiCandidate(
        "bola_2222222222222222", "GET",
        "https://bank.example/api/accounts/{object}/transactions",
        "javascript", "source", "js-worker", "inventory-call", "js-transaction",
    )
    receipts = (
        SimpleNamespace(
            account_id="A", js_transaction_id="js-transaction", object_id="owner-id",
            auth_context_id="ctx-a",
            receipt_id="receipt-a",
            transactions_url="https://bank.example/api/accounts/owner-id/transactions",
        ),
        SimpleNamespace(
            account_id="B", js_transaction_id="js-transaction", object_id="requester-id",
            auth_context_id="ctx-b",
            receipt_id="receipt-b",
            transactions_url="https://bank.example/api/accounts/requester-id/transactions",
        ),
    )

    class Seeds:
        def transactions_route_lead(self, run, worker, transaction, origin):
            assert (run, worker, transaction, origin) == (
                "run", "js-worker", "js-transaction", "https://bank.example",
            )
            return True

        def list_receipts(self, run):
            assert run == "run"
            return receipts

    registry = ToolRegistry()
    registry.register_all(ToolSpec(
        name, name, {"type": "object"}, lambda _args, _ctx: "ok",
    ) for name in (
        "http_request", "auth_context_handoff", "bola_seed_account_transactions",
    ))
    plan = {
        "action": "continue", "summary": "approved transactions discovery", "intents": [{
            "id": "seed-transactions", "profile_id": "bola_idor",
            "intent": "seed transactions", "task": "Capture two own pages",
            "instructions": "Use exact approved GETs",
            "max_steps": 8, "max_tool_calls": 8,
            "bola_candidate_id": lead.candidate_id,
        }],
        "permission_requests": [{
            "tool": "http_request", "method": "GET",
            "url": receipt.transactions_url, "max_calls": 1,
        } for receipt in receipts],
        "permission_intents": {
            "0": ["seed-transactions"], "1": ["seed-transactions"],
        },
    }
    spec = ObjectiveSpec(
        "Check BOLA", constraints=RunConstraints(max_planner_steps_per_round=3),
    )
    selected = Planner(
        ScriptedClient([text(json.dumps(plan))]), registry,
        bola_routes=BANK_ROUTES, bola_list_registry=object(), bola_discovery_registry=Seeds(),
    )
    decision = selected.decide(spec, ExplorationState("run", bola_candidates=(lead,)))
    assert decision.action is PlannerAction.CONTINUE
    assert selected.pending_discovery_case["phase"] == "transactions"
    assert selected.pending_discovery_case["receipt_ids"] == (
        "receipt-a", "receipt-b",
    )
    assert "request provenance" in decision.intents[0].instructions

    unsafe = json.loads(json.dumps(plan))
    unsafe["permission_requests"][1]["url"] += "?size=20"
    model = ScriptedClient([text(json.dumps(unsafe)), text(json.dumps(plan))])
    retried = Planner(
        model, registry, bola_routes=BANK_ROUTES,
            bola_list_registry=object(), bola_discovery_registry=Seeds(),
    )
    assert retried.decide(spec, ExplorationState(
        "run", bola_candidates=(lead,),
    )).action is PlannerAction.CONTINUE
    assert len(model.calls) == 2  # query-bearing grant was rejected and retried

    shared = list(receipts)
    shared[1] = SimpleNamespace(
        account_id="B", js_transaction_id="js-transaction", object_id="owner-id",
        auth_context_id="ctx-b", receipt_id="receipt-b",
        transactions_url=shared[0].transactions_url,
    )

    class SharedSeeds(Seeds):
        def list_receipts(self, run):
            assert run == "run"
            return tuple(shared)

    blocked = Planner(
        ScriptedClient([text(json.dumps({
            "action": "complete", "summary": "REVIEW: no distinct account objects",
            "proposed_outcome": "incomplete", "intents": [],
            "permission_requests": [], "permission_intents": {},
        }))]), registry, bola_routes=BANK_ROUTES, bola_list_registry=object(),
        bola_discovery_registry=SharedSeeds(),
    )
    blocked.decide(spec, ExplorationState("run", bola_candidates=(lead,)))
    assert blocked.pending_discovery_case is None


def test_inquiry_list_discovery_uses_only_exact_identity_and_list_gets():
    lead = BolaApiCandidate(
        "bola_3333333333333333", "GET",
        "https://bank.example/api/inquiries/{object}",
        "javascript", "source", "js-worker", "inventory-call", "js-transaction",
    )

    class Seeds:
        def inquiry_list_route_lead(self, run, worker, transaction, origin):
            assert (run, worker, transaction, origin) == (
                "run", "js-worker", "js-transaction", "https://bank.example",
            )
            return True

        def inquiry_ready_lists(self, run, transaction):
            assert (run, transaction) == ("run", "js-transaction")
            return ()

    class Auth:
        def verified_accounts(self, run, origin):
            assert (run, origin) == ("run", "https://bank.example")
            return ("A", "B")

    registry = ToolRegistry()
    registry.register_all(ToolSpec(
        name, name, {"type": "object"}, lambda _args, _ctx: "ok",
    ) for name in (
        "http_request", "auth_context_handoff", "bola_seed_inquiry_list",
    ))
    plan = {
        "action": "continue", "summary": "approved inquiry list discovery", "intents": [{
            "id": "seed-inquiries", "profile_id": "bola_idor",
            "intent": "seed inquiry lists", "task": "Capture two own inquiry lists",
            "instructions": "Use exact approved GETs",
            "max_steps": 8, "max_tool_calls": 8,
            "bola_candidate_id": lead.candidate_id,
        }],
        "permission_requests": [
            {"tool": "http_request", "method": "GET",
             "url": "https://bank.example/api/users/me", "max_calls": 2},
            {"tool": "http_request", "method": "GET",
             "url": "https://bank.example/api/inquiries", "max_calls": 2},
        ],
        "permission_intents": {"0": ["seed-inquiries"], "1": ["seed-inquiries"]},
    }
    selected = Planner(
        ScriptedClient([text(json.dumps(plan))]), registry,
        bola_routes=BANK_ROUTES, bola_discovery_registry=Seeds(), bola_family_registry=object(),
        auth_store=Auth(),
    )
    decision = selected.decide(
        ObjectiveSpec("Check BOLA", constraints=RunConstraints(max_planner_steps_per_round=3)),
        ExplorationState("run", bola_candidates=(lead,)),
    )
    assert decision.action is PlannerAction.CONTINUE
    assert selected.pending_discovery_case["phase"] == "inquiry_list"
    assert "nonempty" in decision.intents[0].instructions


def test_inquiry_family_source_stage_requires_three_exact_own_gets():
    lead = BolaApiCandidate(
        "bola_4444444444444444", "GET",
        "https://bank.example/api/inquiries/{object}",
        "javascript", "source", "js-worker", "inventory-call", "js-transaction",
    )
    receipts = (
        SimpleNamespace(account_id="A", receipt_id="receipt-a", object_id="inq-a",
                        detail_url="https://bank.example/api/inquiries/inq-a"),
        SimpleNamespace(account_id="B", receipt_id="receipt-b", object_id="inq-b",
                        detail_url="https://bank.example/api/inquiries/inq-b"),
    )

    class Seeds:
        def inquiry_list_route_lead(self, *_args):
            return True

        def inquiry_ready_lists(self, *_args):
            return receipts

        def inquiry_family_candidate_id(self, _run):
            return None

    class Auth:
        def verified_accounts(self, *_args):
            return ("A", "B")

    registry = ToolRegistry()
    registry.register_all(ToolSpec(
        name, name, {"type": "object"}, lambda _args, _ctx: "ok",
    ) for name in (
        "http_request", "auth_context_handoff", "bola_pin_inquiry_family",
    ))
    plan = {
        "action": "continue", "summary": "review inquiry source", "intents": [{
            "id": "source-inquiry", "profile_id": "bola_idor",
            "intent": "review inquiry source", "task": "Capture same-worker own inquiry",
            "instructions": "Use exact approved GETs",
            "max_steps": 8, "max_tool_calls": 8,
            "bola_candidate_id": lead.candidate_id,
        }],
        "permission_requests": [{
            "tool": "http_request", "method": "GET", "url": url, "max_calls": 1,
        } for url in (
            "https://bank.example/api/users/me",
            "https://bank.example/api/inquiries",
            receipts[0].detail_url,
        )],
        "permission_intents": {str(i): ["source-inquiry"] for i in range(3)},
    }
    selected = Planner(
        ScriptedClient([text(json.dumps(plan))]), registry,
        bola_routes=BANK_ROUTES, bola_discovery_registry=Seeds(), bola_family_registry=object(),
        auth_store=Auth(),
    )
    decision = selected.decide(
        ObjectiveSpec("Check BOLA", constraints=RunConstraints(max_planner_steps_per_round=3)),
        ExplorationState("run", bola_candidates=(lead,)),
    )
    assert decision.action is PlannerAction.CONTINUE
    assert selected.pending_discovery_case["phase"] == "inquiry_family"
    assert selected.pending_discovery_case["receipt_id"] == "receipt-a"
    assert "independent operator" in decision.intents[0].instructions


def test_js_account_discovery_requires_grounded_route_and_two_exact_stages():
    lead = javascript_account_route()
    class Auth:
        def verified_account_labels(self, run, origin):
            assert (run, origin) == ("run", "https://bank.example")
            return {"private-user-a": "account-a", "private-user-b": "account-b"}
    class Seeds:
        grounded = True
        receipts = ()
        marker = None
        def list_route_lead(self, run, worker, transaction, origin):
            assert (run, worker, transaction, origin) == (
                "run", "js-worker", "js-transaction", "https://bank.example"
            )
            return self.grounded
        def list_receipts(self, run):
            assert run == "run"
            return self.receipts
        def eligible(self, worker, transaction):
            if (worker, transaction) == ("detail-worker", "detail-tx"):
                return self.marker
            return None
    seeds = Seeds()
    registry = ToolRegistry()
    registry.register_all(ToolSpec(
        name, name, {"type": "object"}, lambda _args, _ctx: "ok",
    ) for name in ("http_request", "auth_context_handoff", "bola_seed_account_list",
                   "bola_seed_account_detail", "bola_pin_account_list", "bola_verify_case"))
    list_plan = {
        "action": "continue", "summary": "approved discovery list", "intents": [{
            "id": "seed-list", "profile_id": "bola_idor", "intent": "seed account list",
            "task": "Capture two account lists", "instructions": "Use exact approved GETs",
            "max_steps": 10, "max_tool_calls": 10, "bola_candidate_id": lead.candidate_id,
        }],
        "permission_requests": [
            {"tool": "http_request", "method": "GET",
             "url": "https://bank.example/api/users/me", "max_calls": 2},
            {"tool": "http_request", "method": "GET",
             "url": "https://bank.example/api/accounts", "max_calls": 2},
        ],
        "permission_intents": {"0": ["seed-list"], "1": ["seed-list"]},
    }
    # Global per-intent floors off: this checks the BOLA list-discovery minimum on its own.
    spec = ObjectiveSpec("Check BOLA", constraints=RunConstraints(
        max_planner_steps_per_round=3, min_intent_steps=0, min_intent_tool_calls=0,
    ))
    model = ScriptedClient([text(json.dumps(list_plan))])
    first_planner = Planner(model, registry,
        bola_routes=BANK_ROUTES,
            bola_list_registry=object(), bola_discovery_registry=seeds, auth_store=Auth())
    first = first_planner.decide(spec, ExplorationState("run", bola_candidates=(lead,)))
    assert first.action is PlannerAction.CONTINUE
    assert first_planner.pending_discovery_case["phase"] == "list"
    assert "does not assess cross-user" in first.intents[0].instructions
    for output in ("\n".join(message.content for message in model.calls[0][0]),
                   first.intents[0].instructions):
        assert "account-a" in output and "account-b" in output
        assert "private-user-" not in output
    for steps, calls in ((7, 8), (8, 7)):
        under_budget = json.loads(json.dumps(list_plan))
        under_budget["intents"][0]["max_steps"] = steps
        under_budget["intents"][0]["max_tool_calls"] = calls
        model = ScriptedClient([
            text(json.dumps(under_budget)), text(json.dumps(list_plan)),
        ])
        retry_planner = Planner(model, registry, bola_routes=BANK_ROUTES,
            bola_list_registry=object(),
            bola_discovery_registry=seeds, auth_store=Auth())
        retried = retry_planner.decide(spec, ExplorationState(
            "run", bola_candidates=(lead,)
        ))
        assert retried.action is PlannerAction.CONTINUE
        assert retry_planner.pending_discovery_case["phase"] == "list"
        retry_text = model.calls[1][0][-1].content
        assert "list discovery" in retry_text
        assert "max_steps >= 8" in retry_text
        assert "max_tool_calls >= 8" in retry_text
        assert "harness supplies" in retry_text
        assert "bola_seed_account_list" not in retry_text
    summary = IntentExecutionSummary(
        "seed-list", "w-list", 1, "seed account list", "", StopReason.COMPLETED,
        "Pinned lists", 10, 10,
    )
    seeds.receipts = (
        SimpleNamespace(account_id="private-user-a", js_transaction_id="js-transaction",
                        object_id="owner-id", detail_url="https://bank.example/api/accounts/owner-id",
                        receipt_id="seed-A"),
        SimpleNamespace(account_id="private-user-b", js_transaction_id="js-transaction",
                        object_id="requester-id", detail_url="https://bank.example/api/accounts/requester-id",
                        receipt_id="seed-B"),
    )
    detail_plan = {
        "action": "continue", "summary": "approved discovery detail", "intents": [{
            "id": "seed-detail", "profile_id": "bola_idor", "intent": "seed account detail",
            "task": "Capture own detail", "instructions": "Use exact approved GET",
            "max_steps": 5, "max_tool_calls": 4, "bola_candidate_id": lead.candidate_id,
        }],
        "permission_requests": [{"tool": "http_request", "method": "GET",
             "url": "https://bank.example/api/accounts/owner-id", "max_calls": 1}],
        "permission_intents": {"0": ["seed-detail"]},
    }
    state = ExplorationState("run", round_index=1, decisions=(first,),
                             summaries=(summary,), bola_candidates=(lead,))
    second_planner = Planner(ScriptedClient([text(json.dumps(detail_plan))]), registry,
        bola_routes=BANK_ROUTES,
            bola_list_registry=object(), bola_discovery_registry=seeds, auth_store=Auth())
    second = second_planner.decide(spec, state)
    assert second.action is PlannerAction.CONTINUE
    assert second_planner.pending_discovery_case["receipt_id"] == "seed-A"
    assert second_planner.pending_discovery_case["exact_urls"] == {
        "https://bank.example/api/accounts/owner-id": 1,
    }
    for steps, calls in ((4, 4), (5, 3)):
        under_budget = json.loads(json.dumps(detail_plan))
        under_budget["intents"][0]["max_steps"] = steps
        under_budget["intents"][0]["max_tool_calls"] = calls
        model = ScriptedClient([
            text(json.dumps(under_budget)), text(json.dumps(detail_plan)),
        ])
        retry_planner = Planner(model, registry, bola_routes=BANK_ROUTES,
            bola_list_registry=object(),
            bola_discovery_registry=seeds, auth_store=Auth())
        retried = retry_planner.decide(spec, state)
        assert retried.action is PlannerAction.CONTINUE
        assert retry_planner.pending_discovery_case["phase"] == "detail"
        retry_text = model.calls[1][0][-1].content
        assert "detail discovery" in retry_text
        assert "max_steps >= 5" in retry_text
        assert "max_tool_calls >= 4" in retry_text
        assert "harness supplies" in retry_text
        assert "bola_seed_account_detail" not in retry_text
        assert "https://bank.example/api/accounts/owner-id" in retry_text

    detail_template = "https://bank.example/api/accounts/{object}"
    selector = '{"path_index": 2}'
    approved = BolaApiCandidate(
        observed_get_candidate_id(detail_template, "detail-tx", "a" * 64,
                                  "path", selector, "owner-id"),
        "GET", detail_template, "approved_discovery_get", "seed-detail",
        "detail-worker", "detail-tx", "detail-tx", "path", selector,
        "owner-id", "a" * 64,
    )
    seeds.marker = SimpleNamespace(transaction_id="detail-tx", object_id="owner-id")
    stages = ExplorationState("run", round_index=2, decisions=(first, second),
        summaries=(summary, IntentExecutionSummary(
            "seed-detail", "detail-worker", 2, "seed account detail", "",
            StopReason.COMPLETED, "Pinned detail", 5, 4,
        )), bola_candidates=(lead, approved))
    collection_plan = json.loads(json.dumps(list_plan))
    collection_plan["intents"][0]["id"] = "account-list-case"
    collection_plan["intents"][0]["bola_candidate_id"] = approved.candidate_id
    collection_plan["permission_intents"] = {
        "0": ["account-list-case"], "1": ["account-list-case"],
    }
    third_planner = Planner(ScriptedClient([text(json.dumps(collection_plan))]), registry,
        bola_routes=BANK_ROUTES,
            bola_list_registry=SimpleNamespace(list_receipts=lambda *_args: ()),
        bola_discovery_registry=seeds, auth_store=Auth())
    third = third_planner.decide(spec, stages)
    assert third.action is PlannerAction.CONTINUE
    assert third.intents[0].bola_candidate_id == approved.candidate_id
    payload = json.loads(build_decision_messages(
        spec, stages, registry, LoopLimits(), 3,
        compute_budgets(spec, stages, None, None, None),
        bola_discovery_registry=seeds,
    )[1].content)
    stages_by_id = {item["candidate_id"]: item["evidence_stage"]
                    for item in payload["bola_candidates"]}
    assert stages_by_id[approved.candidate_id] == "approved_own_detail_captured"
    seeds.marker = None
    payload_without_marker = json.loads(build_decision_messages(
        spec, stages, registry, LoopLimits(), 3,
        compute_budgets(spec, stages, None, None, None),
        bola_discovery_registry=seeds,
    )[1].content)
    stages_without_marker = {item["candidate_id"]: item["evidence_stage"]
                             for item in payload_without_marker["bola_candidates"]}
    assert stages_without_marker[approved.candidate_id] == "route_lead"


def test_js_account_discovery_denial_does_not_promote_candidate():
    lead = javascript_account_route()
    class Auth:
        def verified_account_labels(self, _run, _origin):
            return {"A": "A", "B": "B"}
    class Seeds:
        def list_route_lead(self, *_args):
            return False
        def eligible(self, *_args):
            return None
    registry = ToolRegistry()
    registry.register_all(ToolSpec(
        "read", "read", {"type": "object"}, lambda _args, _ctx: "ok",
    ) for _ in range(1))
    terminal = {"action": "complete", "summary": "REVIEW JS route lacks approved discovery",
                "intents": [], "proposed_outcome": "incomplete"}
    plan = Planner(ScriptedClient([text(json.dumps(terminal))]), registry,
        bola_routes=BANK_ROUTES,
            bola_list_registry=object(), bola_discovery_registry=Seeds(), auth_store=Auth())
    result = plan.decide(ObjectiveSpec("Check BOLA"),
                         ExplorationState("run", bola_candidates=(lead,)))
    assert result.action is PlannerAction.COMPLETE
    assert plan.pending_discovery_case is None


def test_discovery_candidate_extraction_needs_private_marker(monkeypatch):
    from base_harness import app as app_module
    url = "https://bank.example/api/accounts/owner-id"
    record = {
        "request": {"method": "GET", "url": url},
        "response": {"status": 200, "body": {"state": "captured", "truncated": False}},
        "execution": {"prepared_request_sha256": "a" * 64, "error": None},
    }
    monkeypatch.setattr(app_module, "record_candidates", lambda _record: [{
        "source": "request", "location": "path", "selector": {"path_index": 2},
        "value": "owner-id",
    }])
    intent = IntentTask("detail", "detail", "Capture detail", "", (), 8, 8)
    kwargs = dict(inventories=(), masked_transactions={"detail-tx": record},
                  policy=PolicyConfig(allowed_hosts=("bank.example",)),
                  intent=intent, worker_run_id="detail-worker")
    assert _extract_bola_api_candidates(**kwargs)[0] == ()
    candidates, omitted = _extract_bola_api_candidates(
        **kwargs, eligible_discovery_get_ids=frozenset({"detail-tx"}),
    )
    assert omitted == 0
    assert len(candidates) == 1
    assert candidates[0].source_kind == "approved_discovery_get"
    assert candidates[0].original_id == "owner-id"

    class NoMarker:
        def eligible(self, *_args):
            return None
    class Marker:
        def eligible(self, worker, tx):
            assert (worker, tx) == ("detail-worker", "detail-tx")
            return SimpleNamespace(transaction_id=tx, object_id="owner-id")
    assert not approved_discovery_get_source_ready(candidates[0], NoMarker())
    assert approved_discovery_get_source_ready(candidates[0], Marker())


def test_selected_get_two_round_list_then_receipt_urls():
    route = observed_account_route()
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
                    bola_routes=BANK_ROUTES, bola_list_registry=receipts).decide(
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
                             bola_routes=BANK_ROUTES, bola_list_registry=receipts)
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
                      bola_routes=BANK_ROUTES, bola_list_registry=receipts).decide(spec, state)
    assert missing.action is PlannerAction.COMPLETE
    assert missing.proposed_outcome == "incomplete"
    assert "REVIEW" in missing.summary


def test_initial_get_replays_run08ce_list_plan_shape():
    """The saved planner plans named a candidate but copied only its relative route."""
    route = observed_account_route()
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

    decision = {
        "action": "continue", "summary": "collect accounts for selected GET",
        "intents": [{
            "id": "collect", "profile_id": "bola_idor", "intent": "pin account lists",
            "task": "Collect owner and requester account lists",
            "instructions": "Use observed /api/accounts/{object}; pin both lists",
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
    model = ScriptedClient([text(json.dumps(decision))])
    result = Planner(model, registry, bola_routes=BANK_ROUTES,
        bola_list_registry=NoReceipts()).decide(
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
    "unknown_candidate", "wrong_profile", "post",
    "wildcard", "extra_grant", "duplicate_grant", "over_limit",
])
def test_initial_get_relative_route_keeps_structured_permission_checks(invalid):
    route = observed_account_route()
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
    result = Planner(model, registry, bola_routes=BANK_ROUTES,
        bola_list_registry=NoReceipts()).decide(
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
                        lambda self, *args: (claims.append(args), SimpleNamespace(
                            owner_receipt_id="blr_owner",
                            requester_receipt_id="blr_requester",
                        ))[1])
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
    route = observed_account_route()
    next_url = "https://bank.example/api/accounts/{object}/limit"
    later_route = replace(
        route, url=next_url,
        candidate_id=observed_get_candidate_id(
            next_url, route.source_transaction_id, route.source_request_sha256,
            route.location, route.selector_json, route.original_id,
        ),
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
        summaries=(old_summary,), bola_candidates=(route, later_route),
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
        text('{"action":"complete","proposed_outcome":"achieved","summary":"done","intents":[]}'),
        text(json.dumps(collect)),
    ]), registry, bola_routes=BANK_ROUTES, bola_list_registry=EmptyReceipts())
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
        "action": "complete", "proposed_outcome": "achieved", "summary": (
            f"REVIEW {route.candidate_id}: missing pinned account-list receipts"
        ), "intents": [],
    }))]), registry, bola_routes=BANK_ROUTES,
        bola_list_registry=EmptyReceipts()).decide(spec, after_pin)
    assert review.action is PlannerAction.COMPLETE
    assert review.proposed_outcome == "incomplete"


def test_selected_get_list_only_receives_one_case_specific_continuation():
    route = observed_account_route()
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

    def bank_planner(model):
        # The public decision path (app.py) injects the bank routes.
        return Planner(model, registry, bola_routes=BANK_ROUTES)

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
        text('{"action":"complete","proposed_outcome":"achieved","summary":"done","intents":[]}'),
        text(json.dumps(continuation)),
    ])
    spec = ObjectiveSpec("Check BOLA", constraints=RunConstraints(
        max_planner_steps_per_round=3,
    ))
    result = bank_planner(model).decide(spec, state)
    assert result.action is PlannerAction.CONTINUE
    assert result.intents[0].bola_candidate_id == route.candidate_id
    assert all(request["method"] == "GET" for request in result.permission_requests)
    assert route.url in result.intents[0].instructions
    assert route.url in model.calls[1][0][-1].content
    assert "Never guess IDs" in model.calls[1][0][-1].content

    unrelated = {"action": "continue", "summary": "browse more", "intents": [{
        "id": "unrelated", "intent": "browse", "task": "Browse", "instructions": "Browse",
        "profile_id": "general", "max_steps": 1, "max_tool_calls": 0,
    }]}
    retry_model = ScriptedClient([text(json.dumps(unrelated)), text(json.dumps(continuation))])
    retry = bank_planner(retry_model).decide(spec, state)
    assert retry.intents[0].bola_candidate_id == route.candidate_id
    assert "unrelated intent" in retry_model.calls[1][0][-1].content.lower()

    wrong_order = dict(continuation)
    wrong_order["intents"] = unrelated["intents"] + continuation["intents"]
    order_model = ScriptedClient([
        text(json.dumps(wrong_order)), text(json.dumps(continuation)),
    ])
    ordered = bank_planner(order_model).decide(spec, state, remaining_intents=1)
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
    narrowed = bank_planner(narrow_model).decide(spec, state)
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
    assert bank_planner(mixed_model).decide(spec, state).action is PlannerAction.CONTINUE
    assert "overbroad" in mixed_model.calls[1][0][-1].content

    owner_only = dict(continuation)
    owner_only["permission_requests"] = continuation["permission_requests"][:1]
    owner_only["permission_intents"] = {"0": ["verify_accounts"]}
    pair_model = ScriptedClient([
        text(json.dumps(owner_only)), text(json.dumps(continuation)),
    ])
    assert bank_planner(pair_model).decide(spec, state).action is PlannerAction.CONTINUE
    assert "two distinct" in pair_model.calls[1][0][-1].content

    # Prose claiming IDs from lists cannot establish transmitted object URLs.
    unattested = replace(state, summaries=(summary,))
    guessed_model = ScriptedClient([text(json.dumps(continuation)) for _ in range(3)])
    guessed = bank_planner(guessed_model).decide(spec, unattested)
    assert guessed.action is PlannerAction.COMPLETE
    assert guessed.proposed_outcome == "incomplete"
    assert "REVIEW" in guessed.summary

    ignored = ScriptedClient([text(json.dumps(unrelated)) for _ in range(3)])
    bounded = bank_planner(ignored).decide(spec, state)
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
            route.candidate_id,
        ),))
    done_state = replace(state, round_index=12,
        decisions=state.decisions + (result,), summaries=state.summaries + (verified,))
    done_model = ScriptedClient([
        text('{"action":"complete","proposed_outcome":"achieved","summary":"verified","intents":[]}'),
    ])
    assert bank_planner(done_model).decide(spec, done_state).action is PlannerAction.COMPLETE
    assert len(done_model.calls) == 1


def test_selected_get_with_no_object_evidence_stops_after_one_correction():
    route = observed_account_route()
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
        text('{"action":"complete","proposed_outcome":"achieved","summary":"done","intents":[]}'),
        text(json.dumps({"action": "complete", "proposed_outcome": "achieved",
                         "summary": (f"REVIEW {route.candidate_id}: no observed owner "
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
        constraints=RunConstraints(
            min_intent_steps=40, min_intent_tool_calls=60,
            # The floor is capped at what the run has left (BUG-07 review), so leave room.
            max_total_steps=200, max_total_tool_calls=300,
        ),
    )
    decision = planner(loop_limits=LoopLimits(max_steps=80, max_tool_calls=100)).parse_decision(
        spec,
        json.dumps(
            {
                "action": "continue",
                "summary": "inspect page",
                "intents": [intent_item(intent="read page", max_steps=5, max_tool_calls=3)],
            }
        ),
    )
    assert decision.intents[0].max_steps == 40
    assert decision.intents[0].max_tool_calls == 60


@pytest.mark.parametrize(
    "loop, expected",
    [
        # Default floors (8 steps / 16 calls) lift the 2-step / 3-call budgets seen in the
        # bank-file-download record, which stopped 11 of 15 workers before any result.
        (LoopLimits(max_steps=200, max_tool_calls=300), (8, 16)),
        # ...but never above the per-worker loop limits.
        (LoopLimits(max_steps=5, max_tool_calls=10), (5, 10)),
    ],
)
def test_default_intent_floor_lifts_tiny_planner_budgets_within_loop_limits(loop, expected):
    defaults = RunConstraints()
    assert (defaults.min_intent_steps, defaults.min_intent_tool_calls) == (8, 16)
    decision = planner(loop_limits=loop).parse_decision(
        ObjectiveSpec("Find board routes"),
        json.dumps(
            {
                "action": "continue",
                "summary": "read bundle",
                "intents": [
                    intent_item(id="tiny", intent="read bundle", max_steps=2, max_tool_calls=3),
                    intent_item(id="big", intent="read more", max_steps=4,
                         max_tool_calls=min(40, loop.max_tool_calls)),
                    intent_item(id="free", intent="summarize", max_steps=1,
                         max_tool_calls=0),
                ],
            }
        ),
    )
    tiny, big, free = decision.intents
    assert (tiny.max_steps, tiny.max_tool_calls) == expected
    # A larger planner value is kept (up to the loop limit); a tool-free intent is untouched.
    assert big.max_tool_calls == min(40, loop.max_tool_calls)
    assert big.max_steps == expected[0]
    assert (free.max_steps, free.max_tool_calls) == (1, 0)


def test_bola_candidate_selection_must_name_observed_ledger_entry():
    candidate = BolaApiCandidate(
        "bola_1111111111111111", "GET", "https://bank.example/api/accounts/{object}",
        "javascript", "discover", "worker", "inventory", "bundle",
    )
    base = {
        "action": "continue", "summary": "assess observed route",
        "intents": [intent_item(
            intent="assess BOLA route",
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


def test_bola_id_misfiled_as_input_candidate_is_repaired_only_when_unambiguous():
    """Replay the run-24be decision shape without promoting its JS lead."""
    candidate = BolaApiCandidate(
        "bola_93c68ddd4f24772c", "GET",
        "https://bank.example/api/accounts/{object}",
        "javascript", "discover", "w-js", "inventory", "bundle",
    )
    intent = intent_item(
        "collect_account_receipts", intent="collect observed account evidence",
        profile_id="bola_idor", candidate_id=candidate.candidate_id,
        bola_candidate_id=candidate.candidate_id,
    )
    decision = {
        "action": "continue", "summary": "collect account evidence", "intents": [intent],
    }
    state = ExplorationState("run", bola_candidates=(candidate,))
    parsed = planner().parse_decision(ObjectiveSpec("Check BOLA"), json.dumps(decision), state)
    assert parsed.intents[0].candidate_id == ""
    assert parsed.intents[0].bola_candidate_id == candidate.candidate_id

    intent.pop("bola_candidate_id")
    parsed = planner().parse_decision(ObjectiveSpec("Check BOLA"), json.dumps(decision), state)
    assert parsed.intents[0].candidate_id == ""
    assert parsed.intents[0].bola_candidate_id == candidate.candidate_id

    # The ID is still just a JavaScript lead. Selecting it cannot schedule a
    # direct object request without a separately saved normal request.
    scripted = ScriptedClient([text(json.dumps(decision)) for _ in range(3)])
    registry = ToolRegistry()
    registry.register_all(specs([]))
    result = Planner(scripted, registry).decide(
        ObjectiveSpec("Check BOLA", constraints=RunConstraints(
            max_planner_steps_per_round=3,
        )), state,
    )
    assert result.action is PlannerAction.COMPLETE
    assert result.proposed_outcome == "incomplete"
    assert "REVIEW" in result.summary
    assert result.intents == ()

    intent["bola_candidate_id"] = "bola_2222222222222222"
    with pytest.raises(PlannerError, match="unknown input candidate"):
        planner().parse_decision(ObjectiveSpec("Check BOLA"), json.dumps(decision), state)

    intent["candidate_id"] = "bola_2222222222222222"
    intent.pop("bola_candidate_id")
    with pytest.raises(PlannerError, match="unknown input candidate"):
        planner().parse_decision(ObjectiveSpec("Check BOLA"), json.dumps(decision), state)

    intent["candidate_id"] = candidate.candidate_id
    state_with_collision = replace(state, input_candidates=(XssInputCandidate(
        candidate.candidate_id, "GET", "https://bank.example/search", "query", "q", False,
    ),))
    with pytest.raises(PlannerError, match="ambiguous input and BOLA candidate"):
        planner().parse_decision(
            ObjectiveSpec("Check BOLA"), json.dumps(decision), state_with_collision,
        )


def test_unselected_observed_get_receives_bounded_collection_before_terminal():
    route = observed_account_route()

    class EmptyReceipts:
        def list_receipts(self, _run_id, _candidate_id):
            return ()

    registry = ToolRegistry()
    registry.register_all(ToolSpec(
        name, name, {"type": "object"}, lambda _args, _ctx: "ok",
    ) for name in ("http_request", "auth_context_handoff", "bola_pin_account_list"))
    collect = {
        "action": "continue", "summary": "collect pinned lists", "intents": [{
            "id": "collect", "profile_id": "bola_idor", "intent": "collect lists",
            "task": "Collect lists", "instructions": route.url,
            "max_steps": 8, "max_tool_calls": 8,
            "bola_candidate_id": route.candidate_id,
        }],
        "permission_requests": [
            {"tool": "http_request", "method": "GET",
             "url": "https://bank.example/api/users/me", "max_calls": 2},
            {"tool": "http_request", "method": "GET",
             "url": "https://bank.example/api/accounts", "max_calls": 2},
        ],
        "permission_intents": {"0": ["collect"], "1": ["collect"]},
    }
    model = ScriptedClient([
        text('{"action":"complete","proposed_outcome":"achieved","summary":"done","intents":[]}'),
        text(json.dumps(collect)),
    ])
    decision = Planner(model, registry, bola_routes=BANK_ROUTES,
        bola_list_registry=EmptyReceipts()).decide(
        ObjectiveSpec("Check BOLA", constraints=RunConstraints(
            max_planner_steps_per_round=3,
        )), ExplorationState("run", bola_candidates=(route,)),
    )
    assert decision.action is PlannerAction.CONTINUE
    assert decision.intents[0].bola_candidate_id == route.candidate_id
    assert decision.intents[0].profile_id == "bola_idor"
    assert all(request["method"] == "GET" for request in decision.permission_requests)
    assert route.candidate_id in model.calls[1][0][-1].content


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


def test_plan_profile_rejects_excluded_tool_and_appends_skill(tmp_path, monkeypatch):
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
    # G-2: a tool outside the profile is rejected for reassignment, not silently dropped.
    with pytest.raises(PlannerError, match="tools not allowed by profile reader: other"):
        planner().parse(
            "check", json.dumps({"tasks": [task(tools=["read", "other"], profile_id="reader")]})
        )
    assert not model.calls and not executed
    plan = planner().parse(
        "check", json.dumps({"tasks": [task(tools=["read"], profile_id="reader")]})
    )
    assert harness.run_plan(plan).completed
    messages, schemas = model.calls[0]
    assert "Specialist for first" in messages[0].content
    assert "Read only the assigned evidence." in messages[0].content
    assert [s["function"]["name"] for s in schemas] == ["read"]


def test_xss_proof_intent_selects_specialist_profile():
    registry = ToolRegistry()
    registry.register_all(specs([]))
    registry.register(ToolSpec(
        "xss_verify_reflected", "Verify XSS", {"type": "object"}, lambda _a, _c: "ok"
    ))
    registry.register(ToolSpec(
        "xss_discover_inputs", "Discover XSS inputs", {"type": "object"}, lambda _a, _c: "ok"
    ))
    base = {
        "action": "continue", "summary": "verify one XSS input",
        "intents": [intent_item(intent="verify XSS", profile_id="xss_proof")],
    }
    plan = Planner(ScriptedClient([]), registry)
    proof = plan.parse_decision(ObjectiveSpec("Check XSS"), json.dumps(base))
    assert proof.intents[0].profile_id == "xss_proof"
    assert proof.intents[0].tools == ()
    # The profile, not the planner, supplies tools: a general intent needs no tool list.
    base["intents"][0]["profile_id"] = "general"
    discovery = plan.parse_decision(ObjectiveSpec("Discover XSS inputs"), json.dumps(base))
    assert discovery.intents[0].profile_id == "general"
    assert discovery.intents[0].tools == ()
    base["intents"][0]["tools"] = ["xss_verify_reflected"]
    with pytest.raises(PlannerError, match="invalid decision at intents.0"):
        plan.parse_decision(ObjectiveSpec("Check XSS"), json.dumps(base))


def test_xss_stored_post_parser_checks_observed_candidate_write_path():
    names = (
        "http_request", "http_send", "xss_probe_plan",
        "xss_browser_observe_stored_generic", "xss_verify_stored_generic",
    )
    registry = ToolRegistry()
    registry.register_all(
        # http_send is mutating in the real registry; the planner validator applies the
        # approval gate's tool/method rules, so a read-only stub could not take POST.
        ToolSpec(name, name, {"type": "object"}, lambda _a, _c: "ok",
                 mutating=name == "http_send")
        for name in names
    )
    plan = Planner(ScriptedClient([]), registry)
    candidate = XssInputCandidate(
        candidate_id="post-q", method="POST", url="https://site.test/profile/save",
        location="form_body", parameter="q", requires_approval=True,
    )
    state = ExplorationState(run_id="run", input_candidates=(candidate,))
    spec = ObjectiveSpec("Check stored XSS", metadata={"goal_kind": "xss_execution"})
    payload = {
        "action": "continue", "summary": "check one stored input",
        "intents": [intent_item(
            id="stored", profile_id="xss_proof", xss_chain="stored_post",
            candidate_id=candidate.candidate_id, target="https://site.test/ui/profile",
            max_steps=7, max_tool_calls=6, intent="verify stored XSS",
        )],
        "permission_requests": [
            {"tool": "http_request", "method": "GET",
             "url": "https://site.test/profile", "max_calls": 2},
            {"tool": "http_send", "method": "POST",
             "url": candidate.url, "max_calls": 1},
        ],
        "permission_intents": {"0": ["stored"], "1": ["stored"]},
    }
    assert plan.parse_decision(spec, json.dumps(payload), state).intents[0].candidate_id == (
        candidate.candidate_id
    )
    payload["permission_requests"][1]["url"] = "https://site.test/other/save"
    with pytest.raises(PlannerError, match="xss_post_approval_missing"):
        plan.parse_decision(spec, json.dumps(payload), state)


def test_xss_proof_task_selects_specialist_profile():
    registry = ToolRegistry()
    registry.register(ToolSpec(
        "xss_verify_reflected", "Verify XSS", {"type": "object"}, lambda _a, _c: "ok"
    ))
    plan = Planner(ScriptedClient([]), registry, snapshot=unrestricted_general_snapshot())
    data = {"tasks": [task(tools=["xss_verify_reflected"])]}
    with pytest.raises(PlannerError, match="requires profile xss_proof"):
        plan.parse("Check XSS", json.dumps(data))
    data["tasks"][0]["profile_id"] = "xss_proof"
    assert plan.parse("Check XSS", json.dumps(data)).tasks[0].profile_id == "xss_proof"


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
    plan = Planner(model, registry, snapshot=unrestricted_general_snapshot()).plan(
        "custom check"
    )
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

    # A single outer code fence is stripped locally (tests/test_planner_intent_repair.py);
    # prose around the JSON, empty text and truncation are still rejected.
    for bad_response in (
        text(""),
        text("Here is the plan: {\"action\":\"complete\",\"summary\":\"done\",\"intents\":[]}"),
        ModelResponse(
            Message("assistant", json.dumps({"action": "complete", "proposed_outcome": "achieved",
                "summary": "x", "intents": []})),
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
                            "profile_id": "general",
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


def test_repeated_capture_graph_page_withdraws_tool_without_extra_budget():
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

    decision = text('{"action":"complete","proposed_outcome":"achieved",'
        '"summary":"No more work","intents":[]}')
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
    assert model.calls[2][1] == []  # capture_graph was the only planner tool.
    notice = model.calls[2][0][-1].content
    assert "page at after=0 was already returned" in notice
    assert "capture_graph is withdrawn" in notice
    # Two tool-call events: the executed read and the skipped re-read (not executed).
    assert [e["data"]["status"] for e in log.of_type(EventType.TOOL_RESULT)] == ["ok", "skipped"]
    assert [
        (e["data"]["name"], e["data"]["reason"])
        for e in log.of_type(EventType.GUARD)
        if e["data"]["kind"] == "planner_tool_withdrawn"
    ] == [("capture_graph", "already_read")]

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
            text('{"action":"complete","proposed_outcome":"achieved",'
                '"summary":"Graph unavailable","intents":[]}'),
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
    # The first failure withdraws capture_graph; the next step has no planner tools.
    assert model.calls[1][1] == model.calls[2][1] == []
    notice = model.calls[1][0][-1].content
    assert "not retried in this planner round" in notice
    assert "does not establish that the graph is empty" in notice
    assert any(
        message.role == "tool"
        and message.tool_call_id == "repeated"
        and "status=skipped" in message.content
        and "does not establish that the graph is empty" in message.content
        for message in model.calls[2][0]
    )
    assert [e["data"]["status"] for e in log.of_type(EventType.TOOL_RESULT)] == [
        "error", "skipped"
    ]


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
        [graph_call, text('{"action":"complete","proposed_outcome":"achieved",'
            '"summary":"Done","intents":[]}')]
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
                "intents": [intent_item(id="baseline", intent="Collect baseline")],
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
            text('{"action":"complete","proposed_outcome":"achieved",'
                '"summary":"No more work","intents":[]}'),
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
    # The stray call is recorded as skipped and never reaches the executor.
    assert [e["data"]["status"] for e in events.of_type(EventType.TOOL_RESULT)] == [
        "ok", "ok", "skipped"
    ]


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


def test_planner_decision_only_step_uses_tool_choice_none_when_supported():
    registry = ToolRegistry(allow_run_archive=True)
    registry.register_all(
        [ToolSpec("capture_graph", "Read graph", {"type": "object"}, lambda _a, _c: "")]
    )

    class Executor:
        def execute(self, call: ToolCall, _context):
            return ToolResult(
                call.id,
                call.name,
                ToolStatus.OK,
                '{"edges":[],"next_after":0,"script_elements_omitted":0}',
            )

    class ToolChoiceRecordingModel:
        def __init__(self, responses, *, supports_tool_choice_none: bool) -> None:
            self._responses = iter(responses)
            self.supports_tool_choice_none = supports_tool_choice_none
            self.calls: list[tuple[list[Message], list[dict], str | None]] = []

        def complete(self, messages, tools, *, tool_choice=None, prompt_cache_key=None):
            self.calls.append((list(messages), list(tools), tool_choice))
            return next(self._responses)

    graph_call = ModelResponse(
        Message(
            "assistant",
            tool_calls=(ToolCall("g1", "capture_graph", {"after": 0, "limit": 5}),),
        ),
        FinishReason.TOOL_CALLS,
    )
    done = text('{"action":"complete","proposed_outcome":"achieved","summary":"done","intents":[]}')
    spec = ObjectiveSpec(
        "Inspect one target",
        constraints=RunConstraints(
            planner_tools=("capture_graph",),
            max_planner_steps_per_round=3,
            max_planner_tool_calls_per_round=1,
        ),
    )

    supported_model = ToolChoiceRecordingModel([graph_call, done], supports_tool_choice_none=True)
    res_supported = Planner(supported_model, registry).decide(spec, executor=Executor())
    assert res_supported.action is PlannerAction.COMPLETE
    assert len(supported_model.calls) == 2
    assert len(supported_model.calls[0][1]) == 1 and supported_model.calls[0][2] is None
    assert supported_model.calls[1][1] == supported_model.calls[0][1]
    assert supported_model.calls[1][2] == "none"

    legacy_model = ToolChoiceRecordingModel([graph_call, done], supports_tool_choice_none=False)
    res_legacy = Planner(legacy_model, registry).decide(spec, executor=Executor())
    assert res_legacy.action is PlannerAction.COMPLETE
    assert len(legacy_model.calls) == 2
    assert len(legacy_model.calls[0][1]) == 1 and legacy_model.calls[0][2] is None
    assert legacy_model.calls[1][1] == []
    assert legacy_model.calls[1][2] is None


# Withdrawal of capture_graph for the rest of a planner round. Holes H1-H2c are from the
# capture_graph cold-start investigation (2026-12-02): before withdrawal, alternating
# arguments re-ran the tool until the round's tool budget was spent (99 of 100 reads).

_ONE_RECORD_PAGE = json.dumps({
    "status": "ok", "is_error": False,
    "edges": [{"relation": "observed_response", "seq": 1}],
    "next_after": 1, "script_elements_omitted": 0,
})
_UNAVAILABLE = '{"status":"unavailable","is_error":true}'


class _GraphExecutor:
    """Records each executed planner tool call; pages map after -> (status, content)."""

    def __init__(self, pages=None, *, error: bool = False) -> None:
        self.pages = pages or {}
        self.error = error
        self.executed: list[tuple[str, object]] = []

    def execute(self, call: ToolCall, _context):
        self.executed.append((call.name, call.arguments))
        if call.name != "capture_graph":
            return ToolResult(call.id, call.name, ToolStatus.OK, "fake reader output")
        if self.error:
            return ToolResult(call.id, call.name, ToolStatus.ERROR, _UNAVAILABLE)
        return ToolResult(
            call.id, call.name, ToolStatus.OK, self.pages[call.arguments.get("after", 0)]
        )

    def graph_reads(self) -> list[object]:
        return [args for name, args in self.executed if name == "capture_graph"]


class _OfferedToolModel:
    """Calls the next scripted tool while it is offered, otherwise returns a decision.

    `stubborn=True` keeps requesting capture_graph even after it is withdrawn.
    """

    def __init__(self, graph_args, *, stubborn=False, other=None, tool_choice_none=None):
        self._graph_args = list(graph_args)
        self._other = other
        self._stubborn = stubborn
        if tool_choice_none is not None:
            self.supports_tool_choice_none = tool_choice_none
        self.calls: list[tuple[list[Message], list[str], str | None]] = []

    def complete(self, messages, tools, *, tool_choice=None, prompt_cache_key=None):
        names = [schema["function"]["name"] for schema in tools]
        self.calls.append((list(messages), names, tool_choice))
        index = len(self.calls)
        if self._graph_args and tool_choice != "none" and (
            "capture_graph" in names or self._stubborn
        ):
            args = self._graph_args.pop(0)
            return ModelResponse(
                Message("assistant", tool_calls=(ToolCall(f"g{index}", "capture_graph", args),)),
                FinishReason.TOOL_CALLS,
            )
        if self._other and self._other in names and tool_choice != "none":
            other, self._other = self._other, None
            return ModelResponse(
                Message("assistant", tool_calls=(ToolCall(f"o{index}", other, {}),)),
                FinishReason.TOOL_CALLS,
            )
        return text('{"action":"complete","proposed_outcome":"achieved",'
            '"summary":"done","intents":[]}')


def _graph_registry(*extra: str) -> ToolRegistry:
    registry = ToolRegistry(allow_run_archive=True)
    registry.register_all(
        [ToolSpec(name, name, {"type": "object"}, lambda _a, _c: "")
         for name in ("capture_graph", *extra)]
    )
    return registry


def _graph_spec(steps: int = 100, calls: int = 100, *extra: str) -> ObjectiveSpec:
    return ObjectiveSpec(
        "Inspect the scoped target",
        constraints=RunConstraints(
            planner_tools=("capture_graph", *extra),
            max_planner_steps_per_round=steps,
            max_planner_tool_calls_per_round=calls,
        ),
    )


def _withdrawals(log: MemoryEventLog) -> list[tuple[str, str]]:
    return [
        (event["data"]["name"], event["data"]["reason"])
        for event in log.of_type(EventType.GUARD)
        if event["data"]["kind"] == "planner_tool_withdrawn"
    ]


_LIMIT_CYCLE = [{"after": 0, "limit": limit} for limit in (5, 4, 3, 2, 1) * 20]
_TWO_ARGS = [{"after": 0, "limit": 5}, {"after": 0, "limit": 4}] * 50
_DEFAULT_SPELLINGS = [{}, {"after": 0}] * 50


@pytest.mark.parametrize(
    ("hole", "error", "graph_args", "steps", "calls", "reason"),
    [
        ("H1 unavailable, limit cycle", True, _LIMIT_CYCLE, 100, 100, "tool_error"),
        ("H1c unavailable, two arguments", True, _TWO_ARGS, 100, 100, "tool_error"),
        ("H2 one-record page, limit 5/4", False, _TWO_ARGS, 100, 100, "already_read"),
        ("H2b {} and after=0", False, _DEFAULT_SPELLINGS, 100, 100, "already_read"),
        ("H2c bank-idor-bola budgets", False, _TWO_ARGS, 30, 20, "already_read"),
    ],
)
@pytest.mark.parametrize("stubborn", [False, True])
def test_capture_graph_holes_execute_once_per_round(
    hole, error, graph_args, steps, calls, reason, stubborn
):
    executor = _GraphExecutor({0: _ONE_RECORD_PAGE}, error=error)
    model = _OfferedToolModel(graph_args, stubborn=stubborn)
    log = MemoryEventLog("r1")
    spec = _graph_spec(steps, calls)

    if stubborn:
        # The model keeps requesting the withdrawn tool. It is never executed again and
        # the round ends after two stray requests instead of spending its step budget.
        with pytest.raises(PlannerError, match="no tools available"):
            Planner(model, _graph_registry()).decide(spec, executor=executor, event_sink=log)
        # Read (or failed read), [re-read withdrawn,] then two stray requests.
        assert len(model.calls) == (3 if error else 4), hole
    else:
        result = Planner(model, _graph_registry()).decide(
            spec, executor=executor, event_sink=log
        )
        assert result.action is PlannerAction.COMPLETE, hole
        # H1/H1c: the read fails once. H2*: one read; the alternate spelling is a re-read.
        expected_steps = 2 if error else 3
        assert (result.planner_steps, result.planner_tool_calls) == (expected_steps, 1), hole
    assert executor.graph_reads() == [graph_args[0]], hole
    assert _withdrawals(log) == [("capture_graph", reason)], hole
    assert model.calls[-1][1] == []  # capture_graph was the only planner tool.


def test_capture_graph_next_page_reads_are_not_withdrawn():
    pages = {
        0: json.dumps({"status": "ok", "is_error": False,
                       "edges": [{"relation": "observed_response", "seq": 3}],
                       "next_after": 3, "script_elements_omitted": 0}),
        3: json.dumps({"status": "ok", "is_error": False,
                       "edges": [{"relation": "observed_response", "seq": 7}],
                       "next_after": 7, "script_elements_omitted": 0}),
        7: json.dumps({"status": "ok", "is_error": False, "edges": [],
                       "next_after": 7, "script_elements_omitted": 0}),
    }
    executor = _GraphExecutor(pages)
    args = [{"after": 0, "limit": 1}, {"after": 3, "limit": 5}, {"after": 7}]
    model = _OfferedToolModel(list(args))
    log = MemoryEventLog("r1")
    result = Planner(model, _graph_registry()).decide(
        _graph_spec(8, 8), executor=executor, event_sink=log
    )

    assert result.action is PlannerAction.COMPLETE
    assert executor.graph_reads() == args
    assert [names for _m, names, _c in model.calls] == [
        ["capture_graph"], ["capture_graph"], ["capture_graph"], []
    ]
    # Only the final empty page withdraws the tool.
    assert _withdrawals(log) == [("capture_graph", "empty_result")]
    notice = model.calls[3][0][-1].content
    assert notice.startswith("capture_graph returned a valid empty page")
    assert "No planner tools remain" in notice


@pytest.mark.parametrize(
    ("error", "graph_args", "reason"),
    [
        (True, [{"after": 0}], "tool_error"),
        (False, [{"after": 0}, {"after": 0, "limit": 2}], "already_read"),
        (False, [{"after": 1}], "empty_result"),
    ],
)
def test_withdrawn_capture_graph_leaves_other_planner_tools(error, graph_args, reason):
    pages = {0: _ONE_RECORD_PAGE, 1: json.dumps({
        "status": "ok", "is_error": False, "edges": [], "next_after": 1,
        "script_elements_omitted": 0,
    })}
    executor = _GraphExecutor(pages, error=error)
    model = _OfferedToolModel(graph_args, other="fake_reader")
    log = MemoryEventLog("r1")
    result = Planner(model, _graph_registry("fake_reader")).decide(
        _graph_spec(8, 8, "fake_reader"), executor=executor, event_sink=log
    )

    assert result.action is PlannerAction.COMPLETE
    assert executor.graph_reads() == graph_args[:1]
    assert ("fake_reader", {}) in executor.executed
    assert _withdrawals(log) == [("capture_graph", reason)]
    withdrawn_step = len(graph_args)
    # After withdrawal only the other tool is offered, and the model is not told to decide.
    assert model.calls[withdrawn_step][1] == ["fake_reader"]
    notice = model.calls[withdrawn_step][0][-1].content
    assert "capture_graph is withdrawn" in notice
    assert "Return the final JSON decision" not in notice


def test_withdrawal_with_tool_choice_none_keeps_full_list_only_when_no_tool_remains():
    executor = _GraphExecutor(error=True)
    model = _OfferedToolModel([{"after": 0}], other="fake_reader", tool_choice_none=True)
    result = Planner(model, _graph_registry("fake_reader")).decide(
        _graph_spec(8, 8, "fake_reader"), executor=executor
    )

    assert result.action is PlannerAction.COMPLETE
    assert [(names, choice) for _m, names, choice in model.calls] == [
        (["capture_graph", "fake_reader"], None),
        # A partial withdrawal cannot be expressed with tool_choice: the tool is removed.
        (["fake_reader"], None),
        (["fake_reader"], None),
    ]
    assert executor.graph_reads() == [{"after": 0}]

    only_graph = _OfferedToolModel([{"after": 0}], stubborn=True, tool_choice_none=True)
    result = Planner(only_graph, _graph_registry()).decide(_graph_spec(8, 8), executor=executor)
    assert result.action is PlannerAction.COMPLETE
    # With no planner tool left, the round's original list is kept for the prompt cache
    # and tool_choice=none blocks every call.
    assert [(names, choice) for _m, names, choice in only_graph.calls] == [
        (["capture_graph"], None), (["capture_graph"], "none"),
    ]


def test_capture_graph_error_is_not_retried_in_round_but_is_retried_next_round():
    executor = _GraphExecutor(error=True)
    model = _OfferedToolModel([{"after": 0}, {"after": 0, "limit": 2}])
    planner = Planner(model, _graph_registry())
    first = planner.decide(_graph_spec(8, 8), executor=executor)
    assert first.planner_tool_calls == 1
    assert executor.graph_reads() == [{"after": 0}]

    # Withdrawal is round-local: the same Planner offers capture_graph again next round.
    executor.error = False
    executor.pages = {0: _ONE_RECORD_PAGE}
    first_round_calls = len(model.calls)
    second = planner.decide(_graph_spec(8, 8), executor=executor)
    assert second.planner_tool_calls == 1
    assert model.calls[first_round_calls][1] == ["capture_graph"]
    assert executor.graph_reads() == [{"after": 0}, {"after": 0, "limit": 2}]


# Independent review of the withdrawal fix (2026-12-02): B1-B8 and the retry case are the
# review's probes. The baseline before withdrawal ended B7 after 3 model calls; the first
# withdrawal patch let a tool-free step loop on unknown tool names until the step budget.

_EMPTY_PAGE = json.dumps({
    "status": "ok", "is_error": False, "edges": [], "next_after": 0,
    "script_elements_omitted": 0,
})


def _cg(**args):
    return ("capture_graph", args)


class _ScriptedToolModel:
    """Returns scripted tool-call responses in order, then a decision.

    Each item is a list of (name, arguments) calls, or "BAD" for a decision that fails
    validation. Records (offered tool names, tool_choice) for each request.
    """

    def __init__(self, script, *, tool_choice_none=None):
        self._script = list(script)
        if tool_choice_none is not None:
            self.supports_tool_choice_none = tool_choice_none
        self.calls: list[tuple[list[Message], list[str], str | None]] = []

    def complete(self, messages, tools, *, tool_choice=None, prompt_cache_key=None):
        self.calls.append(
            (list(messages), [schema["function"]["name"] for schema in tools], tool_choice)
        )
        index = len(self.calls)
        item = self._script.pop(0) if self._script else None
        if item is None:
            return text('{"action":"complete","proposed_outcome":"achieved",'
                '"summary":"done","intents":[]}')
        if item == "BAD":
            return text('{"action":"bogus"}')
        return ModelResponse(
            Message("assistant", tool_calls=tuple(
                ToolCall(f"c{index}_{n}", name, args) for n, (name, args) in enumerate(item)
            )),
            FinishReason.TOOL_CALLS,
        )


@pytest.mark.parametrize("steps", [100, 8])
def test_tool_free_step_bounds_requests_for_unknown_tool_names(steps):
    # B7/B7b: after capture_graph is withdrawn no planner tool remains. A model that keeps
    # requesting a non-planner tool must hit the decision-only limit, not the step budget.
    executor = _GraphExecutor({0: _EMPTY_PAGE})
    model = _ScriptedToolModel([[_cg()]] + [[("http_request", {"url": "x"})]] * 20)
    log = MemoryEventLog("r1")
    with pytest.raises(PlannerError, match="no tools available") as caught:
        Planner(model, _graph_registry()).decide(
            _graph_spec(steps, steps), executor=executor, event_sink=log
        )

    assert not isinstance(caught.value, PlannerRoundBudgetExhausted)
    assert len(model.calls) == 3
    assert executor.executed == [("capture_graph", {})]
    assert _withdrawals(log) == [("capture_graph", "empty_result")]
    assert [names for _m, names, _c in model.calls] == [["capture_graph"], [], []]


@pytest.mark.parametrize(
    ("steps", "calls", "model_calls", "executed"),
    [
        # Re-review probeA: before the decision-only limit these spent every step (8) or
        # 32 calls; budget spent after one call, then three stray tool requests.
        (100, 1, 4, [("fake_reader", {})]),
        (8, 1, 4, [("fake_reader", {})]),
        # A zero budget: three stray tool requests.
        (8, 0, 3, []),
    ],
)
def test_tool_free_step_after_budget_exhaustion_keeps_budget_stop(
    steps, calls, model_calls, executed
):
    # When the tool-call budget, not withdrawal, removed the tools, the decision-only limit
    # still bounds model calls but stops the round as a budget stop, not a planner error.
    executor = _GraphExecutor({0: _ONE_RECORD_PAGE})
    model = _ScriptedToolModel([[("fake_reader", {})]] * 30)
    with pytest.raises(PlannerRoundBudgetExhausted, match="tool-call budget") as caught:
        Planner(model, _graph_registry("fake_reader")).decide(
            _graph_spec(steps, calls, "fake_reader"), executor=executor
        )
    assert len(model.calls) == model_calls
    assert executor.executed == executed
    assert (caught.value.steps, caught.value.tool_calls) == (model_calls, calls)
    assert caught.value.attempt_limit == steps


@pytest.mark.parametrize("strays", [1, 2])
def test_stray_tool_requests_after_budget_exhaustion_can_still_decide(strays):
    # Re-review probeA: the baseline accepted a decision after stray requests; keep that.
    executor = _GraphExecutor({0: _ONE_RECORD_PAGE})
    model = _ScriptedToolModel([[("fake_reader", {})]] * (1 + strays))
    result = Planner(model, _graph_registry("fake_reader")).decide(
        _graph_spec(8, 1, "fake_reader"), executor=executor
    )
    assert result.action is PlannerAction.COMPLETE
    assert (result.planner_steps, result.planner_tool_calls) == (2 + strays, 1)
    assert executor.executed == [("fake_reader", {})]


def test_mixed_withdrawn_and_offered_requests_do_not_fail_the_round():
    # B8: capture_graph is withdrawn while fake_reader remains. Responses that also call
    # fake_reader are productive; only their withdrawn call is skipped, and none is counted.
    executor = _GraphExecutor({0: _ONE_RECORD_PAGE})
    model = _ScriptedToolModel([
        [_cg()], [_cg()],
        [_cg(), ("fake_reader", {})], [_cg(), ("fake_reader", {})], [("fake_reader", {})],
    ])
    log = MemoryEventLog("r1")
    result = Planner(model, _graph_registry("fake_reader")).decide(
        _graph_spec(100, 100, "fake_reader"), executor=executor, event_sink=log
    )

    assert result.action is PlannerAction.COMPLETE
    assert (result.planner_steps, result.planner_tool_calls) == (6, 4)
    assert executor.graph_reads() == [{}]
    assert [name for name, _args in executor.executed].count("fake_reader") == 3
    assert _withdrawals(log) == [("capture_graph", "already_read")]
    assert [names for _m, names, _c in model.calls][2:] == [["fake_reader"]] * 4
    skipped = [
        event["data"]["call_id"] for event in log.of_type(EventType.TOOL_RESULT)
        if event["data"]["status"] == ToolStatus.SKIPPED
    ]
    assert skipped == ["c2_0", "c3_0", "c4_0"]
    assert not [
        event for event in log.of_type(EventType.GUARD)
        if event["data"]["kind"] == "planner_decision_required"
    ]


@pytest.mark.parametrize("tool_choice_none", [None, True])
def test_withdrawn_only_requests_move_round_to_decision_steps(tool_choice_none):
    # Two responses that request only the withdrawn tool while fake_reader remains move the
    # round to tool-free decision steps instead of failing the run.
    executor = _GraphExecutor({0: _ONE_RECORD_PAGE})
    model = _ScriptedToolModel([[_cg()]] * 4, tool_choice_none=tool_choice_none)
    log = MemoryEventLog("r1")
    result = Planner(model, _graph_registry("fake_reader")).decide(
        _graph_spec(100, 100, "fake_reader"), executor=executor, event_sink=log
    )

    assert result.action is PlannerAction.COMPLETE
    assert (result.planner_steps, result.planner_tool_calls) == (5, 1)
    assert executor.executed == [("capture_graph", {})]
    decision_step = (
        (["capture_graph", "fake_reader"], "none") if tool_choice_none else ([], None)
    )
    assert [(names, choice) for _m, names, choice in model.calls] == [
        (["capture_graph", "fake_reader"], None),
        (["capture_graph", "fake_reader"], None),
        (["fake_reader"], None),
        (["fake_reader"], None),
        decision_step,
    ]
    notice = model.calls[4][0][-1].content
    assert notice.startswith("Withdrawn planner tools were requested again")
    assert "No planner tools remain for this round" in notice
    assert [
        (event["data"]["reason"], event["data"]["step"]) for event in log.of_type(EventType.GUARD)
        if event["data"]["kind"] == "planner_decision_required"
    ] == [("withdrawn_tool_requests", 4)]


def test_tool_requests_after_forced_decision_end_with_planner_error():
    executor = _GraphExecutor({0: _ONE_RECORD_PAGE})
    model = _ScriptedToolModel([[_cg()]] * 4 + [[("fake_reader", {})]] * 10)
    with pytest.raises(PlannerError, match="no tools available") as caught:
        Planner(model, _graph_registry("fake_reader")).decide(
            _graph_spec(100, 100, "fake_reader"), executor=executor
        )
    assert not isinstance(caught.value, PlannerRoundBudgetExhausted)
    # Two withdrawn-only responses, then two tool requests in decision-only steps.
    assert len(model.calls) == 6
    assert [names for _m, names, _c in model.calls][4:] == [[], []]
    assert executor.executed == [("capture_graph", {})]


_SEQ_50_PAGE = json.dumps({
    "status": "ok", "is_error": False,
    "edges": [{"relation": "observed_response", "seq": 50}],
    "next_after": 50, "script_elements_omitted": 0,
})
_SEQ_50_END = json.dumps({
    "status": "ok", "is_error": False, "edges": [], "next_after": 50,
    "script_elements_omitted": 0,
})


@pytest.mark.parametrize("stubborn", [False, True])
def test_invented_after_inside_returned_page_is_already_read(stubborn):
    # B1: one record at seq 50. after=1..49 returns the same page as after=0.
    executor = _GraphExecutor({0: _SEQ_50_PAGE})
    model = _OfferedToolModel([{"after": k} for k in range(99)], stubborn=stubborn)
    log = MemoryEventLog("r1")
    if stubborn:
        with pytest.raises(PlannerError, match="no tools available"):
            Planner(model, _graph_registry()).decide(
                _graph_spec(), executor=executor, event_sink=log
            )
        assert len(model.calls) == 4
    else:
        result = Planner(model, _graph_registry()).decide(
            _graph_spec(), executor=executor, event_sink=log
        )
        assert (result.planner_steps, result.planner_tool_calls) == (3, 1)
    assert executor.graph_reads() == [{"after": 0}]
    assert _withdrawals(log) == [("capture_graph", "already_read")]


def test_next_after_of_a_wide_page_is_still_readable():
    # The range rule must not block the legitimate advance to next_after.
    executor = _GraphExecutor({0: _SEQ_50_PAGE, 50: _SEQ_50_END})
    model = _OfferedToolModel([{"after": 0}, {"after": 50}])
    log = MemoryEventLog("r1")
    result = Planner(model, _graph_registry()).decide(
        _graph_spec(), executor=executor, event_sink=log
    )
    assert result.planner_tool_calls == 2
    assert executor.graph_reads() == [{"after": 0}, {"after": 50}]
    assert _withdrawals(log) == [("capture_graph", "empty_result")]


@pytest.mark.parametrize(
    "calls",
    [
        [_cg(after=0), _cg(after=0, limit=4), _cg()],
        [_cg(after=k) for k in range(30)],
    ],
    ids=["same position", "distinct positions inside the page"],
)
def test_capture_graph_calls_in_one_response_follow_the_range_rule(calls):
    # B3: several capture_graph calls in one response execute once.
    executor = _GraphExecutor({0: _SEQ_50_PAGE})
    model = _ScriptedToolModel([calls])
    log = MemoryEventLog("r1")
    result = Planner(model, _graph_registry()).decide(
        _graph_spec(), executor=executor, event_sink=log
    )
    assert (result.planner_steps, result.planner_tool_calls) == (2, 1)
    assert executor.graph_reads() == [{"after": 0}]
    assert _withdrawals(log) == [("capture_graph", "already_read")]
    statuses = [event["data"]["status"] for event in log.of_type(EventType.TOOL_RESULT)]
    assert statuses == [ToolStatus.OK] + [ToolStatus.SKIPPED] * (len(calls) - 1)


def test_withdrawal_survives_decision_validation_retry():
    # retry_probe: a rejected decision makes Planner.decide run another conversation for
    # the same round. The page read before the retry must not be read again after it.
    executor = _GraphExecutor({0: _ONE_RECORD_PAGE})
    model = _ScriptedToolModel([
        [_cg(after=0)], "BAD", [_cg(after=0, limit=4)], [_cg(after=0, limit=3)],
    ])
    log = MemoryEventLog("r1")
    result = Planner(model, _graph_registry()).decide(
        _graph_spec(10, 10), executor=executor, event_sink=log
    )

    assert result.action is PlannerAction.COMPLETE
    assert (result.planner_steps, result.planner_tool_calls) == (5, 1)
    assert executor.graph_reads() == [{"after": 0}]
    assert _withdrawals(log) == [("capture_graph", "already_read")]
    assert [names for _m, names, _c in model.calls] == [
        ["capture_graph"], ["capture_graph"], ["capture_graph"], [], [],
    ]


def test_forced_decision_survives_validation_retry():
    # Re-review probeR: two withdrawn-only requests force a decision; the rejected
    # decision's retry must not offer fake_reader (or capture_graph) again.
    executor = _GraphExecutor({0: _ONE_RECORD_PAGE})
    model = _ScriptedToolModel([[_cg()]] * 4 + ["BAD"])
    log = MemoryEventLog("r1")
    result = Planner(model, _graph_registry("fake_reader")).decide(
        _graph_spec(20, 20, "fake_reader"), executor=executor, event_sink=log
    )
    assert result.action is PlannerAction.COMPLETE
    assert result.planner_steps == 6
    assert executor.executed == [("capture_graph", {})]
    assert [names for _m, names, _c in model.calls] == [
        ["capture_graph", "fake_reader"], ["capture_graph", "fake_reader"],
        ["fake_reader"], ["fake_reader"], [], [],
    ]
    assert len([
        event for event in log.of_type(EventType.GUARD)
        if event["data"]["kind"] == "planner_decision_required"
    ]) == 1


def test_withdrawn_tool_stays_withdrawn_after_validation_retry():
    executor = _GraphExecutor({0: _EMPTY_PAGE})
    model = _ScriptedToolModel([[_cg()], "BAD"])
    log = MemoryEventLog("r1")
    result = Planner(model, _graph_registry()).decide(
        _graph_spec(10, 10), executor=executor, event_sink=log
    )
    assert result.action is PlannerAction.COMPLETE
    assert executor.graph_reads() == [{}]
    # The retry attempt starts without capture_graph.
    assert [names for _m, names, _c in model.calls] == [["capture_graph"], [], []]


@pytest.mark.parametrize(
    ("family", "payload_key"),
    [
        ("bola", "bola_guidance"),
        ("xss", "xss_guidance"),
        ("sqli", "sqli_guidance"),
        ("file_download", "file_download_guidance"),
    ],
)
def test_planner_guidance_metadata_activates_without_objective_keywords(family, payload_key):
    registry = ToolRegistry()
    registry.register_all(specs([]))
    neutral_objective = "Run the configured read-only input-validation check on /api/catalog/items."
    baseline_spec = ObjectiveSpec(neutral_objective)
    baseline_state = ExplorationState("run")
    baseline_payload = json.loads(
        build_decision_messages(
            baseline_spec,
            baseline_state,
            registry,
            LoopLimits(),
            1,
            compute_budgets(baseline_spec, baseline_state, None, None, None),
        )[1].content
    )
    assert payload_key not in baseline_payload

    declared_spec = ObjectiveSpec(
        neutral_objective, metadata={"planner_guidance": family}
    )
    declared_payload = json.loads(
        build_decision_messages(
            declared_spec,
            baseline_state,
            registry,
            LoopLimits(),
            1,
            compute_budgets(declared_spec, baseline_state, None, None, None),
        )[1].content
    )
    assert payload_key in declared_payload
    assert declared_payload[payload_key]


def test_bola_planner_guidance_activates_inventory_gaps_and_engine_gate():
    from base_harness.engine.runtime import _selected_bola_assessment_active
    from base_harness.types import BolaJsCapture

    registry = ToolRegistry()
    registry.register_all(specs([]))
    neutral_objective = "Check account object access controls in the test environment."
    js_summary = IntentExecutionSummary(
        intent_id="discover",
        worker_run_id="w-1",
        round_index=1,
        intent="discover",
        target="https://bank.example/",
        stop_reason=StopReason.COMPLETED,
        final_text="fetched script",
        steps=1,
        tool_calls=1,
        observed_js_captures=(
            BolaJsCapture("tx-js-1", "https://bank.example/assets/app.js"),
        ),
    )
    state = ExplorationState("run", round_index=1, summaries=(js_summary,))

    plain_spec = ObjectiveSpec(neutral_objective)
    plain_payload = json.loads(
        build_decision_messages(
            plain_spec,
            state,
            registry,
            LoopLimits(),
            2,
            compute_budgets(plain_spec, state, None, None, None),
        )[1].content
    )
    assert plain_payload["bola_inventory_gaps"] == []
    capable = frozenset({"general", "bola_idor"})
    assert not _selected_bola_assessment_active(plain_spec, state, capable)
    # Objective words are never read: "IDOR" in the prose does not switch the gate on.
    assert not _selected_bola_assessment_active(ObjectiveSpec("Check IDOR"), state, capable)

    declared_spec = ObjectiveSpec(
        neutral_objective, metadata={"planner_guidance": "bola"}
    )
    declared_payload = json.loads(
        build_decision_messages(
            declared_spec,
            state,
            registry,
            LoopLimits(),
            2,
            compute_budgets(declared_spec, state, None, None, None),
        )[1].content
    )
    assert declared_payload["bola_inventory_gaps"] == [
        {
            "source_intent_id": "discover",
            "source_worker_run_id": "w-1",
            "source_transaction_id": "tx-js-1",
            "url": "https://bank.example/assets/app.js",
        }
    ]
    assert _selected_bola_assessment_active(declared_spec, state, capable)
    # The capability ceiling: a general-only run, an empty set and an unknown set (a planner
    # without a snapshot) never establish the compulsory BOLA gate.
    assert not _selected_bola_assessment_active(declared_spec, state, frozenset({"general"}))
    assert not _selected_bola_assessment_active(declared_spec, state, frozenset())
    assert not _selected_bola_assessment_active(declared_spec, state, None)

    excluded_spec = ObjectiveSpec(
        neutral_objective,
        metadata={"planner_guidance": "bola", "scan_profiles": "sqli_proof"},
    )
    assert not _selected_bola_assessment_active(excluded_spec, state, capable)


# --- planner/tool decoupling: the profile, not the planner, supplies worker tools ----------


def _registry_of(*names):
    registry = ToolRegistry()
    registry.register_all(
        ToolSpec(name, name, {"type": "object"}, lambda _args, _ctx: "ok") for name in names
    )
    return registry


def _decoupled_planner(*names, snapshot=None, **kwargs):
    return Planner(
        ScriptedClient([]),
        _registry_of(*names),
        snapshot=snapshot or unrestricted_general_snapshot(),
        **kwargs,
    )


def _decision_text(*intents, **extra):
    return json.dumps({"action": "continue", "summary": "go", "intents": list(intents), **extra})


def test_decision_payload_rejects_tools_and_missing_profile_and_accepts_profile_only():
    plan = _decoupled_planner("http_request")
    spec = ObjectiveSpec("Check")
    valid = intent_item(profile_id="general")
    decision = plan.parse_decision(spec, _decision_text(valid))
    assert decision.intents[0].tools == ()
    assert decision.intents[0].xss_chain == ""

    with_tools = {**valid, "tools": ["http_request"]}
    with pytest.raises(PlannerError, match="Additional properties are not allowed"):
        plan.parse_decision(spec, _decision_text(with_tools))

    no_profile = {k: v for k, v in valid.items() if k != "profile_id"}
    with pytest.raises(PlannerError, match="'profile_id' is a required property"):
        plan.parse_decision(spec, _decision_text(no_profile))

    # xss_chain belongs to an xss_proof intent only.
    chained = {**valid, "xss_chain": "reflected_get"}
    with pytest.raises(PlannerError, match="xss_chain is only valid on an xss_proof intent: first"):
        plan.parse_decision(spec, _decision_text(chained))

    # ...and is not a schema property at all when xss_proof is not in the run snapshot.
    from base_harness.worker_profiles import restrict_snapshot

    general_only = restrict_snapshot(unrestricted_general_snapshot(), ("general",))
    assert "xss_proof" not in general_only.profiles
    limited = _decoupled_planner("http_request", snapshot=general_only)
    with pytest.raises(PlannerError, match="Additional properties are not allowed"):
        limited.parse_decision(spec, _decision_text(chained))


def test_validate_decision_accepts_empty_and_stamped_tools_and_keeps_stamped():
    plan = _decoupled_planner("http_request", "read_file")
    spec = ObjectiveSpec("Check")
    bare = IntentTask("bare", "look", "Look", "Look", (), 3, 2)
    stamped = IntentTask("stamped", "fetch", "Fetch", "Fetch", ("http_request",), 3, 2)
    decision = PlannerDecision(1, PlannerAction.CONTINUE, "go", (bare, stamped))
    result = plan.validate_decision(spec, decision)
    by_id = {item.id: item for item in result.intents}
    assert by_id["bare"].tools == ()
    assert by_id["stamped"].tools == ("http_request",)


def test_permission_mapping_requires_tool_using_intent_whose_profile_provides_tool():
    # The shipped (restricted) general profile, not the custom-tool unrestricted one.
    plan = _decoupled_planner("http_request", "xss_send_marker_post", snapshot=load_snapshot())
    spec = ObjectiveSpec("Check")
    assert "xss_proof" in plan.snapshot.profiles

    def mapped(tool, intent, method="POST"):
        return _decision_text(
            intent,
            permission_requests=[
                {"tool": tool, "method": method, "url": "https://t.test/a", "max_calls": 1}
            ],
            permission_intents={"0": [intent["id"]]},
        )

    message = "permission request 0 ({}) must map only to tool-using intents whose profile"
    # xss_send_marker_post is not a general-profile tool.
    with pytest.raises(PlannerError, match=message.format("xss_send_marker_post").replace(
        "(", r"\(").replace(")", r"\)"
    )):
        plan.parse_decision(spec, mapped("xss_send_marker_post", intent_item("g")))
    # http_request mapped to a zero-tool-call intent is rejected.
    with pytest.raises(PlannerError, match="permission request 0 .http_request. must map only"):
        plan.parse_decision(
            spec, mapped("http_request", intent_item("zero", max_tool_calls=0), "GET")
        )
    # A tool-free document profile never provides it either.
    summary = intent_item("doc", profile_id="document_summary", max_steps=1, max_tool_calls=0)
    with pytest.raises(PlannerError, match="permission request 0 .http_request. must map only"):
        plan.parse_decision(spec, mapped("http_request", summary, "GET"))
    # The positive control: a tool-using general intent provides http_request.
    ok = plan.parse_decision(spec, mapped("http_request", intent_item("g"), "GET"))
    assert ok.permission_intents == {0: ("g",)}


def test_intent_floor_applies_to_tool_using_profile_intents_only():
    plan = _decoupled_planner(
        "http_request", "read_file", loop_limits=LoopLimits(max_steps=200, max_tool_calls=300)
    )
    spec = ObjectiveSpec(
        "Floor",
        constraints=RunConstraints(
            min_intent_steps=40, min_intent_tool_calls=60,
            # The round's floors share what the run has left (BUG-07 review), so leave room.
            max_total_steps=200, max_total_tool_calls=300,
        ),
    )
    content = _decision_text(
        intent_item("gen", max_steps=5, max_tool_calls=3),
        intent_item("sqli", profile_id="sqli_proof", max_steps=5, max_tool_calls=3),
        intent_item("zero", max_steps=2, max_tool_calls=0),
        intent_item("doc", profile_id="document_comparison", max_steps=2, max_tool_calls=1),
    )
    by_id = {item.id: item for item in plan.parse_decision(spec, content).intents}
    for intent_id in ("gen", "sqli"):
        assert (by_id[intent_id].max_steps, by_id[intent_id].max_tool_calls) == (40, 60)
        assert by_id[intent_id].tools == ()
    # No tool budget, or a profile with only private tools: never floored.
    assert (by_id["zero"].max_steps, by_id["zero"].max_tool_calls) == (2, 0)
    assert (by_id["doc"].max_steps, by_id["doc"].max_tool_calls) == (2, 1)


def test_one_shot_task_tooling_is_unchanged_by_profile_derivation(tmp_path):
    from base_harness.app import _task_tooling
    from base_harness.config import ToolLimits
    from base_harness.policy import DefaultPolicyGuard
    from base_harness.tools import DefaultToolExecutor

    public = _registry_of("read_file")
    executor = DefaultToolExecutor(
        public, DefaultPolicyGuard(PolicyConfig(allowed_hosts=())), ToolLimits()
    )
    snapshot = load_snapshot()
    general = snapshot.profiles["general"]
    # One-shot semantics: an empty task tool list means no public tools.
    catalog, _ = _task_tooling(
        snapshot, general, (), 3, public, executor, derive_from_profile=False
    )
    assert list(catalog.names()) == []
    # ...and a listed tool is granted, exactly as before.
    listed, _ = _task_tooling(
        snapshot, general, ("read_file",), 3, public, executor, derive_from_profile=False
    )
    assert list(listed.names()) == ["read_file"]

    # A Harness built with custom tools still runs one-shot tasks that list them.
    executed = []
    model = ScriptedClient([calls("read"), text("done")])
    harness = Harness(HarnessConfig(log_dir=tmp_path), model=model, tools=specs(executed))
    plan = planner().parse("check", json.dumps({"tasks": [task(tools=["read"])]}))
    assert harness.run_plan(plan).completed
    assert [name for name, _ in executed] == ["read"]
