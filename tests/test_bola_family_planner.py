"""A reviewed family source and explicit roles gate planner case selection."""

import json
from types import SimpleNamespace

from base_harness.bola_coverage import observed_get_candidate_id
from base_harness.model import ScriptedClient
from base_harness.planner.planning import Planner
from base_harness.tools import ToolRegistry
from base_harness.types import (
    BolaApiCandidate,
    ExplorationState,
    FinishReason,
    Message,
    ModelResponse,
    ObjectiveSpec,
    PlannerAction,
    ToolSpec,
)


def _text(value):
    return ModelResponse(Message("assistant", json.dumps(value)), FinishReason.STOP)


def _candidate(kind="observed_get"):
    url = "https://bank.example/api/orders/{object}"
    tx_id = "tx-order-owner"
    request_hash = "a" * 64
    selector = '{"path_index": 2}'
    return BolaApiCandidate(
        observed_get_candidate_id(url, tx_id, request_hash, "path", selector, "order-a"),
        "GET", url, kind, "normal", "worker-normal", "call-order", tx_id,
        "path", selector, "order-a", request_hash,
    )


class _ReadyRegistry:
    def __init__(self, candidate):
        self.candidate = candidate
        self.roles_seen = []

    def source_for_candidate(self, run_id, candidate_id):
        assert run_id == "run" and candidate_id == self.candidate.candidate_id
        return SimpleNamespace(
            review=SimpleNamespace(
                detail_transaction_id=self.candidate.source_transaction_id,
                worker_run_id=self.candidate.source_worker_run_id,
                object_id=self.candidate.original_id,
            ),
            family="orders", route_template=self.candidate.url,
            reviewed_read_ref="operator-review-1",
        )

    def ready_pair(self, run_id, candidate_id, owner, requester):
        self.roles_seen.append((run_id, candidate_id, owner, requester))
        return SimpleNamespace(
            owner_receipt_id="family-owner", requester_receipt_id="family-requester",
            owner_url="https://bank.example/api/orders/order-a",
            requester_url="https://bank.example/api/orders/order-b",
            family="orders", route_template=self.candidate.url,
            reviewed_read_ref="operator-review-1",
        )


def _plan(candidate, *, owner_url="https://bank.example/api/orders/order-a"):
    return {
        "action": "continue", "summary": "verify reviewed order GET",
        "intents": [{
            "id": "order-case", "profile_id": "bola_idor",
            "intent": "read order", "task": "Compare order authorization",
            "instructions": "Use the reviewed family receipts and three exact GETs",
            "tools": ["http_request", "auth_context_handoff", "bola_verify_case"],
            "max_steps": 8, "max_tool_calls": 8,
            "bola_candidate_id": candidate.candidate_id,
        }],
        "permission_requests": [
            {"tool": "http_request", "method": "GET", "url": owner_url, "max_calls": 2},
            {"tool": "http_request", "method": "GET",
             "url": "https://bank.example/api/orders/order-b", "max_calls": 1},
        ],
        "permission_intents": {"0": ["order-case"], "1": ["order-case"]},
    }


def _planner(responses, candidate, *, roles=True):
    catalog = ToolRegistry()
    catalog.register_all(ToolSpec(
        name, name, {"type": "object"}, lambda _args, _ctx: "unused",
    ) for name in ("http_request", "auth_context_handoff", "bola_verify_case"))
    registry = _ReadyRegistry(candidate)
    planner = Planner(
        ScriptedClient([_text(item) for item in responses]), catalog,
        bola_family_registry=registry,
        operator_family_role_provider=(lambda _run, _candidate: ("A", "B")) if roles else None,
    )
    return planner, registry


def test_family_case_needs_exact_reviewed_pair_and_binds_claim_inputs():
    candidate = _candidate()
    planner, registry = _planner([_plan(candidate)], candidate)
    decision = planner.decide(
        ObjectiveSpec("Check BOLA"), ExplorationState("run", bola_candidates=(candidate,)),
    )
    assert decision.action is PlannerAction.CONTINUE
    assert planner.pending_read_case is None
    assert planner.pending_family_read_case == {
        "run_id": "run", "candidate_id": candidate.candidate_id,
        "intent_id": "order-case", "template": candidate.url,
        "owner_receipt_id": "family-owner", "requester_receipt_id": "family-requester",
        "owner_url": "https://bank.example/api/orders/order-a",
        "requester_url": "https://bank.example/api/orders/order-b",
        "owner_account_id": "A", "requester_account_id": "B",
        "family": "orders", "reviewed_read_ref": "operator-review-1",
    }
    assert candidate.source_transaction_id in decision.intents[0].instructions
    assert candidate.source_request_sha256 in decision.intents[0].instructions
    assert registry.roles_seen == [("run", candidate.candidate_id, "A", "B")]


def test_family_without_trusted_roles_or_with_js_lead_never_arms_case():
    candidate = _candidate()
    complete = {"action": "complete", "proposed_outcome": "achieved",
        "summary": "REVIEW missing operator roles", "intents": []}
    planner, registry = _planner([complete], candidate, roles=False)
    assert planner.decide(
        ObjectiveSpec("Check BOLA"), ExplorationState("run", bola_candidates=(candidate,)),
    ).action is PlannerAction.COMPLETE
    assert planner.pending_family_read_case is None
    assert registry.roles_seen == []

    lead = _candidate("javascript")
    planner, registry = _planner([complete], lead)
    assert planner.decide(
        ObjectiveSpec("Check BOLA"), ExplorationState("run", bola_candidates=(lead,)),
    ).action is PlannerAction.COMPLETE
    assert planner.pending_family_read_case is None
    assert registry.roles_seen == []


def test_family_without_roles_rejects_model_requested_cross_case():
    candidate = _candidate()
    complete = {"action": "complete", "proposed_outcome": "achieved",
        "summary": "REVIEW missing operator roles", "intents": []}
    planner, _registry = _planner([_plan(candidate), complete], candidate, roles=False)
    decision = planner.decide(
        ObjectiveSpec("Check BOLA"), ExplorationState("run", bola_candidates=(candidate,)),
    )
    assert decision.action is PlannerAction.COMPLETE
    assert planner.pending_family_read_case is None


def test_family_case_rejects_unapproved_object_url_before_claim():
    candidate = _candidate()
    bad = _plan(candidate, owner_url="https://bank.example/api/orders/guessed")
    good = _plan(candidate)
    planner, _registry = _planner([bad, good], candidate)
    decision = planner.decide(
        ObjectiveSpec("Check BOLA"), ExplorationState("run", bola_candidates=(candidate,)),
    )
    assert decision.permission_requests[0]["url"] == (
        "https://bank.example/api/orders/order-a"
    )
    assert planner.pending_family_read_case is not None
