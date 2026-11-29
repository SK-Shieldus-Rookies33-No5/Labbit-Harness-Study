"""Distinct BOLA route scheduling does not promote JavaScript to HTTP proof."""

import hashlib
import json
from types import SimpleNamespace

import pytest

from base_harness.bola_coverage import candidate_attempts, observed_get_candidate_id
from base_harness.engine.runtime import _record_bola_omissions, _RunAccumulator
from base_harness.errors import PlannerError
from base_harness.model import ScriptedClient
from base_harness.planner.bola_queue import distinct_bola_candidates
from base_harness.planner.planning import Planner
from base_harness.tools import ToolRegistry
from base_harness.types import (
    BolaApiCandidate,
    BolaReadVerification,
    ExplorationState,
    FinishReason,
    IntentExecutionSummary,
    IntentTask,
    Message,
    ModelResponse,
    ObjectiveSpec,
    PlannerAction,
    PlannerDecision,
    StopReason,
    ToolSpec,
)


def _candidate(family, *, method="GET", kind="javascript", suffix=""):
    url = f"https://bank.example/api/{family}/{{object}}{suffix}"
    tx = f"tx-{family}"
    digest = "a" * 64
    selector = '{"path_index": 2}'
    candidate_id = (
        observed_get_candidate_id(url, tx, digest, "path", selector, "owner")
        if kind == "observed_get" else
        "bola_" + hashlib.sha256(f"{method}:{url}:{kind}".encode()).hexdigest()[:16]
    )
    return BolaApiCandidate(candidate_id, method, url, kind, "source", "worker",
                            "call", tx, "path", selector, "owner", digest)


def _response(data):
    return ModelResponse(Message("assistant", json.dumps(data)), FinishReason.STOP)


def _catalog():
    catalog = ToolRegistry()
    catalog.register_all(ToolSpec(name, name, {"type": "object"},
                                  lambda _args, _ctx: "unused")
                         for name in ("http_request", "auth_context_handoff",
                                      "bola_verify_case", "api_inventory",
                                      "http_extract", "prepare_e2e_body"))
    return catalog


class _Registry:
    def __init__(self, candidates):
        self.candidates = {candidate.candidate_id: candidate for candidate in candidates}

    def source_for_candidate(self, _run, candidate_id):
        candidate = self.candidates[candidate_id]
        family = candidate.url.split("/api/")[1].split("/")[0]
        return SimpleNamespace(
            review=SimpleNamespace(detail_transaction_id=candidate.source_transaction_id,
                                   worker_run_id=candidate.source_worker_run_id,
                                   object_id=candidate.original_id),
            family=family, route_template=candidate.url,
            reviewed_read_ref=f"review-{family}",
        )

    def ready_pair(self, _run, candidate_id, _owner, _requester):
        candidate = self.candidates[candidate_id]
        family = candidate.url.split("/api/")[1].split("/")[0]
        return SimpleNamespace(
            owner_receipt_id=f"{family}-owner", requester_receipt_id=f"{family}-requester",
            owner_url=candidate.url.replace("{object}", "owner"),
            requester_url=candidate.url.replace("{object}", "requester"),
            family=family, route_template=candidate.url,
            reviewed_read_ref=f"review-{family}",
        )


def test_three_reviewed_get_routes_receive_separate_intents_and_grants():
    candidates = tuple(_candidate(family, kind="observed_get")
                       for family in ("transfers", "aliases", "inquiries"))
    first = candidates[0]
    owner = first.url.replace("{object}", "owner")
    requester = first.url.replace("{object}", "requester")
    plan = {
        "action": "continue", "summary": "verify transfer",
        "intents": [{"id": "first", "profile_id": "bola_idor",
                     "bola_candidate_id": first.candidate_id,
                     "intent": "read transfer", "task": "verify transfer read",
                     "instructions": "Use exact reviewed source", "max_steps": 8,
                     "max_tool_calls": 8,
                     "tools": ["http_request", "auth_context_handoff", "bola_verify_case"]}],
        "permission_requests": [
            {"tool": "http_request", "method": "GET", "url": owner, "max_calls": 2},
            {"tool": "http_request", "method": "GET", "url": requester, "max_calls": 1},
        ],
        "permission_intents": {"0": ["first"], "1": ["first"]},
    }
    planner = Planner(ScriptedClient([_response(plan)]), _catalog(),
                      bola_family_registry=_Registry(candidates),
                      operator_family_role_provider=lambda *_: ("A", "B"))
    decision = planner.decide(ObjectiveSpec("Check BOLA"),
                              ExplorationState("run", bola_candidates=candidates))
    assert decision.action is PlannerAction.CONTINUE
    assert len(decision.intents) == 3
    assert {item.bola_candidate_id for item in decision.intents} == {
        item.candidate_id for item in candidates
    }
    assert len(planner.pending_bola_cases) == 3
    assert len(decision.permission_requests) == 6
    assert all(len(ids) == 1 for ids in decision.permission_intents.values())


def test_three_unready_routes_remain_unassessed_without_empty_workers():
    candidates = (_candidate("transfers", method="POST", suffix="/confirm"),
                  _candidate("aliases", method="POST"),
                  _candidate("inquiries"))
    planner = Planner(ScriptedClient([_response({"action": "complete",
                        "summary": "REVIEW missing normal sources", "intents": [],
                        "proposed_outcome": "incomplete"})]), _catalog())
    decision = planner.decide(ObjectiveSpec("Check BOLA"),
                              ExplorationState("run", bola_candidates=candidates))
    assert decision.action is PlannerAction.COMPLETE
    assert decision.proposed_outcome == "incomplete"
    assert not decision.intents
    assert not decision.permission_requests
    assert not planner.pending_bola_cases


def test_unready_js_leads_do_not_consume_login_or_discovery_intent_budget():
    candidates = tuple(_candidate(f"route{index}") for index in range(18))
    plan = {
        "action": "continue", "summary": "prepare authenticated source collection",
        "intents": [{
            "id": "collect-auth-source", "profile_id": "bola_idor",
            "intent": "collect authenticated source", "task": "inspect current source",
            "instructions": "Continue login and source collection", "max_steps": 5,
            "max_tool_calls": 4, "tools": ["api_inventory"],
        }],
    }
    planner = Planner(ScriptedClient([_response(plan)]), _catalog())
    decision = planner.decide(
        ObjectiveSpec("Check BOLA"), ExplorationState("run", bola_candidates=candidates),
    )
    assert [item.id for item in decision.intents] == ["collect-auth-source"]
    assert not any(item.bola_candidate_id for item in decision.intents)
    assert not decision.permission_requests
    assert not planner.pending_bola_cases


def test_verified_accounts_do_not_turn_javascript_leads_into_empty_workers():
    candidates = (_candidate("accounts"), _candidate("aliases", method="POST"))
    planner = Planner(
        ScriptedClient([_response({
            "action": "complete", "summary": "REVIEW no normal request source",
            "intents": [], "proposed_outcome": "incomplete",
        })]), _catalog(),
        auth_store=SimpleNamespace(verified_accounts=lambda *_: ("A", "B")),
    )
    decision = planner.decide(
        ObjectiveSpec("Check BOLA"), ExplorationState("run", bola_candidates=candidates),
    )
    assert decision.action is PlannerAction.COMPLETE
    assert not decision.intents
    assert not decision.permission_requests
    assert not planner.pending_bola_cases
    assert not candidate_attempts(ExplorationState("run", bola_candidates=candidates))


def test_observed_source_suppresses_duplicate_javascript_route():
    source = _candidate("inquiries", kind="observed_get")
    lead = _candidate("inquiries")
    other = _candidate("transfers", method="POST", suffix="/confirm")
    queue = distinct_bola_candidates(ExplorationState(
        "run", bola_candidates=(lead, source, other)))
    assert [item.candidate_id for item in queue] == [source.candidate_id, other.candidate_id]


def test_completed_review_of_one_route_keeps_other_routes_eligible():
    candidates = (_candidate("transfers", method="POST", suffix="/confirm"),
                  _candidate("aliases", method="POST"), _candidate("inquiries"))
    prior_intent = IntentTask(
        id=f"bola_investigate_{candidates[0].candidate_id[5:]}",
        intent="review transfer", task="review transfer", instructions="source unavailable",
        tools=("api_inventory",), max_steps=5, max_tool_calls=4,
        profile_id="bola_idor", bola_candidate_id=candidates[0].candidate_id,
    )
    state = ExplorationState(
        "run", round_index=1, bola_candidates=candidates,
        decisions=(PlannerDecision(1, PlannerAction.CONTINUE, "investigate",
                                   intents=(prior_intent,)),),
        summaries=(IntentExecutionSummary(
            prior_intent.id, "worker-1", 1, "review transfer", "", StopReason.COMPLETED,
            "REVIEW: missing normal request", 1, 0,
        ),),
    )
    assert {item.candidate_id for item in distinct_bola_candidates(state)} == {
        candidates[1].candidate_id, candidates[2].candidate_id,
    }
    assert not candidate_attempts(state)


def test_later_observed_source_replaces_reviewed_javascript_lead():
    lead = _candidate("inquiries")
    source = _candidate("inquiries", kind="observed_get")
    other = _candidate("aliases", method="POST")
    prior = IntentTask(
        id=f"bola_investigate_{lead.candidate_id[5:]}",
        intent="investigate", task="investigate", instructions="inspect",
        tools=("api_inventory",), max_steps=5, max_tool_calls=4,
        profile_id="bola_idor", bola_candidate_id=lead.candidate_id,
    )
    state = ExplorationState(
        "run", round_index=1, bola_candidates=(lead, source, other),
        decisions=(PlannerDecision(1, PlannerAction.CONTINUE, "investigate",
                                   intents=(prior,)),),
        summaries=(IntentExecutionSummary(
            prior.id, "worker-1", 1, "investigate", "", StopReason.COMPLETED,
            "REVIEW: original request absent", 1, 0,
        ),),
    )
    assert [item.candidate_id for item in distinct_bola_candidates(state)] == [
        source.candidate_id, other.candidate_id,
    ]
    assert not candidate_attempts(state)


def test_duplicate_functional_route_is_rejected_before_dispatch():
    first = _candidate("inquiries")
    duplicate = BolaApiCandidate(
        "bola_ffffffffffffffff", first.method, first.url, "javascript",
        first.source_intent_id, first.source_worker_run_id,
        first.source_call_id, "another-source",
    )
    plan = {"action": "continue", "summary": "two routes", "intents": [
        {"id": f"intent_{index}", "profile_id": "bola_idor",
         "bola_candidate_id": candidate.candidate_id, "intent": "investigate",
         "task": "investigate", "instructions": "inspect", "tools": [],
         "max_steps": 1, "max_tool_calls": 0}
        for index, candidate in enumerate((first, duplicate))
    ]}
    planner = Planner(ScriptedClient([]), _catalog())
    with pytest.raises(PlannerError, match="distinct functional routes"):
        planner.parse_decision(ObjectiveSpec("Check BOLA"), json.dumps(plan),
                               ExplorationState("run", bola_candidates=(first, duplicate)))


def test_fourth_unready_lead_remains_in_queue_without_empty_worker():
    candidates = tuple(_candidate(f"route{index}") for index in range(4))
    prior_intents = tuple(IntentTask(
        id=f"bola_investigate_{candidate.candidate_id[5:]}",
        intent="investigate", task="investigate", instructions="inspect",
        tools=("api_inventory",), max_steps=5, max_tool_calls=4,
        profile_id="bola_idor", bola_candidate_id=candidate.candidate_id,
    ) for candidate in candidates[:3])
    summaries = tuple(IntentExecutionSummary(
        item.id, f"worker-{index}", 1, "investigate", "", StopReason.COMPLETED,
        "REVIEW: no normal source", 1, 0,
    ) for index, item in enumerate(prior_intents))
    state = ExplorationState(
        "run", round_index=1, intents_executed=3, bola_candidates=candidates,
        decisions=(PlannerDecision(1, PlannerAction.CONTINUE, "review",
                                   intents=prior_intents),),
        summaries=summaries,
    )
    planner = Planner(ScriptedClient([_response({"action": "complete",
                        "summary": "REVIEW pending", "intents": [],
                        "proposed_outcome": "incomplete"})]), _catalog())
    decision = planner.decide(ObjectiveSpec("Check BOLA"), state)
    assert [item.candidate_id for item in distinct_bola_candidates(state)] == [
        candidates[3].candidate_id,
    ]
    assert decision.action is PlannerAction.COMPLETE
    assert not decision.intents
    assert not candidate_attempts(state)


def test_single_unready_post_gets_no_empty_worker_or_write():
    candidate = _candidate("aliases", method="POST")
    planner = Planner(ScriptedClient([_response({
        "action": "complete", "summary": "REVIEW missing observed request",
        "intents": [], "proposed_outcome": "incomplete",
    })]), _catalog())
    decision = planner.decide(
        ObjectiveSpec("Check BOLA"), ExplorationState("run", bola_candidates=(candidate,)),
    )
    assert decision.action is PlannerAction.COMPLETE
    assert decision.proposed_outcome == "incomplete"
    assert not decision.intents
    assert not decision.permission_requests
    assert not planner.pending_bola_cases


def test_suppressed_javascript_post_is_reported_as_unassessed_review():
    candidate = _candidate("aliases", method="POST")
    spec = ObjectiveSpec("Check BOLA")
    planner = Planner(ScriptedClient([_response({
        "action": "complete", "summary": "REVIEW missing normal POST source",
        "intents": [], "proposed_outcome": "incomplete",
    })]), _catalog())
    decision = planner.decide(
        spec, ExplorationState("run", bola_candidates=(candidate,)),
    )
    assert not decision.intents
    acc = _RunAccumulator("run", spec)
    acc.decisions.append(decision)
    acc.bola_candidates.append(candidate)
    _record_bola_omissions(acc, spec, 1, "planner_completed")
    assert len(acc.incomplete_work) == 1
    omission = acc.incomplete_work[0]
    assert omission.intent_id == candidate.candidate_id
    assert omission.reason == "bola_candidate_unassessed"
    assert "REVIEW" in omission.detail
    assert "no trustworthy source body" in omission.detail
    assert not candidate_attempts(acc.build_state())


def test_unready_post_does_not_dispatch_browser_or_http_worker():
    candidate = _candidate("aliases", method="POST")
    browser_actions = []
    catalog = ToolRegistry()
    catalog.register_all(ToolSpec(
        name, name, {"type": "object"},
        lambda _args, _ctx, name=name: browser_actions.append(name) or "called",
    ) for name in ("api_inventory", "http_extract", "prepare_e2e_body"))
    planner = Planner(ScriptedClient([_response({
        "action": "complete", "summary": "REVIEW missing normal request",
        "intents": [], "proposed_outcome": "incomplete",
    })]), catalog)
    decision = planner.decide(
        ObjectiveSpec("Check BOLA"), ExplorationState("run", bola_candidates=(candidate,)),
    )
    assert decision.action is PlannerAction.COMPLETE
    assert not decision.intents
    assert not decision.permission_requests
    assert browser_actions == []


def test_invalid_first_read_does_not_end_other_ready_routes():
    candidates = tuple(_candidate(family, kind="observed_get")
                       for family in ("transfers", "aliases", "inquiries"))
    first = candidates[0]
    bad_plan = {
        "action": "continue", "summary": "invalid first route grant",
        "intents": [{"id": "first", "profile_id": "bola_idor",
                     "bola_candidate_id": first.candidate_id,
                     "intent": "read transfer", "task": "verify transfer read",
                     "instructions": "Use reviewed source", "max_steps": 8,
                     "max_tool_calls": 8,
                     "tools": ["http_request", "auth_context_handoff", "bola_verify_case"]}],
        "permission_requests": [
            {"tool": "http_request", "method": "GET",
             "url": "https://bank.example/api/transfers/unobserved", "max_calls": 2},
            {"tool": "http_request", "method": "GET",
             "url": first.url.replace("{object}", "requester"), "max_calls": 1},
        ],
        "permission_intents": {"0": ["first"], "1": ["first"]},
    }
    planner = Planner(ScriptedClient([_response(bad_plan)] * 3), _catalog(),
                      bola_family_registry=_Registry(candidates),
                      operator_family_role_provider=lambda *_: ("A", "B"))
    decision = planner.decide(
        ObjectiveSpec("Check BOLA"), ExplorationState("run", bola_candidates=candidates),
    )
    assert decision.action is PlannerAction.CONTINUE
    assert {item.bola_candidate_id for item in decision.intents} == {
        candidates[1].candidate_id, candidates[2].candidate_id,
    }
    assert len(decision.permission_requests) == 4
    assert all("/transfers/" not in item["url"] for item in decision.permission_requests)
    assert set(planner.pending_bola_cases) == {item.id for item in decision.intents}

    # Round two receives complete verifier records for the two independent routes.
    # The model-rejected source stays REVIEW and is not selected again unchanged.
    summaries = []
    for intent in decision.intents:
        candidate = next(item for item in candidates
                         if item.candidate_id == intent.bola_candidate_id)
        owner_url = candidate.url.replace("{object}", "owner")
        own_url = candidate.url.replace("{object}", "requester")
        tx_ids = tuple(f"{intent.id}-tx-{index}" for index in range(3))
        summaries.append(IntentExecutionSummary(
            intent.id, f"worker-{intent.id}", 1, intent.intent, candidate.url,
            StopReason.COMPLETED, "REVIEW: verifier ran", 8, 8,
            transaction_ids=tx_ids,
            bola_read_verifications=(BolaReadVerification(
                "verify", tx_ids, (owner_url, own_url, owner_url),
                case_id=candidate.candidate_id),),
        ))
    round_two = ExplorationState(
        "run", round_index=1, intents_executed=2,
        bola_candidates=candidates, decisions=(decision,), summaries=tuple(summaries),
    )
    second_planner = Planner(ScriptedClient([_response({
        "action": "complete", "summary": "REVIEW first route planner case rejected",
        "intents": [], "proposed_outcome": "incomplete",
    })]), _catalog(), bola_family_registry=_Registry(candidates),
        operator_family_role_provider=lambda *_: ("A", "B"))
    second = second_planner.decide(ObjectiveSpec("Check BOLA"), round_two)
    assert second.action is PlannerAction.COMPLETE
    assert not second_planner.pending_bola_cases
