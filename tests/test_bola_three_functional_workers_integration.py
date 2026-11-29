"""Ready BOLA routes keep separate work, grants and evidence."""

import hashlib
import json
from dataclasses import replace
from types import SimpleNamespace

from base_harness.bola_coverage import candidate_attempts, observed_get_candidate_id
from base_harness.model import ScriptedClient
from base_harness.planner.planning import Planner
from base_harness.tools import ToolRegistry
from base_harness.types import (
    BolaApiCandidate,
    BolaReadVerification,
    ExplorationState,
    FinishReason,
    IntentExecutionSummary,
    Message,
    ModelResponse,
    ObjectiveSpec,
    PlannerAction,
    StopReason,
    ToolSpec,
)


def _get(family):
    url = f"https://bank.example/api/{family}/{{object}}"
    tx = f"observed-{family}"
    digest = "a" * 64
    selector = '{"path_index": 2}'
    return BolaApiCandidate(
        observed_get_candidate_id(url, tx, digest, "path", selector, "owner"),
        "GET", url, "observed_get", "discovery", f"source-{family}", tx,
        tx, "path", selector, "owner", digest,
    )


def _post(family):
    url = f"https://bank.example/api/{family}/{{object}}"
    candidate_id = "bola_" + hashlib.sha256(url.encode()).hexdigest()[:16]
    return BolaApiCandidate(
        candidate_id, "POST", url, "javascript", "discovery", "script-worker",
        "js-inventory", "js-source",
    )


class _ReviewedRoutes:
    def source_for_candidate(self, _run, candidate_id):
        family = self._family(candidate_id)
        return SimpleNamespace(
            review=SimpleNamespace(detail_transaction_id=f"observed-{family}",
                                   worker_run_id=f"source-{family}", object_id="owner"),
            family=family, route_template=f"https://bank.example/api/{family}/{{object}}",
            reviewed_read_ref=f"review-{family}",
        )

    def ready_pair(self, _run, candidate_id, _owner, _requester):
        family = self._family(candidate_id)
        root = f"https://bank.example/api/{family}/"
        return SimpleNamespace(
            owner_receipt_id=f"receipt-{family}-owner",
            requester_receipt_id=f"receipt-{family}-requester",
            owner_url=root + "owner", requester_url=root + "requester",
            family=family, route_template=root + "{object}",
            reviewed_read_ref=f"review-{family}",
        )

    def __init__(self, candidates):
        self.families = {item.candidate_id: item.url.split("/api/")[1].split("/")[0]
                         for item in candidates}

    def _family(self, candidate_id):
        return self.families[candidate_id]


def _response(data):
    return ModelResponse(Message("assistant", json.dumps(data)), FinishReason.STOP)


def _catalog():
    registry = ToolRegistry()
    registry.register_all(ToolSpec(name, name, {"type": "object"},
                                   lambda _args, _ctx: "unused")
                          for name in ("http_request", "auth_context_handoff",
                                       "bola_verify_case", "api_inventory", "http_extract"))
    return registry


def test_two_reviewed_gets_run_while_alias_post_lead_stays_unassessed():
    transfer, inquiry = _get("transfers"), _get("inquiries")
    alias = _post("accounts")
    model_plan = {
        "action": "continue", "summary": "verify transfer separately",
        "intents": [{
            "id": "transfer-case", "profile_id": "bola_idor",
            "bola_candidate_id": transfer.candidate_id,
            "intent": "verify transfer detail", "task": "compare transfer objects",
            "instructions": "Use reviewed transfer source", "max_steps": 8,
            "max_tool_calls": 8,
            "tools": ["http_request", "auth_context_handoff", "bola_verify_case"],
        }],
        "permission_requests": [
            {"tool": "http_request", "method": "GET",
             "url": transfer.url.replace("{object}", "owner"), "max_calls": 2},
            {"tool": "http_request", "method": "GET",
             "url": transfer.url.replace("{object}", "requester"), "max_calls": 1},
        ],
        "permission_intents": {"0": ["transfer-case"], "1": ["transfer-case"]},
    }
    planner = Planner(
        ScriptedClient([_response(model_plan)]), _catalog(),
        bola_family_registry=_ReviewedRoutes((transfer, inquiry)),
        operator_family_role_provider=lambda *_: ("account-a", "account-b"),
    )
    first = planner.decide(
        ObjectiveSpec("Check distinct BOLA routes"),
        ExplorationState("run", bola_candidates=(transfer, inquiry, alias)),
    )
    assert first.action is PlannerAction.CONTINUE
    by_candidate = {intent.bola_candidate_id: intent for intent in first.intents}
    assert set(by_candidate) == {transfer.candidate_id, inquiry.candidate_id}
    assert len({intent.id for intent in first.intents}) == 2
    assert set(planner.pending_bola_cases) == {
        by_candidate[transfer.candidate_id].id,
        by_candidate[inquiry.candidate_id].id,
    }
    assert len(first.permission_requests) == 4
    for index, request in enumerate(first.permission_requests):
        assigned = first.permission_intents[index]
        assert len(assigned) == 1
        assert request["method"] == "GET"
        assert request["url"].startswith("https://bank.example/api/")
        assert assigned[0] in planner.pending_bola_cases
        assert (planner.pending_bola_cases[assigned[0]]["family"]
                == request["url"].split("/api/")[1].split("/")[0])
    assert alias.candidate_id not in by_candidate

    summaries = []
    for candidate in (transfer, inquiry):
        intent = by_candidate[candidate.candidate_id]
        owner = candidate.url.replace("{object}", "owner")
        requester = candidate.url.replace("{object}", "requester")
        transactions = tuple(f"{intent.id}-{phase}" for phase in ("owner", "own", "cross"))
        summaries.append(IntentExecutionSummary(
            intent.id, "worker-" + intent.id, 1, intent.intent, candidate.url,
            StopReason.COMPLETED, "REVIEW: verifier evidence collected", 4, 4,
            transaction_ids=transactions,
            bola_read_verifications=(BolaReadVerification(
                "verify-" + intent.id, transactions, (owner, requester, owner),
                candidate.candidate_id,
            ),),
        ))
    state = ExplorationState(
        "run", round_index=1, intents_executed=2,
        bola_candidates=(transfer, inquiry, alias), decisions=(first,),
        summaries=tuple(summaries),
    )
    attempted = candidate_attempts(state)
    assert set(attempted) == {transfer.candidate_id, inquiry.candidate_id}
    assert alias.candidate_id not in attempted

    # One worker cannot complete another route by reusing its verifier record.
    mixed = tuple(summaries[:1] + [replace(
        summaries[1], transaction_ids=summaries[0].transaction_ids,
        bola_read_verifications=summaries[0].bola_read_verifications,
    )])
    mixed_state = ExplorationState(
        "run", round_index=1, intents_executed=2,
        bola_candidates=(transfer, inquiry, alias), decisions=(first,), summaries=mixed,
    )
    assert set(candidate_attempts(mixed_state)) == {transfer.candidate_id}
