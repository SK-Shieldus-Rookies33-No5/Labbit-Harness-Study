"""Deterministic BOLA route message scenarios (planner and worker messages).

Each scenario builds a real planner.planning.Planner with scripted model client(s) and fake
BOLA registries, runs Planner.decide, and records exactly what the model was sent, what the
accepted decision stamped onto its intents, the planner's pending BOLA case state, and the
initial worker messages rendered for the accepted intents.

The checked-in fixture tests/fixtures/bola_route_messages_3dcd473.json was produced from
main@3dcd473 with run_all(); a refactor must reproduce it byte for byte.

Determinism: no clock, uuid or random value reaches a recorded message. Run, intent and
receipt ids are fixed literals, the worker boundary token is a fixed literal, and every
recorded structure is key-sorted by json.dumps(sort_keys=True) at the call site. Nothing is
masked. Helpers here are copied from tests/test_planner.py,
tests/test_bola_route_neutrality.py, tests/test_bola_three_functional_workers_integration.py
rather than imported from other test modules.
"""

from __future__ import annotations

import dataclasses
import enum
import inspect
import json
from collections.abc import Mapping
from types import SimpleNamespace
from typing import Any

from base_harness.bola_coverage import observed_get_candidate_id
from base_harness.model import ScriptedClient
from base_harness.planner.planning import Planner
from base_harness.tools import ToolRegistry
from base_harness.types import (
    BolaApiCandidate,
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
    ToolSpec,
    ToolStatus,
)

WORKER_BOUNDARY = "fixedboundary0000"
ROOT = "https://bank.example"

REQUIRED_SCENARIOS = (
    "discovery_list",
    "discovery_detail",
    "discovery_transactions",
    "discovery_inquiry_list",
    "discovery_inquiry_family_round0",
    "discovery_inquiry_family_round1",
    "list_collection_first_round",
    "list_collection_later_round",
    "pending_get_receipt_pair",
    "pending_get_collection_already_attempted",
    "family_read_case",
    "retry_parse_rejected",
    "retry_discovery_list_budget",
    "retry_list_collection_rejected",
    "discovery_blocker",
    "login_guidance_active",
    "login_guidance_absent",
)

_TOOLS = (
    "http_request", "http_send", "auth_context_handoff", "bola_seed_account_list",
    "bola_seed_account_detail", "bola_seed_account_transactions", "bola_seed_inquiry_list",
    "bola_pin_inquiry_family", "bola_pin_account_list", "bola_verify_case",
)
# BOLA is declared, not inferred from the objective. The planner does not echo
# planner_guidance to the model, so the frozen message bytes are unchanged.
_SPEC = ObjectiveSpec(
    "Check BOLA",
    metadata={"planner_guidance": "bola"},
    constraints=RunConstraints(
        max_planner_steps_per_round=3, min_intent_steps=0, min_intent_tool_calls=0,
    ),
)


# --- fakes (copied from the existing planner tests) ----------------------------------------


def _catalog() -> ToolRegistry:
    registry = ToolRegistry()
    registry.register_all(ToolSpec(
        name, name, {"type": "object"}, lambda _args, _ctx: "ok",
    ) for name in _TOOLS)
    return registry


def _reply(value: Any) -> ModelResponse:
    content = value if isinstance(value, str) else json.dumps(value)
    return ModelResponse(Message("assistant", content), FinishReason.STOP)


def _planner(model: ScriptedClient, **kwargs: Any) -> Planner:
    """Planner with the bank route definitions on both old and new constructor shapes."""
    if "bola_routes" in inspect.signature(Planner.__init__).parameters:
        from base_harness.tools.builtin.bola.target_routes import BANK_ROUTES

        kwargs["bola_routes"] = BANK_ROUTES
    kwargs.setdefault("snapshot", _baseline_snapshot())
    return Planner(model, _catalog(), **kwargs)


# The worker profiles of the pinned baseline (main@3dcd473). The planner's first message lists
# every dispatchable profile, so a profile added later (pentest_oracle) would change bytes the
# frozen fixture cannot describe. The scenarios therefore run with the baseline's profile
# set; the new profile's own planner bytes are covered by tests/test_oracle_profile.py.
BASELINE_PROFILES = (
    "bola_idor", "capture_graph_review", "document_comparison", "document_summary",
    "file_download_proof", "general", "sqli_exposure", "sqli_proof", "xss_proof",
)


def _baseline_snapshot() -> Any:
    from base_harness.worker_profiles import load_snapshot, restrict_snapshot

    return restrict_snapshot(load_snapshot(), BASELINE_PROFILES)


class _Auth:
    def verified_account_labels(self, run, origin):
        return {label: label for label in self.verified_accounts(run, origin)}

    def verified_accounts(self, run, origin):
        assert (run, origin) == ("run", ROOT)
        return ("A", "B")


class _NoReceipts:
    def list_receipts(self, _run_id, _candidate_id):
        return ()


class _PairReceipts:
    def __init__(self, route_url: str):
        self.route_url = route_url

    def list_receipts(self, _run_id, _candidate_id):
        return (
            SimpleNamespace(receipt_id="blr_owner", account_id="A"),
            SimpleNamespace(receipt_id="blr_requester", account_id="B"),
        )

    def derive_pair(self, _run_id, _candidate_id, template, owner_id, requester_id):
        assert template == self.route_url
        assert (owner_id, requester_id) == ("blr_owner", "blr_requester")
        return (template.replace("{object}", "owner-id"),
                template.replace("{object}", "requester-id"))


def _lead(candidate_id: str, path: str) -> BolaApiCandidate:
    return BolaApiCandidate(
        candidate_id, "GET", ROOT + path, "javascript", "source", "js-worker",
        "inventory-call", "js-transaction",
    )


def _account_lead() -> BolaApiCandidate:
    return _lead("bola_1111111111111111", "/api/accounts/{object}")


def _transactions_lead() -> BolaApiCandidate:
    return _lead("bola_2222222222222222", "/api/accounts/{object}/transactions")


def _inquiry_lead() -> BolaApiCandidate:
    return _lead("bola_3333333333333333", "/api/inquiries/{object}")


def _observed_account_route() -> BolaApiCandidate:
    url = ROOT + "/api/accounts/{object}"
    transaction_id = "normal-owner-detail"
    request_hash = "a" * 64
    selector = '{"path_index": 2}'
    return BolaApiCandidate(
        observed_get_candidate_id(url, transaction_id, request_hash, "path", selector,
                                  "owner-id"),
        "GET", url, "observed_get", "normal", "w-normal", "http-normal",
        transaction_id, "path", selector, "owner-id", request_hash,
    )


def _grant(url: str, calls: int) -> dict[str, Any]:
    return {"tool": "http_request", "method": "GET", "url": url, "max_calls": calls}


def _intent(intent_id: str, candidate_id: str, steps: int, calls: int, **extra: Any):
    return {
        "id": intent_id, "profile_id": "bola_idor", "intent": f"intent {intent_id}",
        "task": f"Task {intent_id}", "instructions": f"Instructions {intent_id}",
        "max_steps": steps, "max_tool_calls": calls, "bola_candidate_id": candidate_id,
        **extra,
    }


def _plan(intent_id: str, candidate_id: str, steps: int, calls: int,
          grants: list[dict[str, Any]]) -> dict[str, Any]:
    return {
        "action": "continue", "summary": f"plan {intent_id}",
        "intents": [_intent(intent_id, candidate_id, steps, calls)],
        "permission_requests": grants,
        "permission_intents": {str(i): [intent_id] for i in range(len(grants))},
    }


def _terminal(summary: str) -> dict[str, Any]:
    return {
        "action": "complete", "proposed_outcome": "incomplete", "summary": summary,
        "intents": [], "permission_requests": [], "permission_intents": {},
    }


def _prior(round_index: int, intent_id: str, candidate_id: str, tools: tuple[str, ...],
           *, permission_requests: tuple[dict[str, Any], ...] = ()) -> PlannerDecision:
    return PlannerDecision(
        round_index, PlannerAction.CONTINUE, f"prior {intent_id}",
        (IntentTask(
            intent_id, f"prior {intent_id}", f"Prior {intent_id}", "Prior instructions",
            tools, 8, 8, bola_candidate_id=candidate_id, profile_id="bola_idor",
        ),),
        permission_requests=permission_requests,
    )


def _done(intent_id: str, **extra: Any) -> IntentExecutionSummary:
    return IntentExecutionSummary(
        intent_id, "w-" + intent_id, 1, "prior", "", StopReason.COMPLETED,
        f"{intent_id} finished", 8, 8, **extra,
    )


def _state(*, round_index: int = 0, decisions=(), summaries=(), candidates=()):
    return ExplorationState(
        "run", round_index=round_index, decisions=tuple(decisions),
        summaries=tuple(summaries), bola_candidates=tuple(candidates),
    )


# --- recording ------------------------------------------------------------------------------


def _norm(value: Any) -> Any:
    if isinstance(value, BolaApiCandidate):
        return value.candidate_id
    if dataclasses.is_dataclass(value) and not isinstance(value, type):
        return {f.name: _norm(getattr(value, f.name)) for f in dataclasses.fields(value)}
    if isinstance(value, enum.Enum):
        return value.value
    if isinstance(value, Mapping):
        return {str(k): _norm(v) for k, v in sorted(value.items(), key=lambda i: str(i[0]))}
    if isinstance(value, (set, frozenset)):
        return sorted((_norm(v) for v in value), key=repr)
    if isinstance(value, (list, tuple)):
        return [_norm(v) for v in value]
    if value is None or isinstance(value, (str, int, float, bool)):
        return value
    raise TypeError(f"unrecorded value type {type(value).__name__}")


def _message(message: Message) -> dict[str, Any]:
    record: dict[str, Any] = {"role": message.role, "content": message.content}
    if message.tool_calls or message.tool_call_id or message.name:
        record["tool_calls"] = _norm(message.tool_calls)
        record["tool_call_id"] = message.tool_call_id
        record["name"] = message.name
    return record


def _worker_messages(planner: Planner, intent: IntentTask) -> list[dict[str, Any]]:
    """Initial worker model messages: system prompt parts plus the user task turn.

    Pure re-use of app.py: _LoopIntentWorker.prompt_parts and _build_worker_user_message are
    exactly what execute_intent hands to AgentLoop, whose first messages are [system, user].
    The worker is built without its harness (only the three attributes prompt_parts reads).
    """
    from base_harness.app import _build_worker_user_message, _LoopIntentWorker

    worker = object.__new__(_LoopIntentWorker)
    worker._snapshot = planner.snapshot
    worker._run_notes = []
    worker._prompt_override = None
    parts = worker.prompt_parts(
        intent, planner.snapshot.profiles[intent.profile_id],
        required_work_ids=(), trust_boundary=WORKER_BOUNDARY,
    )
    return [
        {"role": "system", "content": parts.system()},
        {"role": "user", "content": _build_worker_user_message(
            intent.task, boundary=WORKER_BOUNDARY,
        )},
    ]


def _payload_flags(messages: list[Message]) -> dict[str, Any]:
    for message in messages:
        if message.role == "user" and message.content.startswith("{"):
            payload = json.loads(message.content)
            return {"login_guidance_in_payload": "login_guidance" in payload}
    return {"login_guidance_in_payload": None}


def _record(planner: Planner, model: ScriptedClient, state: ExplorationState,
            **decide_kwargs: Any) -> dict[str, Any]:
    record: dict[str, Any] = {}
    try:
        decision = planner.decide(_SPEC, state, **decide_kwargs)
    except Exception as exc:  # recorded verbatim: a refactor must fail identically
        record["error"] = {"type": type(exc).__name__, "message": str(exc)}
        decision = None
    record["model_calls"] = [
        {"messages": [_message(m) for m in messages], "tools": _norm(tools),
         **_payload_flags(messages)}
        for messages, tools in model.calls
    ]
    if decision is not None:
        record["decision"] = {
            "action": decision.action.value,
            "summary": decision.summary,
            "proposed_outcome": decision.proposed_outcome,
            "intents": [{
                "id": i.id, "profile_id": i.profile_id, "tools": list(i.tools),
                "bola_candidate_id": i.bola_candidate_id, "max_steps": i.max_steps,
                "max_tool_calls": i.max_tool_calls, "instructions": i.instructions,
            } for i in decision.intents],
            "permission_requests": _norm(decision.permission_requests),
            "permission_intents": _norm(decision.permission_intents),
        }
        if decision.action is PlannerAction.CONTINUE:
            record["worker_initial_messages"] = {
                i.id: _worker_messages(planner, i) for i in decision.intents
            }
    record["pending_discovery_case"] = _norm(planner.pending_discovery_case)
    record["pending_bola_cases"] = _norm(planner.pending_bola_cases)
    record["pending_read_case"] = _norm(planner.pending_read_case)
    record["pending_family_read_case"] = _norm(planner.pending_family_read_case)
    return record


# --- discovery scenarios --------------------------------------------------------------------


class _AccountSeeds:
    def __init__(self, receipts=()):
        self.receipts = receipts

    def list_route_lead(self, run, worker, transaction, origin):
        assert (run, worker, transaction, origin) == (
            "run", "js-worker", "js-transaction", ROOT)
        return True

    def list_receipts(self, run):
        assert run == "run"
        return self.receipts

    def eligible(self, worker, transaction):
        return None


def _account_receipts():
    return (
        SimpleNamespace(account_id="A", js_transaction_id="js-transaction",
                        object_id="owner-id", receipt_id="seed-A",
                        detail_url=ROOT + "/api/accounts/owner-id"),
        SimpleNamespace(account_id="B", js_transaction_id="js-transaction",
                        object_id="requester-id", receipt_id="seed-B",
                        detail_url=ROOT + "/api/accounts/requester-id"),
    )


_LIST_GRANTS = [_grant(ROOT + "/api/users/me", 2), _grant(ROOT + "/api/accounts", 2)]


def _list_plan(lead, intent_id="seed-list", steps=10, calls=10):
    return _plan(intent_id, lead.candidate_id, steps, calls, _LIST_GRANTS)


def _account_list_planner(replies, seeds=None):
    model = ScriptedClient([_reply(r) for r in replies])
    planner = _planner(
        model, bola_list_registry=object(),
        bola_discovery_registry=seeds or _AccountSeeds(), auth_store=_Auth(),
    )
    return planner, model


def discovery_list():
    lead = _account_lead()
    planner, model = _account_list_planner([_list_plan(lead)])
    return _record(planner, model, _state(candidates=(lead,)))


def discovery_detail():
    lead = _account_lead()
    detail = _plan("seed-detail", lead.candidate_id, 5, 4,
                   [_grant(ROOT + "/api/accounts/owner-id", 1)])
    planner, model = _account_list_planner(
        [detail], _AccountSeeds(_account_receipts()),
    )
    prior = _prior(1, "seed-list", lead.candidate_id,
                   ("http_request", "auth_context_handoff", "bola_seed_account_list"))
    state = _state(round_index=1, decisions=(prior,), summaries=(_done("seed-list"),),
                   candidates=(lead,))
    return _record(planner, model, state)


def discovery_transactions():
    lead = _transactions_lead()
    receipts = (
        SimpleNamespace(
            account_id="A", js_transaction_id="js-transaction", object_id="owner-id",
            auth_context_id="ctx-a", receipt_id="receipt-a",
            transactions_url=ROOT + "/api/accounts/owner-id/transactions"),
        SimpleNamespace(
            account_id="B", js_transaction_id="js-transaction", object_id="requester-id",
            auth_context_id="ctx-b", receipt_id="receipt-b",
            transactions_url=ROOT + "/api/accounts/requester-id/transactions"),
    )

    class Seeds:
        def transactions_route_lead(self, run, worker, transaction, origin):
            assert (run, worker, transaction, origin) == (
                "run", "js-worker", "js-transaction", ROOT)
            return True

        def list_receipts(self, run):
            return receipts

    plan = _plan("seed-transactions", lead.candidate_id, 8, 8,
                 [_grant(r.transactions_url, 1) for r in receipts])
    model = ScriptedClient([_reply(plan)])
    planner = _planner(model, bola_list_registry=object(), bola_discovery_registry=Seeds())
    return _record(planner, model, _state(candidates=(lead,)))


class _InquirySeeds:
    def __init__(self, receipts=(), family_id=None):
        self.receipts = receipts
        self.family_id = family_id

    def inquiry_list_route_lead(self, run, worker, transaction, origin):
        assert (run, worker, transaction, origin) == (
            "run", "js-worker", "js-transaction", ROOT)
        return True

    def inquiry_ready_lists(self, run, transaction):
        assert (run, transaction) == ("run", "js-transaction")
        return self.receipts

    def inquiry_family_candidate_id(self, _run):
        return self.family_id


def _inquiry_receipts():
    return (
        SimpleNamespace(account_id="A", receipt_id="receipt-a", object_id="inq-a",
                        detail_url=ROOT + "/api/inquiries/inq-a"),
        SimpleNamespace(account_id="B", receipt_id="receipt-b", object_id="inq-b",
                        detail_url=ROOT + "/api/inquiries/inq-b"),
    )


def _inquiry_planner(plan, seeds):
    model = ScriptedClient([_reply(plan)])
    planner = _planner(
        model, bola_discovery_registry=seeds, bola_family_registry=object(),
        auth_store=_Auth(),
    )
    return planner, model


def discovery_inquiry_list():
    lead = _inquiry_lead()
    plan = _plan("seed-inquiries", lead.candidate_id, 8, 8,
                 [_grant(ROOT + "/api/users/me", 2), _grant(ROOT + "/api/inquiries", 2)])
    planner, model = _inquiry_planner(plan, _InquirySeeds())
    return _record(planner, model, _state(candidates=(lead,)))


def _family_grants(detail_url):
    return [_grant(ROOT + "/api/users/me", 1), _grant(ROOT + "/api/inquiries", 1),
            _grant(detail_url, 1)]


def discovery_inquiry_family_round0():
    lead = _inquiry_lead()
    receipts = _inquiry_receipts()
    plan = _plan("source-inquiry", lead.candidate_id, 8, 8,
                 _family_grants(receipts[0].detail_url))
    planner, model = _inquiry_planner(plan, _InquirySeeds(receipts))
    return _record(planner, model, _state(candidates=(lead,)))


def discovery_inquiry_family_round1():
    lead = _inquiry_lead()
    receipts = _inquiry_receipts()
    plan = _plan("source-inquiry-b", lead.candidate_id, 8, 8,
                 _family_grants(receipts[1].detail_url))
    planner, model = _inquiry_planner(plan, _InquirySeeds(receipts, "bola_4444444444444444"))
    prior = _prior(1, "source-inquiry", lead.candidate_id,
                   ("http_request", "auth_context_handoff", "bola_pin_inquiry_family"))
    state = _state(round_index=1, decisions=(prior,),
                   summaries=(_done("source-inquiry"),), candidates=(lead,))
    return _record(planner, model, state)


# --- list collection / pending GET ----------------------------------------------------------


def _collection_plan(route, intent_id="from_brief"):
    return _plan(intent_id, route.candidate_id, 8, 8, _LIST_GRANTS_BANK())


def _LIST_GRANTS_BANK():
    return [_grant(ROOT + "/api/users/me", 2), _grant(ROOT + "/api/accounts", 2)]


def list_collection_first_round():
    route = _observed_account_route()
    model = ScriptedClient([_reply(_collection_plan(route))])
    planner = _planner(model, bola_list_registry=_NoReceipts())
    return _record(planner, model, _state(candidates=(route,)))


def _later_state(route, *, with_pin_stage: bool):
    tools = ("http_request",) + (("bola_pin_account_list",) if with_pin_stage else ())
    prior = PlannerDecision(1, PlannerAction.CONTINUE, "list", (IntentTask(
        "old_list", "inspect", "Fetch list", "Use observed list", tools, 3, 2,
        bola_candidate_id=route.candidate_id,
    ),))
    summary = IntentExecutionSummary(
        "old_list", "w-old", 1, "inspect", "", StopReason.COMPLETED, "List only", 2, 2,
        transaction_ids=("list",),
        tool_activities=(ToolActivitySummary(
            "list", "http_request", ToolStatus.OK, ROOT + "/api/accounts"),),
    )
    return _state(round_index=1, decisions=(prior,), summaries=(summary,),
                  candidates=(route,))


def list_collection_later_round():
    route = _observed_account_route()
    model = ScriptedClient([_reply(_collection_plan(route, "later_collect"))])
    planner = _planner(model, bola_list_registry=_NoReceipts())
    return _record(planner, model, _later_state(route, with_pin_stage=False))


def pending_get_collection_already_attempted():
    route = _observed_account_route()
    reply = _terminal(f"REVIEW {route.candidate_id}: missing pinned list receipts")
    model = ScriptedClient([_reply(reply)])
    planner = _planner(model, bola_list_registry=_NoReceipts())
    # the earlier intent carried bola_pin_account_list and completed, so no new collection
    return _record(planner, model, _later_state(route, with_pin_stage=True))


def pending_get_receipt_pair():
    route = _observed_account_route()
    case = _plan("case", route.candidate_id, 8, 8, [
        _grant(ROOT + "/api/accounts/owner-id", 2),
        _grant(ROOT + "/api/accounts/requester-id", 1),
    ])
    model = ScriptedClient([_reply(case)])
    planner = _planner(model, bola_list_registry=_PairReceipts(route.url))
    return _record(planner, model, _later_state(route, with_pin_stage=False))


def family_read_case():
    url = ROOT + "/api/transfers/{object}"
    digest = "a" * 64
    selector = '{"path_index": 2}'
    candidate = BolaApiCandidate(
        observed_get_candidate_id(url, "observed-transfers", digest, "path", selector, "owner"),
        "GET", url, "observed_get", "discovery", "source-transfers", "observed-transfers",
        "observed-transfers", "path", selector, "owner", digest,
    )

    class Reviewed:
        def source_for_candidate(self, _run, _candidate_id):
            return SimpleNamespace(
                review=SimpleNamespace(detail_transaction_id="observed-transfers",
                                       worker_run_id="source-transfers", object_id="owner"),
                family="transfers", route_template=url,
                reviewed_read_ref="review-transfers",
            )

        def ready_pair(self, _run, _candidate_id, _owner, _requester):
            root = ROOT + "/api/transfers/"
            return SimpleNamespace(
                owner_receipt_id="receipt-transfers-owner",
                requester_receipt_id="receipt-transfers-requester",
                owner_url=root + "owner", requester_url=root + "requester",
                family="transfers", route_template=url,
                reviewed_read_ref="review-transfers",
            )

    plan = _plan("transfer-case", candidate.candidate_id, 8, 8, [
        _grant(ROOT + "/api/transfers/owner", 2),
        _grant(ROOT + "/api/transfers/requester", 1),
    ])
    model = ScriptedClient([_reply(plan)])
    planner = _planner(
        model, bola_family_registry=Reviewed(),
        operator_family_role_provider=lambda *_: ("account-a", "account-b"),
    )
    return _record(planner, model, _state(candidates=(candidate,)))


# --- retries and blockers -------------------------------------------------------------------


def retry_parse_rejected():
    route = _observed_account_route()
    model = ScriptedClient([_reply("this is not a json decision"),
                            _reply(_collection_plan(route, "after_parse_retry"))])
    planner = _planner(model, bola_list_registry=_NoReceipts())
    return _record(planner, model, _state(candidates=(route,)))


def retry_discovery_list_budget():
    lead = _account_lead()
    planner, model = _account_list_planner([
        _list_plan(lead, "seed-list-small", steps=7, calls=8), _list_plan(lead),
    ])
    return _record(planner, model, _state(candidates=(lead,)))


def retry_list_collection_rejected():
    route = _observed_account_route()
    guess = {
        "action": "continue", "summary": "verify", "intents": [
            _intent("guess", route.candidate_id, 8, 8, instructions="verify object")],
    }
    model = ScriptedClient([_reply(guess), _reply(_collection_plan(route, "after_retry"))])
    planner = _planner(model, bola_list_registry=_NoReceipts())
    return _record(planner, model, _state(candidates=(route,)))


def discovery_blocker():
    lead = _account_lead()
    reply = _terminal(
        f"REVIEW {lead.candidate_id}: missing complete approved identity/list receipts")
    planner, model = _account_list_planner([reply])
    prior = _prior(1, "seed-list", lead.candidate_id,
                   ("http_request", "auth_context_handoff", "bola_seed_account_list"))
    state = _state(round_index=1, decisions=(prior,), summaries=(_done("seed-list"),),
                   candidates=(lead,))
    return _record(planner, model, state)


# --- login guidance (planner/login_guidance.md) ---------------------------------------------


def login_guidance_active():
    """A prior decision requested browser_login, so _login_guidance_active is true."""
    lead = _account_lead()
    planner, model = _account_list_planner([_list_plan(lead)])
    prior = PlannerDecision(
        1, PlannerAction.CONTINUE, "earlier login round", (),
        permission_requests=({"tool": "browser_login", "url": ROOT + "/login"},),
    )
    state = _state(round_index=1, decisions=(prior,), candidates=(lead,))
    return _record(planner, model, state)


def login_guidance_absent():
    """Same round shape with no login activity: login_guidance stays out of the payload."""
    lead = _account_lead()
    planner, model = _account_list_planner([_list_plan(lead)])
    prior = PlannerDecision(1, PlannerAction.CONTINUE, "earlier round without login", ())
    state = _state(round_index=1, decisions=(prior,), candidates=(lead,))
    return _record(planner, model, state)


SCENARIOS = {name: globals()[name] for name in REQUIRED_SCENARIOS}


def run_all() -> dict[str, Any]:
    """Run every scenario; the result is JSON-serialisable and fully deterministic."""
    return {name: json.loads(json.dumps(build(), sort_keys=True))
            for name, build in SCENARIOS.items()}
