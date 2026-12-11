"""Offline inquiry discovery lineage and refusal tests."""

from __future__ import annotations

import json
from dataclasses import replace
from datetime import UTC, datetime, timedelta
from types import SimpleNamespace

import pytest

from base_harness.app import _extract_bola_api_candidates
from base_harness.bola_coverage import approved_discovery_get_source_ready
from base_harness.config import PolicyConfig
from base_harness.model import ScriptedClient
from base_harness.planner.planning import Planner
from base_harness.tools import ToolRegistry
from base_harness.tools.builtin.bola import inquiry_discovery
from base_harness.tools.builtin.bola.discovery_seed import ApprovedSeedDetail, ApprovedSeedList
from base_harness.tools.builtin.bola.family_receipts import BolaFamilyReceiptRegistry
from base_harness.tools.builtin.bola.inquiry_discovery import InquiryDiscoverySeedRegistry
from base_harness.tools.builtin.bola.target_routes import BANK_ROUTES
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
    RunConstraints,
    StopReason,
    ToolSpec,
)

ORIGIN = "https://bank.example.test"
ROOT = "run-1"
JS_SOURCE = (
    'function T0(s){const o=s;return `/api${o}`}'
    'function Yy(s,o,f=A0){return `${Gy(f)}${T0(s)}`}'
    'async function To(s,o,{query:f,body:r}={}){return C0(Yy(o,f),T)}'
    'async function Q(s,o,f={}){try{return await To(s,o,f)}catch(r){return To(s,o,f)}}'
    'const ie={accounts:s=>Q("GET","/accounts",{query:{x:s}}),'
    'account:s=>Q("GET",`/accounts/${encodeURIComponent(s)}`)};'
    'const st={inquiries:s=>Q("GET","/inquiries",{query:s}),'
    'inquiry:s=>Q("GET",`/inquiries/${encodeURIComponent(s)}`)}'
)


def capture(worker: str, tx: str, url: str, context: str, body: object) -> dict:
    return {
        "run_id": worker,
        "transaction_id": tx,
        "request": {
            "method": "GET", "url": url, "auth_context_id": context, "query": [],
            "body": {"state": "not_applicable", "text": "", "truncated": False},
        },
        "response": {
            "status": 200,
            "headers": [{"name": "Content-Type", "value": "application/json"}],
            "body": {"state": "captured", "truncated": False, "text": json.dumps(body)},
        },
        "execution": {
            "sent_at": datetime.now(UTC).isoformat(),
            "auth_snapshot_id": "snap-" + context,
            "error": None, "timeout": False, "redirects": [],
            "prepared_request_sha256": "a" * 64,
        },
    }


class Auth:
    def resolve_account_id(self, run: str, origin: str, account: str) -> str:
        return account

    def account_label(self, run: str, origin: str, account: str) -> str:
        return account

    def acquire_account(self, run: str, origin: str, account: str) -> str:
        assert run == ROOT and origin == ORIGIN
        return "ctx-" + account

    def observed_principal_id(self, context: str) -> str:
        return "principal-" + context

    def snapshot_id(self, context: str, url: str) -> str:
        assert url.startswith(ORIGIN)
        return "snap-" + context


class Sink:
    def __init__(self, js_source: str):
        self.js_source = js_source

    def get(self, *, run_id: str, worker_run_id: str, transaction_id: str):
        assert run_id == ROOT
        if (worker_run_id, transaction_id) != ("js-worker", "js-tx"):
            return None
        return SimpleNamespace(
            source="proxy", method="GET", status_code=200,
            url=ORIGIN + "/assets/app.js",
            record={
                "response": {"body": {"state": "captured", "truncated": False,
                                      "text": self.js_source}},
                "execution": {"upstream_dispatched": True, "error": None},
            },
        )


class Store:
    def __init__(self, js_source: str = JS_SOURCE):
        self.traffic_store = Sink(js_source)
        self.records: dict[tuple[str, str], dict] = {}

    def get_worker_binding(self, worker: str):
        return ROOT, "intent-" + worker

    def get(self, worker: str, tx: str):
        return self.records.get((worker, tx))

    def ids(self, worker: str):
        return tuple(tx for owner, tx in self.records if owner == worker)

    def candidate_contains_run_secret(self, worker: str, value: str) -> bool:
        assert worker and value
        return False

    def matches_proxy_response(self, worker: str, tx: str, record: dict, approved):
        return self.records.get((worker, tx)) is record and approved <= datetime.fromisoformat(
            record["execution"]["sent_at"]
        )


def setup(monkeypatch, tmp_path, *, js_source: str = JS_SOURCE):
    store = Store(js_source)
    auth = Auth()
    grants = {}

    def approve(run, worker, method, url, ref):
        assert run == ROOT and method == "GET"
        return grants.get((worker, url, ref))

    registry = InquiryDiscoverySeedRegistry(
        store, auth, approve, db_path=tmp_path / "inquiries.sqlite3",
    )
    monkeypatch.setattr(inquiry_discovery, "attested_capture", lambda *_: True)
    return registry, store, grants


def pin_list(registry, store, grants, account: str, *, principal: str | None = None,
             page: dict | None = None):
    worker, ctx = "list-" + account, "ctx-" + account
    principal = principal or "principal-" + ctx
    object_id = "inq-" + account
    page = page or {
        "items": [{"id": object_id}], "nextCursor": None,
        "totalElements": 1, "size": 20, "totalPages": 1,
    }
    store.records[(worker, "me")] = capture(
        worker, "me", ORIGIN + "/api/users/me", ctx, {"id": principal},
    )
    store.records[(worker, "list")] = capture(
        worker, "list", ORIGIN + "/api/inquiries", ctx, page,
    )
    approved = datetime.now(UTC) - timedelta(seconds=2)
    grants[(worker, ORIGIN + "/api/users/me", "me-ref")] = approved
    grants[(worker, ORIGIN + "/api/inquiries", "list-ref")] = approved
    review = ApprovedSeedList(
        ROOT, worker, account, ctx, "js-worker", "js-tx", "me", "list",
        "me-ref", "list-ref", datetime.now(UTC) + timedelta(minutes=3),
    )
    return registry.pin_list(review)


def test_inquiry_lists_need_two_distinct_subjects_and_object_ids(monkeypatch, tmp_path):
    registry, store, grants = setup(monkeypatch, tmp_path)
    first = pin_list(registry, store, grants, "a")
    second = pin_list(registry, store, grants, "b")
    assert [item.object_id for item in registry.ready_lists(ROOT, "js-tx")] == [
        first.object_id, second.object_id,
    ]
    assert first.detail_url == ORIGIN + "/api/inquiries/inq-a"
    assert len(registry.list_receipts(ROOT)) == 2
    assert registry.db_path is not None and registry.db_path.exists()


def test_inquiry_pair_requires_same_captured_js_source(monkeypatch, tmp_path):
    registry, store, grants = setup(monkeypatch, tmp_path)
    pin_list(registry, store, grants, "a")
    second = pin_list(registry, store, grants, "b")
    registry._lists[second.receipt_id] = replace(
        second, js_source_worker_run_id="other-js-worker",
    )
    assert registry.ready_lists(ROOT, "js-tx") == ()


def test_identity_get_must_precede_inquiry_list(monkeypatch, tmp_path):
    registry, store, grants = setup(monkeypatch, tmp_path)
    monkeypatch.setattr(store, "ids", lambda _worker: ("list", "me"))
    with pytest.raises(ValueError, match="must precede"):
        pin_list(registry, store, grants, "a")
    assert registry.list_receipts(ROOT) == ()


def test_empty_or_partial_inquiry_list_is_not_promoted(monkeypatch, tmp_path):
    registry, store, grants = setup(monkeypatch, tmp_path)
    for page in (
        {"items": [], "nextCursor": None, "totalElements": 0,
         "size": 20, "totalPages": 0},
        {"items": [{"id": "inq-a"}], "nextCursor": "more",
         "totalElements": 2, "size": 20, "totalPages": 2},
    ):
        with pytest.raises(ValueError, match="empty or incomplete"):
            pin_list(registry, store, grants, "a", page=page)
    assert registry.list_receipts(ROOT) == ()


def test_same_subject_or_object_under_two_accounts_is_rejected(monkeypatch, tmp_path):
    registry, store, grants = setup(monkeypatch, tmp_path)
    pin_list(registry, store, grants, "a")
    with pytest.raises(ValueError, match="identity subject mismatch"):
        pin_list(registry, store, grants, "b", principal="principal-ctx-a")
    with pytest.raises(ValueError, match="not distinct"):
        pin_list(registry, store, grants, "b", page={
            "items": [{"id": "inq-a"}], "nextCursor": None,
            "totalElements": 1, "size": 20, "totalPages": 1,
        })
    assert len(registry.list_receipts(ROOT)) == 1


def test_inquiry_js_must_share_grounded_api_wrapper(monkeypatch, tmp_path):
    registry, _store, _grants = setup(monkeypatch, tmp_path, js_source=JS_SOURCE)
    assert registry.list_route_lead(ROOT, "js-worker", "js-tx", ORIGIN)
    changed = JS_SOURCE.replace('inquiries:s=>Q(', 'inquiries:s=>Other(')
    other, _store, _grants = setup(monkeypatch, tmp_path / "other", js_source=changed)
    assert not other.list_route_lead(ROOT, "js-worker", "js-tx", ORIGIN)


def test_detail_must_match_approved_list_id(monkeypatch, tmp_path):
    registry, store, grants = setup(monkeypatch, tmp_path)
    receipt = pin_list(registry, store, grants, "a")
    worker, ctx = "detail-a", "ctx-a"
    store.records[(worker, "detail")] = capture(
        worker, "detail", receipt.detail_url, ctx, {"id": "wrong-id"},
    )
    grants[(worker, receipt.detail_url, "detail-ref")] = datetime.now(UTC)
    review = ApprovedSeedDetail(
        receipt.receipt_id, worker, "detail", "detail-ref",
        datetime.now(UTC) + timedelta(minutes=3),
    )
    with pytest.raises(ValueError, match="detail evidence"):
        registry.pin_detail(review)
    assert registry.eligible(worker, "detail") is None


def test_same_worker_family_source_requires_operator_review_and_exact_gets(
    monkeypatch, tmp_path,
):
    from base_harness.tools.builtin.bola import discovery_seed, family_receipts

    registry, store, grants = setup(monkeypatch, tmp_path)
    receipt = pin_list(registry, store, grants, "a")
    worker, ctx = "family-a", "ctx-a"
    approved = datetime.now(UTC)
    for url, ref in (
        (ORIGIN + "/api/users/me", "family-me"),
        (ORIGIN + "/api/inquiries", "family-list"),
        (receipt.detail_url, "family-detail"),
    ):
        grants[(worker, url, ref)] = approved
    store.records[(worker, "me")] = capture(
        worker, "me", ORIGIN + "/api/users/me", ctx,
        {"id": receipt.observed_principal_id},
    )
    store.records[(worker, "list")] = capture(
        worker, "list", ORIGIN + "/api/inquiries", ctx,
        {"items": [{"id": receipt.object_id}], "nextCursor": None,
         "totalElements": 1, "size": 20, "totalPages": 1},
    )
    store.records[(worker, "detail")] = capture(
        worker, "detail", receipt.detail_url, ctx, {"id": receipt.object_id},
    )
    monkeypatch.setattr(family_receipts, "_attested", lambda *_: True)
    monkeypatch.setattr(discovery_seed, "attested_capture", lambda *_: True)
    monkeypatch.setattr(
        registry, "_durable_detail",
        lambda _run, _worker, _tx, _url, _sha: SimpleNamespace(
            record=store.records[(worker, "detail")],
        ),
    )
    denied = BolaFamilyReceiptRegistry(
        store, Auth(), source_reviewer=lambda _review: False,
    )
    with pytest.raises(ValueError, match="independent normal GET source review"):
        registry.pin_family_source(
            denied, receipt.receipt_id, worker, "me", "list", "detail",
            "family-me", "family-list", "family-detail",
            datetime.now(UTC) + timedelta(minutes=3),
        )
    assert registry.family_candidate_id(ROOT) is None
    assert registry.eligible_ids(worker) == frozenset()

    reviewed = BolaFamilyReceiptRegistry(
        store, Auth(), source_reviewer=lambda _review: True,
        db_path=tmp_path / "family.sqlite3",
    )
    candidate_id, family_receipt_id = registry.pin_family_source(
        reviewed, receipt.receipt_id, worker, "me", "list", "detail",
        "family-me", "family-list", "family-detail",
        datetime.now(UTC) + timedelta(minutes=3),
    )
    assert candidate_id.startswith("bola_")
    assert reviewed.receipt(family_receipt_id).object_id == receipt.object_id
    assert registry.family_candidate_id(ROOT) == candidate_id
    assert registry.eligible_ids(worker) == frozenset({"detail"})
    assert reviewed.source_for_candidate(ROOT, candidate_id) is not None
    candidates, omitted = _extract_bola_api_candidates(
        (), {"detail": store.records[(worker, "detail")]},
        PolicyConfig(allowed_hosts=("bank.example.test",)),
        IntentTask(
            id="source-inquiry", intent="Review inquiry source", task="Capture own detail",
            instructions="Exact approved GET", tools=("http_request",),
            max_steps=8, max_tool_calls=8, profile_id="bola_idor",
        ),
        worker, eligible_discovery_get_ids=registry.eligible_ids(worker),
    )
    assert omitted == 0
    assert len(candidates) == 1
    assert candidates[0].candidate_id == candidate_id
    assert candidates[0].url == ORIGIN + "/api/inquiries/{object}"
    assert approved_discovery_get_source_ready(candidates[0], registry)

    assert denied.list_receipts(ROOT, candidate_id) == ()

    # A second account's own inquiry is captured with the same reviewed family
    # source. The resulting candidate must be schedulable as a distinct worker.
    second = pin_list(registry, store, grants, "b")
    requester_worker, requester_ctx = "family-b", "ctx-b"
    requester_approved = datetime.now(UTC)
    for url, ref in (
        (ORIGIN + "/api/users/me", "requester-me"),
        (ORIGIN + "/api/inquiries", "requester-list"),
        (second.detail_url, "requester-detail"),
    ):
        grants[(requester_worker, url, ref)] = requester_approved
    store.records[(requester_worker, "me")] = capture(
        requester_worker, "me", ORIGIN + "/api/users/me", requester_ctx,
        {"id": second.observed_principal_id},
    )
    store.records[(requester_worker, "list")] = capture(
        requester_worker, "list", ORIGIN + "/api/inquiries", requester_ctx,
        {"items": [{"id": second.object_id}], "nextCursor": None,
         "totalElements": 1, "size": 20, "totalPages": 1},
    )
    store.records[(requester_worker, "detail")] = capture(
        requester_worker, "detail", second.detail_url, requester_ctx,
        {"id": second.object_id},
    )
    second_candidate_id, second_family_receipt = registry.pin_family_source(
        reviewed, second.receipt_id, requester_worker, "me", "list", "detail",
        "requester-me", "requester-list", "requester-detail",
        datetime.now(UTC) + timedelta(minutes=3),
    )
    assert second_candidate_id == candidate_id
    assert reviewed.receipt(second_family_receipt).object_id == second.object_id
    assert reviewed.ready_pair(ROOT, candidate_id, "a", "b") is not None

    tool_registry = ToolRegistry()
    tool_registry.register_all(ToolSpec(
        name, name, {"type": "object"}, lambda _args, _ctx: "unused",
    ) for name in ("http_request", "auth_context_handoff", "bola_verify_case"))
    owner_url = receipt.detail_url
    requester_url = second.detail_url
    proposed = {
        "action": "continue", "summary": "verify reviewed inquiry GET",
        "intents": [{
            "id": "inquiry-case", "profile_id": "bola_idor",
            "intent": "read inquiry", "task": "Compare inquiry authorization",
            "instructions": "Use reviewed receipts and three exact GETs",
            "max_steps": 8, "max_tool_calls": 8,
            "bola_candidate_id": candidate_id,
        }],
        "permission_requests": [
            {"tool": "http_request", "method": "GET", "url": owner_url, "max_calls": 2},
            {"tool": "http_request", "method": "GET", "url": requester_url, "max_calls": 1},
        ],
        "permission_intents": {"0": ["inquiry-case"], "1": ["inquiry-case"]},
    }
    planner = Planner(
        ScriptedClient([ModelResponse(
            Message("assistant", json.dumps(proposed)), FinishReason.STOP,
        )]),
        tool_registry, bola_routes=BANK_ROUTES, bola_family_registry=reviewed,
        bola_discovery_registry=registry,
        operator_family_role_provider=lambda _run, _candidate: ("a", "b"),
    )
    decision = planner.decide(
        ObjectiveSpec("Check BOLA"),
        ExplorationState(ROOT, bola_candidates=tuple(candidates)),
    )
    assert decision.action is PlannerAction.CONTINUE
    assert len(decision.intents) == 1
    assert decision.intents[0].bola_candidate_id == candidate_id
    # T11: a read stage carries exactly the harness-stamped verifier tuple.
    assert decision.intents[0].tools == (
        "http_request", "auth_context_handoff", "bola_verify_case",
    )
    assert planner.pending_family_read_case is not None
    assert planner.pending_family_read_case["owner_receipt_id"] == family_receipt_id
    assert planner.pending_family_read_case["requester_receipt_id"] == second_family_receipt


# --- T11: harness-stamped BOLA stage tools -------------------------------------------------

_STAGE_REGISTRY_TOOLS = (
    "http_request", "http_send", "auth_context_handoff", "bola_seed_account_list",
    "bola_seed_account_detail", "bola_pin_account_list", "bola_verify_case",
)


def _stage_registry() -> ToolRegistry:
    registry = ToolRegistry()
    registry.register_all(ToolSpec(
        name, name, {"type": "object"}, lambda _args, _ctx: "ok",
    ) for name in _STAGE_REGISTRY_TOOLS)
    return registry


def _response(value: dict) -> ModelResponse:
    return ModelResponse(Message("assistant", json.dumps(value)), FinishReason.STOP)


class _StageAuth:
    def verified_account_labels(self, run, origin):
        return {"A": "A", "B": "B"}


class _StageSeeds:
    def list_route_lead(self, run, worker, transaction, origin):
        return True

    def list_receipts(self, run):
        return ()

    def eligible(self, worker, transaction):
        return None


def _lead():

    return BolaApiCandidate(
        "bola_1111111111111111", "GET", "https://bank.example/api/accounts/{object}",
        "javascript", "source", "js-worker", "inventory-call", "js-transaction",
    )


def _list_stage_plan(lead):
    return {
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


def _stage_planner(plans):
    return Planner(
        ScriptedClient([_response(plan) for plan in plans]), _stage_registry(),
        bola_routes=BANK_ROUTES, bola_list_registry=object(), bola_discovery_registry=_StageSeeds(),
        auth_store=_StageAuth(),
    )


_STAGE_SPEC = ObjectiveSpec("Check BOLA", constraints=RunConstraints(
    max_planner_steps_per_round=3, min_intent_steps=0, min_intent_tool_calls=0,
))
_LIST_STAGE_TOOLS = ("http_request", "auth_context_handoff", "bola_seed_account_list")


def _completed(intent_id: str) -> IntentExecutionSummary:
    return IntentExecutionSummary(
        intent_id, "w-" + intent_id, 1, "seed", "", StopReason.COMPLETED, "done", 10, 10,
    )


def test_discovery_stage_intent_is_stamped_with_exactly_the_stage_tools():
    lead = _lead()
    planner = _stage_planner([_list_stage_plan(lead)])
    decision = planner.decide(_STAGE_SPEC, ExplorationState("run", bola_candidates=(lead,)))
    assert decision.action is PlannerAction.CONTINUE
    assert decision.intents[0].tools == _LIST_STAGE_TOOLS
    assert "http_send" not in decision.intents[0].tools
    assert "bola_seed_account_detail" not in decision.intents[0].tools


def test_stamping_skips_tools_missing_from_the_catalog():
    lead = _lead()
    registry = ToolRegistry()
    registry.register_all(ToolSpec(
        name, name, {"type": "object"}, lambda _args, _ctx: "ok",
    ) for name in ("http_request", "auth_context_handoff", "bola_seed_account_list"))
    planner = Planner(
        ScriptedClient([_response(_list_stage_plan(lead))]), registry,
        bola_routes=BANK_ROUTES, bola_list_registry=object(), bola_discovery_registry=_StageSeeds(),
        auth_store=_StageAuth(),
    )
    decision = planner.decide(_STAGE_SPEC, ExplorationState("run", bola_candidates=(lead,)))
    assert decision.intents[0].tools == _LIST_STAGE_TOOLS
    assert planner._present(("http_request", "bola_verify_case")) == ("http_request",)


def test_completed_stage_without_seed_call_is_still_counted_in_stages_done():
    """A stamped stage whose worker never called the seed tool must not be retried forever."""
    lead = _lead()
    first = _stage_planner([_list_stage_plan(lead)]).decide(
        _STAGE_SPEC, ExplorationState("run", bola_candidates=(lead,)),
    )
    state = ExplorationState(
        "run", round_index=1, decisions=(first,), summaries=(_completed("seed-list"),),
        bola_candidates=(lead,),
    )
    blocker = {
        "action": "complete", "proposed_outcome": "incomplete",
        "summary": f"REVIEW {lead.candidate_id}: missing complete approved identity/list "
                   "receipts", "intents": [],
    }
    decision = _stage_planner([blocker]).decide(_STAGE_SPEC, state)
    assert decision.action is PlannerAction.COMPLETE


def test_state_with_planner_authored_tools_yields_the_same_next_stage():
    """A pre-change archive (planner-chosen tools) and a stamped one count the same stage."""
    lead = _lead()
    stamped = _stage_planner([_list_stage_plan(lead)]).decide(
        _STAGE_SPEC, ExplorationState("run", bola_candidates=(lead,)),
    )
    legacy_intent = replace(
        stamped.intents[0],
        tools=("bola_seed_account_list", "http_request", "auth_context_handoff"),
    )
    legacy = replace(stamped, intents=(legacy_intent,))
    blocker = {
        "action": "complete", "proposed_outcome": "incomplete",
        "summary": f"REVIEW {lead.candidate_id}: missing complete approved identity/list "
                   "receipts", "intents": [],
    }
    for decisions in ((stamped,), (legacy,)):
        state = ExplorationState(
            "run", round_index=1, decisions=decisions,
            summaries=(_completed("seed-list"),), bola_candidates=(lead,),
        )
        assert _stage_planner([blocker]).decide(_STAGE_SPEC, state).action is (
            PlannerAction.COMPLETE
        )


def test_validate_decision_preserves_stamped_tools():
    lead = _lead()
    planner = _stage_planner([_list_stage_plan(lead)])
    state = ExplorationState("run", bola_candidates=(lead,))
    decision = planner.decide(_STAGE_SPEC, state)
    assert decision.intents[0].tools == _LIST_STAGE_TOOLS
    validated = planner.validate_decision(_STAGE_SPEC, decision, state)
    assert validated.intents[0].tools == _LIST_STAGE_TOOLS
    assert validated.intents[0].id == decision.intents[0].id
