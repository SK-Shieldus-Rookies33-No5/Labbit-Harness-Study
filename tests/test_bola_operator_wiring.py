"""Out-of-model BOLA inputs are optional and never become model approvals."""

from __future__ import annotations

import json
from datetime import UTC, datetime, timedelta
from types import SimpleNamespace

import pytest

from base_harness.app import (
    Harness,
    _write_bola_family_review_packet,
    _write_bola_operator_review_packet,
)
from base_harness.config import Approval, HarnessConfig, PolicyConfig
from base_harness.errors import PermissionRequestDenied
from base_harness.model import ScriptedClient
from base_harness.tools.builtin.bola.family_receipts import (
    BolaFamilyClaim,
    BolaFamilyReceiptRegistry,
)
from base_harness.tools.builtin.bola.normal_capture import (
    BrowserObservation,
    NormalFlowApproval,
    NormalFlowApprovalLedger,
    browser_observe_normal_request_tool,
)
from base_harness.tools.builtin.bola.observed_post import OperatorPostReviewBook
from base_harness.types import ObjectiveSpec, ToolContext
from tests.test_bola_family_receipts import _claimed_family


def _approve(engine, requests, mapping=None):
    reviewed = engine._permission_gate(requests, mapping)
    if hasattr(reviewed, "grant"):
        reviewed.grant()
        return True
    return reviewed


def test_post_review_book_cannot_be_shared_across_runs():
    book = OperatorPostReviewBook()
    with pytest.raises(ValueError, match="run provider"):
        Harness(HarnessConfig(), model=ScriptedClient([]), operator_post_reviews=book)
    assert book.review_source(SimpleNamespace(run_id="run", call_id="source")) is None


def test_post_review_book_rejects_conflicting_explicit_gate():
    from base_harness.bola_post_gate import BolaPostGate

    with pytest.raises(ValueError, match="conflicts"):
        Harness(
            HarnessConfig(), model=ScriptedClient([]),
            operator_post_reviews=OperatorPostReviewBook(),
            bola_post_gate=BolaPostGate(()),
        )


def test_post_review_provider_is_created_for_exact_run_and_audited(tmp_path):
    supplied = []

    def provider(run_dir, run_id):
        supplied.append((run_dir, run_id))
        return OperatorPostReviewBook(run_dir / "post_reviews.sqlite3", run_id=run_id)

    harness = Harness(
        HarnessConfig(capture_model_exchanges=False), model=ScriptedClient([]),
        operator_post_review_provider=provider,
    )
    engine = harness._build_engine(
        ObjectiveSpec("Check BOLA"), tmp_path, planner_model=None,
        revalidator=None, exporter=None,
    )
    assert supplied == [(tmp_path, tmp_path.name)]
    assert engine._worker._observed_post_gate is not harness._bola_post_gate
    assert engine._worker._observed_post_gate._on_completed_dispatch is not None
    assert (tmp_path / "post_reviews.sqlite3").stat().st_mode & 0o077 == 0


def test_post_review_provider_rejects_another_run_ledger(tmp_path):
    harness = Harness(
        HarnessConfig(capture_model_exchanges=False), model=ScriptedClient([]),
        operator_post_review_provider=lambda run_dir, _run_id: OperatorPostReviewBook(
            run_dir / "post_reviews.sqlite3", run_id="wrong-run"
        ),
    )
    with pytest.raises(ValueError, match="belong to this run"):
        harness._build_engine(
            ObjectiveSpec("Check BOLA"), tmp_path, planner_model=None,
            revalidator=None, exporter=None,
        )


def test_family_registry_has_no_unreviewed_case_by_default(tmp_path):
    harness = Harness(HarnessConfig(capture_model_exchanges=False), model=ScriptedClient([]))
    engine = harness._build_engine(
        ObjectiveSpec("Check BOLA"), tmp_path, planner_model=None,
        revalidator=None, exporter=None,
    )
    registry = engine._worker._bola_family_registry
    assert registry is not None
    assert registry._reviewer is None
    assert registry.list_receipts(tmp_path.name, "candidate") == ()
    assert registry.ready_pair(tmp_path.name, "candidate", "owner", "requester") is None
    assert engine._worker._observed_post_gate._on_completed_dispatch is None


def test_two_discovery_candidates_receive_distinct_exact_get_grants(tmp_path):
    engine = Harness(
        HarnessConfig(
            capture_model_exchanges=False,
            policy=PolicyConfig(allowed_hosts=("bank.test",)),
        ),
        model=ScriptedClient([]),
    )._build_engine(
        ObjectiveSpec("Check BOLA"), tmp_path, planner_model=None,
        revalidator=None, exporter=None,
        permission_reviewer=lambda _requests: True,
    )
    routes = {
        "intent-a": "https://bank.test/api/cards/A1",
        "intent-b": "https://bank.test/api/inquiries/B2",
    }
    engine._planner.pending_bola_cases = {
        intent_id: {"kind": "discovery", "intent_id": intent_id,
                    "exact_urls": {url: 1}}
        for intent_id, url in routes.items()
    }
    requests = tuple(
        {"tool": "http_request", "method": "GET", "url": url, "max_calls": 1}
        for url in routes.values()
    )
    mapping = {0: ("intent-a",), 1: ("intent-b",)}
    guard = engine._worker._executor.guard
    guard.set_worker_intent_resolver({"worker-a": "intent-a", "worker-b": "intent-b"}.get)
    assert _approve(engine, requests, mapping)
    read = engine._worker._registry.get("http_request")
    assert guard.check(read, {"method": "GET", "url": routes["intent-a"]},
                       worker_run_id="worker-a").allowed
    assert not guard.check(read, {
        "method": "GET", "url": routes["intent-a"] + "?extra=1",
    }, worker_run_id="worker-a").allowed
    assert not guard.check(read, {"method": "GET", "url": routes["intent-a"]},
                           worker_run_id="worker-b").allowed
    assert guard.check(read, {"method": "GET", "url": routes["intent-b"]},
                       worker_run_id="worker-b").allowed


def test_two_candidates_cannot_share_one_exact_get_grant(tmp_path):
    engine = Harness(
        HarnessConfig(
            capture_model_exchanges=False,
            policy=PolicyConfig(allowed_hosts=("bank.test",)),
        ), model=ScriptedClient([]),
    )._build_engine(
        ObjectiveSpec("Check BOLA"), tmp_path, planner_model=None,
        revalidator=None, exporter=None,
        permission_reviewer=lambda _requests: True,
    )
    url = "https://bank.test/api/items/1"
    engine._planner.pending_bola_cases = {
        intent_id: {"kind": "discovery", "intent_id": intent_id,
                    "exact_urls": {url: 1}}
        for intent_id in ("intent-a", "intent-b")
    }
    requests = (
        {"tool": "http_request", "method": "GET", "url": url, "max_calls": 1},
        {"tool": "http_request", "method": "GET", "url": url, "max_calls": 1},
    )
    with pytest.raises(PermissionRequestDenied, match="bola_permission_overlap"):
        _approve(engine, requests, {0: ("intent-a",), 1: ("intent-b",)})


def test_family_candidate_denial_preserves_other_receipts_and_claims_once(
    tmp_path, monkeypatch,
):
    cases = {}
    receipts = {}
    sources = {}
    for suffix in ("a", "b"):
        template = f"https://bank.test/api/{suffix}/{{object}}"
        owner_url = f"https://bank.test/api/{suffix}/A1"
        requester_url = f"https://bank.test/api/{suffix}/B2"
        cases[f"intent-{suffix}"] = {
            "kind": "family_read", "intent_id": f"intent-{suffix}",
            "run_id": tmp_path.name, "candidate_id": f"candidate-{suffix}",
            "template": template, "family": suffix,
            "owner_receipt_id": f"owner-{suffix}",
            "requester_receipt_id": f"requester-{suffix}",
            "owner_url": owner_url, "requester_url": requester_url,
            "owner_account_id": "owner", "requester_account_id": "requester",
            "reviewed_read_ref": f"review-{suffix}",
        }
        receipts[f"owner-{suffix}"] = SimpleNamespace(account_id="owner", family=suffix)
        receipts[f"requester-{suffix}"] = SimpleNamespace(
            account_id="requester", family=suffix,
        )
        sources[f"candidate-{suffix}"] = SimpleNamespace(
            review=SimpleNamespace(), reviewed_read_ref=f"review-{suffix}",
            route_template=template,
        )
    monkeypatch.setattr(
        BolaFamilyReceiptRegistry, "receipt",
        lambda _self, receipt_id: receipts.get(receipt_id),
    )
    monkeypatch.setattr(
        BolaFamilyReceiptRegistry, "source_for_candidate",
        lambda _self, _run_id, candidate_id: sources.get(candidate_id),
    )
    claimed = set()
    def claim_pair(_self, run_id, candidate_id, intent_id, owner_id, requester_id, grants):
        if intent_id in claimed:
            raise ValueError("receipt already claimed")
        claimed.add(intent_id)
        case = cases[intent_id]
        return BolaFamilyClaim(
            run_id, candidate_id, case["family"], intent_id, owner_id, requester_id,
            case["owner_url"], case["requester_url"], "ctx-a", "ctx-b", "snap-a",
            "snap-b", "A1", "B2", case["template"], grants,
        )
    monkeypatch.setattr(BolaFamilyReceiptRegistry, "claim_pair", claim_pair)
    monkeypatch.setattr(
        "base_harness.app._write_bola_family_review_packet",
        lambda *_args: None,
    )
    engine = Harness(
        HarnessConfig(
            capture_model_exchanges=False,
            policy=PolicyConfig(allowed_hosts=("bank.test",)),
        ), model=ScriptedClient([]),
    )._build_engine(
        ObjectiveSpec("Check BOLA"), tmp_path, planner_model=None,
        revalidator=None, exporter=None,
        permission_reviewer=lambda approvals: not any(
            "/api/a/" in item.url for item in approvals
        ),
    )
    engine._planner.pending_bola_cases = cases
    def proposal(intent_id):
        case = cases[intent_id]
        return (
            {"tool": "http_request", "method": "GET",
             "url": case["owner_url"], "max_calls": 2},
            {"tool": "http_request", "method": "GET",
             "url": case["requester_url"], "max_calls": 1},
        )
    with pytest.raises(PermissionRequestDenied, match="reviewer_declined"):
        _approve(engine, proposal("intent-a"),
                                {0: ("intent-a",), 1: ("intent-a",)})
    assert claimed == set()
    assert _approve(engine, proposal("intent-b"),
                                   {0: ("intent-b",), 1: ("intent-b",)})
    assert claimed == {"intent-b"}
    with pytest.raises(PermissionRequestDenied, match="family_read_receipt_unavailable"):
        _approve(engine, proposal("intent-b"),
                                {0: ("intent-b",), 1: ("intent-b",)})
    assert claimed == {"intent-b"}


def test_family_exact_permission_commit_requires_bound_roles(tmp_path, monkeypatch):
    calls = []
    candidate = "family-candidate"
    owner_url = "https://bank.test/api/cards/A1"
    requester_url = "https://bank.test/api/cards/B2"
    source = SimpleNamespace(
        reviewed_read_ref="operator-reviewed",
        route_template="https://bank.test/api/cards/{object}",
        review=SimpleNamespace(),
    )
    monkeypatch.setattr(
        BolaFamilyReceiptRegistry, "receipt",
        lambda _self, receipt_id: {
            "receipt-a": SimpleNamespace(account_id="owner", family="cards"),
            "receipt-b": SimpleNamespace(account_id="requester", family="cards"),
        }.get(receipt_id),
    )
    monkeypatch.setattr(
        BolaFamilyReceiptRegistry, "source_for_candidate",
        lambda _self, _run, _candidate: source,
    )
    def claim_pair(_self, *args):
        calls.append(args)
        return BolaFamilyClaim(
            tmp_path.name, candidate, "cards", "case", "receipt-a", "receipt-b",
            owner_url, requester_url, "ctx-a", "ctx-b", "snap-a", "snap-b",
            "A1", "B2", source.route_template, args[5],
        )

    monkeypatch.setattr(BolaFamilyReceiptRegistry, "claim_pair", claim_pair)
    monkeypatch.setattr(
        "base_harness.app._write_bola_family_review_packet",
        lambda _run_dir, _claim, _registry: None,
    )
    harness = Harness(
        HarnessConfig(
            capture_model_exchanges=False,
            policy=PolicyConfig(allowed_hosts=("bank.test",)),
        ),
        model=ScriptedClient([]),
    )
    engine = harness._build_engine(
        ObjectiveSpec("Check BOLA"), tmp_path, planner_model=None,
        revalidator=None, exporter=None,
        permission_reviewer=lambda _requests: True,
    )
    family_case = {
        "run_id": tmp_path.name, "candidate_id": candidate, "intent_id": "case",
        "template": source.route_template, "family": "cards",
        "owner_receipt_id": "receipt-a", "requester_receipt_id": "receipt-b",
        "owner_url": owner_url, "requester_url": requester_url,
        "owner_account_id": "owner", "requester_account_id": "requester",
        "reviewed_read_ref": "operator-reviewed",
    }
    engine._planner.pending_family_read_case = family_case
    grants = (
        {"tool": "http_request", "method": "GET", "url": owner_url, "max_calls": 2},
        {"tool": "http_request", "method": "GET", "url": requester_url, "max_calls": 1},
    )
    wrong = (grants[0], {**grants[1], "max_calls": 2})
    with pytest.raises(PermissionRequestDenied, match="read_case_permission_mismatch"):
        engine._permission_recovery_gate(wrong, lambda grant: (grant(), True)[1], None)
    assert calls == []
    family_case["owner_account_id"] = "wrong-owner"
    with pytest.raises(PermissionRequestDenied, match="family_read_receipt_unavailable"):
        engine._permission_recovery_gate(grants, lambda grant: (grant(), True)[1], None)
    assert calls == []
    family_case["owner_account_id"] = "owner"
    assert engine._permission_recovery_gate(grants, lambda grant: (grant(), True)[1], None)
    assert calls[0][:5] == (
        tmp_path.name, candidate, "case", "receipt-a", "receipt-b",
    )
    assert tuple(item[:3] for item in calls[0][5]) == (
        (owner_url, "GET", 2), (requester_url, "GET", 1),
    )


def test_capture_tool_is_absent_without_trusted_provider(tmp_path):
    harness = Harness(HarnessConfig(capture_model_exchanges=False), model=ScriptedClient([]))
    engine = harness._build_engine(
        ObjectiveSpec("Check BOLA"), tmp_path, planner_model=None,
        revalidator=None, exporter=None,
    )
    assert "bola_observe_normal_request" not in engine._worker._registry.names()
    assert "bola_send_normal_preview" not in engine._worker._registry.names()


def test_preview_sender_needs_separate_exact_read_reviewer(tmp_path):
    ledger = NormalFlowApprovalLedger()
    config = HarnessConfig(
        capture_model_exchanges=False,
        policy=PolicyConfig(allowed_hosts=("bank.test",)),
    )
    def flow_provider(_run_dir, _run_id):
        return ledger, lambda **_kwargs: ()
    without_reviewer = Harness(
        config, model=ScriptedClient([]),
        operator_normal_flow_approval_provider=flow_provider,
    )._build_engine(
        ObjectiveSpec("Check BOLA"), tmp_path, planner_model=None,
        revalidator=None, exporter=None,
    )
    assert "bola_observe_normal_request" in without_reviewer._worker._registry.names()
    assert "bola_send_normal_preview" not in without_reviewer._worker._registry.names()

    with_reviewer = Harness(
        config, model=ScriptedClient([]),
        operator_normal_flow_approval_provider=flow_provider,
        operator_normal_preview_read_reviewer=lambda _preview, _tx: None,
    )._build_engine(
        ObjectiveSpec("Check BOLA"), tmp_path, planner_model=None,
        revalidator=None, exporter=None,
    )
    sender = with_reviewer._worker._registry.get("bola_send_normal_preview")
    denied = sender.handler({"preview_id": "absent"}, ToolContext("worker", "call"))
    assert denied.is_error and "REVIEW" in denied.content
    assert with_reviewer._worker._store.records("worker") == {}


def test_operator_principal_binder_receives_exact_run_store(tmp_path):
    called = []

    def binder_provider(run_dir, run_id, store, auth):
        called.append((run_dir, run_id, store, auth))
        return lambda **_kwargs: False

    engine = Harness(
        HarnessConfig(capture_model_exchanges=False), model=ScriptedClient([]),
        operator_trusted_principal_binder=binder_provider,
    )._build_engine(
        ObjectiveSpec("Check BOLA"), tmp_path, planner_model=None,
        revalidator=None, exporter=None,
    )
    assert len(called) == 1
    assert called[0][:2] == (tmp_path, tmp_path.name)
    assert called[0][2] is engine._worker._store
    assert called[0][3]._transaction_store is engine._worker._store


def test_post_preview_provider_needs_run_book_binder_and_proxy(tmp_path, monkeypatch):
    import base_harness.app as app_module

    captured = []
    original_factory = app_module.bola_send_normal_post_preview_tool

    def sender_factory(*args, **kwargs):
        captured.append(kwargs)
        return original_factory(*args, **kwargs)

    monkeypatch.setattr(app_module, "bola_send_normal_post_preview_tool", sender_factory)

    def book_provider(run_dir, run_id):
        return OperatorPostReviewBook(run_dir / "post_reviews.sqlite3", run_id=run_id)

    def bundle_provider(_run_dir, _run_id, _store, _auth, _book):
        return lambda _preview, _tx: None

    config = HarnessConfig(
        capture_model_exchanges=False,
        policy=PolicyConfig(allowed_hosts=("bank.test",)),
    )
    kwargs = dict(
        model=ScriptedClient([]),
        operator_normal_flow_approval_provider=lambda _dir, _run: (
            NormalFlowApprovalLedger(), lambda **_review: ()
        ),
        operator_normal_preview_read_reviewer=lambda _preview, _tx: None,
        operator_post_review_provider=book_provider,
        operator_trusted_principal_binder=lambda _dir, _run, _store, _auth: (
            lambda **_binding: False
        ),
        operator_post_preview_bundle_provider=bundle_provider,
    )
    (tmp_path / "without-proxy").mkdir()
    (tmp_path / "with-proxy").mkdir()
    (tmp_path / "without-approval").mkdir()
    (tmp_path / "without-binder").mkdir()
    Harness(config, **kwargs)._build_engine(
        ObjectiveSpec("Check BOLA"), tmp_path / "without-proxy",
        planner_model=None, revalidator=None, exporter=None,
    )
    assert captured == []

    without_approval = Harness(config, use_http_proxy=True, **kwargs)._build_engine(
        ObjectiveSpec("Check BOLA"), tmp_path / "without-approval",
        planner_model=None, revalidator=None, exporter=None,
    )
    assert "bola_send_normal_post_preview" not in without_approval._worker._registry.names()
    assert captured == []

    without_binder = Harness(
        config, use_http_proxy=True,
        **{**kwargs, "operator_trusted_principal_binder": None},
    )._build_engine(
        ObjectiveSpec("Check BOLA"), tmp_path / "without-binder",
        planner_model=None, revalidator=None, exporter=None,
        permission_reviewer=lambda _requests: True,
    )
    assert "bola_send_normal_post_preview" not in without_binder._worker._registry.names()
    assert captured == []

    engine = Harness(config, use_http_proxy=True, **kwargs)._build_engine(
        ObjectiveSpec("Check BOLA"), tmp_path / "with-proxy",
        planner_model=None, revalidator=None, exporter=None,
        permission_reviewer=lambda _requests: True,
    )
    assert "bola_send_normal_preview" in engine._worker._registry.names()
    assert "bola_send_normal_post_preview" in engine._worker._registry.names()
    assert callable(captured[-1]["post_bundle_provider"])
    assert captured[-1]["post_review_book"] is not None
    assert callable(captured[-1]["trusted_principal_binder"])
    post_tool = engine._worker._registry.get("bola_send_normal_post_preview")
    assert post_tool.mutating and post_tool.url_params == ("url",)
    args = {
        "preview_id": "private", "url": "https://bank.test/api/cards/D1/alias",
        "method": "POST",
    }
    guard = engine._worker._executor.guard
    assert not guard.check(post_tool, args).allowed
    guard.grant_approval(Approval(
        tool=post_tool.name, method="POST", url=args["url"], max_calls=1,
        approval_ref="exact-post",
    ))
    assert guard.check(post_tool, args).allowed
    assert not guard.check(post_tool, {**args, "url": args["url"] + "-other"}).allowed


def test_harness_capture_with_exact_operator_grants_only_previews(tmp_path, monkeypatch):
    import base_harness.app as app_module

    original_factory = browser_observe_normal_request_tool
    calls = []

    def runner(args, _policy, _timeout, _requests, lease):
        calls.append(args["expected_url"])
        assert lease.consume("POST", args["login_url"])
        assert lease.mark_preview()
        return BrowserObservation(
            method="GET", url=args["expected_url"],
            headers=(("Authorization", "Bearer private-token"),), body=b"",
            status=None, response_headers=(), response_body=b"",
            response_truncated=False, sent=False,
            requests_seen=4, target_requests_seen=1, token="private-token",
        )

    def factory(*args, **kwargs):
        return original_factory(*args, runner=runner, **kwargs)

    monkeypatch.setattr(app_module, "browser_observe_normal_request_tool", factory)
    ledger = NormalFlowApprovalLedger()

    def review(**kwargs):
        now = datetime.now(UTC) + timedelta(minutes=2)
        requests = (*kwargs["allowed_requests"].items(),
                    ((kwargs["preview_method"], kwargs["preview_url"]), 1))
        return tuple(NormalFlowApproval(
            kwargs["run_id"], kwargs["worker_run_id"], kwargs["intent_id"],
            kwargs["approval_ref"], kwargs["account_id"], method, url, count, now,
        ) for (method, url), count in requests)

    harness = Harness(
        HarnessConfig(
            capture_model_exchanges=False,
            policy=PolicyConfig(allowed_hosts=("bank.test",)),
        ),
        model=ScriptedClient([]),
        operator_normal_flow_approval_provider=lambda _run_dir, _run_id: (ledger, review),
    )
    engine = harness._build_engine(
        ObjectiveSpec("Check BOLA"), tmp_path, planner_model=None,
        revalidator=None, exporter=None,
    )
    spec = engine._worker._registry.get("bola_observe_normal_request")
    assert spec.mutating is False and spec.url_params
    args = {
        "login_url": "https://bank.test/api/login",
        "page_url": "https://bank.test/login",
        "action_page_url": "https://bank.test/accounts",
        "expected_url": "https://bank.test/api/accounts/a-1",
        "expected_method": "GET", "user_id": "test-a", "password": "secret",
        "user_selector": "#user", "password_selector": "#password",
        "submit_selector": "#submit", "action_selectors": ["#view"],
        "storage_key": "auth", "token_field": "token",
        "context_label": "owner", "account_id": "test-a", "approval_ref": "op-ref",
    }
    store = engine._worker._store
    with store.worker_binding("worker", tmp_path.name, "intent"):
        denied = spec.handler({**args, "account_id": "other"}, ToolContext("worker", "bad"))
        assert denied.is_error and calls == []
        output = spec.handler(args, ToolContext("worker", "preview"))
    assert not output.is_error and calls == [args["expected_url"]]
    observed = json.loads(output.content)
    assert observed["source_eligible"] is False
    assert observed["bola_role_eligible"] is False
    assert observed["sent"] is False
    assert store.get("worker", "preview") is None
    assert "private-token" not in output.content and "secret" not in output.content


def test_read_review_packet_is_private_observation_not_policy(tmp_path):
    expiry = datetime.now(UTC) + timedelta(minutes=2)
    owner = SimpleNamespace(
        account_id="test2", receipt_id="receipt-a", observed_uuid="uuid-a",
        identity_transaction_id="me-a", list_transaction_id="list-a",
        object_id="A1", source_sha256="a" * 64,
        response_sha256="b" * 64, expires_at=expiry,
    )
    requester = SimpleNamespace(
        account_id="test4", receipt_id="receipt-b", observed_uuid="uuid-b",
        identity_transaction_id="me-b", list_transaction_id="list-b",
        object_id="B2", source_sha256="c" * 64,
        response_sha256="d" * 64, expires_at=expiry,
    )
    claim = SimpleNamespace(
        run_id="run", candidate_id="candidate", intent_id="case",
        owner_receipt_id="receipt-a", requester_receipt_id="receipt-b",
        owner_url="https://bank.test/api/accounts/A1",
        requester_url="https://bank.test/api/accounts/B2",
        approved_grants=(("https://bank.test/api/accounts/A1", "GET", 2, "ref-a"),
                         ("https://bank.test/api/accounts/B2", "GET", 1, "ref-b")),
    )
    receipts = SimpleNamespace(receipt=lambda receipt_id: {
        "receipt-a": owner, "receipt-b": requester,
    }.get(receipt_id))
    path = _write_bola_operator_review_packet(
        tmp_path, claim, receipts, "https://bank.test/api/accounts/{object}"
    )
    assert path is not None and path.stat().st_mode & 0o077 == 0
    assert path.parent.stat().st_mode & 0o077 == 0
    packet = json.loads(path.read_text())
    assert packet["status"] == "observations_only_operator_review_required"
    assert packet["route_template"] == "https://bank.test/api/accounts/{object}"
    assert [account["receipt_id"] for account in packet["accounts"]] == [
        "receipt-a", "receipt-b",
    ]
    assert "owned_object_ids" not in path.read_text()
    assert "Authorization" not in path.read_text()
    assert "Bearer" not in path.read_text()


def test_family_review_packet_v2_is_private_observation_not_policy(tmp_path):
    _traffic, _auth, receipts, claim, manifest = _claimed_family(tmp_path)
    path = _write_bola_family_review_packet(tmp_path, claim, receipts)
    assert path is not None and path.stat().st_mode & 0o077 == 0
    packet = json.loads(path.read_text())
    assert packet["schema_version"] == 2
    assert packet["family"] == "documents"
    assert packet["source_review_ref"] == manifest["source_review_ref"]
    assert [item["role"] for item in packet["accounts"]] == ["owner", "requester"]
    assert all(item["detail_transaction_id"] for item in packet["accounts"])
    assert "owned_object_ids" not in path.read_text()
    assert "delegated_object_ids" not in path.read_text()
    assert "Bearer" not in path.read_text()
