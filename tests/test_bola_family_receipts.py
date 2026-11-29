"""Observed normal GETs establish only family-scoped object-ID lineage."""

import hashlib
import json
import shutil
import sqlite3
from concurrent.futures import ThreadPoolExecutor
from dataclasses import replace
from datetime import UTC, datetime, timedelta
from threading import Barrier

import httpx
import pytest

from base_harness.config import ToolLimits
from base_harness.tools.auth import AuthContextStore
from base_harness.tools.builtin.bola.family_receipts import BolaFamilyReceiptRegistry
from base_harness.tools.builtin.bola.operator_proof import OperatorProofRegistry
from base_harness.tools.builtin.common.auth_handoff import auth_context_handoff_tool
from base_harness.tools.builtin.common.http import http_tools
from base_harness.tools.transactions import TransactionStore
from base_harness.types import ToolContext

ORIGIN = "https://bank.test"
TEMPLATE = ORIGIN + "/api/documents/{object}"
PRINCIPALS = {
    "a": "11111111-1111-4111-8111-111111111111",
    "b": "22222222-2222-4222-8222-222222222222",
}
IDS = {"a": "D1", "b": "D2"}


def _setup(
    tmp_path,
    *,
    list_ids=None,
    detail_id=None,
    detail_status=200,
    cache=False,
    browser_observed=False,
    source_reviewer=None,
):
    sent = []

    def respond(request):
        account = request.headers["Authorization"].split()[-1]
        sent.append((account, str(request.url)))
        if request.url.path == "/api/users/me":
            body = {"id": PRINCIPALS[account]}
        elif request.url.path == "/api/documents":
            body = {"items": [{"id": value} for value in (list_ids or [IDS[account]])]}
        else:
            body = {"id": detail_id or request.url.path.rsplit("/", 1)[-1]}
        headers = {"Cache-Control": "public, max-age=30" if cache else "no-store"}
        return httpx.Response(
            detail_status if request.url.path.startswith("/api/documents/") else 200,
            headers=headers,
            json=body,
        )

    traffic, auth = TransactionStore(), AuthContextStore()
    registry = BolaFamilyReceiptRegistry(
        traffic,
        auth,
        source_reviewer=source_reviewer or (lambda _review: True),
        db_path=tmp_path / "private" / "family.sqlite3",
    )
    request = http_tools(
        traffic, ToolLimits(), auth_store=auth, transport=httpx.MockTransport(respond)
    )[0]
    handoff = auth_context_handoff_tool(auth, traffic)
    pinned = {}
    for account in ("a", "b"):
        worker, context = "worker-" + account, "ctx-" + account
        traffic.bind_worker(worker, "run", "collect-" + account)
        auth.register(context, origin=ORIGIN, headers={"Authorization": "Bearer " + account})
        auth.begin_account_login("run", ORIGIN, account)
        auth.finish_account_login("run", ORIGIN, account, context)
        assert not request.handler(
            {"url": ORIGIN + "/api/users/me", "auth_context_id": context},
            ToolContext(worker, "me"),
        ).is_error
        assert not handoff.handler(
            {
                "action": "publish",
                "origin": ORIGIN,
                "account_id": account,
                "auth_context_id": context,
                "transaction_id": "me",
                "identity_field": "id",
            },
            ToolContext(worker, "publish"),
        ).is_error
        assert not request.handler(
            {"url": ORIGIN + "/api/documents", "auth_context_id": context},
            ToolContext(worker, "list"),
        ).is_error
        assert not request.handler(
            {"url": TEMPLATE.replace("{object}", IDS[account]), "auth_context_id": context},
            ToolContext(worker, "detail"),
        ).is_error
        if browser_observed and account == "a":
            traffic.get(worker, "detail")["execution"]["capture_provenance"] = "browser_observed"
        registry.bind_source(
            worker,
            "candidate",
            "documents",
            ORIGIN + "/api/documents",
            TEMPLATE,
            list_pointer="/items",
            list_id_pointer="/id",
            detail_id_pointer="/id",
            reviewed_read_ref="review-documents",
            account_id=account,
            auth_context_id=context,
            list_transaction_id="list",
            detail_transaction_id="detail",
        )
        pinned[account] = (worker, context)
    return traffic, auth, registry, pinned, sent


def _pin_pair(registry, pinned):
    ids = {}
    for account, (worker, context) in pinned.items():
        ids[account] = registry.pin(worker, "candidate", account, context, "me", "list", "detail")
    return ids


def test_two_observed_families_are_not_interchangeable_and_claim_is_atomic(tmp_path):
    traffic, _auth, registry, pinned, sent = _setup(tmp_path)
    list_record = traffic.get("worker-a", "list")
    detail_record = traffic.get("worker-a", "detail")
    expected_list_record_hash = hashlib.sha256(
        json.dumps(list_record, sort_keys=True, ensure_ascii=False, separators=(",", ":")).encode()
    ).hexdigest()
    expected_detail_record_hash = hashlib.sha256(
        json.dumps(
            detail_record, sort_keys=True, ensure_ascii=False, separators=(",", ":")
        ).encode()
    ).hexdigest()
    expected_list_body_hash = hashlib.sha256(
        list_record["response"]["body"]["text"].encode()
    ).hexdigest()
    ids = _pin_pair(registry, pinned)
    owner_url, own_url = registry.derive_pair("run", "candidate", ids["a"], ids["b"])
    assert (owner_url, own_url) == (ORIGIN + "/api/documents/D1", ORIGIN + "/api/documents/D2")
    assert len(sent) == 6
    with pytest.raises(ValueError, match="approval"):
        registry.claim_pair(
            "run",
            "candidate",
            "case",
            ids["a"],
            ids["b"],
            ((owner_url, "GET", 2, "same"), (own_url, "GET", 1, "same")),
        )
    assert registry.receipt(ids["a"]).claimed_intent_id == ""
    claim = registry.claim_pair(
        "run",
        "candidate",
        "case",
        ids["a"],
        ids["b"],
        ((owner_url, "GET", 2, "approval-owner"), (own_url, "GET", 1, "approval-requester")),
    )
    assert claim.family == "documents" and registry.validate_claim(claim)
    traffic.bind_worker("case-worker", "run", "case")
    assert registry.claim_for("case-worker") == claim
    with pytest.raises(ValueError, match="unavailable"):
        registry.claim_pair(
            "run",
            "candidate",
            "second",
            ids["a"],
            ids["b"],
            claim.approved_grants,
        )

    # The closed private DB preserves the exact reviewed source hashes and grants.
    detached = tmp_path / "detached.sqlite3"
    shutil.copy2(registry.db_path, detached)
    with sqlite3.connect(detached) as db:
        saved = json.loads(
            db.execute(
                "SELECT metadata_json FROM family_receipts WHERE receipt_id=?", (ids["a"],)
            ).fetchone()[0]
        )
        saved_claim = json.loads(
            db.execute("SELECT metadata_json FROM family_claims WHERE intent_id='case'").fetchone()[
                0
            ]
        )
    assert saved["list_sha256"] == expected_list_record_hash
    assert saved["detail_sha256"] == expected_detail_record_hash
    assert saved["list_response_sha256"] == expected_list_body_hash
    assert saved["method"] == "GET"
    assert saved["detail_id_pointer"] == "/id"
    assert saved["reviewed_read_ref"] == "review-documents"
    assert saved["claimed_intent_id"] == "case"
    assert saved_claim["approved_grants"] == [list(grant) for grant in claim.approved_grants]


def test_private_ready_pair_is_scoped_fresh_and_unclaimed(tmp_path):
    traffic, _auth, registry, pinned, _sent = _setup(tmp_path)
    assert registry.source_for_candidate("wrong-run", "candidate") is None
    source = registry.source_for_candidate("run", "candidate")
    assert source is not None and source.reviewed_read_ref == "review-documents"
    assert registry.list_receipts("run", "candidate") == ()
    ids = _pin_pair(registry, pinned)
    assert registry.list_receipts("wrong-run", "candidate") == ()
    assert registry.list_receipts("run", "other-family") == ()
    assert registry.ready_pair("run", "candidate", "a", "b") is not None
    pair = registry.ready_pair("run", "candidate", "a", "b")
    assert pair.owner_receipt_id == ids["a"]
    assert pair.requester_receipt_id == ids["b"]
    assert pair.family == "documents" and pair.reviewed_read_ref == "review-documents"
    assert pair.owner_url == ORIGIN + "/api/documents/D1"
    assert registry.ready_pair("run", "other-family", "a", "b") is None
    assert registry.ready_pair("run", "candidate", "a", "a") is None

    # A changed saved source cannot be returned as reviewed evidence.
    traffic.get("worker-a", "list")["response"]["body"]["text"] = '{"items":[]}'
    assert registry.source_for_candidate("run", "candidate") is None


def test_private_ready_pair_expires_and_claim_race_has_one_winner(tmp_path):
    _traffic, _auth, registry, pinned, _sent = _setup(tmp_path)
    ids = _pin_pair(registry, pinned)
    owner, requester = registry.derive_pair("run", "candidate", ids["a"], ids["b"])
    grants = ((owner, "GET", 2, "approval-owner"), (requester, "GET", 1, "approval-requester"))
    barrier = Barrier(2)

    def claim(intent):
        barrier.wait()
        try:
            return registry.claim_pair("run", "candidate", intent, ids["a"], ids["b"], grants)
        except ValueError:
            return None

    with ThreadPoolExecutor(max_workers=2) as pool:
        futures = [pool.submit(claim, intent) for intent in ("case-1", "case-2")]
        results = [future.result() for future in futures]
    assert sum(item is not None for item in results) == 1
    assert registry.list_receipts("run", "candidate") == ()
    assert registry.ready_pair("run", "candidate", "a", "b") is None

    _traffic, _auth, registry, pinned, _sent = _setup(tmp_path / "expired")
    ids = _pin_pair(registry, pinned)
    registry._receipts[ids["a"]] = replace(
        registry._receipts[ids["a"]], expires_at=datetime.now(UTC) - timedelta(seconds=1)
    )
    assert len(registry.list_receipts("run", "candidate")) == 1
    assert registry.ready_pair("run", "candidate", "a", "b") is None
    with pytest.raises(ValueError, match="unavailable"):
        registry.claim_pair("run", "candidate", "expired", ids["a"], ids["b"], grants)


def _family_manifest(registry, ids):
    receipts = {alias: registry.receipt(receipt_id) for alias, receipt_id in ids.items()}
    return {
        "version": 2,
        "run_id": "run",
        "candidate_id": "candidate",
        "origin": ORIGIN,
        "family": "documents",
        "method": "GET",
        "route_template": TEMPLATE,
        "id_location": "path",
        "path_index": 2,
        "list_url": ORIGIN + "/api/documents",
        "list_pointer": "/items",
        "list_id_pointer": "/id",
        "detail_id_pointer": "/id",
        "source_review_ref": "review-documents",
        "expires_at": (datetime.now(UTC) + timedelta(minutes=5)).isoformat(),
        "reviewed_by": "operator-family-review",
        "accounts": [
            {
                "role": "owner" if alias == "a" else "requester",
                "account_id": receipt.account_id,
                "expected_principal_id": receipt.observed_uuid,
                "receipt_id": receipt.receipt_id,
                "identity_transaction_id": receipt.identity_transaction_id,
                "list_transaction_id": receipt.list_transaction_id,
                "detail_transaction_id": receipt.detail_transaction_id,
                "source_sha256": receipt.source_sha256,
                "source_capture_sha256": receipt.source_capture_sha256,
                "list_sha256": receipt.list_sha256,
                "detail_sha256": receipt.detail_sha256,
                "list_response_sha256": receipt.list_response_sha256,
                "detail_response_sha256": receipt.detail_response_sha256,
                "owned_object_ids": [receipt.object_id],
                "delegated_object_ids": [],
                "shared_object_ids": [],
                "owned_complete": True,
                "delegated_complete": True,
                "shared_complete": True,
            }
            for alias, receipt in receipts.items()
        ],
    }


def _claimed_family(tmp_path):
    traffic, auth, registry, pinned, _sent = _setup(tmp_path)
    ids = _pin_pair(registry, pinned)
    manifest = _family_manifest(registry, ids)
    owner, requester = registry.derive_pair("run", "candidate", ids["a"], ids["b"])
    claim = registry.claim_pair(
        "run", "candidate", "case", ids["a"], ids["b"],
        ((owner, "GET", 2, "permit-A"), (requester, "GET", 1, "permit-B")),
    )
    return traffic, auth, registry, claim, manifest


def test_family_operator_proof_is_explicit_scoped_and_reviewed(tmp_path):
    _traffic, auth, receipts, claim, manifest = _claimed_family(tmp_path)
    reviewed = []
    proof = OperatorProofRegistry(
        manifest, reviewer=lambda digest: reviewed.append(digest) or True
    ).attest_family_claim(claim, auth, receipts)
    assert proof is not None and proof.manifest_sha256 == reviewed[0]
    assert proof.review_ref == "operator-family-review"
    assert proof.access(
        family="documents", method="GET", route_template=TEMPLATE,
        context_id=claim.owner_context_id, object_id=claim.owner_object_id,
    ) == "owner"
    assert proof.access(
        family="documents", method="GET", route_template=TEMPLATE,
        context_id=claim.requester_context_id, object_id=claim.owner_object_id,
    ) == "none"
    assert proof.access(
        family="accounts", method="GET", route_template=TEMPLATE,
        context_id=claim.requester_context_id, object_id=claim.owner_object_id,
    ) == "unknown"
    assert proof.access(
        family="documents", method="POST", route_template=TEMPLATE,
        context_id=claim.requester_context_id, object_id=claim.owner_object_id,
    ) == "unknown"


@pytest.mark.parametrize("change", [
    "no_reviewer", "wrong_family", "wrong_selector", "delegated", "wrong_hash", "changed_capture",
])
def test_family_operator_proof_rejects_untrusted_or_conflicting_evidence(tmp_path, change):
    traffic, auth, receipts, claim, manifest = _claimed_family(tmp_path)
    if change == "no_reviewer":
        with pytest.raises(ValueError, match="reviewer"):
            OperatorProofRegistry(manifest)
        return
    if change == "wrong_family":
        manifest["family"] = "accounts"
        with pytest.raises(ValueError):
            OperatorProofRegistry(manifest, reviewer=lambda _: True)
        return
    if change == "wrong_selector":
        manifest["path_index"] = 1
        with pytest.raises(ValueError):
            OperatorProofRegistry(manifest, reviewer=lambda _: True)
        return
    if change == "delegated":
        manifest["accounts"][1]["delegated_object_ids"] = [claim.owner_object_id]
    elif change == "wrong_hash":
        manifest["accounts"][0]["list_sha256"] = "0" * 64
    else:
        traffic.get("worker-a", "detail")["response"]["body"]["text"] = '{"id":"changed"}'
    assert OperatorProofRegistry(
        manifest, reviewer=lambda _: True
    ).attest_family_claim(claim, auth, receipts) is None


@pytest.mark.parametrize("change", ["list_mismatch", "detail_mismatch", "detail_403", "cache"])
def test_partial_or_conflicting_normal_get_never_pins(tmp_path, change):
    kwargs = {}
    if change == "list_mismatch":
        kwargs["list_ids"] = ["other-id"]
    elif change == "detail_mismatch":
        kwargs["detail_id"] = "other-id"
    elif change == "detail_403":
        kwargs["detail_status"] = 403
    elif change == "cache":
        kwargs["cache"] = True
    with pytest.raises(ValueError):
        _setup(tmp_path, **kwargs)


def test_js_route_or_wrong_family_without_observed_normal_source_cannot_pin(tmp_path):
    traffic, auth = TransactionStore(), AuthContextStore()
    registry = BolaFamilyReceiptRegistry(traffic, auth)
    traffic.bind_worker("worker", "run", "intent")
    with pytest.raises(ValueError, match="captured GETs"):
        registry.bind_source(
            "worker",
            "candidate",
            "documents",
            ORIGIN + "/api/documents",
            TEMPLATE,
            list_pointer="/items",
            list_id_pointer="/id",
            detail_id_pointer="/id",
            reviewed_read_ref="model-text",
            account_id="a",
            auth_context_id="ctx-a",
            list_transaction_id="list",
            detail_transaction_id="detail",
        )
    with pytest.raises(ValueError):
        registry.pin("worker", "candidate", "a", "ctx-a", "me", "list", "detail")
    reviewed = BolaFamilyReceiptRegistry(traffic, auth, source_reviewer=lambda _digest: True)
    with pytest.raises(ValueError, match="route"):
        reviewed.bind_source(
            "worker",
            "candidate",
            "documents",
            ORIGIN + "/api/documents",
            ORIGIN + "/api/accounts/{object}",
            list_pointer="/items",
            list_id_pointer="/id",
            detail_id_pointer="/id",
            reviewed_read_ref="operator",
            account_id="a",
            auth_context_id="ctx-a",
            list_transaction_id="list",
            detail_transaction_id="detail",
        )


def test_browser_observed_get_is_discovery_not_attested_replay_source(tmp_path):
    with pytest.raises(ValueError, match="not sender or proxy attested"):
        _setup(tmp_path, browser_observed=True)


def test_source_reviewer_sees_exact_saved_requests_and_pin_rejects_changed_source(tmp_path):
    reviewed = []
    traffic, _auth, registry, pinned, _sent = _setup(
        tmp_path,
        source_reviewer=lambda evidence: reviewed.append(evidence) or True,
    )
    assert len(reviewed) == 2
    assert reviewed[0].run_id == "run"
    assert reviewed[0].worker_run_id == "worker-a"
    assert reviewed[0].list_transaction_id == "list"
    assert reviewed[0].detail_transaction_id == "detail"
    assert reviewed[0].detail_url == ORIGIN + "/api/documents/D1"
    assert (
        reviewed[0].list_sha256
        == hashlib.sha256(
            json.dumps(
                traffic.get("worker-a", "list"),
                sort_keys=True,
                ensure_ascii=False,
                separators=(",", ":"),
            ).encode()
        ).hexdigest()
    )
    traffic.get("worker-a", "detail")["response"]["body"]["text"] = '{"id":"changed"}'
    with pytest.raises(ValueError, match="reviewed normal source changed"):
        registry.pin("worker-a", "candidate", "a", "ctx-a", "me", "list", "detail")
    assert not registry._receipts


def test_operator_rejects_exact_saved_normal_source_before_receipt(tmp_path):
    with pytest.raises(ValueError, match="independent normal GET source review"):
        _setup(tmp_path, source_reviewer=lambda _evidence: False)
