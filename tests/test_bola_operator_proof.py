"""Operator policy evidence must remain scoped to an attested account read claim."""

from __future__ import annotations

from datetime import UTC, datetime, timedelta

import pytest

from base_harness.tools.auth import AuthContextStore
from base_harness.tools.builtin.bola.list_receipts import (
    BolaListClaim,
    BolaListReceipt,
    BolaListReceiptRegistry,
)
from base_harness.tools.builtin.bola.operator_proof import OperatorProofRegistry
from base_harness.tools.transactions import TransactionStore

ORIGIN = "https://bank.test"
ROUTE = ORIGIN + "/api/accounts/{object}"
UUID_A = "11111111-1111-4111-8111-111111111111"
UUID_B = "22222222-2222-4222-8222-222222222222"


def _auth() -> AuthContextStore:
    auth = AuthContextStore()
    for alias, context_id, principal in (("test2", "ctx-a", UUID_A), ("test4", "ctx-b", UUID_B)):
        auth.begin_account_login("run", ORIGIN, alias)
        auth.register(
            context_id,
            origin=ORIGIN,
            headers={"Authorization": "Bearer credential-" + alias},
        )
        auth.finish_account_login("run", ORIGIN, alias, context_id)
        auth.inject(
            context_id,
            ORIGIN + "/api/users/me",
            {},
            method="GET",
            identity_proof_id="identity-" + alias,
        )
        auth.finish_identity_attempt(context_id, "identity-" + alias, complete=True)
        auth.verify_account(
            "run",
            ORIGIN,
            alias,
            context_id,
            principal_id=principal,
            proof_id="identity-" + alias,
        )
    return auth


def _claim_and_receipts(auth: AuthContextStore):
    registry = BolaListReceiptRegistry(TransactionStore(), auth)
    expiry = datetime.now(UTC) + timedelta(minutes=4)
    data = (
        ("receipt-a", "test2", "ctx-a", UUID_A, "A1", "a"),
        ("receipt-b", "test4", "ctx-b", UUID_B, "B2", "b"),
    )
    for receipt_id, alias, context_id, uuid, object_id, digest_char in data:
        receipt = BolaListReceipt(
            receipt_id,
            "run",
            "candidate",
            alias,
            "worker-" + alias,
            "collect-" + alias,
            "me-" + alias,
            "list-" + alias,
            uuid,
            context_id,
            auth.snapshot_id(context_id, ORIGIN + "/api/accounts"),
            ORIGIN + "/api/accounts",
            object_id,
            digest_char * 64,
            digest_char.upper().lower() * 64,
            expiry,
            "case",
        )
        registry._receipts[receipt_id] = receipt
    owner_url, requester_url = (ORIGIN + "/api/accounts/A1", ORIGIN + "/api/accounts/B2")
    claim = BolaListClaim(
        "run",
        "candidate",
        "case",
        "owner-approval",
        "receipt-a",
        "receipt-b",
        owner_url,
        requester_url,
        "ctx-a",
        "ctx-b",
        auth.snapshot_id("ctx-a", owner_url),
        auth.snapshot_id("ctx-b", requester_url),
        "A1",
        "B2",
        ((owner_url, 2), (requester_url, 1)),
        ((owner_url, "GET", 2, "owner-approval"), (requester_url, "GET", 1, "requester-approval")),
    )
    registry._claims[("run", "case")] = claim
    assert registry.validate_claim(claim)
    return claim, registry


def _manifest():
    return {
        "version": 1,
        "run_id": "run",
        "candidate_id": "candidate",
        "origin": ORIGIN,
        "family": "accounts",
        "method": "GET",
        "route_template": ROUTE,
        "id_location": "path",
        "path_index": 2,
        "expires_at": (datetime.now(UTC) + timedelta(minutes=3)).isoformat(),
        "reviewed_by": "operator-review-1",
        "accounts": [
            {
                "account_id": alias,
                "expected_principal_id": principal,
                "receipt_id": receipt,
                "identity_transaction_id": "me-" + alias,
                "list_transaction_id": "list-" + alias,
                "source_sha256": digest_char * 64,
                "response_sha256": digest_char * 64,
                "owned_object_ids": [object_id],
                "delegated_object_ids": [],
                "shared_object_ids": [],
                "owned_complete": True,
                "delegated_complete": True,
                "shared_complete": True,
            }
            for alias, principal, receipt, object_id, digest_char in (
                ("test2", UUID_A, "receipt-a", "A1", "a"),
                ("test4", UUID_B, "receipt-b", "B2", "b"),
            )
        ],
    }


def test_operator_review_attests_only_exact_account_case():
    auth = _auth()
    claim, receipts = _claim_and_receipts(auth)
    reviewed = []
    registry = OperatorProofRegistry(
        _manifest(), reviewer=lambda digest: reviewed.append(digest) or True
    )
    proof = registry.attest_read_claim(claim, auth, receipts)
    assert proof is not None and reviewed == [proof.manifest_sha256]
    assert proof.reviewed_by == proof.review_ref == "operator-review-1"
    assert proof.owner_principal_id != proof.requester_principal_id
    assert (
        proof.access(
            family="accounts",
            method="GET",
            route_template=ROUTE,
            context_id="ctx-a",
            object_id="A1",
        )
        == "owner"
    )
    assert (
        proof.access(
            family="accounts",
            method="GET",
            route_template=ROUTE,
            context_id="ctx-b",
            object_id="A1",
        )
        == "none"
    )
    # The same raw ID in another family is never a policy assertion.
    assert (
        proof.access(
            family="documents",
            method="GET",
            route_template=ORIGIN + "/api/documents/{object}",
            context_id="ctx-a",
            object_id="A1",
        )
        == "unknown"
    )


@pytest.mark.parametrize(
    "change",
    [
        "no_review",
        "partial",
        "wrong_uuid",
        "wrong_source",
        "delegated_owner",
        "wrong_route",
    "wrong_candidate",
    "wrong_list_transaction",
        "stale_context",
        "duplicate_principal",
    ],
)
def test_missing_or_conflicting_operator_evidence_never_attests(change):
    auth = _auth()
    claim, receipts = _claim_and_receipts(auth)
    manifest = _manifest()
    if change == "no_review":
        registry = OperatorProofRegistry(manifest, reviewer=lambda _digest: False)
    else:
        if change == "partial":
            manifest["accounts"][1]["delegated_complete"] = False
        elif change == "wrong_uuid":
            manifest["accounts"][1]["expected_principal_id"] = "other-person"
        elif change == "wrong_source":
            manifest["accounts"][1]["source_sha256"] = "c" * 64
        elif change == "delegated_owner":
            manifest["accounts"][1]["delegated_object_ids"] = ["A1"]
        elif change == "wrong_route":
            manifest["route_template"] = ORIGIN + "/api/accounts/{object}/limit"
        elif change == "wrong_candidate":
            manifest["candidate_id"] = "other-candidate"
        elif change == "wrong_list_transaction":
            manifest["accounts"][1]["list_transaction_id"] = "other-list"
        elif change == "stale_context":
            auth.invalidate("ctx-b")
        elif change == "duplicate_principal":
            manifest["accounts"][1]["expected_principal_id"] = UUID_A
        if change in {"partial", "duplicate_principal"}:
            with pytest.raises(ValueError):
                OperatorProofRegistry(manifest, reviewer=lambda _digest: True)
            return
        registry = OperatorProofRegistry(manifest, reviewer=lambda _digest: True)
    assert registry.attest_read_claim(claim, auth, receipts) is None


def test_default_registry_has_no_policy_and_model_cannot_inject_extra_fields():
    auth = _auth()
    claim, receipts = _claim_and_receipts(auth)
    assert OperatorProofRegistry().attest_read_claim(claim, auth, receipts) is None
    manifest = _manifest()
    manifest["authorization"] = "Bearer should-not-be-accepted"
    with pytest.raises(ValueError):
        OperatorProofRegistry(manifest, reviewer=lambda _digest: True)
    with pytest.raises(ValueError, match="independent reviewer"):
        OperatorProofRegistry(_manifest())
