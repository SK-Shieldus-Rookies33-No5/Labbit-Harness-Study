"""Private account-list receipts are pinned before source captures disappear."""

import hashlib
import json
import shutil
import sqlite3
from datetime import UTC, datetime, timedelta
from unittest.mock import patch

import httpx
import pytest

from base_harness.config import ToolLimits
from base_harness.tools.auth import AuthContextStore
from base_harness.tools.builtin.bola.list_receipts import BolaListReceiptRegistry
from base_harness.tools.builtin.common.auth_handoff import auth_context_handoff_tool
from base_harness.tools.builtin.common.http import http_tools
from base_harness.tools.transactions import TransactionStore
from base_harness.types import ToolContext

ORIGIN = "https://bank.test"
TEMPLATE = ORIGIN + "/api/accounts/{object}"


def approved_grants(owner_url, requester_url):
    return (
        (owner_url, "GET", 2, "approval-owner"),
        (requester_url, "GET", 1, "approval-requester"),
    )


class Auth:
    def acquire_account(self, run_id, origin, account_id):
        assert run_id == "run" and origin == ORIGIN
        return "ctx-" + account_id

    def observed_principal_id(self, context_id):
        return (
            "11111111-1111-4111-8111-111111111111"
            if context_id == "ctx-a"
            else ("22222222-2222-4222-8222-222222222222")
        )

    def snapshot_id(self, context_id, url):
        assert url.startswith(ORIGIN)
        return "as1-" + context_id


def record(worker, tx_id, path, context_id, payload, *, status=200, truncated=False):
    return {
        "run_id": worker,
        "transaction_id": tx_id,
        "request": {"method": "GET", "url": ORIGIN + path, "auth_context_id": context_id},
        "response": {
            "status": status,
            "headers": [],
            "body": {"state": "captured", "truncated": truncated, "text": json.dumps(payload)},
        },
        "execution": {
            "auth_snapshot_id": "as1-" + context_id,
            "sent_at": datetime.now(UTC).isoformat(),
            "redirects": [],
            "error": None,
            "timeout": False,
        },
    }


def setup_account(traffic, registry, alias, payload):
    worker = "worker-" + alias
    traffic.bind_worker(worker, "run", "collect-" + alias)
    registry.bind_selected_candidate(worker, "candidate")
    context_id = "ctx-" + alias
    observed = Auth().observed_principal_id(context_id)
    traffic.add(worker, record(worker, "me", "/api/users/me", context_id, {"id": observed}))
    traffic.add(worker, record(worker, "list", "/api/accounts", context_id, payload))
    return worker


def test_pin_survives_worker_discard_and_claims_pair_once() -> None:
    traffic = TransactionStore()
    registry = BolaListReceiptRegistry(traffic, Auth())
    with patch("base_harness.tools.builtin.bola.list_receipts._attested", return_value=True):
        for alias, object_id in (("a", "A1"), ("b", "B2")):
            worker = setup_account(traffic, registry, alias, [{"id": object_id}])
            receipt_id = registry.pin(worker, "candidate", alias, "ctx-" + alias, "me", "list")
            assert receipt_id.startswith("blr_")
            traffic.discard(worker)
            if alias == "a":
                owner = receipt_id
            else:
                requester = receipt_id
    owner_url, requester_url = registry.derive_pair("run", "candidate", TEMPLATE, owner, requester)
    assert (owner_url, requester_url) == (ORIGIN + "/api/accounts/A1", ORIGIN + "/api/accounts/B2")
    with pytest.raises(ValueError, match="approval"):
        registry.claim_pair(
            "run", "candidate", "case", "approval-owner", TEMPLATE, owner,
            requester, {owner_url: 2, requester_url: 1},
            ((owner_url, "GET", 2, "approval-owner"),
             (requester_url, "GET", 1, "approval-owner")),
        )
    assert registry.receipt(owner).claimed_intent_id == ""
    assert registry.receipt(requester).claimed_intent_id == ""
    claim = registry.claim_pair(
        "run",
        "candidate",
        "case",
        "approval-owner",
        TEMPLATE,
        owner,
        requester,
        {owner_url: 2, requester_url: 1},
        approved_grants(owner_url, requester_url),
    )
    traffic.bind_worker("case-worker", "run", "case")
    assert registry.claim_for("case-worker") == claim
    assert registry.validate_claim(claim)
    with pytest.raises(ValueError, match="unavailable"):
        registry.claim_pair(
            "run",
            "candidate",
            "other-case",
            "approval-2",
            TEMPLATE,
            owner,
            requester,
            {owner_url: 2, requester_url: 1},
        )


@pytest.mark.parametrize(
    "payload",
    [[], [{"id": "A"}, {"id": "B"}], [{"id": "A/B"}], [{"id": "A%2FB"}], [{"id": "A"}] * 21],
)
def test_rejects_missing_ambiguous_or_unsafe_id(payload) -> None:
    traffic = TransactionStore()
    registry = BolaListReceiptRegistry(traffic, Auth())
    worker = setup_account(traffic, registry, "a", payload)
    with (
        patch("base_harness.tools.builtin.bola.list_receipts._attested", return_value=True),
        pytest.raises(ValueError),
    ):
        registry.pin(worker, "candidate", "a", "ctx-a", "me", "list")
    assert registry.list_receipts("run", "candidate") == ()


@pytest.mark.parametrize("status,headers", [
    (206, []),
    (200, [{"name": "Content-Range", "value": "bytes 0-9/20"}]),
])
def test_rejects_partial_content_even_with_complete_body_flag(status, headers) -> None:
    traffic = TransactionStore()
    registry = BolaListReceiptRegistry(traffic, Auth())
    worker = setup_account(traffic, registry, "a", [{"id": "A1"}])
    listing = traffic.get(worker, "list")
    listing["response"]["status"] = status
    listing["response"]["headers"] = headers
    with (
        patch("base_harness.tools.builtin.bola.list_receipts._attested", return_value=True),
        pytest.raises(ValueError, match="incomplete"),
    ):
        registry.pin(worker, "candidate", "a", "ctx-a", "me", "list")
    assert registry.list_receipts("run", "candidate") == ()


def test_expired_second_receipt_keeps_both_unclaimed() -> None:
    traffic = TransactionStore()
    registry = BolaListReceiptRegistry(traffic, Auth())
    with patch("base_harness.tools.builtin.bola.list_receipts._attested", return_value=True):
        first = setup_account(traffic, registry, "a", [{"id": "A1"}])
        owner = registry.pin(first, "candidate", "a", "ctx-a", "me", "list")
        second = setup_account(traffic, registry, "b", [{"id": "B2"}])
        requester = registry.pin(second, "candidate", "b", "ctx-b", "me", "list")
    from dataclasses import replace

    registry._receipts[requester] = replace(
        registry._receipts[requester], expires_at=datetime.now(UTC) - timedelta(seconds=1)
    )
    with pytest.raises(ValueError, match="unavailable"):
        registry.claim_pair(
            "run",
            "candidate",
            "case",
            "approval",
            TEMPLATE,
            owner,
            requester,
            {ORIGIN + "/api/accounts/A1": 2, ORIGIN + "/api/accounts/B2": 1},
        )
    assert registry.receipt(owner).claimed_intent_id == ""
    assert registry._claims == {}


def test_ordinary_http_sender_can_pin_without_proxy() -> None:
    traffic, auth = TransactionStore(), AuthContextStore()
    registry = BolaListReceiptRegistry(traffic, auth)
    worker = "worker-a"
    traffic.bind_worker(worker, "run", "collect-a")
    registry.bind_selected_candidate(worker, "candidate")
    auth.register("ctx-a", origin=ORIGIN, headers={"Authorization": "Bearer private-token"})
    auth.begin_account_login("run", ORIGIN, "a")
    auth.finish_account_login("run", ORIGIN, "a", "ctx-a")

    def respond(request):
        if request.url.path == "/api/users/me":
            return httpx.Response(
                200,
                headers={"Cache-Control": "no-store"},
                json={"id": "11111111-1111-4111-8111-111111111111"},
            )
        return httpx.Response(
            200, headers={"Cache-Control": "no-store"}, json={"accounts": [{"id": "A1"}]}
        )

    get = http_tools(
        traffic, ToolLimits(), auth_store=auth, transport=httpx.MockTransport(respond)
    )[0]
    assert not get.handler(
        {"url": ORIGIN + "/api/users/me", "auth_context_id": "ctx-a"}, ToolContext(worker, "me")
    ).is_error
    assert (
        not auth_context_handoff_tool(auth, traffic)
        .handler(
            {
                "action": "publish",
                "origin": ORIGIN,
                "account_id": "a",
                "auth_context_id": "ctx-a",
                "transaction_id": "me",
                "identity_field": "id",
            },
            ToolContext(worker, "publish"),
        )
        .is_error
    )
    assert not get.handler(
        {"url": ORIGIN + "/api/accounts", "auth_context_id": "ctx-a"}, ToolContext(worker, "list")
    ).is_error
    receipt_id = registry.pin(worker, "candidate", "a", "ctx-a", "me", "list")
    assert registry.receipt(receipt_id).object_id == "A1"


def test_pair_rejects_template_injection_and_unapproved_count() -> None:
    traffic = TransactionStore()
    registry = BolaListReceiptRegistry(traffic, Auth())
    with patch("base_harness.tools.builtin.bola.list_receipts._attested", return_value=True):
        first = setup_account(traffic, registry, "a", [{"id": "A1"}])
        owner = registry.pin(first, "candidate", "a", "ctx-a", "me", "list")
        second = setup_account(traffic, registry, "b", [{"id": "B2"}])
        requester = registry.pin(second, "candidate", "b", "ctx-b", "me", "list")
    for template in (
        ORIGIN + "/api/accounts/{object}?token=secret",
        ORIGIN + "/api/accounts/{object}/{object}",
        "https://other.test/api/accounts/{object}",
        ORIGIN + "/api/accounts/{object}%2Ffoo",
    ):
        with pytest.raises(ValueError):
            registry.derive_pair("run", "candidate", template, owner, requester)
    with pytest.raises(ValueError, match="approval"):
        registry.claim_pair(
            "run",
            "candidate",
            "case",
            "approval",
            TEMPLATE,
            owner,
            requester,
            {ORIGIN + "/api/accounts/A1": 1, ORIGIN + "/api/accounts/B2": 1},
        )
    assert registry.receipt(owner).claimed_intent_id == ""
    assert registry.receipt(requester).claimed_intent_id == ""


def test_detached_closed_sqlite_audits_receipt_and_claim_without_replay(tmp_path) -> None:
    path = tmp_path / "private" / "list.sqlite3"
    traffic = TransactionStore()
    registry = BolaListReceiptRegistry(traffic, Auth(), db_path=path)
    expected: dict[str, tuple[str, str]] = {}
    with patch("base_harness.tools.builtin.bola.list_receipts._attested", return_value=True):
        for alias, object_id in (("a", "A1"), ("b", "B2")):
            worker = setup_account(traffic, registry, alias, [{"id": object_id}])
            source = traffic.get(worker, "list")
            source_hash = hashlib.sha256(
                json.dumps(
                    source, sort_keys=True, ensure_ascii=False, separators=(",", ":")
                ).encode()
            ).hexdigest()
            body_hash = hashlib.sha256(source["response"]["body"]["text"].encode()).hexdigest()
            receipt_id = registry.pin(worker, "candidate", alias, "ctx-" + alias, "me", "list")
            expected[receipt_id] = (source_hash, body_hash)
            traffic.discard(worker)
            if alias == "a":
                owner = receipt_id
            else:
                requester = receipt_id
    urls = registry.derive_pair("run", "candidate", TEMPLATE, owner, requester)
    claim = registry.claim_pair(
        "run", "candidate", "case", "approval-owner", TEMPLATE, owner, requester,
        {urls[0]: 2, urls[1]: 1}, approved_grants(*urls),
    )
    detached = tmp_path / "detached.sqlite3"
    shutil.copy2(path, detached)
    with sqlite3.connect(detached) as db:
        receipt_rows = db.execute("SELECT receipt_id, metadata_json FROM list_receipts").fetchall()
        claim_row = db.execute("SELECT metadata_json FROM list_claims").fetchone()
    assert len(receipt_rows) == 2
    for receipt_id, raw in receipt_rows:
        metadata = json.loads(raw)
        assert (metadata["source_sha256"], metadata["response_sha256"]) == expected[receipt_id]
        assert metadata["claimed_intent_id"] == "case"
        assert metadata["candidate_id"] == "candidate"
        assert "private-token" not in raw
    durable_claim = json.loads(claim_row[0])
    assert durable_claim["approval_id"] == claim.approval_id
    assert durable_claim["run_id"] == "run" and durable_claim["candidate_id"] == "candidate"
    assert durable_claim["approved_grants"] == [list(item) for item in approved_grants(*urls)]
    assert registry.claim_for("case-worker") is None
    restarted = BolaListReceiptRegistry(TransactionStore(), Auth(), db_path=detached)
    assert restarted.receipt(owner) is None
    assert restarted.claim_for("case-worker") is None
