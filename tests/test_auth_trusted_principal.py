"""Operator principal binding requires a fresh, complete saved identity capture."""

from __future__ import annotations

from datetime import UTC, datetime, timedelta
from types import SimpleNamespace
from uuid import NAMESPACE_DNS, uuid5

import httpx
import pytest

from base_harness.bola_operator_cli import _InteractivePostBook
from base_harness.tools.auth import AuthContextError, AuthContextStore
from base_harness.tools.transactions import TransactionStore

ORIGIN = "https://bank.test"
DIGEST = "a" * 64


def _account(
    auth: AuthContextStore,
    traffic: TransactionStore,
    alias: str,
    *,
    principal: str | None = None,
    capture_changes: dict | None = None,
) -> tuple[str, str, str]:
    context_id = "ctx-" + alias
    worker_id = "worker-" + alias
    tx_id = "identity-" + alias
    uuid = principal or str(uuid5(NAMESPACE_DNS, alias))
    traffic.bind_worker(worker_id, "run", "login-" + alias)
    auth.begin_account_login("run", ORIGIN, alias)
    auth.register(context_id, origin=ORIGIN, headers={"Authorization": "Bearer " + alias})
    auth.finish_account_login("run", ORIGIN, alias, context_id)
    proof_id = worker_id + ":" + tx_id
    auth.inject(context_id, ORIGIN + "/api/users/me", {}, identity_proof_id=proof_id)
    record = {
        "transaction_id": tx_id,
        "run_id": worker_id,
        "request": {
            "method": "GET",
            "url": ORIGIN + "/api/users/me",
            "auth_context_id": context_id,
        },
        "response": {
            "status": 200,
            "body": {"state": "captured", "text": '{"id":"' + uuid + '"}', "truncated": False},
        },
        "execution": {
            "sent_at": datetime.now(UTC).isoformat(),
            "auth_snapshot_id": auth.snapshot_id(context_id, ORIGIN + "/api/users/me"),
            "error": None,
            "timeout": False,
            "redirects": [],
        },
    }
    for dotted, value in (capture_changes or {}).items():
        target = record
        parts = dotted.split(".")
        for part in parts[:-1]:
            target = target[part]
        target[parts[-1]] = value
    traffic.add(worker_id, record)
    auth.finish_identity_attempt(context_id, proof_id, complete=True)
    auth.verify_account("run", ORIGIN, alias, context_id, principal_id=uuid, proof_id=proof_id)
    return context_id, tx_id, uuid


def _bind(
    auth: AuthContextStore,
    alias: str,
    context_id: str,
    tx_id: str,
    uuid: str,
    *,
    expires: datetime | None = None,
) -> None:
    auth.bind_trusted_principal(
        "run",
        ORIGIN,
        alias,
        context_id,
        uuid,
        tx_id,
        DIGEST,
        expires or datetime.now(UTC) + timedelta(minutes=2),
    )


def test_complete_fresh_capture_and_review_bind_distinct_principals() -> None:
    traffic = TransactionStore()
    auth = AuthContextStore(transaction_store=traffic)
    a = _account(auth, traffic, "a")
    b = _account(auth, traffic, "b")
    assert auth.principal_id(a[0]) == auth.principal_id(b[0]) == ""
    _bind(auth, "a", *a)
    _bind(auth, "b", *b)
    assert auth.principal_id(a[0]) == a[2]
    assert auth.principal_id(b[0]) == b[2]
    assert auth.credential_relation(a[0], b[0]) == "distinct"
    assert auth.trusted_principal_for(a[0], "run", "a", ORIGIN) == a[2]
    assert auth.trusted_principal_for(a[0], "run", "b", ORIGIN) == ""
    assert auth.trusted_principal_binding(a[0]) == (
        a[2],
        DIGEST,
        auth.snapshot_id(a[0], ORIGIN + "/api/users/me"),
    )
    with pytest.raises(AuthContextError, match="already bound"):
        _bind(auth, "a", *a)


@pytest.mark.parametrize(
    "change",
    [
        {"response.body.truncated": True},
        {"response.status": 206},
        {"execution.auth_snapshot_id": "old-snapshot"},
        {"execution.sent_at": (datetime.now(UTC) - timedelta(minutes=2)).isoformat()},
        {"request.url": ORIGIN + "/api/users/other"},
        {"execution.error": "timeout"},
        {"response.body.text": '{"id":"' + str(uuid5(NAMESPACE_DNS, "other")) + '"}'},
    ],
)
def test_partial_stale_wrong_snapshot_or_identity_stays_untrusted(change: dict) -> None:
    traffic = TransactionStore()
    auth = AuthContextStore(transaction_store=traffic)
    account = _account(auth, traffic, "a", capture_changes=change)
    with pytest.raises(AuthContextError):
        _bind(auth, "a", *account)
    assert auth.principal_id(account[0]) == ""


def test_wrong_operator_expected_id_and_replayed_transaction_rejected() -> None:
    traffic = TransactionStore()
    auth = AuthContextStore(transaction_store=traffic)
    account = _account(auth, traffic, "a")
    with pytest.raises(AuthContextError):
        _bind(auth, "a", account[0], account[1], str(uuid5(NAMESPACE_DNS, "wrong")))
    with pytest.raises(AuthContextError):
        _bind(auth, "a", account[0], "different-transaction", account[2])
    assert auth.principal_id(account[0]) == ""


def test_changed_credentials_expiry_and_invalidation_clear_trust() -> None:
    traffic = TransactionStore()
    auth = AuthContextStore(transaction_store=traffic)
    account = _account(auth, traffic, "a")
    _bind(auth, "a", *account)
    assert auth.principal_id(account[0]) == account[2]
    response = httpx.Response(
        200,
        request=httpx.Request("GET", ORIGIN + "/api/users/me"),
        headers={"Set-Cookie": "session=new; Path=/"},
    )
    auth.update_cookies(account[0], ORIGIN + "/api/users/me", response)
    assert auth.principal_id(account[0]) == ""
    with pytest.raises(AuthContextError):
        _bind(auth, "a", *account)
    auth.invalidate(account[0])
    assert auth.principal_id(account[0]) == ""


def test_expired_review_and_cross_account_binding_rejected() -> None:
    traffic = TransactionStore()
    auth = AuthContextStore(transaction_store=traffic)
    account = _account(auth, traffic, "a")
    with pytest.raises(AuthContextError):
        _bind(auth, "a", *account, expires=datetime.now(UTC) - timedelta(seconds=1))
    with pytest.raises(AuthContextError):
        _bind(auth, "other", *account)
    with pytest.raises(AuthContextError):
        auth.bind_trusted_principal(
            "run",
            ORIGIN,
            "a",
            account[0],
            account[2],
            account[1],
            "not-a-review-digest",
            datetime.now(UTC) + timedelta(minutes=1),
        )
    assert auth.principal_id(account[0]) == ""


def test_bound_review_expiry_and_revalidation_remove_trust() -> None:
    traffic = TransactionStore()
    auth = AuthContextStore(transaction_store=traffic)
    account = _account(auth, traffic, "a")
    _bind(auth, "a", *account)
    auth._get(account[0]).trusted_until = datetime.now(UTC) - timedelta(seconds=1)
    assert auth.trusted_principal_binding(account[0]) == ("", "", "")
    with pytest.raises(AuthContextError, match="already bound"):
        _bind(auth, "a", *account)
    auth._get(account[0]).verified_until = 0.0
    assert auth.revalidation_candidate("run", ORIGIN, "a") == account[0]
    assert auth.principal_id(account[0]) == ""


def test_reviewed_inventory_is_atomic_case_and_family_scoped() -> None:
    traffic = TransactionStore()
    auth = AuthContextStore(transaction_store=traffic)
    a = _account(auth, traffic, "a")
    b = _account(auth, traffic, "b")
    _bind(auth, "a", *a)
    _bind(auth, "b", *b)
    args = dict(
        run_id="run", case_run_id="case-worker", origin=ORIGIN,
        family="accounts", policy_ref="f" * 64,
        expires_at=datetime.now(UTC) + timedelta(minutes=1),
        owner_context_id=a[0], requester_context_id=b[0],
        owner_account_id="a", requester_account_id="b",
        owner_principal_id=a[2], requester_principal_id=b[2],
        owner_object_id="A", requester_object_id="B",
        owner_owned=frozenset({"A"}), owner_delegated=frozenset(),
        owner_shared=frozenset(), requester_owned=frozenset({"B"}),
        requester_delegated=frozenset(), requester_shared=frozenset(),
    )
    auth.bind_reviewed_inventory_pair(**args)
    def access(context, obj, **scope):
        return auth.case_object_access(
            context, obj, run_id=scope.get("run_id", "case-worker"),
            family=scope.get("family", "accounts"),
            policy_ref=scope.get("policy_ref", "f" * 64), origin=ORIGIN,
        )
    assert access(a[0], "A") == "owner"
    assert access(b[0], "B") == "owner"
    assert access(b[0], "A") == "none"
    assert access(b[0], "A", family="cards") == "unknown"
    assert access(b[0], "A", run_id="other-worker") == "unknown"
    assert access(b[0], "A", policy_ref="e" * 64) == "unknown"
    with pytest.raises(AuthContextError):
        auth.bind_reviewed_inventory_pair(**{
            **args, "policy_ref": "e" * 64,
            "requester_shared": frozenset({"A"}),
        })
    assert access(b[0], "A") == "none"
    response = httpx.Response(
        200, request=httpx.Request("GET", ORIGIN + "/api/users/me"),
        headers={"Set-Cookie": "session=changed; Path=/"},
    )
    auth.update_cookies(b[0], ORIGIN + "/api/users/me", response)
    assert access(b[0], "A") == "unknown"


def test_cli_reviewed_policy_requires_saved_ab_list_detail_and_identity(
    monkeypatch,
) -> None:
    import hashlib
    import json

    import base_harness.bola_operator_cli as operator_cli

    traffic = TransactionStore()
    auth = AuthContextStore(transaction_store=traffic)
    a, b = _account(auth, traffic, "a"), _account(auth, traffic, "b")
    _bind(auth, "a", *a)
    _bind(auth, "b", *b)
    traffic.bind_worker("case-worker", "run", "verify")

    def add(tx_id: str, context: str, url: str, body: object) -> None:
        traffic.add("case-worker", {
            "run_id": "case-worker", "transaction_id": tx_id,
            "request": {"method": "GET", "url": url, "auth_context_id": context,
                        "body": {"state": "not_applicable", "text": "", "truncated": False}},
            "response": {"status": 200,
                         "body": {"state": "captured", "text": json.dumps(body),
                                  "truncated": False},
                         "headers": [{"name": "Content-Type", "value": "application/json"}]},
            "execution": {"redirects": [], "error": None, "timeout": False,
                          "auth_snapshot_id": auth.snapshot_id(context, url)},
        })

    policies = []
    for role, alias, account, object_id in (
        ("owner", "a", a, "A"), ("requester", "b", b, "B"),
    ):
        add(role + "-me", account[0], ORIGIN + "/api/users/me", {"id": account[2]})
        add(role + "-list", account[0], ORIGIN + "/api/accounts", [{"id": object_id}])
        add(role + "-detail", account[0], ORIGIN + "/api/accounts/" + object_id,
            {"id": object_id})
        policies.append({
            "role": role, "account_id": alias, "context_id": account[0],
            "principal_id": account[2], "object_id": object_id,
            "identity_transaction_id": role + "-me",
            "list_transaction_id": role + "-list",
            "detail_transaction_id": role + "-detail",
            "list_pointer": "", "list_id_pointer": "/id",
            "detail_id_pointer": "/id", "owned_object_ids": [object_id],
            "delegated_object_ids": [], "shared_object_ids": [],
            "owned_complete": True, "delegated_complete": True,
            "shared_complete": True,
        })
    policy = {
        "run_id": "run", "case_run_id": "case-worker", "candidate_id": "cand",
        "origin": ORIGIN, "family": "accounts",
        "list_url": ORIGIN + "/api/accounts",
        "route_template": ORIGIN + "/api/accounts/{object}",
        "expires_at": (datetime.now(UTC) + timedelta(minutes=1)).isoformat(),
        "accounts": policies,
    }
    policy_ref = hashlib.sha256(json.dumps(
        policy, sort_keys=True, separators=(",", ":"), ensure_ascii=False,
    ).encode()).hexdigest()
    case = SimpleNamespace(
        case_id="cand", run_id="case-worker", policy_evidence_ref=policy_ref,
        policy_complete=True, requester_object_url=ORIGIN + "/api/accounts/B",
        owner_context_id=a[0], requester_context_id=b[0],
        owner_principal_id=a[2], requester_principal_id=b[2],
        owner_object_id="A", requester_object_id="B",
        owner_identity_transaction_id="owner-me",
        requester_identity_transaction_id="requester-me",
        owner_read_transaction_id="owner-detail",
        requester_read_transaction_id="requester-detail",
    )
    review = SimpleNamespace(
        worker_run_id="case-worker", selected_candidate_id="cand",
        capsule=SimpleNamespace(source_record={
            "request": {"method": "POST", "url": ORIGIN + "/api/accounts/alias"}
        }),
        evidence_ids=frozenset(traffic.ids("case-worker")),
        store=traffic, auth=auth,
    )
    book = object.__new__(_InteractivePostBook)
    book._session = SimpleNamespace(run_id="run")
    monkeypatch.setattr(operator_cli, "attested_capture", lambda *_args: True)
    book._bind_case_policy(review, case, policy)
    assert auth.case_object_access(
        b[0], "A", run_id="case-worker", family="accounts",
        policy_ref=policy_ref, origin=ORIGIN,
    ) == "none"
    with pytest.raises(ValueError):
        book._bind_case_policy(review, case, {
            **policy, "accounts": [policies[0], {
                **policies[1], "delegated_complete": False,
            }],
        })
    with pytest.raises(ValueError):
        book._bind_case_policy(SimpleNamespace(
            **{**review.__dict__, "evidence_ids": review.evidence_ids - {"owner-list"}}
        ), case, policy)
