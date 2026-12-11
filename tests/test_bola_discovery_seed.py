"""Offline checks for two-stage, exact-approved account discovery markers."""

from __future__ import annotations

import json
import sqlite3
from copy import deepcopy
from datetime import UTC, datetime, timedelta
from types import SimpleNamespace

import pytest

from base_harness.tools.builtin.bola.discovery_seed import (
    AccountDiscoverySeedRegistry,
    ApprovedSeedDetail,
    ApprovedSeedList,
)
from base_harness.tools.transactions import TransactionStore
from base_harness.traffic.store import TrafficStore

ORIGIN = "https://bank.example.test"
ROOT = "root-1"
JS_WORKER = "js-worker"
LIST_WORKER = "list-worker"
DETAIL_WORKER = "detail-worker"
CONTEXT = "ctx-a"
JS_SOURCE = (
    'function T0(s){const o=s;return `/api${o}`}'
    'function Yy(s,o,f=A0){return `${Gy(f)}${T0(s)}`}'
    'async function To(s,o,{query:f,body:r}={}){return C0(Yy(o,f),T)}'
    'async function Q(s,o,f={}){try{return await To(s,o,f)}catch(r){return To(s,o,f)}}'
    'const ie={accounts:s=>Q("GET","/accounts",{query:{x:s}}),'
    'account:s=>Q("GET",`/accounts/${encodeURIComponent(s)}`),'
    'transactions:(s,o)=>Q("GET",`/accounts/${encodeURIComponent(s)}/transactions`,{query:o})}'
)


def _capture(worker: str, tx: str, url: str, body: object) -> dict:
    return {
        "run_id": worker,
        "transaction_id": tx,
        "request": {
            "method": "GET", "url": url, "auth_context_id": CONTEXT, "query": [],
            "body": {"state": "not_applicable", "text": "", "truncated": False},
        },
        "response": {
            "status": 200,
            "headers": [],
            "body": {"state": "captured", "truncated": False, "text": json.dumps(body)},
        },
        "execution": {
            "sent_at": datetime.now(UTC).isoformat(), "auth_snapshot_id": "snap-a",
            "error": None, "timeout": False, "redirects": [],
            "prepared_request_sha256": "a" * 64,
        },
    }


class _Auth:
    def resolve_account_id(self, run: str, origin: str, account: str) -> str:
        return account

    def account_label(self, run: str, origin: str, account: str) -> str:
        return account

    def acquire_account(self, run: str, origin: str, account: str) -> str:
        assert (run, origin, account) == (ROOT, ORIGIN, "test-a")
        return CONTEXT

    def observed_principal_id(self, context: str) -> str:
        assert context == CONTEXT
        return "principal-a"

    def snapshot_id(self, context: str, url: str) -> str:
        assert context == CONTEXT and url.startswith(ORIGIN)
        return "snap-a"


class _Sink:
    def __init__(self, js_text: str):
        self.js_text = js_text
        self.entries = {}

    def get(self, *, run_id: str, worker_run_id: str, transaction_id: str):
        if (run_id, worker_run_id, transaction_id) in self.entries:
            return self.entries[(run_id, worker_run_id, transaction_id)]
        if (run_id, worker_run_id, transaction_id) != (ROOT, JS_WORKER, "js-tx"):
            return None
        return SimpleNamespace(
            source="proxy", method="GET", status_code=200,
            url=ORIGIN + "/assets/bank.js",
            record={
                "response": {"body": {
                    "state": "captured", "truncated": False, "text": self.js_text,
                }},
                "execution": {"upstream_dispatched": True, "error": None},
            },
        )


class _Store:
    def __init__(self, js_text: str):
        self.traffic_store = _Sink(js_text)
        self.records = {
            (LIST_WORKER, "me-tx"): _capture(
                LIST_WORKER, "me-tx", ORIGIN + "/api/users/me", {"id": "principal-a"}
            ),
            (LIST_WORKER, "list-tx"): _capture(
                LIST_WORKER, "list-tx", ORIGIN + "/api/accounts", [{"id": "account-a"}]
            ),
            (DETAIL_WORKER, "detail-tx"): _capture(
                DETAIL_WORKER, "detail-tx", ORIGIN + "/api/accounts/account-a",
                {"id": "account-a"},
            ),
        }
        self.proxy_responses = {
            key: (value["response"]["status"], value["response"]["body"]["text"])
            for key, value in self.records.items()
        }
        self.proxy_sent_times = {
            key: datetime.fromisoformat(value["execution"]["sent_at"])
            for key, value in self.records.items()
        }

    def get_worker_binding(self, worker: str):
        return (ROOT, "intent-list" if worker == LIST_WORKER else "intent-detail")

    def get(self, worker: str, tx: str):
        return self.records.get((worker, tx))

    def candidate_contains_run_secret(self, worker: str, value: str) -> bool:
        assert worker == LIST_WORKER and value == "account-a"
        return False

    def matches_proxy_response(self, worker: str, tx: str, record: dict, approved: datetime):
        key = (worker, tx)
        return (
            self.proxy_responses.get(key)
            == (record["response"]["status"], record["response"]["body"]["text"])
            and approved <= self.proxy_sent_times[key]
        )

    def discard(self, worker: str) -> None:
        self.records = {
            key: value for key, value in self.records.items() if key[0] != worker
        }


def _registry(tmp_path, monkeypatch, js_text: str | None = None):
    from base_harness.tools.builtin.bola import discovery_seed

    monkeypatch.setattr(discovery_seed, "attested_capture", lambda *args: True)
    js_text = js_text or JS_SOURCE
    store = _Store(js_text)
    durable_detail = deepcopy(store.records[(DETAIL_WORKER, "detail-tx")])
    durable_detail["execution"]["upstream_dispatched"] = True
    durable_detail["execution"]["proxy_request_sha256"] = "a" * 64
    store.traffic_store.entries[(ROOT, DETAIL_WORKER, "detail-tx")] = SimpleNamespace(
        source="proxy", method="GET", status_code=200,
        url=ORIGIN + "/api/accounts/account-a", record=durable_detail,
    )
    approvals = {
        (LIST_WORKER, ORIGIN + "/api/users/me", "approve-me"):
            datetime.now(UTC) - timedelta(seconds=2),
        (LIST_WORKER, ORIGIN + "/api/accounts", "approve-list"):
            datetime.now(UTC) - timedelta(seconds=2),
    }

    def lookup(root, worker, method, url, ref):
        assert root == ROOT and method == "GET"
        return approvals.get((worker, url, ref))

    registry = AccountDiscoverySeedRegistry(
        store, _Auth(), lookup, tmp_path / "seed.sqlite3"
    )
    return registry, store, approvals


def _list_review() -> ApprovedSeedList:
    return ApprovedSeedList(
        root_run_id=ROOT, worker_run_id=LIST_WORKER, account_id="test-a",
        auth_context_id=CONTEXT, js_source_worker_run_id=JS_WORKER,
        js_transaction_id="js-tx", identity_transaction_id="me-tx",
        list_transaction_id="list-tx", identity_approval_ref="approve-me",
        list_approval_ref="approve-list", expires_at=datetime.now(UTC) + timedelta(minutes=4),
    )


def test_exact_two_stage_seed_requires_new_detail_approval(tmp_path, monkeypatch):
    registry, store, approvals = _registry(tmp_path, monkeypatch)
    assert registry.list_route_lead(ROOT, JS_WORKER, "js-tx", ORIGIN)
    receipt = registry.pin_list(_list_review())
    assert receipt.object_id == "account-a"
    assert receipt.detail_url == ORIGIN + "/api/accounts/account-a"
    assert registry.list_receipts(ROOT) == (receipt,)
    review = ApprovedSeedDetail(
        receipt_id=receipt.receipt_id, worker_run_id=DETAIL_WORKER,
        detail_transaction_id="detail-tx", detail_approval_ref="approve-detail",
        expires_at=datetime.now(UTC) + timedelta(minutes=4),
    )
    with pytest.raises(ValueError, match="approval"):
        registry.pin_detail(review)
    approvals[(DETAIL_WORKER, receipt.detail_url, "approve-detail")] = (
        datetime.now(UTC) - timedelta(microseconds=1)
    )
    store.records[(DETAIL_WORKER, "detail-tx")]["execution"]["sent_at"] = (
        datetime.now(UTC)
    ).isoformat()
    store.proxy_sent_times[(DETAIL_WORKER, "detail-tx")] = datetime.now(UTC)
    seed = registry.pin_detail(review)
    assert seed.source_kind == "approved_discovery_get"
    assert registry.eligible(DETAIL_WORKER, "detail-tx") == seed
    store.discard(DETAIL_WORKER)
    assert registry.eligible(DETAIL_WORKER, "detail-tx") == seed
    with sqlite3.connect(tmp_path / "seed.sqlite3") as db:
        assert db.execute("SELECT COUNT(*) FROM discovery_lists").fetchone() == (1,)
        assert db.execute("SELECT COUNT(*) FROM discovery_seeds").fetchone() == (1,)


def test_transactions_discovery_requires_approved_exact_own_capture(tmp_path, monkeypatch):
    registry, store, approvals = _registry(tmp_path, monkeypatch)
    receipt = registry.pin_list(_list_review())
    assert registry.transactions_route_lead(ROOT, JS_WORKER, "js-tx", ORIGIN)
    url = receipt.transactions_url
    record = _capture(DETAIL_WORKER, "transactions-tx", url, {
        "items": [], "nextCursor": None, "totalCount": 0,
    })
    record["response"]["headers"] = [
        {"name": "Content-Type", "value": "application/json;charset=UTF-8"},
    ]
    record["execution"]["sent_at"] = datetime.now(UTC).isoformat()
    store.records[(DETAIL_WORKER, "transactions-tx")] = record
    store.proxy_responses[(DETAIL_WORKER, "transactions-tx")] = (
        200, record["response"]["body"]["text"],
    )
    store.proxy_sent_times[(DETAIL_WORKER, "transactions-tx")] = datetime.now(UTC)
    durable = deepcopy(record)
    durable["execution"].update(
        upstream_dispatched=True, proxy_request_sha256="a" * 64,
    )
    store.traffic_store.entries[(ROOT, DETAIL_WORKER, "transactions-tx")] = SimpleNamespace(
        source="proxy", method="GET", status_code=200, url=url, record=durable,
    )
    review = ApprovedSeedDetail(
        receipt_id=receipt.receipt_id, worker_run_id=DETAIL_WORKER,
        detail_transaction_id="transactions-tx",
        detail_approval_ref="approve-transactions",
        expires_at=datetime.now(UTC) + timedelta(minutes=4),
    )
    with pytest.raises(ValueError, match="approval"):
        registry.pin_transactions(review)
    approvals[(DETAIL_WORKER, url, "approve-transactions")] = (
        datetime.now(UTC) - timedelta(microseconds=1)
    )
    record["execution"]["sent_at"] = datetime.now(UTC).isoformat()
    store.proxy_sent_times[(DETAIL_WORKER, "transactions-tx")] = datetime.now(UTC)
    seed = registry.pin_transactions(review)
    assert seed.detail_url == url
    assert seed.object_id == receipt.object_id
    assert registry.eligible(DETAIL_WORKER, "transactions-tx") == seed
    from base_harness.app import _extract_bola_api_candidates
    from base_harness.bola_coverage import approved_discovery_get_source_ready
    from base_harness.config import PolicyConfig
    from base_harness.types import IntentTask

    candidates, omitted = _extract_bola_api_candidates(
        [], {"transactions-tx": record},
        PolicyConfig(allowed_hosts=("bank.example.test",)),
        IntentTask("seed", "seed", "seed", "seed", (), 1, 0), DETAIL_WORKER,
        eligible_discovery_get_ids=registry.eligible_ids(DETAIL_WORKER),
    )
    assert omitted == 0 and len(candidates) == 1
    assert candidates[0].url == ORIGIN + "/api/accounts/{object}/transactions"
    assert approved_discovery_get_source_ready(candidates[0], registry)
    store.discard(DETAIL_WORKER)
    assert registry.eligible(DETAIL_WORKER, "transactions-tx") == seed


def test_transactions_discovery_rejects_non_page_body(tmp_path, monkeypatch):
    registry, store, approvals = _registry(tmp_path, monkeypatch)
    receipt = registry.pin_list(_list_review())
    url = receipt.transactions_url
    store.records[(DETAIL_WORKER, "bad-transactions")] = _capture(
        DETAIL_WORKER, "bad-transactions", url, {"accountId": receipt.object_id},
    )
    approvals[(DETAIL_WORKER, url, "approve-transactions")] = (
        datetime.now(UTC) - timedelta(microseconds=1)
    )
    review = ApprovedSeedDetail(
        receipt_id=receipt.receipt_id, worker_run_id=DETAIL_WORKER,
        detail_transaction_id="bad-transactions",
        detail_approval_ref="approve-transactions",
        expires_at=datetime.now(UTC) + timedelta(minutes=4),
    )
    with pytest.raises(ValueError, match="transactions response"):
        registry.pin_transactions(review)


def test_transactions_route_requires_same_grounded_api_wrapper(tmp_path, monkeypatch):
    unrelated = JS_SOURCE.replace(
        'transactions:(s,o)=>Q("GET",',
        'transactions:(s,o)=>Other("GET",',
    )
    registry, _store, _approvals = _registry(tmp_path, monkeypatch, unrelated)
    assert registry.list_route_lead(ROOT, JS_WORKER, "js-tx", ORIGIN)
    assert not registry.transactions_route_lead(ROOT, JS_WORKER, "js-tx", ORIGIN)


def test_ungrounded_js_and_mismatched_detail_do_not_pin(tmp_path, monkeypatch):
    registry, store, approvals = _registry(
        tmp_path, monkeypatch,
        'const x={accounts:s=>Q("GET","/accounts"),'
        'account:s=>Q("GET",`/accounts/${s}`)};const unrelated="/api${o}"',
    )
    assert not registry.list_route_lead(ROOT, JS_WORKER, "js-tx", ORIGIN)
    with pytest.raises(ValueError, match="JS does not ground"):
        registry.pin_list(_list_review())
    registry, store, approvals = _registry(tmp_path, monkeypatch)
    receipt = registry.pin_list(_list_review())
    approvals[(DETAIL_WORKER, receipt.detail_url, "approve-detail")] = datetime.now(UTC)
    store.records[(DETAIL_WORKER, "detail-tx")]["response"]["body"]["text"] = '{"id":"other"}'
    with pytest.raises(ValueError, match="detail evidence"):
        registry.pin_detail(ApprovedSeedDetail(
            receipt.receipt_id, DETAIL_WORKER, "detail-tx", "approve-detail",
            datetime.now(UTC) + timedelta(minutes=4),
        ))
    assert not registry.eligible_ids(DETAIL_WORKER)


def test_proxy_response_mismatch_and_early_proxy_send_do_not_pin(tmp_path, monkeypatch):
    registry, store, approvals = _registry(tmp_path, monkeypatch)
    store.proxy_responses[(LIST_WORKER, "list-tx")] = (200, '[{"id":"other"}]')
    with pytest.raises(ValueError, match="sender/proxy response"):
        registry.pin_list(_list_review())
    assert not registry.list_receipts(ROOT)
    store.proxy_responses[(LIST_WORKER, "list-tx")] = (
        200, store.records[(LIST_WORKER, "list-tx")]["response"]["body"]["text"]
    )
    approvals[(LIST_WORKER, ORIGIN + "/api/accounts", "approve-list")] = (
        datetime.now(UTC) - timedelta(milliseconds=1)
    )
    store.records[(LIST_WORKER, "list-tx")]["execution"]["sent_at"] = (
        datetime.now(UTC)
    ).isoformat()
    store.proxy_sent_times[(LIST_WORKER, "list-tx")] = (
        datetime.now(UTC) - timedelta(seconds=2)
    )
    with pytest.raises(ValueError, match="predates approval"):
        registry.pin_list(_list_review())
    assert not registry.list_receipts(ROOT)


def test_private_proxy_receipt_rejects_durable_body_and_sender_mismatch(tmp_path):
    traffic = TrafficStore(tmp_path / "traffic.sqlite3")
    store = TransactionStore(traffic_store=traffic)
    store.bind_worker(LIST_WORKER, ROOT, "intent-list")
    proxy = _capture(LIST_WORKER, "list-tx", ORIGIN + "/api/accounts", [{"id": "account-a"}])
    proxy["execution"]["proxy_request_sha256"] = "a" * 64
    proxy["execution"]["upstream_dispatched"] = True
    traffic.append(
        run_id=ROOT, intent_id="intent-list", worker_run_id=LIST_WORKER,
        record=proxy, source="proxy",
    )
    store.observe_proxy_secret_capture(ROOT, LIST_WORKER, proxy)
    approved = datetime.fromisoformat(proxy["execution"]["sent_at"]) - timedelta(seconds=1)
    assert store.matches_proxy_response(LIST_WORKER, "list-tx", proxy, approved)
    altered = deepcopy(proxy)
    altered["response"]["body"]["text"] = '[{"id":"other"}]'
    assert not store.matches_proxy_response(LIST_WORKER, "list-tx", altered, approved)
    assert not store.matches_proxy_response(
        LIST_WORKER, "list-tx", proxy, approved + timedelta(seconds=2)
    )

    tampered_proxy = deepcopy(proxy)
    tampered_proxy["transaction_id"] = "tampered"
    tampered_proxy["response"]["body"]["text"] = '[{"id":"other"}]'
    traffic.append(
        run_id=ROOT, intent_id="intent-list", worker_run_id=LIST_WORKER,
        record=proxy | {"transaction_id": "tampered"}, source="proxy",
    )
    store.observe_proxy_secret_capture(ROOT, LIST_WORKER, tampered_proxy)
    assert not store.matches_proxy_response(
        LIST_WORKER, "tampered", tampered_proxy, approved
    )
