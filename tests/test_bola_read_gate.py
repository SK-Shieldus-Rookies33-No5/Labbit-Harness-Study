"""Claimed GETs are checked before the operator's call budget is spent."""

from concurrent.futures import ThreadPoolExecutor
from types import SimpleNamespace

import httpx
import pytest

from base_harness.bola_post_gate import prepared_request_digest
from base_harness.bola_read_gate import BolaReadGate
from base_harness.config import Approval, PolicyConfig, ToolLimits
from base_harness.policy import DefaultPolicyGuard
from base_harness.tools import DefaultToolExecutor, ToolRegistry
from base_harness.tools.auth import AuthContextError, AuthContextStore
from base_harness.tools.builtin.bola.case import bola_case_tools
from base_harness.tools.builtin.common.http import _BolaReadDenied, _send_prepared, http_tools
from base_harness.tools.transactions import TransactionStore
from base_harness.types import ToolCall, ToolContext, ToolSpec

OWNER = "https://bank.example/api/accounts/a1"
OWN = "https://bank.example/api/accounts/b1"


class _Receipts:
    def __init__(self, claim):
        self.claim = claim

    def validate_claim(self, claim):
        return claim is self.claim

    def claim_for(self, worker_run_id):
        return self.claim if worker_run_id == "worker" else None


class _Auth:
    def snapshot_id(self, context_id, url):
        return {"a": "snapshot-a", "b": "snapshot-b"}[context_id]


class _Store:
    def __init__(self):
        self.records = {}

    def get(self, worker_run_id, call_id):
        return self.records.get(call_id)


def _case():
    claim = SimpleNamespace(
        run_id="run", candidate_id="bola_case", intent_id="intent",
        approval_id="approval", owner_receipt_id="receipt-a",
        requester_receipt_id="receipt-b", owner_url=OWNER, requester_url=OWN,
        owner_context_id="a", requester_context_id="b",
        owner_snapshot_id="snapshot-a", requester_snapshot_id="snapshot-b",
        approved_calls=((OWNER, 2), (OWN, 1)),
        approved_grants=((OWNER, "GET", 2, "approval"), (OWN, "GET", 1, "approval-b")),
    )
    store = _Store()
    gate = BolaReadGate(store, _Auth(), _Receipts(claim))
    gate.arm("worker", claim)
    return gate, store


def _success(store, call_id):
    store.records[call_id] = {
        "response": {"status": 200, "body": {"state": "captured", "truncated": False}},
        "execution": {"error": None, "timeout": False},
    }


def test_exact_order_and_no_pre_dispatch_spend():
    gate, store = _case()
    assert not gate.check_tool("worker", "wrong", "GET", OWN, "b", "snapshot-b")
    assert not gate.check_proxy("worker", "direct", "GET", OWNER)
    assert gate.dispatched_ids("worker") == ()
    assert gate.check_tool("worker", "owner", "GET", OWNER, "a", "snapshot-a")
    assert not gate.check_tool("worker", "parallel", "GET", OWN, "b", "snapshot-b")
    gate.cancel("worker", "owner")
    assert gate.dispatched_ids("worker") == ()
    assert gate.check_tool("worker", "owner", "GET", OWNER, "a", "snapshot-a")
    assert gate.check_proxy("worker", "owner", "GET", OWNER)
    gate.dispatched("worker", "owner")
    assert not gate.check_tool("worker", "cross", "GET", OWNER, "b", "snapshot-b")
    _success(store, "owner")
    assert gate.check_tool("worker", "own", "GET", OWN, "b", "snapshot-b")
    gate.dispatched("worker", "own")
    assert not gate.check_tool("worker", "cross", "GET", OWNER, "b", "snapshot-b")
    _success(store, "own")
    assert gate.check_tool("worker", "cross", "GET", OWNER, "b", "snapshot-b")
    gate.dispatched("worker", "cross")
    assert gate.dispatched_ids("worker") == ("owner", "own", "cross")
    assert not gate.check_tool("worker", "extra", "GET", OWNER, "a", "snapshot-a")


def test_wrong_method_url_context_and_snapshot_preserve_budget():
    gate, _ = _case()
    for method, url, context, snapshot in (
        ("HEAD", OWNER, "a", "snapshot-a"),
        ("GET", OWNER + "?x=1", "a", "snapshot-a"),
        ("GET", OWNER, "b", "snapshot-b"),
        ("GET", OWNER, "a", "wrong"),
    ):
        assert not gate.check_tool("worker", "bad", method, url, context, snapshot)
        assert gate.dispatched_ids("worker") == ()


@pytest.mark.parametrize("grants", [
    ((OWNER, "GET", 1, "approval"), (OWN, "GET", 1, "approval-b")),
    ((OWNER, "HEAD", 2, "approval"), (OWN, "GET", 1, "approval-b")),
    ((OWNER, "GET", 2, "approval"), (OWN, "GET", 1, "approval")),
])
def test_arm_rejects_approval_grant_mismatch(grants):
    source_gate, _ = _case()
    claim = source_gate.claim_for("worker")
    claim.approved_grants = grants
    gate = BolaReadGate(_Store(), _Auth(), _Receipts(claim))
    with pytest.raises(ValueError, match="complete claimed read case required"):
        gate.arm("worker", claim)


def test_direct_read_rejects_host_override_before_transport():
    gate, _ = _case()
    sent = []
    with httpx.Client(transport=httpx.MockTransport(lambda request: (
        sent.append(request) or httpx.Response(200)
    ))) as client, pytest.raises(_BolaReadDenied):
        _send_prepared(
            client, "GET", OWNER, {"Host": "other-vhost", "Authorization": "Bearer a"},
            None, None, "worker", "owner", "a", "snapshot-a", "", {"execution": {}},
            bola_read_gate=gate, reject_host_override=True,
        )
    assert sent == []
    assert gate.dispatched_ids("worker") == ()


def test_executor_read_preflight_preserves_approved_call_for_valid_request():
    gate, _ = _case()
    guard = DefaultPolicyGuard(
        PolicyConfig(allowed_hosts=("bank.example",)), require_http_permissions=True,
    )
    guard.grant_http_permission(Approval(
        "approval", "http_request", "GET", OWNER, max_calls=1,
    ))
    registry = ToolRegistry()
    def dispatched(_args, _context):
        gate.dispatched("worker", "owner")
        return "ok"

    registry.register(ToolSpec(
        "http_request", "read", {
            "type": "object", "properties": {
                "url": {"type": "string"}, "auth_context_id": {"type": "string"},
            }, "required": ["url", "auth_context_id"],
        }, dispatched, url_params=("url",),
    ))
    executor = DefaultToolExecutor(
        registry, guard, ToolLimits(), bola_read_gate=gate,
    )
    # The interactive GET policy matches the approved path with any query, so the
    # claimed read gate, not the policy, is what keeps the owner URL exact.
    policy_only = DefaultPolicyGuard(
        PolicyConfig(allowed_hosts=("bank.example",)), require_http_permissions=True,
    )
    policy_only.grant_http_permission(Approval(
        "approval", "http_request", "GET", OWNER, max_calls=1,
    ))
    assert policy_only.check(
        registry.get("http_request"), {"url": OWNER + "?x=1", "method": "GET"},
    ).allowed
    for url, auth_context in ((OWN, "b"), (OWNER, "b"), (OWNER + "?x=1", "a")):
        result = executor.execute(
            ToolCall("bad", "http_request", {"url": url, "auth_context_id": auth_context}),
            ToolContext("worker", "bad"),
        )
        assert not result.ok
        assert guard._permission_used == {}
    good = executor.execute(
        ToolCall("owner", "http_request", {"url": OWNER, "auth_context_id": "a"}),
        ToolContext("worker", "owner"),
    )
    assert good.ok
    assert guard._permission_used == {"approval": 1}


def test_auth_injection_failure_refunds_read_permission_before_dispatch(monkeypatch):
    store = TransactionStore()
    auth = AuthContextStore()
    auth.register("a", origin="https://bank.example", headers={"Authorization": "Bearer a"})
    auth.register("b", origin="https://bank.example", headers={"Authorization": "Bearer b"})
    claim = SimpleNamespace(
        run_id="run", candidate_id="bola_case", intent_id="intent",
        approval_id="approval", owner_receipt_id="receipt-a",
        requester_receipt_id="receipt-b", owner_url=OWNER, requester_url=OWN,
        owner_context_id="a", requester_context_id="b",
        owner_snapshot_id=auth.snapshot_id("a", OWNER),
        requester_snapshot_id=auth.snapshot_id("b", OWN),
        approved_calls=((OWNER, 2), (OWN, 1)),
        approved_grants=((OWNER, "GET", 2, "approval"), (OWN, "GET", 1, "approval-b")),
    )
    gate = BolaReadGate(store, auth, _Receipts(claim))
    gate.arm("worker", claim)
    sent = []
    registry = ToolRegistry()
    registry.register(http_tools(
        store, ToolLimits(), auth_store=auth,
        transport=httpx.MockTransport(lambda request: (
            sent.append(str(request.url)) or httpx.Response(200, json={"id": "a1"})
        )), bola_read_gate=gate,
    )[0])
    guard = DefaultPolicyGuard(
        PolicyConfig(allowed_hosts=("bank.example",)), require_http_permissions=True,
    )
    guard.grant_http_permission(Approval(
        "approval", "http_request", "GET", OWNER, max_calls=1,
    ))
    executor = DefaultToolExecutor(registry, guard, ToolLimits(), bola_read_gate=gate)
    original_inject = auth.inject

    def broken_inject(*_args, **_kwargs):
        raise AuthContextError("expired")

    monkeypatch.setattr(auth, "inject", broken_inject)
    failed = executor.execute(
        ToolCall("failed", "http_request", {"url": OWNER, "auth_context_id": "a"}),
        ToolContext("worker", "failed"),
    )
    assert not failed.ok
    assert gate.dispatched_ids("worker") == ()
    assert guard._permission_used["approval"] == 0
    assert sent == []
    monkeypatch.setattr(auth, "inject", original_inject)
    allowed = executor.execute(
        ToolCall("owner", "http_request", {"url": OWNER, "auth_context_id": "a"}),
        ToolContext("worker", "owner"),
    )
    assert allowed.ok
    assert sent == [OWNER]
    assert guard._permission_used["approval"] == 1


def test_proxy_exact_wire_digest_and_single_use_reservation():
    gate, _ = _case()
    assert gate.check_tool("worker", "owner", "GET", OWNER, "a", "snapshot-a")
    good_headers = (("Authorization", "Bearer owner"), ("Accept", "*/*"))
    wrong_headers = (("Authorization", "Bearer requester"), ("Accept", "*/*"))
    gate.bind_prepared(
        "worker", "owner", prepared_request_digest("GET", OWNER, good_headers, b""),
    )
    assert not gate.check_proxy(
        "worker", "owner", "GET", OWNER, wrong_headers, reserve=True,
    )
    assert not gate.check_proxy(
        "worker", "owner", "GET", OWNER,
        (*good_headers, ("Connection", "Authorization")), reserve=True,
    )
    assert gate.check_proxy(
        "worker", "owner", "GET", OWNER, good_headers, reserve=True,
    )
    gate.release_proxy_before_send("worker", "owner")
    with ThreadPoolExecutor(max_workers=2) as pool:
        results = list(pool.map(
            lambda _: gate.check_proxy(
                "worker", "owner", "GET", OWNER, good_headers, reserve=True,
            ), range(2),
        ))
    assert sorted(results) == [False, True]
    gate.proxy_dispatched("worker", "owner")
    assert gate.dispatched_ids("worker") == ("owner",)
    assert not gate.check_proxy(
        "worker", "owner", "GET", OWNER, good_headers, reserve=True,
    )


def test_http_sender_denies_before_mock_transport_and_then_sends_approved_sequence():
    sent = []

    def respond(request):
        sent.append((request.method, str(request.url)))
        return httpx.Response(200, json={"id": "a1"})

    store = TransactionStore()
    auth = AuthContextStore()
    auth.register("a", origin="https://bank.example", headers={"Authorization": "Bearer a"})
    auth.register("b", origin="https://bank.example", headers={"Authorization": "Bearer b"})
    claim = SimpleNamespace(
        run_id="run", candidate_id="bola_case", intent_id="intent",
        approval_id="approval", owner_receipt_id="receipt-a",
        requester_receipt_id="receipt-b", owner_url=OWNER, requester_url=OWN,
        owner_context_id="a", requester_context_id="b",
        owner_snapshot_id=auth.snapshot_id("a", OWNER),
        requester_snapshot_id=auth.snapshot_id("b", OWN),
        approved_calls=((OWNER, 2), (OWN, 1)),
        approved_grants=((OWNER, "GET", 2, "approval"), (OWN, "GET", 1, "approval-b")),
    )

    class Receipts(_Receipts):
        def claim_for(self, worker_run_id):
            return claim if worker_run_id == "worker" else None

    gate = BolaReadGate(store, auth, Receipts(claim))
    gate.arm("worker", claim)
    request = http_tools(
        store, ToolLimits(), auth_store=auth, transport=httpx.MockTransport(respond),
        bola_read_gate=gate,
    )[0]

    def send(call_id, url, context):
        return request.handler(
            {"url": url, "auth_context_id": context}, ToolContext("worker", call_id),
        )

    assert send("wrong", OWN, "b").is_error
    assert sent == []
    assert gate.dispatched_ids("worker") == ()
    assert not send("owner", OWNER, "a").is_error
    assert not send("own", OWN, "b").is_error
    assert not send("cross", OWNER, "b").is_error
    assert sent == [("GET", OWNER), ("GET", OWN), ("GET", OWNER)]


def test_verifier_rejects_other_candidate_and_original_receipt_mismatch_as_review():
    gate, store = _case()
    verifier = bola_case_tools(store, _Auth(), read_gate=gate)[0]
    base = {
        "operation": "read", "case_id": "bola_case", "transaction_ids": ["a", "b", "c"],
        "owner_context_id": "a", "requester_context_id": "b", "location": "path",
        "owner_receipt_id": "receipt-a", "requester_receipt_id": "receipt-b",
    }
    for changed in ({"case_id": "other"}, {"owner_receipt_id": "different"}):
        result = verifier.handler({**base, **changed}, ToolContext("worker", "verify"))
        assert not result.is_error
        assert result.findings[0].verdict.value == "REVIEW"
        assert result.findings[0].reason_code == "BOLA_READ_BINDING_MISMATCH"


@pytest.mark.parametrize(
    ("via_proxy", "attest"), [(False, False), (True, True), (True, False)],
)
def test_sent_then_timeout_charges_read_and_cannot_retry(monkeypatch, via_proxy, attest):
    store = TransactionStore()
    auth = AuthContextStore()
    auth.register("a", origin="https://bank.example", headers={"Authorization": "Bearer a"})
    auth.register("b", origin="https://bank.example", headers={"Authorization": "Bearer b"})
    claim = SimpleNamespace(
        run_id="run", candidate_id="bola_case", intent_id="intent",
        approval_id="approval", owner_receipt_id="receipt-a",
        requester_receipt_id="receipt-b", owner_url=OWNER, requester_url=OWN,
        owner_context_id="a", requester_context_id="b",
        owner_snapshot_id=auth.snapshot_id("a", OWNER),
        requester_snapshot_id=auth.snapshot_id("b", OWN),
        approved_calls=((OWNER, 2), (OWN, 1)),
        approved_grants=((OWNER, "GET", 2, "approval"), (OWN, "GET", 1, "approval-b")),
    )
    gate = BolaReadGate(store, auth, _Receipts(claim))
    gate.arm("worker", claim)
    sent = []

    def send(_client, request, *, stream=False):
        assert stream
        sent.append((request.method, str(request.url)))
        if via_proxy:
            assert gate.check_proxy(
                "worker", "owner", request.method, str(request.url),
                tuple(request.headers.multi_items()), request.content, reserve=True,
            )
            if attest:
                gate.proxy_dispatched("worker", "owner")
        raise httpx.ReadTimeout("response timed out", request=request)

    monkeypatch.setattr(httpx.Client, "send", send)
    request_tool = http_tools(
        store, ToolLimits(), auth_store=auth, bola_read_gate=gate,
        proxy="http://127.0.0.1:8888" if via_proxy else None,
    )[0]

    def call(call_id):
        return request_tool.handler(
            {"url": OWNER, "auth_context_id": "a"}, ToolContext("worker", call_id),
        )

    first = call("owner")
    assert first.is_error
    assert gate.dispatched_ids("worker") == ("owner",)
    record = store.get("worker", "owner")
    assert record["execution"]["timeout"] is True
    assert record["response"] is None
    if via_proxy:
        assert record["execution"]["proxy_attested"] is attest
        assert record["execution"]["upstream_dispatched"] is attest
    assert call("retry").is_error
    assert sent == [("GET", OWNER)]
    assert not gate.check_tool("worker", "own", "GET", OWN, "b", claim.requester_snapshot_id)
    verifier = bola_case_tools(store, auth, read_gate=gate)[0]
    finding = verifier.handler({
        "operation": "read", "case_id": "bola_case",
        "transaction_ids": ["owner", "own", "cross"],
        "owner_context_id": "a", "requester_context_id": "b", "location": "path",
        "owner_receipt_id": "receipt-a", "requester_receipt_id": "receipt-b",
    }, ToolContext("worker", "verify")).findings[0]
    assert finding.verdict.value == "REVIEW"
