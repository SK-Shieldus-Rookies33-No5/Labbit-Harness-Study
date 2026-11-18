"""인증된 비공개 목록 증거만 소유 객체로 등록한다."""

import json

import pytest

from base_harness.tools.auth import AuthContextStore
from base_harness.tools.builtin.bola.inventory import bola_register_inventory_tool
from base_harness.tools.transactions import TransactionStore
from base_harness.types import ToolContext


def _record(context_id: str) -> dict:
    return {
        "run_id": "run",
        "transaction_id": "inventory",
        "request": {
            "method": "GET",
            "url": "https://example.test/accounts",
            "auth_context_id": context_id,
            "headers": [],
            "body": {"text": ""},
        },
        "response": {
            "status": 200,
            "headers": [{"name": "Content-Type", "value": "application/json"}],
            "body": {
                "state": "captured",
                "text": json.dumps({"accounts": [{"account_id": "42"}]}),
                "truncated": False,
            },
        },
        "execution": {"error": None, "timeout": False},
    }


def test_registers_ids_from_matching_authenticated_response():
    transactions = TransactionStore()
    transactions.add("run", _record("owner"))
    auth = AuthContextStore()
    auth.register("owner", origin="https://example.test")
    tool = bola_register_inventory_tool(
        transactions, auth, confirmed_objects={("run", "inventory", "owner"): frozenset({"42"})}
    )
    result = tool.handler(
        {"auth_context_id": "owner", "transaction_ids": ["inventory"]},
        ToolContext("run", "register", frozenset({"inventory"})),
    )
    assert not result.is_error
    assert auth.object_access("owner", "42") == "owner"
    assert result.findings == ()


def test_rejects_mismatched_context():
    transactions = TransactionStore()
    transactions.add("run", _record("other"))
    auth = AuthContextStore()
    auth.register("owner", origin="https://example.test")
    tool = bola_register_inventory_tool(
        transactions, auth, confirmed_objects={("run", "inventory", "owner"): frozenset({"42"})}
    )
    result = tool.handler(
        {"auth_context_id": "owner", "transaction_ids": ["inventory"]},
        ToolContext("run", "register", frozenset({"inventory"})),
    )
    assert result.is_error
    assert auth.object_access("owner", "42") == "unknown"


@pytest.mark.parametrize(
    "failure",
    [
        "unconfirmed",
        "tampered",
        "partial",
        "wrong_origin",
        "new_registration",
        "unknown_id",
        "range",
        "missing_auth",
        "sensitive",
    ],
)
def test_failed_batch_has_no_effect(failure):
    store = TransactionStore()
    auth = AuthContextStore()
    auth.register("owner", origin="https://example.test")
    approvals = {}
    for cid in ["first", "second"]:
        r = _record("owner")
        r["transaction_id"] = cid
        if cid == "second":
            if failure == "partial":
                r["response"]["body"]["truncated"] = True
            elif failure == "range":
                r["response"]["headers"].append({"name": "Content-Range", "value": "bytes 1-2/5"})
            elif failure == "wrong_origin":
                r["request"]["url"] = "https://other.test/accounts"
            elif failure == "missing_auth":
                r["request"].pop("auth_context_id")
            elif failure == "sensitive":
                r["response"]["body"]["text"] = '{"credentials":{"account_id":"42"}}'
        store.add("run", r)
        if cid == "first" or failure != "unconfirmed":
            approvals[("run", cid, "owner")] = frozenset(
                {"43" if cid == "second" and failure == "unknown_id" else "42"}
            )
    if failure == "wrong_origin":
        with pytest.raises(ValueError):
            bola_register_inventory_tool(store, auth, confirmed_objects=approvals)
        return
    tool = bola_register_inventory_tool(store, auth, confirmed_objects=approvals)
    if failure == "tampered":
        r["request"]["url"] += "/different"
    if failure == "new_registration":
        auth.clear()
        auth.register("owner", origin="https://example.test")
    result = tool.handler(
        {"auth_context_id": "owner", "transaction_ids": ["first", "second"]},
        ToolContext("run", "register", frozenset({"first", "second"})),
    )
    assert result.is_error and auth.object_access("owner", "42") == "unknown"


def test_common_http_cookie_session_is_not_authentication_attestation():
    import httpx

    from base_harness.config import ToolLimits
    from base_harness.tools.builtin import http_tools

    store = TransactionStore()
    auth = AuthContextStore()
    auth.register("owner", origin="https://example.test")
    request = http_tools(
        store,
        ToolLimits(),
        transport=httpx.MockTransport(lambda r: httpx.Response(200, json={"account_id": "42"})),
    )[0]
    capture = request.handler(
        {"url": "https://example.test/accounts", "session_id": "owner"},
        ToolContext("run", "capture"),
    )
    assert not capture.is_error and "auth_context_id" not in store.get("run", "capture")["request"]
    tool = bola_register_inventory_tool(
        store, auth, confirmed_objects={("run", "capture", "owner"): frozenset({"42"})}
    )
    result = tool.handler(
        {"auth_context_id": "owner", "transaction_ids": ["capture"]},
        ToolContext("run", "register", frozenset({"capture"})),
    )
    assert result.is_error and auth.object_access("owner", "42") == "unknown"


def test_context_label_alone_cannot_grant_and_success_does_not_echo_ids():
    store = TransactionStore()
    auth = AuthContextStore()
    auth.register("owner", origin="https://example.test")
    store.add("run", _record("owner"))
    args = {"auth_context_id": "owner", "transaction_ids": ["inventory"]}
    ctx = ToolContext("run", "register", frozenset({"inventory"}))
    assert bola_register_inventory_tool(store, auth).handler(args, ctx).is_error
    approved = bola_register_inventory_tool(
        store, auth, confirmed_objects={("run", "inventory", "owner"): frozenset({"42"})}
    )
    assert json.loads(approved.handler(args, ctx).content) == {
        "count": 1,
        "source_kind": "operator_confirmed_inventory",
    }
