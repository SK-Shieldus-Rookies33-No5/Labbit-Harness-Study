"""BOLA 전용 verifier의 PASS/FAIL/REVIEW와 추정 판정 우회 방지 검사."""

import json

import httpx
import pytest

from base_harness.config import ToolLimits
from base_harness.tools import AuthContextStore
from base_harness.tools.builtin import default_tools
from base_harness.tools.transactions import TransactionStore
from base_harness.types import ToolContext

ORIGIN = "https://bank.example"
OWNER_URL = f"{ORIGIN}/accounts/account-a"
REQUESTER_URL = f"{ORIGIN}/accounts/account-b"


def kit(respond, *, declare_authorization=True):
    auth = AuthContextStore()
    inventory = (
        {
            "principal_id": "user-a",
            "owned_object_ids": frozenset({"account-a"}),
            "delegated_object_ids": frozenset(),
        }
        if declare_authorization
        else {}
    )
    auth.register(
        "OWNER", origin=ORIGIN, headers={"Authorization": "Bearer owner"}, **inventory
    )
    inventory = (
        {
            "principal_id": "user-b",
            "owned_object_ids": frozenset({"account-b"}),
            "delegated_object_ids": frozenset(),
        }
        if declare_authorization
        else {}
    )
    auth.register(
        "REQUESTER",
        origin=ORIGIN,
        headers={"Authorization": "Bearer requester"},
        **inventory,
    )
    store = TransactionStore()
    specs = {
        spec.name: spec
        for spec in default_tools(
            store,
            ToolLimits(),
            auth_store=auth,
            transport=httpx.MockTransport(respond),
            legacy_bola=True,
        )
    }
    return store, specs


def response(document, status=200):
    return httpx.Response(status, json=document, headers={"Cache-Control": "no-store"})


def collect_read(cross_mode: str, *, declare_authorization=True):
    def respond(request: httpx.Request) -> httpx.Response:
        token = request.headers["Authorization"]
        if request.url.path == "/accounts/account-a" and token == "Bearer owner":
            return response({"id": "account-a", "nickname": "owner"})
        if request.url.path == "/accounts/account-b" and token == "Bearer requester":
            return response({"id": "account-b", "nickname": "requester"})
        if cross_mode == "denied":
            return response({"code": "NOT_FOUND"}, 404)
        if cross_mode == "exposed":
            return response({"id": "account-a", "nickname": "owner"})
        return response({"status": "accepted"}, 202)

    store, specs = kit(respond, declare_authorization=declare_authorization)
    calls = [
        ("owner", OWNER_URL, "OWNER"),
        ("own", REQUESTER_URL, "REQUESTER"),
        ("cross", OWNER_URL, "REQUESTER"),
    ]
    for call_id, url, auth_id in calls:
        output = specs["http_request"].handler(
            {"url": url, "auth_context_id": auth_id}, ToolContext("run", call_id)
        )
        assert not output.is_error
    return store, specs, [item[0] for item in calls]


def verify(specs, ids, *, operation="read", state_pointer=""):
    return specs["bola_verify"].handler(
        {
            "operation": operation,
            "transaction_ids": ids,
            "owner_context_id": "OWNER",
            "requester_context_id": "REQUESTER",
            "object_pointer": "/id",
            "state_pointer": state_pointer,
        },
        ToolContext("run", "verify", frozenset(ids)),
    )


@pytest.mark.parametrize(
    "mode, expected, reason_code",
    [
        ("denied", "PASS", "BOLA_DENIED_IN_SCOPE"),
        ("exposed", "FAIL", "BOLA_CROSS_USER_READ_CONFIRMED"),
        ("ambiguous", "REVIEW", "OBJECT_ID_UNOBSERVED"),
    ],
)
def test_read_bola_verdicts(mode, expected, reason_code) -> None:
    _, specs, ids = collect_read(mode)
    output = verify(specs, ids)
    assert not output.is_error
    assert output.findings[0].verdict == expected
    assert output.findings[0].reason_code == reason_code
    assert json.loads(output.content)["verdict"] == expected


def test_unknown_delegation_forces_review() -> None:
    _, specs, ids = collect_read("exposed", declare_authorization=False)
    finding = verify(specs, ids).findings[0]
    assert finding.verdict == "REVIEW"
    assert finding.reason_code == "AUTHORIZATION_UNKNOWN"
    assert finding.missing_evidence


def test_write_bola_is_verified_and_restored() -> None:
    state = {"nickname": "original"}

    def respond(request: httpx.Request) -> httpx.Response:
        token = request.headers["Authorization"]
        if request.method == "GET" and request.url.path == "/accounts/account-b":
            return response({"id": "account-b", "nickname": "requester"})
        if request.method == "GET":
            return response({"id": "account-a", "nickname": state["nickname"]})
        body = json.loads(request.content)
        if request.url.path == "/accounts/account-a" and token in {
            "Bearer owner",
            "Bearer requester",
        }:
            state["nickname"] = body["nickname"]
            return response({"id": "account-a", "nickname": state["nickname"]})
        return response({"code": "NOT_FOUND"}, 404)

    _, specs = kit(respond)
    steps = [
        ("owner", "http_request", {"url": OWNER_URL, "auth_context_id": "OWNER"}),
        ("own", "http_request", {"url": REQUESTER_URL, "auth_context_id": "REQUESTER"}),
        (
            "cross",
            "http_send",
            {
                "url": OWNER_URL,
                "method": "POST",
                "auth_context_id": "REQUESTER",
                "headers": {"Content-Type": "application/json"},
                "body": '{"nickname":"changed"}',
            },
        ),
        ("follow", "http_request", {"url": OWNER_URL, "auth_context_id": "OWNER"}),
        (
            "restore",
            "http_send",
            {
                "url": OWNER_URL,
                "method": "POST",
                "auth_context_id": "OWNER",
                "headers": {"Content-Type": "application/json"},
                "body": '{"nickname":"original"}',
            },
        ),
        ("restored", "http_request", {"url": OWNER_URL, "auth_context_id": "OWNER"}),
    ]
    ids = []
    for call_id, tool, arguments in steps:
        ids.append(call_id)
        output = specs[tool].handler(arguments, ToolContext("run", call_id))
        assert not output.is_error

    finding = verify(specs, ids, operation="write", state_pointer="/nickname").findings[0]
    assert finding.verdict == "FAIL"
    assert finding.reason_code == "BOLA_CROSS_USER_WRITE_CONFIRMED"
    assert state["nickname"] == "original"
    assert not any("원상복구 성공이 확인되지" in item for item in finding.limitations)


def test_cherry_picking_and_other_run_evidence_are_rejected() -> None:
    store, specs, ids = collect_read("exposed")
    specs["http_request"].handler(
        {"url": OWNER_URL, "auth_context_id": "REQUESTER"},
        ToolContext("run", "extra"),
    )
    assert verify(specs, ids).is_error
    output = specs["bola_verify"].handler(
        {
            "operation": "read",
            "transaction_ids": ids,
            "owner_context_id": "OWNER",
            "requester_context_id": "REQUESTER",
            "object_pointer": "/id",
        },
        ToolContext("other", "verify", frozenset(ids)),
    )
    assert output.is_error and not output.findings
    assert store.ids("other") == []


@pytest.mark.parametrize("verdict", ["PASS", "FAIL"])
def test_model_cannot_override_bola_verifier(verdict) -> None:
    _, specs, ids = collect_read("exposed")
    output = specs["report_finding"].handler(
        {
            "check": "BOLA/IDOR",
            "verdict": verdict,
            "title": "invented",
            "target": OWNER_URL,
            "rationale": "model guess",
            "evidence": [{"call_id": ids[0]}],
        },
        ToolContext("run", "report", frozenset(ids)),
    )
    assert output.is_error and not output.findings
