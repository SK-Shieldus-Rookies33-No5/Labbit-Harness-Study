"""범용 BOLA 사례 판정의 원본 동작을 검증한다."""

import json
from copy import deepcopy

import pytest

from base_harness.tools.auth import AuthContextStore
from base_harness.tools.builtin.bola.case import bola_case_tools
from base_harness.tools.transactions import TransactionStore
from base_harness.types import ToolContext

OWNER_ID = "11111111-1111-4111-8111-111111111111"
REQUESTER_ID = "22222222-2222-4222-8222-222222222222"


def record(
    transaction_id,
    url,
    *,
    method="GET",
    auth="OWNER",
    request_body="",
    request_headers=None,
    status=200,
    response_body=None,
    response_headers=None,
):
    return {
        "transaction_id": transaction_id,
        "run_id": "run",
        "request": {
            "method": method,
            "url": url,
            "auth_context_id": auth,
            "headers": request_headers or [],
            "body": {"text": request_body},
        },
        "response": {
            "status": status,
            "headers": response_headers or [{"name": "Cache-Control", "value": "no-store"}],
            "body": {
                "text": json.dumps(response_body if response_body is not None else {}),
                "truncated": False,
                "state": "captured",
            },
        },
        "execution": {"error": None, "timeout": False, "redirects": []},
    }


def context(*ids):
    return ToolContext("run", "tool", frozenset(ids))


@pytest.fixture
def stored_case():
    store = TransactionStore()
    urls = [
        f"https://bank.example/api/account?account_id={OWNER_ID}",
        f"https://bank.example/api/account?account_id={REQUESTER_ID}",
        f"https://bank.example/api/account?account_id={OWNER_ID}",
    ]
    store.add("run", record("owner", urls[0], auth="OWNER", response_body={"id": OWNER_ID}))
    store.add(
        "run",
        record("own", urls[1], auth="REQUESTER", response_body={"id": REQUESTER_ID}),
    )
    cross_body = {"id": OWNER_ID}
    store.add(
        "run",
        record(
            "cross",
            urls[2],
            auth="REQUESTER",
            status=200,
            response_body=cross_body,
        ),
    )
    auth = AuthContextStore()
    auth.register(
        "OWNER",
        origin="https://bank.example",
        headers={"Authorization": "Bearer owner"},
        principal_id="a",
        owned_object_ids=frozenset({OWNER_ID}),
        delegated_object_ids=frozenset(),
    )
    auth.register(
        "REQUESTER",
        origin="https://bank.example",
        headers={"Authorization": "Bearer requester"},
        principal_id="b",
        owned_object_ids=frozenset({REQUESTER_ID}),
        delegated_object_ids=frozenset(),
    )
    tool = bola_case_tools(store, auth)[0]
    args = {
        "operation": "read",
        "transaction_ids": ["owner", "own", "cross"],
        "owner_context_id": "OWNER",
        "requester_context_id": "REQUESTER",
        "object_pointer": "/id",
        "location": "query",
        "name": "account_id",
    }
    return store, args, lambda: tool.handler(args, context("owner", "own", "cross"))


@pytest.mark.parametrize("status", [200, 404])
def test_labels_and_inventory_do_not_attest_request_principal(stored_case, status):
    store, _, verify = stored_case
    cross = store.get("run", "cross")
    cross["request"]["url"] += "&token=query-secret"
    cross["response"]["status"] = status
    body = {"id": OWNER_ID, "token": "body-secret"}
    store.get("run", "owner")["response"]["body"]["text"] = json.dumps(body)
    cross["response"]["body"]["text"] = json.dumps(body if status == 200 else {})
    output = verify()
    (finding,) = output.findings
    assert finding.verdict == "REVIEW"
    assert finding.reason_code == "AUTHENTICATION_UNVERIFIED"
    assert "query-secret" not in output.content and "body-secret" not in output.content
    assert [ref.call_id for ref in finding.evidence] == ["owner", "own", "cross"]
    for ref in finding.evidence:
        assert ref.field == "/response/status"
        assert ref.quote == str(store.get("run", ref.call_id)["response"]["status"])


def test_distinct_browser_tokens_without_trusted_principals_preserve_review(stored_case):
    store, args, _ = stored_case
    auth = AuthContextStore()
    auth.register("OWNER", origin="https://bank.example", headers={"Authorization": "Bearer owner"})
    auth.register(
        "REQUESTER", origin="https://bank.example", headers={"Authorization": "Bearer requester"}
    )
    output = bola_case_tools(store, auth)[0].handler(args, context("owner", "own", "cross"))
    assert not output.is_error
    (finding,) = output.findings
    assert finding.verdict == "REVIEW"
    assert finding.reason_code == "AUTHENTICATION_UNVERIFIED"
    assert [ref.call_id for ref in finding.evidence] == ["owner", "own", "cross"]


def test_same_credentials_still_rejected(stored_case):
    store, args, _ = stored_case
    auth = AuthContextStore()
    for label in ("OWNER", "REQUESTER"):
        auth.register(
            label, origin="https://bank.example", headers={"Authorization": "Bearer same"}
        )
    output = bola_case_tools(store, auth)[0].handler(args, context("owner", "own", "cross"))
    assert output.is_error
    assert "credentials must be distinct" in output.content


@pytest.mark.parametrize(
    "ids",
    [
        ["owner", "owner", "cross"],
        ["own", "owner", "cross"],
        ["owner", "own", "missing"],
    ],
)
def test_requires_distinct_ordered_current_evidence(stored_case, ids):
    _, args, verify = stored_case
    args["transaction_ids"] = ids
    assert verify().is_error


@pytest.mark.parametrize(
    ("part", "key", "value", "reason"),
    [
        ("request", "auth_context_id", None, "AUTHENTICATION_UNVERIFIED"),
        ("request", "auth_context_id", "OWNER", "CONFLICTING_CONTEXT"),
        ("request", "url", "https://other.example/private", "CONFLICTING_CONTEXT"),
        ("response", "status", 206, "NOT_OBSERVABLE"),
        ("execution", "timeout", True, "NOT_OBSERVABLE"),
        ("response", "body", {"text": "{}", "truncated": False}, "NOT_OBSERVABLE"),
        (
            "response",
            "body",
            {"text": "{}", "state": "captured", "truncated": True},
            "NOT_OBSERVABLE",
        ),
        ("response", "status", 429, "CHALLENGE_RESPONSE_NOT_DATA"),
    ],
)
def test_missing_and_conflicting_evidence(stored_case, part, key, value, reason):
    store, _, verify = stored_case
    store.get("run", "cross")[part][key] = value
    (finding,) = verify().findings
    assert finding.verdict == "REVIEW" and finding.reason_code == reason


def test_ownership_mismatch(stored_case):
    store, _, verify = stored_case
    store.get("run", "owner")["response"]["body"]["text"] = '{"id":"unregistered"}'
    (finding,) = verify().findings
    assert finding.verdict == "REVIEW" and finding.reason_code == "CONFLICTING_CONTEXT"


def test_intervening_unsuccessful_attempt(stored_case):
    store, args, _ = stored_case
    later = deepcopy(store.get("run", "cross"))
    later["transaction_id"] = "later"
    store.add("run", later)
    store.get("run", "cross")["response"] = None
    args["transaction_ids"][-1] = "later"
    # Supply all selected IDs as eligible, including the later sample.
    tool = bola_case_tools(store, AuthContextStore())[0]
    output = tool.handler(args, context(*args["transaction_ids"]))
    assert output.is_error and "consecutive" in output.content


def test_digest_cannot_establish_caller_identity(stored_case):
    store, args, verify = stored_case
    store.get("run", "cross")["response"]["body"]["text"] = store.get("run", "owner")["response"][
        "body"
    ]["text"]
    args["evidence_mode"] = "body_digest"
    output = verify()
    (finding,) = output.findings
    assert finding.verdict == "REVIEW" and finding.reason_code == "AUTHENTICATION_UNVERIFIED"


def test_missing_response_has_no_citation(stored_case):
    store, _, verify = stored_case
    store.get("run", "own")["response"] = None
    (finding,) = verify().findings
    assert finding.reason_code == "NOT_OBSERVABLE"
    assert [ref.call_id for ref in finding.evidence] == ["owner", "cross"]


def test_mismatched_run_id_is_rejected(stored_case):
    store, _, verify = stored_case
    store.get("run", "own")["run_id"] = "different"
    assert verify().is_error
