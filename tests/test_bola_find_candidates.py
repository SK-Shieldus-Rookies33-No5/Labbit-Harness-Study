"""저장된 요청에서 객체 ID 후보를 추출한다."""

import json

import pytest

from base_harness.tools.builtin.bola.candidates import bola_find_candidates_tool
from base_harness.tools.transactions import TransactionStore
from base_harness.types import ToolContext


def test_finds_request_object_id_without_a_network_call():
    store = TransactionStore()
    store.add(
        "run",
        {
            "run_id": "run",
            "transaction_id": "request",
            "request": {
                "method": "GET",
                "url": "https://example.test/accounts/123?session=private",
                "headers": [],
                "body": {"text": ""},
            },
            "response": {
                "status": 200,
                "headers": [],
                "body": {"state": "captured", "text": "{}", "truncated": False},
            },
            "execution": {"error": None, "timeout": False},
        },
    )
    tool = bola_find_candidates_tool(store)
    result = tool.handler(
        {"transaction_ids": ["request"]},
        ToolContext("run", "find", frozenset({"request"})),
    )
    data = json.loads(result.content)
    assert any(item["location"] == "path" and item["value"] == "123" for item in data["candidates"])
    assert all(item["value"] != "private" for item in data["candidates"])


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
            },
        },
        "execution": {"error": None},
    }


def context(*ids):
    return ToolContext("run", "tool", frozenset(ids))


def test_finds_path_query_json_graphql_header_and_response_candidates() -> None:
    store = TransactionStore()
    body = json.dumps(
        {
            "accountId": OWNER_ID,
            "variables": {"documentId": REQUESTER_ID},
            "password": "do-not-collect",
        }
    )
    store.add(
        "run",
        record(
            "tx",
            f"https://bank.example/accounts/{OWNER_ID}?customer_id={REQUESTER_ID}",
            method="POST",
            request_body=body,
            request_headers=[
                {"name": "Authorization", "value": "Bearer secret"},
                {"name": "X-Object-ID", "value": OWNER_ID},
            ],
            response_body={"id": OWNER_ID, "ownerId": "user-a"},
        ),
    )
    tool = bola_find_candidates_tool(store)
    output = tool.handler({"transaction_ids": ["tx"]}, context("tx"))
    candidates = json.loads(output.content)["candidates"]
    locations = {item["location"] for item in candidates}
    assert {"path", "query", "json", "graphql", "header", "response_json"} <= locations
    assert all(item["value"] != "Bearer secret" for item in candidates)
    assert all(item["value"] != "do-not-collect" for item in candidates)


def test_finds_filename_and_attachment_path_candidates() -> None:
    store = TransactionStore()
    store.add(
        "run",
        record(
            "download",
            "https://bank.example/inquiries/123/attachments/statement.pdf",
            response_body={},
        ),
    )
    tool = bola_find_candidates_tool(store)
    output = tool.handler({"transaction_ids": ["download"]}, context("download"))
    candidates = json.loads(output.content)["candidates"]
    assert any(
        item["location"] == "path"
        and item["value"] == "statement.pdf"
        and item["confidence"] == "high"
        for item in candidates
    )


def test_static_route_words_are_not_mistaken_for_object_ids() -> None:
    store = TransactionStore()
    for transaction_id, path in (
        ("auth", "/authentication-result"),
        ("new", "/support/inquiry/new"),
        ("template", "/support/inquiry/:id"),
    ):
        store.add("run", record(transaction_id, "https://bank.example" + path))
    tool = bola_find_candidates_tool(store)
    output = tool.handler(
        {"transaction_ids": ["auth", "new", "template"]},
        context("auth", "new", "template"),
    )
    values = {item["value"] for item in json.loads(output.content)["candidates"]}
    assert not values & {"authentication-result", "new", ":id"}


def test_collects_content_disposition_filename_as_response_lead() -> None:
    store = TransactionStore()
    store.add(
        "run",
        record(
            "attachment",
            "https://bank.example/inquiries/123/attachments/download",
            response_body={},
            response_headers=[
                {"name": "Content-Type", "value": "application/pdf"},
                {
                    "name": "Content-Disposition",
                    "value": "attachment; filename*=UTF-8''statement%20A.pdf",
                },
            ],
        ),
    )
    tool = bola_find_candidates_tool(store)
    output = tool.handler({"transaction_ids": ["attachment"]}, context("attachment"))
    candidates = json.loads(output.content)["candidates"]
    assert any(
        item["location"] == "response_header"
        and item["source"] == "response"
        and item["value"] == "statement A.pdf"
        for item in candidates
    )


def analyze(*records, limit=200):
    store = TransactionStore()
    for r in records:
        store.add("run", r)
    ids = [r["transaction_id"] for r in records]
    out = bola_find_candidates_tool(store).handler(
        {"transaction_ids": ids, "max_results": limit}, context(*ids)
    )
    assert not out.is_error and not out.findings
    return json.loads(out.content)


def test_global_limit_exact_and_overflow():
    a = record("a", "https://local.test/items/123")
    b = record("b", "https://local.test/items/456")
    assert analyze(a, limit=1)["truncated"] is False
    result = analyze(a, b, limit=1)
    assert result["truncated"] and len(result["candidates"]) == 1


def test_sensitive_subtrees_and_echoes_are_excluded_across_records():
    a = record(
        "a",
        "https://local.test/items/123?session=abcdefgh1234",
        request_headers=[{"name": "X-Api-Key", "value": "private-987654"}],
        request_body="apiKey=123457&user_id=2345",
    )
    b = record(
        "b",
        "https://local.test/items/123457",
        response_body={
            "credentials": {"user_id": "nested-private"},
            "ownerId": "nested-private",
            "item_id": "abcdefgh1234",
            "fileId": "private-987654",
            "documentId": "public",
        },
    )
    data = json.dumps(analyze(b, a))
    for value in (
        "abcdefgh1234",
        "nested-private",
        "private-987654",
        "123457",
        "apiKey",
        "credentials",
    ):
        assert value not in data
    assert "public" in data


@pytest.mark.parametrize("kind", ["request", "response", "json", "deep", "range", "url"])
def test_incomplete_or_invalid_evidence_is_isolated(kind):
    bad = record("bad", "https://local.test/items/765")
    if kind in {"request", "response"}:
        bad[kind]["body"]["truncated"] = True
    elif kind == "range":
        bad["response"]["status"] = 206
    elif kind == "url":
        bad["request"]["url"] = "https://[private"
    else:
        bad["request"]["body"]["text"] = (
            '{"file_id":' if kind == "json" else "[" * 2000 + "]" * 2000
        )
    good = record("good", "https://local.test/items/123")
    data = analyze(bad, good)
    assert data["analysis_status"] == "partial" and len(data["issues"]) == 1
    assert {c["transaction_id"] for c in data["candidates"]} == {"good"}
    assert "private" not in json.dumps(data["issues"])


def test_private_header_and_personal_values_do_not_reappear_as_object_ids():
    r = record(
        "r",
        "https://local.test/items/17",
        request_headers=[
            {"name": "X-User-Signature", "value": "private-abcd"},
        ],
        response_body={
            "fileId": "private-abcd",
            "customerId": "person@example.invalid",
            "paymentId": "1234 5678 1234 5678",
            "userId": "Basic dGVzdA==",
        },
    )
    result = analyze(r)
    assert [(c["location"], c["value"]) for c in result["candidates"]] == [("path", "17")]


def test_candidate_lookup_cannot_declare_inventory_ownership():
    store = TransactionStore()
    store.add("run", record("tx", "https://example.test/items/123"))
    tool = bola_find_candidates_tool(store)
    result = tool.handler({"transaction_ids": ["tx"], "auth_context_id": "owner"}, context("tx"))
    assert result.is_error and not result.findings
    output = tool.handler({"transaction_ids": ["tx"]}, context("tx"))
    assert not output.is_error and not output.findings
    assert "owned_object_ids" not in json.loads(output.content)
