"""범용 BOLA Endpoint·식별자 탐색, 단일 변조 계획과 case verifier 검사."""

import json

import pytest

from base_harness.tools import AuthContextStore
from base_harness.tools.builtin.bola_case import bola_case_tools
from base_harness.tools.builtin.bola_discovery import bola_discovery_tools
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
            },
        },
        "execution": {"error": None},
    }


def context(*ids):
    return ToolContext("run", "tool", frozenset(ids))


def test_discovers_same_origin_html_json_and_openapi_endpoints() -> None:
    store = TransactionStore()
    html = '<a href="/accounts/1">a</a><form method="post" action="/orders"></form>'
    store.add(
        "run",
        record(
            "html",
            "https://bank.example/",
            response_body={},
            response_headers=[{"name": "Content-Type", "value": "text/html"}],
        )
        | {"response": record("x", "x")["response"] | {"body": {"text": html, "truncated": False}}},
    )
    openapi = {
        "openapi": "3.1.0",
        "paths": {"/accounts/{id}": {"get": {}}, "/profiles/{id}": {"patch": {}}},
        "links": ["/me", "https://evil.example/out"],
    }
    store.add("run", record("api", "https://bank.example/openapi.json", response_body=openapi))
    tool = {item.name: item for item in bola_discovery_tools(store)}["discover_endpoints"]
    output = tool.handler(
        {"transaction_ids": ["html", "api"], "origin": "https://bank.example"},
        context("html", "api"),
    )
    document = json.loads(output.content)
    endpoints = {(item["method"], item["url"]) for item in document["endpoints"]}
    assert ("GET", "https://bank.example/accounts/1") in endpoints
    assert ("POST", "https://bank.example/orders") in endpoints
    assert ("GET", "https://bank.example/accounts/{id}") in endpoints
    assert ("PATCH", "https://bank.example/profiles/{id}") in endpoints
    assert ("GET", "https://bank.example/me") in endpoints
    assert not any("evil.example" in url for _, url in endpoints)


def test_private_inventory_registration_is_explicit_and_persists_in_auth_store() -> None:
    store = TransactionStore()
    auth_store = AuthContextStore()
    auth_store.register(
        "OWNER",
        origin="https://bank.example",
        headers={"Authorization": "Bearer owner"},
        principal_id="owner",
    )
    store.add(
        "run",
        record(
            "owner-list",
            "https://bank.example/accounts",
            auth="OWNER",
            response_body={"accounts": [{"id": OWNER_ID}]},
        ),
    )

    default_names = {tool.name for tool in bola_discovery_tools(store, auth_store)}
    assert "bola_register_inventory" not in default_names
    tools = {
        tool.name: tool
        for tool in bola_discovery_tools(
            store, auth_store, allow_inventory_registration=True
        )
    }
    output = tools["bola_register_inventory"].handler(
        {"auth_context_id": "OWNER", "transaction_ids": ["owner-list"]},
        context("owner-list"),
    )

    assert not output.is_error
    assert auth_store.object_access("OWNER", OWNER_ID) == "owner"
    assert auth_store.object_access("OWNER", REQUESTER_ID) == "none"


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
    tool = {item.name: item for item in bola_discovery_tools(store)}["bola_find_candidates"]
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
    tool = {item.name: item for item in bola_discovery_tools(store)}["bola_find_candidates"]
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
    tool = {item.name: item for item in bola_discovery_tools(store)}["bola_find_candidates"]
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
    tool = {item.name: item for item in bola_discovery_tools(store)}["bola_find_candidates"]
    output = tool.handler({"transaction_ids": ["attachment"]}, context("attachment"))
    candidates = json.loads(output.content)["candidates"]
    assert any(
        item["location"] == "response_header"
        and item["source"] == "response"
        and item["value"] == "statement A.pdf"
        for item in candidates
    )


def test_finds_and_replays_form_object_identifier() -> None:
    store = TransactionStore()
    store.add(
        "run",
        record(
            "form",
            "https://bank.example/documents/download",
            method="POST",
            request_body=f"document_id={OWNER_ID}&format=pdf",
            request_headers=[
                {
                    "name": "Content-Type",
                    "value": "application/x-www-form-urlencoded",
                }
            ],
        ),
    )
    tools = {item.name: item for item in bola_discovery_tools(store)}
    found = json.loads(
        tools["bola_find_candidates"]
        .handler({"transaction_ids": ["form"]}, context("form"))
        .content
    )["candidates"]
    assert any(item["location"] == "form" and item["value"] == OWNER_ID for item in found)
    output = tools["bola_replay_plan"].handler(
        {
            "base_transaction_id": "form",
            "auth_context_id": "REQUESTER",
            "location": "form",
            "name": "document_id",
            "occurrence": 0,
            "original_value": OWNER_ID,
            "replacement": REQUESTER_ID,
        },
        context("form"),
    )
    planned = json.loads(output.content)
    assert planned["tool"] == "http_send"
    assert f"document_id={REQUESTER_ID}" in planned["arguments"]["body"]


@pytest.mark.parametrize("location", ["query", "json", "graphql", "header", "path"])
def test_replay_plan_mutates_exactly_one_location_and_strips_credentials(location) -> None:
    store = TransactionStore()
    body = json.dumps({"accountId": OWNER_ID, "variables": {"accountId": OWNER_ID}})
    store.add(
        "run",
        record(
            "base",
            f"https://bank.example/accounts/{OWNER_ID}?account_id={OWNER_ID}",
            method="POST",
            request_body=body,
            request_headers=[
                {"name": "Authorization", "value": "Bearer secret"},
                {"name": "Content-Type", "value": "application/json"},
                {"name": "X-Object-ID", "value": OWNER_ID},
            ],
        ),
    )
    arguments = {
        "base_transaction_id": "base",
        "auth_context_id": "REQUESTER",
        "location": location,
        "original_value": OWNER_ID,
        "replacement": REQUESTER_ID,
    }
    arguments.update(
        {
            "query": {"name": "account_id"},
            "json": {"pointer": "/accountId"},
            "graphql": {"pointer": "/variables/accountId"},
            "header": {"name": "X-Object-ID"},
            "path": {"path_index": 1},
        }[location]
    )
    tool = {item.name: item for item in bola_discovery_tools(store)}["bola_replay_plan"]
    output = tool.handler(arguments, context("base"))
    assert not output.is_error
    planned = json.loads(output.content)
    assert planned["tool"] == "http_send"
    assert planned["arguments"]["auth_context_id"] == "REQUESTER"
    assert "Authorization" not in planned["arguments"]["headers"]
    combined = json.dumps(planned, sort_keys=True)
    assert REQUESTER_ID in combined


@pytest.mark.parametrize(
    "cross_status, exposed, verdict",
    [(404, False, "PASS"), (200, True, "FAIL")],
)
def test_generic_query_case_verifier(cross_status, exposed, verdict) -> None:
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
    cross_body = {"id": OWNER_ID} if exposed else {"code": "NOT_FOUND"}
    store.add(
        "run",
        record(
            "cross",
            urls[2],
            auth="REQUESTER",
            status=cross_status,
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
    output = tool.handler(
        {
            "operation": "read",
            "transaction_ids": ["owner", "own", "cross"],
            "owner_context_id": "OWNER",
            "requester_context_id": "REQUESTER",
            "object_pointer": "/id",
            "location": "query",
            "name": "account_id",
        },
        context("owner", "own", "cross"),
    )
    assert not output.is_error
    assert output.findings[0].verdict == verdict


def test_generic_verifier_downgrades_id_echo_without_owner_view_match() -> None:
    store = TransactionStore()
    urls = [
        f"https://bank.example/api/account?account_id={OWNER_ID}",
        f"https://bank.example/api/account?account_id={REQUESTER_ID}",
        f"https://bank.example/api/account?account_id={OWNER_ID}",
    ]
    store.add(
        "run",
        record(
            "owner",
            urls[0],
            auth="OWNER",
            response_body={"id": OWNER_ID, "secret": "owner-private-data"},
        ),
    )
    store.add(
        "run",
        record("own", urls[1], auth="REQUESTER", response_body={"id": REQUESTER_ID}),
    )
    store.add(
        "run",
        record("cross", urls[2], auth="REQUESTER", response_body={"id": OWNER_ID}),
    )
    auth = AuthContextStore()
    for context_id, token, principal, owned in (
        ("OWNER", "owner", "a", OWNER_ID),
        ("REQUESTER", "requester", "b", REQUESTER_ID),
    ):
        auth.register(
            context_id,
            origin="https://bank.example",
            headers={"Authorization": f"Bearer {token}"},
            principal_id=principal,
            owned_object_ids=frozenset({owned}),
            delegated_object_ids=frozenset(),
        )
    tool = bola_case_tools(store, auth)[0]
    output = tool.handler(
        {
            "operation": "read",
            "transaction_ids": ["owner", "own", "cross"],
            "owner_context_id": "OWNER",
            "requester_context_id": "REQUESTER",
            "object_pointer": "/id",
            "location": "query",
            "name": "account_id",
        },
        context("owner", "own", "cross"),
    )
    assert output.findings[0].verdict == "REVIEW"
    assert output.findings[0].reason_code == "OWNER_VIEW_NOT_CORROBORATED"


def test_generic_verifier_treats_rate_limit_as_not_data() -> None:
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
    store.add(
        "run",
        record(
            "cross",
            urls[2],
            auth="REQUESTER",
            status=429,
            response_body={"error": "rate limit"},
        ),
    )
    auth = AuthContextStore()
    for context_id, token, principal, owned in (
        ("OWNER", "owner", "a", OWNER_ID),
        ("REQUESTER", "requester", "b", REQUESTER_ID),
    ):
        auth.register(
            context_id,
            origin="https://bank.example",
            headers={"Authorization": f"Bearer {token}"},
            principal_id=principal,
            owned_object_ids=frozenset({owned}),
            delegated_object_ids=frozenset(),
        )
    tool = bola_case_tools(store, auth)[0]
    output = tool.handler(
        {
            "operation": "read",
            "transaction_ids": ["owner", "own", "cross"],
            "owner_context_id": "OWNER",
            "requester_context_id": "REQUESTER",
            "object_pointer": "/id",
            "location": "query",
            "name": "account_id",
        },
        context("owner", "own", "cross"),
    )
    assert output.findings[0].verdict == "REVIEW"
    assert output.findings[0].reason_code == "CHALLENGE_RESPONSE_NOT_DATA"


@pytest.mark.parametrize(
    "cross_status, same_body, verdict", [(404, False, "PASS"), (200, True, "FAIL")]
)
def test_file_download_case_uses_binary_digest(cross_status, same_body, verdict) -> None:
    store = TransactionStore()
    owner_url = f"https://bank.example/files/{OWNER_ID}"
    requester_url = f"https://bank.example/files/{REQUESTER_ID}"

    def file_record(transaction_id, url, auth, status, body, digest):
        item = record(
            transaction_id,
            url,
            auth=auth,
            status=status,
            response_body={},
            response_headers=[
                {"name": "Content-Type", "value": "application/pdf"},
                {"name": "Cache-Control", "value": "private"},
            ],
        )
        item["response"]["body"] = {
            "text": body,
            "bytes": len(body),
            "sha256": digest,
            "truncated": False,
        }
        return item

    store.add("run", file_record("owner", owner_url, "OWNER", 200, "PDF-A", "digest-a"))
    store.add(
        "run",
        file_record("own", requester_url, "REQUESTER", 200, "PDF-B", "digest-b"),
    )
    store.add(
        "run",
        file_record(
            "cross",
            owner_url,
            "REQUESTER",
            cross_status,
            "PDF-A" if same_body else "NOT FOUND",
            "digest-a" if same_body else "digest-error",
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
    output = tool.handler(
        {
            "operation": "read",
            "transaction_ids": ["owner", "own", "cross"],
            "owner_context_id": "OWNER",
            "requester_context_id": "REQUESTER",
            "evidence_mode": "body_digest",
            "location": "path",
            "path_index": 1,
        },
        context("owner", "own", "cross"),
    )
    assert not output.is_error
    assert output.findings[0].verdict == verdict
    if verdict == "FAIL":
        assert output.findings[0].reason_code == "BOLA_CASE_FILE_READ_CONFIRMED"
