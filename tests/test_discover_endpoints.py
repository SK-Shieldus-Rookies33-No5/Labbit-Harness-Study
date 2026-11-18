"""저장된 응답에서 동일 출처 후보만 추출한다."""

import json

from base_harness.tools.builtin.common.endpoints import discover_endpoints_tool
from base_harness.tools.transactions import TransactionStore
from base_harness.types import ToolContext


def test_discovers_only_same_origin_stored_candidates():
    store = TransactionStore()
    store.add(
        "run",
        {
            "run_id": "run",
            "transaction_id": "response",
            "request": {"method": "GET", "url": "https://bank.example/"},
            "response": {
                "status": 200,
                "headers": [{"name": "Content-Type", "value": "text/html"}],
                "body": {
                    "state": "captured",
                    "text": '<a href="/accounts/1">one</a><a href="https://evil.example/x">bad</a>',
                    "truncated": False,
                },
            },
            "execution": {"error": None, "timeout": False},
        },
    )
    tool = discover_endpoints_tool(store)
    result = tool.handler(
        {"transaction_ids": ["response"], "origin": "https://bank.example"},
        ToolContext("run", "discover", frozenset({"response"})),
    )
    data = json.loads(result.content)
    assert [(item["method"], item["url"]) for item in data["endpoints"]] == [
        ("GET", "https://bank.example/accounts/1")
    ]
    assert tool.handler(
        {"transaction_ids": ["response"], "origin": "https://bank.example"},
        ToolContext("other", "discover", frozenset({"response"})),
    ).is_error


def _analyze(
    body,
    *,
    origin="https://BANK.example:443",
    url="https://bank.example/app/page",
    media="text/html",
    status=200,
    headers=(),
    limit=5,
    extra_id=False,
):
    store = TransactionStore()
    store.add(
        "run",
        {
            "transaction_id": "page",
            "request": {"url": url},
            "response": {
                "status": status,
                "headers": [{"name": "content-type", "value": media}, *headers],
                "body": {"state": "captured", "truncated": False, "text": body},
            },
        },
    )
    return discover_endpoints_tool(store).handler(
        {
            "origin": origin,
            "transaction_ids": ["page", "unknown"] if extra_id else ["page"],
            "max_results": limit,
        },
        ToolContext("run", "inspect", frozenset({"page"})),
    )


def test_origin_validation_and_foreign_record():
    for origin in [
        "file://bank.example",
        "https://@bank.example",
        "https://bank.example/path",
        "https://bank.example/?",
        "https://bank.example/#",
        "https://bank.example:bad",
    ]:
        assert _analyze("", origin=origin).is_error
    data = json.loads(_analyze('<a href="/x">x</a>', url="https://outside.invalid/").content)
    assert data["analysis_status"] == "partial" and not data["endpoints"]


def test_relative_urls_and_private_values():
    result = _analyze(
        '<a href="details?token=private-value#p"></a>'
        '<a href="/private-value/item"></a><a href="//bank.example:0/item"></a>'
        '<a href="/item;sid=private-value"></a>',
        url="https://bank.example/app/page?token=private-value",
    )
    data = json.loads(result.content)
    assert "private-value" not in result.content
    assert [e["url"] for e in data["endpoints"]] == ["https://bank.example/app/details"]
    assert data["origin"] == "https://bank.example"
    for body, kwargs in [
        ('<base href="//other.invalid/"><a href="/x"></a>', {}),
        ('<a href="/x"></a>', {"status": 206}),
        ('<a href="/x"></a>', {"headers": [{"name": "Content-Range", "value": "bytes 0-9/20"}]}),
        ("{", {"media": "application/json"}),
    ]:
        incomplete = json.loads(_analyze(body, **kwargs).content)
        assert incomplete["analysis_status"] == "partial" and incomplete["endpoints"] == []


def test_source_semantics_and_limit():
    def items(doc):
        return json.loads(_analyze(json.dumps(doc), media="application/json").content)["endpoints"]

    refs = items({"href": "/visible?x=1", "note": "/private", "token": {"url": "/hidden"}})
    assert [(r["url"], r["method"], r["source"]) for r in refs] == [
        ("https://bank.example/visible", "UNKNOWN", "json")
    ]
    api = {"openapi": "3.0.3", "paths": {"/thing": {"post": {}}}, "url": "/example"}
    assert [(r["method"], r["source"]) for r in items(api)] == [("POST", "openapi")]
    assert items({**api, "servers": [{"url": "https://other.invalid"}]}) == []
    one = '<a href="/one"></a>'
    assert not json.loads(_analyze(one + one, limit=1).content)["truncated"]
    assert json.loads(_analyze(one + '<a href="/two"></a>', limit=1).content)["truncated"]
    assert _analyze(one, limit=1, extra_id=True).is_error


def test_ambiguous_path_encoding_and_no_content_responses():
    data = json.loads(_analyze('<a href="/a/%2e%2e/b"></a><a href="/bad%xx"></a>').content)
    assert not data["endpoints"]
    for status in (204, 205):
        data = json.loads(_analyze('<a href="/ignored"></a>', status=status).content)
        assert data["analysis_status"] == "partial" and not data["endpoints"]
