"""API inventory combines captured traffic without making network requests."""

import json

from base_harness.config import ToolLimits
from base_harness.tools import ToolRegistry
from base_harness.tools.builtin import default_tools
from base_harness.tools.builtin.common.api_inventory import api_inventory_tool
from base_harness.tools.transactions import TransactionStore
from base_harness.traffic.store import TrafficStore
from base_harness.types import ToolContext
from base_harness.worker_profiles import select_profile


def record(transaction_id, url, body, media="application/json", status=200):
    return {
        "schema_version": "base-harness-tx-1",
        "transaction_id": transaction_id,
        "run_id": "worker",
        "request": {
            "method": "GET", "url": url, "headers": [], "query": [],
            "body": {"state": "not_applicable", "text": "", "truncated": False},
        },
        "response": {
            "status": status, "reason": "OK", "http_version": "HTTP/1.1",
            "headers": [{"name": "Content-Type", "value": media}],
            "body": {"state": "captured", "text": body, "truncated": False},
        },
        "timing": {"duration_ms": 1, "definition": "test"},
        "execution": {
            "sent_at": "2026-01-01T00:00:00Z", "redirects": [],
            "error": None, "timeout": False,
        },
    }


def test_inventory_is_registered_and_available_to_bola_profile():
    registry = ToolRegistry()
    registry.register_all(default_tools(TransactionStore(), ToolLimits()))
    inventory = registry.get("api_inventory")
    assert inventory is not None
    assert inventory.url_params == ("origin",)
    assert inventory.mutating is False
    assert select_profile("bola_idor").tools_for(registry.names()).count("api_inventory") == 1


def test_inventory_combines_observed_and_declared_routes_and_suggests_bundle_fetch():
    store = TransactionStore()
    store.add("worker", record(
        "home", "https://bank.example/",
        '<script src="/assets/app.js"></script><a href="/accounts">Accounts</a>',
        "text/html",
    ))
    store.add("worker", record(
        "accounts", "https://bank.example/api/accounts/7", '{"accountId":7}',
    ))
    tool = api_inventory_tool(store)
    output = tool.handler(
        {"origin": "https://bank.example"},
        ToolContext("worker", "inventory", frozenset({"home", "accounts"})),
    )
    assert not output.is_error
    data = json.loads(output.content)
    assert data["completeness"] == "not_guaranteed"
    assert data["next_fetches"] == [{
        "method": "GET", "url": "https://bank.example/assets/app.js",
        "reason": "referenced JavaScript not yet captured",
    }]
    assert [(e["method"], e["url"]) for e in data["endpoints"]] == [
        ("GET", "https://bank.example/accounts"),
        ("GET", "https://bank.example/api/accounts/7"),
    ]
    assert data["analysis_status"] == "partial"


def test_inventory_reads_scoped_earlier_worker_and_parses_javascript(tmp_path):
    sink = TrafficStore(tmp_path / "traffic.sqlite3")
    try:
        store = TransactionStore(durable_sink=sink)
        store.bind_worker("first", "main", "inspect", lambda url: (True, ""))
        store.add("first", record(
            "bundle", "https://bank.example/assets/app.js",
            'const x="GET /api/accounts";const y="/users/me";',
            "application/javascript",
        ))
        store.discard("first")
        store.bind_worker("second", "main", "inventory", lambda url: (True, ""))
        output = api_inventory_tool(store).handler(
            {"origin": "https://bank.example"}, ToolContext("second", "call"),
        )
        assert not output.is_error
        data = json.loads(output.content)
        assert data["transactions_examined"] == 1
        assert {(e["method"], e["url"]) for e in data["endpoints"]} == {
            ("GET", "https://bank.example/api/accounts"),
            ("UNKNOWN", "https://bank.example/users/me"),
        }
        assert all(e["sources"][0]["transaction_id"] == "bundle" for e in data["endpoints"])
    finally:
        sink.close()


def test_inventory_does_not_read_other_runs_or_expose_secret_query():
    store = TransactionStore()
    store.add("worker", record(
        "private", "https://bank.example/api/me?token=private-value", '{"id":1}',
    ))
    store.add("other", record("other", "https://bank.example/api/other", '{"id":2}'))
    output = api_inventory_tool(store).handler(
        {"origin": "https://bank.example"},
        ToolContext("worker", "call", frozenset({"private"})),
    )
    assert "private-value" not in output.content
    assert "api/other" not in output.content


def test_inventory_keeps_openapi_declarations_distinct_from_observed_requests():
    store = TransactionStore()
    document = json.dumps({
        "openapi": "3.0.0",
        "paths": {"/accounts/{accountId}": {"get": {}, "post": {}}},
    })
    store.add("worker", record(
        "spec", "https://bank.example/openapi.json", document, "application/json",
    ))
    data = json.loads(api_inventory_tool(store).handler(
        {"origin": "https://bank.example"},
        ToolContext("worker", "call", frozenset({"spec"})),
    ).content)
    declared = [e for e in data["endpoints"] if "{accountId}" in e["url"]]
    assert {e["method"] for e in declared} == {"GET", "POST"}
    assert all(e["sources"][0]["kind"] == "openapi" for e in declared)
    assert all(e["observed_statuses"] == [] for e in declared)
