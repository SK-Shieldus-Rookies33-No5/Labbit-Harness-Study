"""Tests for run-wide read-only shared API & JS-bundle inventory cache."""

from __future__ import annotations

import json
from pathlib import Path

from base_harness.tools.builtin import ToolLimits, default_tools
from base_harness.tools.builtin.common.run_api_inventory import run_api_inventory_tool
from base_harness.tools.transactions import TransactionStore
from base_harness.traffic.store import TrafficStore
from base_harness.types import ToolContext


def _record(
    tx_id: str,
    worker_run_id: str,
    url: str,
    body_text: str,
    *,
    method: str = "GET",
    status: int = 200,
    content_type: str = "application/json",
) -> dict:
    return {
        "schema_version": "1",
        "transaction_id": tx_id,
        "run_id": worker_run_id,
        "request": {
            "method": method,
            "url": url,
            "headers": [],
            "query": [],
            "body": {"state": "captured", "text": "", "truncated": False},
        },
        "response": {
            "status": status,
            "reason": "OK",
            "headers": [{"name": "Content-Type", "value": content_type}],
            "body": {
                "state": "captured",
                "text": body_text,
                "bytes": len(body_text.encode("utf-8")),
                "truncated": False,
            },
        },
        "timing": {"duration_ms": 5},
        "execution": {"sent_at": "", "redirects": [], "error": None, "timeout": False},
    }


def test_cross_worker_shared_js_and_endpoint_inventory(tmp_path: Path):
    traffic = TrafficStore(tmp_path / "run.sqlite3")
    store = TransactionStore(durable_sink=traffic)
    store.bind_worker("worker-1", "run-1", "intent-recon")
    store.bind_worker("worker-2", "run-1", "intent-sqli")

    html = '<html><head><script src="/assets/index-abc.js"></script></head><body></body></html>'
    js_bundle = (
        'fetch("/api/notices/search", {method: "GET"});'
        'fetch("/api/accounts", {method: "GET"});'
        'fetch("/api/transfers", {method: "POST"});'
    )
    store.add(
        "worker-1",
        _record(
            "tx-html", "worker-1", "https://bank.example/", html,
            content_type="text/html; charset=utf-8",
        ),
    )
    store.add(
        "worker-1",
        _record(
            "tx-js", "worker-1", "https://bank.example/assets/index-abc.js", js_bundle,
            content_type="application/javascript",
        ),
    )
    store.add(
        "worker-1",
        _record(
            "tx-notices", "worker-1", "https://bank.example/api/notices/search?keyword=hello",
            '{"items":[{"id":1}]}',
        ),
    )

    tool = run_api_inventory_tool(store)
    # Worker 2 has zero local captures, yet immediately sees Worker 1's parsed JS bundle & endpoints.
    out = tool.handler({"origin": "https://bank.example"}, ToolContext("worker-2", "call-1"))
    assert not out.is_error
    data = json.loads(out.content)

    assert data["summary"]["cached_script_count"] == 1
    assert data["summary"]["unfetched_script_count"] == 0
    assert data["cached_scripts"][0]["url"] == "https://bank.example/assets/index-abc.js"

    by_key = {(e["method"], e["path"]): e for e in data["endpoints"]}
    assert ("GET", "/api/notices/search") in by_key
    assert by_key[("GET", "/api/notices/search")]["visited"] is True
    assert by_key[("GET", "/api/notices/search")]["query_params"] == ["keyword"]
    assert by_key[("GET", "/api/notices/search")]["observed_statuses"] == [200]
    assert set(by_key[("GET", "/api/notices/search")]["sources"]) == {"http", "js_bundle"}

    assert ("UNKNOWN", "/api/accounts") in by_key
    assert by_key[("UNKNOWN", "/api/accounts")]["visited"] is False

    # Filters: unvisited_only & path_prefix
    unvisited = json.loads(
        tool.handler(
            {"origin": "https://bank.example", "unvisited_only": True, "path_prefix": "/api/accounts"},
            ToolContext("worker-2", "call-2"),
        ).content
    )
    assert [e["path"] for e in unvisited["endpoints"]] == ["/api/accounts"]

    traffic.close()


def test_run_api_inventory_registered_in_builtin_and_profiles():
    store = TransactionStore()
    tools = {spec.name for spec in default_tools(store, ToolLimits())}
    assert "run_api_inventory" in tools

    root = Path(__file__).resolve().parents[1] / "profiles" / "workers"
    for profile_name in ("general.json", "bola_idor.json"):
        doc = json.loads((root / profile_name).read_text(encoding="utf-8"))
        assert "run_api_inventory" in doc["allowed_tools"]
