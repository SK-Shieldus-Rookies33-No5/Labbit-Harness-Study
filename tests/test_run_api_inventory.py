"""Tests for run-wide read-only shared API & JS-bundle inventory cache."""

from __future__ import annotations

import json
from pathlib import Path

from base_harness.tools.builtin import ToolLimits, default_tools
from base_harness.tools.builtin.common.api_inventory import SECRET_COVERAGE_WITHHELD_HINT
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


# ------------------------------------------------- Astra review: secret coverage, cache, scan cap


def _credential(tx_id: str, worker: str, token: str) -> dict:
    rec = _record(tx_id, worker, "https://bank.example/api/me", "{}")
    rec["request"]["headers"] = [{"name": "Authorization", "value": "Bearer " + token}]
    return rec


def test_withholds_all_candidates_when_durable_capture_was_not_secret_indexed(tmp_path: Path):
    traffic = TrafficStore(tmp_path / "run.sqlite3")
    try:
        store = TransactionStore(durable_sink=traffic)
        traffic.append(
            run_id="run-1", intent_id="proxy", worker_run_id="proxy",
            record=_record("proxy-capture", "proxy", "https://bank.example/api/me", "{}"),
            source="proxy", context_scope="proxy",
        )
        store.bind_worker("worker-2", "run-1", "intent-sqli")
        store.add("worker-2", _record(
            "tx-js", "worker-2", "https://bank.example/assets/app.js",
            'fetch("/api/accounts", {method: "GET"});', content_type="application/javascript",
        ))
        data = json.loads(run_api_inventory_tool(store).handler(
            {"origin": "https://bank.example"}, ToolContext("worker-2", "call-1"),
        ).content)
        assert data["endpoints"] == []
        assert data["cached_scripts"] == []
        assert data["unfetched_scripts"] == []
        assert data["analysis_status"] == "partial"
        assert "run-wide secret coverage is incomplete" in " ".join(data["issues"])
        # The worker is told why, that repeating changes nothing, and what to read instead.
        assert data["withheld_reason"] == "secret_coverage_incomplete"
        assert SECRET_COVERAGE_WITHHELD_HINT in data["issues"]
        assert "Do not repeat the call" in SECRET_COVERAGE_WITHHELD_HINT
        # Paired allowed case: once the index covers every durable capture, candidates flow.
        store2 = TransactionStore(durable_sink=TrafficStore(tmp_path / "ok.sqlite3"))
        store2.bind_worker("worker-2", "run-1", "intent-sqli")
        store2.add("worker-2", _record(
            "tx-js", "worker-2", "https://bank.example/assets/app.js",
            'fetch("/api/accounts", {method: "GET"});', content_type="application/javascript",
        ))
        ok = json.loads(run_api_inventory_tool(store2).handler(
            {"origin": "https://bank.example"}, ToolContext("worker-2", "call-1"),
        ).content)
        assert ok["issues"] == [] and ok["analysis_status"] == "completed"
        assert "/api/accounts" in [e["path"] for e in ok["endpoints"]]
        store2.durable_sink.close()
    finally:
        traffic.close()


def test_secret_in_query_param_name_is_never_released(tmp_path: Path):
    traffic = TrafficStore(tmp_path / "run.sqlite3")
    try:
        store = TransactionStore(durable_sink=traffic)
        store.bind_worker("worker-1", "run-1", "login")
        store.bind_worker("worker-2", "run-1", "recon")
        # A browser-login credential fingerprinted into the run index (not in any capture).
        store.register_run_secrets("worker-1", "zq7v4m9x2kq8")
        store.add("worker-2", _record(
            "tx-html", "worker-2", "https://bank.example/",
            '<a href="/api/safe?zq7v4m9x2kq8=1&page=2">x</a>',
            content_type="text/html",
        ))
        out = run_api_inventory_tool(store).handler(
            {"origin": "https://bank.example"}, ToolContext("worker-2", "call-1"),
        ).content
        assert "zq7v4m9x2kq8" not in out
        by_path = {e["path"]: e for e in json.loads(out)["endpoints"]}
        assert by_path["/api/safe"]["query_params"] == ["page"]
    finally:
        traffic.close()


def test_secret_registered_after_caching_is_withheld_from_cached_snapshot(tmp_path: Path):
    traffic = TrafficStore(tmp_path / "run.sqlite3")
    try:
        store = TransactionStore(durable_sink=traffic)
        store.bind_worker("worker-1", "run-1", "recon")
        store.bind_worker("worker-2", "run-1", "sqli")
        secret = "late-secret-value-9"
        store.add("worker-1", _record(
            "tx-html", "worker-1", "https://bank.example/",
            f'<script src="/assets/{secret}.js"></script><script src="/assets/app.js"></script>'
            f'<a href="/api/list?{secret}=1&q=2">x</a>',
            content_type="text/html",
        ))
        store.add("worker-1", _record(
            "tx-js", "worker-1", f"https://bank.example/assets/{secret}.js",
            f'fetch("/api/{secret}/items", {{method: "GET"}});'
            'fetch("/api/accounts", {method: "GET"});',
            content_type="application/javascript",
        ))
        tool = run_api_inventory_tool(store)
        before = tool.handler({"origin": "https://bank.example"}, ToolContext("worker-2", "c1"))
        assert secret in before.content  # not yet a secret: released

        store.register_run_secrets("worker-1", secret)
        after = tool.handler({"origin": "https://bank.example"}, ToolContext("worker-2", "c2"))
        assert secret not in after.content
        data = json.loads(after.content)
        assert "/api/accounts" in [e["path"] for e in data["endpoints"]]
        assert data["unfetched_scripts"] == ["https://bank.example/assets/app.js"]
        assert data["cached_scripts"] == []
        assert any("withheld by the run secret index" in i for i in data["issues"])
    finally:
        traffic.close()


def test_snapshot_cache_does_not_leak_between_workers_with_local_captures():
    store = TransactionStore()
    store.bind_worker("worker-1", "run-1", "a")
    store.bind_worker("worker-2", "run-1", "b")
    store.add("worker-1", _record("tx-1", "worker-1", "https://bank.example/api/one", "{}"))
    store.add("worker-2", _record("tx-2", "worker-2", "https://bank.example/api/two", "{}"))
    tool = run_api_inventory_tool(store)
    first = json.loads(tool.handler(
        {"origin": "https://bank.example"}, ToolContext("worker-1", "c1")).content)
    second = json.loads(tool.handler(
        {"origin": "https://bank.example"}, ToolContext("worker-2", "c2")).content)
    assert [e["path"] for e in first["endpoints"]] == ["/api/one"]
    assert [e["path"] for e in second["endpoints"]] == ["/api/two"]


class _FlakySink:
    """A TrafficStore whose search can be made to fail, to model a transient durable read."""

    def __init__(self, inner: TrafficStore) -> None:
        self.inner = inner
        self.fail_search = False

    def search(self, **kwargs):
        if self.fail_search:
            raise RuntimeError("durable read failed")
        return self.inner.search(**kwargs)

    def __getattr__(self, name):
        return getattr(self.inner, name)


def test_failed_durable_read_is_reported_and_never_cached(tmp_path: Path):
    traffic = TrafficStore(tmp_path / "run.sqlite3")
    try:
        sink = _FlakySink(traffic)
        store = TransactionStore(durable_sink=sink)
        store.bind_worker("worker-1", "run-1", "recon")
        store.bind_worker("worker-2", "run-1", "sqli")
        store.add("worker-1", _record(
            "tx-1", "worker-1", "https://bank.example/api/notices", '{"items":[1]}'))
        tool = run_api_inventory_tool(store)

        sink.fail_search = True
        failed = json.loads(tool.handler(
            {"origin": "https://bank.example"}, ToolContext("worker-2", "c1")).content)
        assert failed["endpoints"] == []
        assert failed["analysis_status"] == "partial"
        assert "durable run-wide captures could not be read" in " ".join(failed["issues"])

        sink.fail_search = False
        recovered = json.loads(tool.handler(
            {"origin": "https://bank.example"}, ToolContext("worker-2", "c2")).content)
        assert [e["path"] for e in recovered["endpoints"]] == ["/api/notices"]
        assert recovered["analysis_status"] == "completed"
        assert recovered["issues"] == []
    finally:
        traffic.close()


def test_scan_cap_is_reported_as_scan_truncated(tmp_path: Path, monkeypatch):
    from base_harness.tools.builtin.common import run_api_inventory as module

    traffic = TrafficStore(tmp_path / "run.sqlite3")
    try:
        store = TransactionStore(durable_sink=traffic)
        store.bind_worker("worker-1", "run-1", "recon")
        store.bind_worker("worker-2", "run-1", "sqli")
        for i in range(3):
            store.add("worker-1", _record(
                f"tx-{i}", "worker-1", f"https://bank.example/api/r{i}", "{}"))
        monkeypatch.setattr(module, "_PAGE_SIZE", 1)
        monkeypatch.setattr(module, "_MAX_SCAN_ENTRIES", 2)
        capped = json.loads(run_api_inventory_tool(store).handler(
            {"origin": "https://bank.example"}, ToolContext("worker-2", "c1")).content)
        assert capped["scan_truncated"] is True
        assert capped["analysis_status"] == "partial"
        assert capped["summary"]["scanned_transactions"] == 2
        assert any("durable scan stopped at 2 entries" in i for i in capped["issues"])

        monkeypatch.setattr(module, "_MAX_SCAN_ENTRIES", 3)  # exactly at the cap: complete
        exact = json.loads(run_api_inventory_tool(store).handler(
            {"origin": "https://bank.example"}, ToolContext("worker-2", "c2")).content)
        assert exact["scan_truncated"] is False
        assert exact["summary"]["scanned_transactions"] == 3
    finally:
        traffic.close()


# ------------------------------------- gpt-6.2-sol review: decoded forms, method and origin


def test_plus_encoded_secret_never_survives_in_script_lists():
    store = TransactionStore()
    store.bind_worker("worker-1", "run-1", "recon")
    secret = "alpha beta7x9"
    store.add("worker-1", _record(
        "tx-html", "worker-1", "https://bank.example/",
        '<script src="/assets/app.js?v=alpha+beta7x9"></script>'
        '<script src="/assets/alpha+beta7x9.js"></script>'
        '<script src="/assets/main.js"></script>',
        content_type="text/html",
    ))
    store.add("worker-1", _record(
        "tx-js", "worker-1", "https://bank.example/assets/alpha+beta7x9.js",
        'fetch("/api/accounts", {method: "GET"});', content_type="application/javascript",
    ))
    store.register_run_secrets("worker-1", secret)
    out = run_api_inventory_tool(store).handler(
        {"origin": "https://bank.example"}, ToolContext("worker-1", "c1"),
    ).content
    assert "beta7x9" not in out
    data = json.loads(out)
    assert data["unfetched_scripts"] == ["https://bank.example/assets/main.js"]
    assert data["cached_scripts"] == []


def test_secret_in_observed_method_is_withheld():
    store = TransactionStore()
    store.bind_worker("worker-1", "run-1", "recon")
    store.add("worker-1", _record(
        "tx-1", "worker-1", "https://bank.example/api/x", "{}", method="PURGEQ7XZ"))
    store.add("worker-1", _record("tx-2", "worker-1", "https://bank.example/api/y", "{}"))
    tool = run_api_inventory_tool(store)
    first = tool.handler({"origin": "https://bank.example"}, ToolContext("worker-1", "c1"))
    assert "PURGEQ7XZ" in first.content
    store.register_run_secrets("worker-1", "PURGEQ7XZ")
    out = tool.handler({"origin": "https://bank.example"}, ToolContext("worker-1", "c2")).content
    assert "PURGEQ7XZ" not in out
    assert [(e["method"], e["path"]) for e in json.loads(out)["endpoints"]] == [("GET", "/api/y")]


def test_origin_matching_a_run_secret_is_never_echoed():
    store = TransactionStore()
    store.bind_worker("worker-1", "run-1", "recon")
    store.add("worker-1", _record(
        "tx-1", "worker-1", "https://hostsecret91.example/api/x", "{}"))
    tool = run_api_inventory_tool(store)
    allowed = tool.handler(
        {"origin": "https://hostsecret91.example"}, ToolContext("worker-1", "c1"))
    assert not allowed.is_error
    store.register_run_secrets("worker-1", "hostsecret91")
    out = tool.handler({"origin": "https://hostsecret91.example"}, ToolContext("worker-1", "c2"))
    assert out.is_error
    assert "hostsecret91" not in out.content


def test_incomplete_secret_index_returns_structured_withheld_payload_without_origin():
    store = TransactionStore()
    store.bind_worker("worker-1", "run-1", "recon")
    store.add("worker-1", _record(
        "tx-1", "worker-1", "https://hostsecret44.example/api/x", "{}"))
    store.mark_run_secret_coverage_incomplete("worker-1")
    assert store.run_secret_index_state("worker-1")[0] is False
    out = run_api_inventory_tool(store).handler(
        {"origin": "https://hostsecret44.example"}, ToolContext("worker-1", "c1"))
    assert not out.is_error
    assert "hostsecret44" not in out.content
    data = json.loads(out.content)
    assert data["origin"] is None and data["origin_withheld"] is True
    assert data["analysis_status"] == "partial"
    assert data["endpoints"] == [] and data["cached_scripts"] == []
    assert "run-wide secret coverage is incomplete" in " ".join(data["issues"])
