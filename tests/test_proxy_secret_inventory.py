"""Raw proxy capture indexing permits safe inventory without releasing credentials."""

from __future__ import annotations

import http.server
import json
from contextlib import contextmanager
from dataclasses import replace
from pathlib import Path
from threading import Thread

import httpx
import pytest

from base_harness.config import PolicyConfig, ToolLimits
from base_harness.policy import DefaultPolicyGuard
from base_harness.tools.builtin.common.api_inventory import api_inventory_tool
from base_harness.tools.builtin.common.http import http_tools
from base_harness.tools.transactions import TransactionStore
from base_harness.traffic import HttpForwardProxy, ProxyConfig, TrafficStore
from base_harness.types import ToolContext


class _Handler(http.server.BaseHTTPRequestHandler):
    def log_message(self, *_args: object) -> None:
        pass

    def do_GET(self) -> None:
        if self.path == "/app.js":
            payload = (
                b'Q("GET", `/api/accounts/${accountId}`);'
                b'Q("GET", `/api/proxy-secret-123/${accountId}`);'
            )
            media_type = "application/javascript"
        else:
            payload = b'{"id":"one"}'
            media_type = "application/json"
        self.send_response(200)
        self.send_header("Content-Type", media_type)
        self.send_header("Content-Length", str(len(payload)))
        self.end_headers()
        self.wfile.write(payload)


@contextmanager
def _upstream():
    server = http.server.ThreadingHTTPServer(("127.0.0.1", 0), _Handler)
    thread = Thread(target=server.serve_forever, daemon=True)
    thread.start()
    try:
        yield f"127.0.0.1:{server.server_port}"
    finally:
        server.shutdown()
        server.server_close()
        thread.join(timeout=2)


@pytest.mark.parametrize("observer_enabled", [True, False])
def test_proxy_capture_inventory_requires_raw_secret_observer(
    tmp_path: Path, observer_enabled: bool,
) -> None:
    with _upstream() as authority, TrafficStore(tmp_path / "traffic.sqlite3") as traffic:
        store = TransactionStore(durable_sink=traffic)
        policy = PolicyConfig(allowed_hosts=(authority,))
        with HttpForwardProxy(
            traffic, policy=policy, guard=DefaultPolicyGuard(policy),
            secret_capture_observer=(
                store.observe_proxy_secret_capture if observer_enabled else None
            ),
        ) as proxy:
            request = next(tool for tool in http_tools(
                store, ToolLimits(), proxy=proxy,
            ) if tool.name == "http_request")
            origin = f"http://{authority}"
            store.bind_worker("first", "main", "identity")
            first = request.handler(
                {"url": f"{origin}/api/me", "headers": {
                    "Authorization": "Bearer proxy-secret-123",
                }}, ToolContext("first", "first-get"),
            )
            assert not first.is_error
            store.discard("first")
            store.bind_worker("second", "main", "inventory")
            second = request.handler(
                {"url": f"{origin}/app.js"}, ToolContext("second", "script"),
            )
            assert not second.is_error
            data = json.loads(api_inventory_tool(store).handler(
                {"origin": origin},
                ToolContext("second", "inventory", frozenset({"script"})),
            ).content)
            assert "proxy-secret-123" not in json.dumps(data)
            if observer_enabled:
                assert data["analysis_status"] == "completed"
                assert [entry["url"] for entry in data["endpoints"]] == [
                    f"{origin}/api/accounts/{{object}}",
                ]
                assert store.run_secret_index_state("second") == (True, 2)
            else:
                assert data["analysis_status"] == "partial"
                assert data["endpoints"] == []
                assert "run-wide secret coverage is incomplete" in " ".join(data["issues"])


def test_truncated_proxy_capture_keeps_inventory_partial(tmp_path: Path) -> None:
    with _upstream() as authority, TrafficStore(tmp_path / "traffic.sqlite3") as traffic:
        store = TransactionStore(durable_sink=traffic)
        policy = PolicyConfig(allowed_hosts=(authority,))
        with HttpForwardProxy(
            traffic, policy=policy, guard=DefaultPolicyGuard(policy),
            secret_capture_observer=store.observe_proxy_secret_capture,
            config=ProxyConfig(max_response_body_bytes=5),
        ) as proxy:
            request = next(tool for tool in http_tools(
                store, ToolLimits(), proxy=proxy,
            ) if tool.name == "http_request")
            origin = f"http://{authority}"
            store.bind_worker("first", "main", "identity")
            request.handler(
                {"url": f"{origin}/api/me"}, ToolContext("first", "first-get"),
            )
            store.discard("first")
            store.bind_worker("second", "main", "inventory")
            request.handler(
                {"url": f"{origin}/app.js"}, ToolContext("second", "script"),
            )
            data = json.loads(api_inventory_tool(store).handler(
                {"origin": origin},
                ToolContext("second", "inventory", frozenset({"script"})),
            ).content)
            assert store.run_secret_index_state("second")[0] is False
            assert data["analysis_status"] == "partial"
            assert data["endpoints"] == []


def test_proxy_only_browser_capture_is_indexed_without_tool_record(tmp_path: Path) -> None:
    with _upstream() as authority, TrafficStore(tmp_path / "traffic.sqlite3") as traffic:
        store = TransactionStore(durable_sink=traffic)
        policy = PolicyConfig(allowed_hosts=(authority,))
        with HttpForwardProxy(
            traffic, policy=policy, guard=DefaultPolicyGuard(policy),
            secret_capture_observer=store.observe_proxy_secret_capture,
        ) as proxy:
            origin = f"http://{authority}"
            with httpx.Client(proxy=proxy.proxy_url, trust_env=False, timeout=5) as client:
                response = client.get(
                    f"{origin}/api/me", headers={
                        "Authorization": "Bearer proxy-secret-123",
                        "X-Harness-Run-Id": "main",
                        "X-Harness-Worker-Run-Id": "browser",
                        "X-Harness-Transaction-Id": "browser-get",
                    },
                )
                assert response.status_code == 200
            assert store.ids("browser") == []
            store.bind_worker("second", "main", "inventory")
            request = next(tool for tool in http_tools(
                store, ToolLimits(), proxy=proxy,
            ) if tool.name == "http_request")
            second = request.handler(
                {"url": f"{origin}/app.js"}, ToolContext("second", "script"),
            )
            assert not second.is_error
            data = json.loads(api_inventory_tool(store).handler(
                {"origin": origin},
                ToolContext("second", "inventory", frozenset({"script"})),
            ).content)
            assert store.run_secret_index_state("second") == (True, 2)
            assert [entry["url"] for entry in data["endpoints"]] == [
                f"{origin}/api/accounts/{{object}}",
            ]
            assert "proxy-secret-123" not in json.dumps(data)


@pytest.mark.parametrize(
    "corruption",
    (
        "run", "worker", "transaction", "method", "url", "digest", "status",
    ),
)
def test_proxy_tool_marker_mismatch_withholds_inventory(
    tmp_path: Path, corruption: str,
) -> None:
    """A durable proxy row alone cannot authenticate a mismatched tool capture."""
    with _upstream() as authority, TrafficStore(tmp_path / "traffic.sqlite3") as traffic:
        store = TransactionStore(durable_sink=traffic)
        policy = PolicyConfig(allowed_hosts=(authority,))
        origin = f"http://{authority}"

        def observer(parent_run_id: str, worker_run_id: str, record: dict) -> None:
            store.observe_proxy_secret_capture(parent_run_id, worker_run_id, record)
            if not record["request"]["url"].endswith("/app.js"):
                return
            transaction_id = record["transaction_id"]
            key = (worker_run_id, transaction_id)
            marker = store._proxy_secret_captures.pop(key)
            if corruption == "worker":
                store._proxy_secret_captures[("different-worker", transaction_id)] = marker
            elif corruption == "transaction":
                store._proxy_secret_captures[(worker_run_id, "different-transaction")] = marker
            else:
                changed = {
                    "run": {"parent_run_id": "different-run"},
                    "method": {"method": "POST"},
                    "url": {"url": f"{origin}/different"},
                    "digest": {"request_sha256": "0" * 64},
                    "status": {"status": 201},
                }[corruption]
                store._proxy_secret_captures[key] = replace(marker, **changed)

        with HttpForwardProxy(
            traffic, policy=policy, guard=DefaultPolicyGuard(policy),
            secret_capture_observer=observer,
        ) as proxy:
            request = next(tool for tool in http_tools(
                store, ToolLimits(), proxy=proxy,
            ) if tool.name == "http_request")
            store.bind_worker("first", "main", "identity")
            first = request.handler(
                {"url": f"{origin}/api/me", "headers": {
                    "Authorization": "Bearer proxy-secret-123",
                }}, ToolContext("first", "first-get"),
            )
            assert not first.is_error
            store.discard("first")
            store.bind_worker("second", "main", "inventory")
            second = request.handler(
                {"url": f"{origin}/app.js"}, ToolContext("second", "script"),
            )
            assert not second.is_error
            assert traffic.count(run_id="main") == 2
            data = json.loads(api_inventory_tool(store).handler(
                {"origin": origin},
                ToolContext("second", "inventory", frozenset({"script"})),
            ).content)
            assert store.run_secret_index_state("second")[0] is False
            assert data["analysis_status"] == "partial"
            assert data["endpoints"] == []
            assert "run-wide secret coverage is incomplete" in " ".join(data["issues"])
            assert "proxy-secret-123" not in json.dumps(data)


def test_proxy_secret_observer_exception_withholds_inventory(tmp_path: Path) -> None:
    """An observer error must not turn a durable, unindexed row into a lead."""
    with _upstream() as authority, TrafficStore(tmp_path / "traffic.sqlite3") as traffic:
        store = TransactionStore(durable_sink=traffic)
        policy = PolicyConfig(allowed_hosts=(authority,))
        origin = f"http://{authority}"

        def observer(parent_run_id: str, worker_run_id: str, record: dict) -> None:
            if record["request"]["url"].endswith("/app.js"):
                raise RuntimeError("simulated indexing failure")
            store.observe_proxy_secret_capture(parent_run_id, worker_run_id, record)

        with HttpForwardProxy(
            traffic, policy=policy, guard=DefaultPolicyGuard(policy),
            secret_capture_observer=observer,
        ) as proxy:
            request = next(tool for tool in http_tools(
                store, ToolLimits(), proxy=proxy,
            ) if tool.name == "http_request")
            store.bind_worker("first", "main", "identity")
            first = request.handler(
                {"url": f"{origin}/api/me", "headers": {
                    "Authorization": "Bearer proxy-secret-123",
                }}, ToolContext("first", "first-get"),
            )
            assert not first.is_error
            store.discard("first")
            store.bind_worker("second", "main", "inventory")
            second = request.handler(
                {"url": f"{origin}/app.js"}, ToolContext("second", "script"),
            )
            assert not second.is_error
            assert traffic.count(run_id="main") == 2
            data = json.loads(api_inventory_tool(store).handler(
                {"origin": origin},
                ToolContext("second", "inventory", frozenset({"script"})),
            ).content)
            assert store.run_secret_index_state("second")[0] is False
            assert data["analysis_status"] == "partial"
            assert data["endpoints"] == []
            assert "proxy-secret-123" not in json.dumps(data)
