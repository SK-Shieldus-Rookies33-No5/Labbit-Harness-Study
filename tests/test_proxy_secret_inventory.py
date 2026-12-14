"""Raw proxy capture indexing permits safe inventory without releasing credentials."""

from __future__ import annotations

import gzip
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

_PNG = b"\x89PNG\r\n\x1a\n\x00\xff\x00"
_WOFF2 = b"wOF2\x00\xff\x00"
_PDF = b"%PDF-1.7\n\xff\x00"


class _Handler(http.server.BaseHTTPRequestHandler):
    def log_message(self, *_args: object) -> None:
        pass

    def do_HEAD(self) -> None:
        self.send_response(200)
        self.send_header("Content-Type", "application/javascript")
        self.send_header("Content-Encoding", "gzip")
        self.send_header("Content-Length", "123")
        self.end_headers()

    def do_GET(self) -> None:
        encoding = None
        if self.path in {"/not-modified", "/reset-content"}:
            self.send_response(304 if self.path == "/not-modified" else 205)
            self.send_header("Content-Encoding", "gzip")
            self.end_headers()
            return
        if self.path in {
            "/binary.png", "/binary.woff2", "/binary.pdf", "/encoded.png",
            "/binary-space.png", "/fake.png", "/missing-type.pdf",
            "/mislabeled.json", "/vector.svg", "/vector-app.svg",
            "/bad-vector.svg",
        }:
            media_type, payload = {
                "/binary.png": ("image/png", _PNG),
                "/binary-space.png": ("image/png ; charset=binary", _PNG),
                "/binary.woff2": ("font/woff2", _WOFF2),
                "/binary.pdf": ("application/pdf", _PDF),
                "/encoded.png": ("image/png", gzip.compress(_PNG)),
                "/fake.png": ("image/png", b'{"session_id":"proxy-secret-123"}'),
                "/missing-type.pdf": (None, _PDF),
                "/mislabeled.json": ("application/json", _PNG),
                "/vector.svg": ("image/svg+xml", b"<svg></svg>"),
                "/vector-app.svg": ("application/svg+xml", b"<svg></svg>"),
                "/bad-vector.svg": ("image/svg+xml", b"<svg>\xff</svg>"),
            }[self.path]
            self.send_response(200)
            if media_type is not None:
                self.send_header("Content-Type", media_type)
            if self.path == "/encoded.png":
                self.send_header("Content-Encoding", "gzip")
            self.send_header("Set-Cookie", "session=proxy-secret-123; HttpOnly")
            self.send_header("Content-Length", str(len(payload)))
            self.end_headers()
            self.wfile.write(payload)
            return
        if self.path in {
            "/gzip.js", "/large.js", "/bad-gzip.js", "/over-gzip.js",
            "/generic-over-gzip.js", "/bomb.js",
        }:
            javascript = (
                b'Q("GET", `/api/accounts/${accountId}`);'
                b'Q("GET", `/api/proxy-secret-123/${accountId}`);'
            )
            if self.path == "/large.js":
                payload = javascript + b"/*" + b"x" * 377_000 + b"*/"
            elif self.path == "/over-gzip.js":
                payload = gzip.compress(javascript + b"/*" + b"x" * 1_000_001 + b"*/")
            elif self.path == "/generic-over-gzip.js":
                payload = gzip.compress(b"x" * 300_000)
            elif self.path == "/bomb.js":
                payload = gzip.compress(b"x" * 10_000_000)
            elif self.path == "/bad-gzip.js":
                payload = gzip.compress(javascript)[:-6]
            else:
                payload = gzip.compress(javascript)
            media_type = "application/javascript"
            encoding = "gzip" if "gzip" in self.path or self.path == "/bomb.js" else None
        elif self.path == "/app.js":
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
        if encoding is not None:
            self.send_header("Content-Encoding", encoding)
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


def _untrusted_proxy_entry(
    traffic: TrafficStore, *, run_id: str, url: str,
    claimed_worker: str, claimed_transaction: str,
):
    """Direct proxy clients may be indexed, but cannot assert worker evidence."""
    assert traffic.get(run_id, claimed_worker, claimed_transaction) is None
    matches = tuple(
        entry for entry in traffic.search(run_id=run_id, url_prefix=url)
        if entry.url == url
    )
    assert len(matches) == 1
    entry = matches[0]
    assert entry.worker_run_id.startswith("untrusted-proxy-")
    assert entry.transaction_id.startswith("proxy-")
    assert entry.intent_id == ""
    return entry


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


@pytest.mark.parametrize(
    ("method", "path", "status"),
    (
        ("HEAD", "/app.js", 200),
        ("GET", "/not-modified", 304),
        ("GET", "/reset-content", 205),
    ),
)
def test_no_body_gzip_header_does_not_poison_inventory(
    tmp_path: Path, method: str, path: str, status: int,
) -> None:
    with _upstream() as authority, TrafficStore(tmp_path / "traffic.sqlite3") as traffic:
        store = TransactionStore(durable_sink=traffic)
        policy = PolicyConfig(allowed_hosts=(authority,))
        with HttpForwardProxy(
            traffic, policy=policy, guard=DefaultPolicyGuard(policy),
            secret_capture_observer=store.observe_proxy_secret_capture,
        ) as proxy:
            origin = f"http://{authority}"
            with httpx.Client(proxy=proxy.proxy_url, trust_env=False, timeout=5) as client:
                response = client.request(
                    method, f"{origin}{path}", headers={
                        "Authorization": "Bearer proxy-secret-123",
                        "X-Harness-Run-Id": "main",
                        "X-Harness-Worker-Run-Id": "first",
                        "X-Harness-Transaction-Id": "no-body",
                    },
                )
                assert response.status_code == status
                assert response.content == b""
            entry = _untrusted_proxy_entry(
                traffic, run_id="main", url=f"{origin}{path}",
                claimed_worker="first", claimed_transaction="no-body",
            )
            assert entry is not None
            assert entry.record["response"]["body"] == {
                "state": "captured", "text": "", "bytes": 0, "truncated": False,
            }
            store.bind_worker("second", "main", "inventory")
            request = next(tool for tool in http_tools(
                store, ToolLimits(), proxy=proxy,
            ) if tool.name == "http_request")
            result = request.handler(
                {"url": f"{origin}/app.js"}, ToolContext("second", "script"),
            )
            assert not result.is_error
            data = json.loads(api_inventory_tool(store).handler(
                {"origin": origin},
                ToolContext("second", "inventory", frozenset({"script"})),
            ).content)
            assert store.run_secret_index_state("second") == (True, 2)
            assert data["analysis_status"] == "completed"
            assert [item["url"] for item in data["endpoints"]] == [
                f"{origin}/api/accounts/{{object}}",
            ]
            assert "proxy-secret-123" not in json.dumps(data)


@pytest.mark.parametrize(
    ("asset_path", "expected_body", "body_complete"),
    (
        ("/binary.png", _PNG, True),
        ("/binary-space.png", _PNG, True),
        ("/binary.woff2", _WOFF2, True),
        ("/binary.pdf", _PDF, True),
        ("/encoded.png", _PNG, True),
        ("/fake.png", b'{"session_id":"proxy-secret-123"}', False),
        ("/missing-type.pdf", _PDF, False),
        ("/mislabeled.json", _PNG, False),
        ("/vector.svg", b"<svg></svg>", True),
        ("/vector-app.svg", b"<svg></svg>", True),
        ("/bad-vector.svg", b"<svg>\xff</svg>", False),
    ),
)
def test_proxy_binary_media_requires_matching_type_and_signature(
    tmp_path: Path, asset_path: str, expected_body: bytes, body_complete: bool,
) -> None:
    """Opaque media keep header secrets indexed without treating bytes as text."""
    with _upstream() as authority, TrafficStore(tmp_path / "traffic.sqlite3") as traffic:
        store = TransactionStore(durable_sink=traffic)
        policy = PolicyConfig(allowed_hosts=(authority,))
        raw_asset_body_bytes: list[int] = []

        def observe(parent_run_id: str, worker_run_id: str, record: dict) -> None:
            if record["request"]["url"].endswith(asset_path):
                raw_asset_body_bytes.append(record["response"]["body"]["bytes"])
            store.observe_proxy_secret_capture(parent_run_id, worker_run_id, record)

        with HttpForwardProxy(
            traffic, policy=policy, guard=DefaultPolicyGuard(policy),
            secret_capture_observer=observe,
        ) as proxy:
            origin = f"http://{authority}"
            with httpx.Client(proxy=proxy.proxy_url, trust_env=False, timeout=5) as client:
                response = client.get(
                    f"{origin}{asset_path}", headers={
                        "X-Harness-Run-Id": "main",
                        "X-Harness-Worker-Run-Id": "browser",
                        "X-Harness-Transaction-Id": "asset",
                    },
                )
                assert response.status_code == 200
                assert response.content == expected_body
            entry = _untrusted_proxy_entry(
                traffic, run_id="main", url=f"{origin}{asset_path}",
                claimed_worker="browser", claimed_transaction="asset",
            )
            assert entry is not None
            body = entry.record["response"]["body"]
            assert body["truncated"] is (not body_complete)
            if body_complete:
                assert body["text"] == (
                    "<svg></svg>" if asset_path in {
                        "/vector.svg", "/vector-app.svg",
                    } else ""
                )
                assert raw_asset_body_bytes == [len(expected_body)]
                assert body["bytes"] == (
                    len(expected_body) if asset_path in {
                        "/vector.svg", "/vector-app.svg",
                    } else 0
                )
            store.bind_worker("second", "main", "inventory")
            request = next(tool for tool in http_tools(
                store, ToolLimits(), proxy=proxy,
            ) if tool.name == "http_request")
            result = request.handler(
                {"url": f"{origin}/app.js"}, ToolContext("second", "script"),
            )
            assert not result.is_error
            data = json.loads(api_inventory_tool(store).handler(
                {"origin": origin},
                ToolContext("second", "inventory", frozenset({"script"})),
            ).content)
            assert "proxy-secret-123" not in json.dumps(data)
            if body_complete:
                assert store.run_secret_index_state("second") == (True, 2)
                assert data["analysis_status"] == "completed"
                assert [item["url"] for item in data["endpoints"]] == [
                    f"{origin}/api/accounts/{{object}}",
                ]
            else:
                assert store.run_secret_index_state("second")[0] is False
                assert data["analysis_status"] == "partial"
                assert data["endpoints"] == []


@pytest.mark.parametrize("script_path", ["/gzip.js", "/large.js"])
def test_complete_compressed_and_large_js_allow_safe_inventory(
    tmp_path: Path, script_path: str,
) -> None:
    with _upstream() as authority, TrafficStore(
        tmp_path / "traffic.sqlite3", max_body_bytes=1_000_000,
    ) as traffic:
        store = TransactionStore(durable_sink=traffic)
        policy = PolicyConfig(allowed_hosts=(authority,))
        with HttpForwardProxy(
            traffic, policy=policy, guard=DefaultPolicyGuard(policy),
            secret_capture_observer=store.observe_proxy_secret_capture,
            config=ProxyConfig(max_response_body_bytes=1_000_000),
        ) as proxy:
            request = next(tool for tool in http_tools(
                store, ToolLimits(max_response_bytes=1_000_000), proxy=proxy,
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
                {"url": f"{origin}{script_path}"}, ToolContext("second", "script"),
            )
            assert not second.is_error
            captured = store.get("second", "script")
            assert captured is not None
            assert captured["response"]["body"]["truncated"] is False
            if script_path == "/gzip.js":
                assert any(
                    header["name"].lower() == "content-encoding"
                    and header["value"].lower() == "gzip"
                    for header in captured["response"]["headers"]
                )
            data = json.loads(api_inventory_tool(store).handler(
                {"origin": origin},
                ToolContext("second", "inventory", frozenset({"script"})),
            ).content)
            assert store.run_secret_index_state("second") == (True, 2)
            assert data["analysis_status"] == "completed"
            assert [entry["url"] for entry in data["endpoints"]] == [
                f"{origin}/api/accounts/{{object}}",
            ]
            assert "proxy-secret-123" not in json.dumps(data)


@pytest.mark.parametrize("script_path", ["/bad-gzip.js", "/over-gzip.js"])
def test_invalid_or_oversized_gzip_keeps_inventory_partial(
    tmp_path: Path, script_path: str,
) -> None:
    with _upstream() as authority, TrafficStore(
        tmp_path / "traffic.sqlite3", max_body_bytes=1_000_000,
    ) as traffic:
        store = TransactionStore(durable_sink=traffic)
        policy = PolicyConfig(allowed_hosts=(authority,))
        with HttpForwardProxy(
            traffic, policy=policy, guard=DefaultPolicyGuard(policy),
            secret_capture_observer=store.observe_proxy_secret_capture,
            config=ProxyConfig(max_response_body_bytes=1_000_000),
        ) as proxy:
            request = next(tool for tool in http_tools(
                store, ToolLimits(max_response_bytes=1_000_000), proxy=proxy,
            ) if tool.name == "http_request")
            origin = f"http://{authority}"
            store.bind_worker("second", "main", "inventory")
            request.handler(
                {"url": f"{origin}{script_path}"}, ToolContext("second", "script"),
            )
            data = json.loads(api_inventory_tool(store).handler(
                {"origin": origin},
                ToolContext("second", "inventory", frozenset({"script"})),
            ).content)
            assert store.run_secret_index_state("second")[0] is False
            assert data["analysis_status"] == "partial"
            assert data["endpoints"] == []


@pytest.mark.parametrize("path", ["/bad-gzip.js", "/bomb.js"])
def test_unverified_gzip_is_durable_but_not_forwarded_to_client(
    tmp_path: Path, path: str,
) -> None:
    """A tiny encoded body cannot force unbounded client auto-decompression."""
    with _upstream() as authority, TrafficStore(
        tmp_path / "traffic.sqlite3", max_body_bytes=1_000_000,
    ) as traffic:
        store = TransactionStore(durable_sink=traffic)
        policy = PolicyConfig(allowed_hosts=(authority,))
        with HttpForwardProxy(
            traffic, policy=policy, guard=DefaultPolicyGuard(policy),
            secret_capture_observer=store.observe_proxy_secret_capture,
            config=ProxyConfig(max_response_body_bytes=1_000_000),
        ) as proxy:
            origin = f"http://{authority}"
            with httpx.Client(proxy=proxy.proxy_url, trust_env=False, timeout=5) as client:
                response = client.get(
                    f"{origin}{path}", headers={
                        "X-Harness-Run-Id": "main",
                        "X-Harness-Worker-Run-Id": "first",
                        "X-Harness-Transaction-Id": "encoded",
                    },
                )
                assert response.status_code == 502
                assert "content-encoding" not in response.headers
                assert len(response.content) < 256
            captured = _untrusted_proxy_entry(
                traffic, run_id="main", url=f"{origin}{path}",
                claimed_worker="first", claimed_transaction="encoded",
            )
            assert captured is not None
            assert captured.record["response"]["status"] == 200
            assert captured.record["response"]["body"]["truncated"] is True
            store.bind_worker("second", "main", "inventory")
            request = next(tool for tool in http_tools(
                store, ToolLimits(max_response_bytes=1_000_000), proxy=proxy,
            ) if tool.name == "http_request")
            result = request.handler(
                {"url": f"{origin}/app.js"}, ToolContext("second", "script"),
            )
            assert not result.is_error
            data = json.loads(api_inventory_tool(store).handler(
                {"origin": origin},
                ToolContext("second", "inventory", frozenset({"script"})),
            ).content)
            assert store.run_secret_index_state("second")[0] is False
            assert data["analysis_status"] == "partial"
            assert data["endpoints"] == []


def test_generic_proxy_keeps_existing_gzip_relay_without_secret_observer(
    tmp_path: Path,
) -> None:
    """The BOLA observer policy must not change generic proxy forwarding."""
    with _upstream() as authority, TrafficStore(
        tmp_path / "traffic.sqlite3",
    ) as traffic:
        policy = PolicyConfig(allowed_hosts=(authority,))
        with HttpForwardProxy(
            traffic, policy=policy, guard=DefaultPolicyGuard(policy),
        ) as proxy:
            with httpx.Client(proxy=proxy.proxy_url, trust_env=False, timeout=5) as client:
                response = client.get(
                    f"http://{authority}/generic-over-gzip.js", headers={
                        "X-Harness-Run-Id": "main",
                        "X-Harness-Worker-Run-Id": "generic",
                        "X-Harness-Transaction-Id": "encoded",
                    },
                )
                assert response.status_code == 200
                assert response.content == b"x" * 300_000
            captured = _untrusted_proxy_entry(
                traffic, run_id="main", url=f"http://{authority}/generic-over-gzip.js",
                claimed_worker="generic", claimed_transaction="encoded",
            )
            assert captured is not None
            assert captured.record["response"]["body"]["truncated"] is True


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
            _untrusted_proxy_entry(
                traffic, run_id="main", url=f"{origin}/api/me",
                claimed_worker="browser", claimed_transaction="browser-get",
            )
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


def test_proxy_upstream_connect_error_does_not_poison_secret_index(tmp_path: Path) -> None:
    """An upstream timeout/connect failure (response=None with execution.error) delivers zero
    upstream bytes to the client and already harvested the complete request, so it must not
    open PROXY_CAPTURE_PARTIAL and blind subsequent code_sandbox / api_inventory calls."""
    with TrafficStore(tmp_path / "traffic.sqlite3") as traffic:
        store = TransactionStore(durable_sink=traffic)
        store.bind_worker("worker-1", "main", "r2_public_api")

        def _make_record(tx_id: str, *, response: dict | None, error: str | None) -> dict:
            return {
                "schema_version": "1",
                "transaction_id": tx_id,
                "run_id": "main",
                "intent_id": "r2_public_api",
                "worker_run_id": "worker-1",
                "request": {
                    "method": "GET",
                    "url": "http://bank.example:8080/api/catalog/",
                    "headers": [{"name": "Host", "value": "bank.example:8080"}],
                    "query": [],
                    "body": {"state": "not_applicable", "text": "", "bytes": 0, "truncated": False},
                },
                "response": response,
                "timing": {"duration_ms": 5000, "definition": "wall"},
                "execution": {
                    "sent_at": "2026-12-14T13:30:13+00:00",
                    "proxy_request_sha256": "a" * 64,
                    "upstream_dispatched": False,
                    "redirects": [],
                    "error": error,
                    "timeout": error is not None,
                },
            }

        timeout_rec = _make_record(
            "call-1.http.0001", response=None, error="TimeoutError: timed out"
        )
        traffic.append(
            run_id="main", intent_id="r2_public_api", worker_run_id="worker-1",
            record=timeout_rec, source="proxy",
        )
        store.observe_proxy_secret_capture("main", "worker-1", timeout_rec)
        assert store.run_secret_index_state("worker-1")[0] is True
        assert store.run_secret_coverage_gaps("main") == {}
        assert store.run_text_contains_secret("main", "plain sandbox stdout 123") is False

        # Unexplained missing response (response=None AND error=None) must still fail closed.
        missing_rec = _make_record("call-1.http.0002", response=None, error=None)
        traffic.append(
            run_id="main", intent_id="r2_public_api", worker_run_id="worker-1",
            record=missing_rec, source="proxy",
        )
        store.observe_proxy_secret_capture("main", "worker-1", missing_rec)
        assert store.run_secret_index_state("worker-1")[0] is False
        assert store.run_secret_coverage_gaps("main") == {"proxy_capture_partial": 1}
