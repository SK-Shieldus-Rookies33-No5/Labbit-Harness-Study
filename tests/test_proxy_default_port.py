"""Default HTTPS ports must not split proxy captures from exact BOLA gates."""

from __future__ import annotations

import hashlib
import http.client
import http.server
import json
import socket
from contextlib import contextmanager
from pathlib import Path
from threading import Thread
from urllib.parse import urlsplit

import httpx
import pytest

import base_harness.traffic.proxy as proxy_module
from base_harness.bola_post_gate import BolaPostGate, ExactPostGrant, prepared_request_digest
from base_harness.config import Approval, PolicyConfig, ToolLimits
from base_harness.policy import DefaultPolicyGuard
from base_harness.tools.builtin.common.api_inventory import api_inventory_tool
from base_harness.tools.builtin.common.http import http_tools
from base_harness.tools.transactions import TransactionStore
from base_harness.traffic import HttpForwardProxy, TrafficStore
from base_harness.types import ToolContext


class _Handler(http.server.BaseHTTPRequestHandler):
    writes: list[bytes] = []

    def log_message(self, *_args: object) -> None:
        pass

    def do_GET(self) -> None:
        body = (
            b'Q("GET", `/api/accounts/${accountId}`);'
            if self.path == "/app.js" else b'{"ok":true}'
        )
        self.send_response(200)
        self.send_header("Content-Type", "application/javascript")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def do_POST(self) -> None:
        body = self.rfile.read(int(self.headers["Content-Length"]))
        self.writes.append(body)
        self.send_response(200)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", "2")
        self.end_headers()
        self.wfile.write(b"{}")


@contextmanager
def _local_upstream(monkeypatch):
    server = http.server.ThreadingHTTPServer(("127.0.0.1", 0), _Handler)
    thread = Thread(target=server.serve_forever, daemon=True)
    thread.start()
    _Handler.writes = []
    base = proxy_module._DeadlineHTTPConnection

    class _RedirectHTTPS(base):
        def __init__(self, host: str, port: int, **kwargs: object) -> None:
            assert (host, port) == ("site.test", 443)
            super().__init__("127.0.0.1", server.server_port, **kwargs)

    monkeypatch.setattr(proxy_module, "_DeadlineHTTPSConnection", _RedirectHTTPS)
    try:
        yield _Handler.writes
    finally:
        server.shutdown()
        server.server_close()
        thread.join(timeout=2)


def _raw_https_status(proxy: HttpForwardProxy, request: bytes) -> int:
    """Send an absolute-form URL inside CONNECT to exercise authority aliases."""
    sock = socket.create_connection((proxy.host, proxy.port), timeout=5)
    try:
        sock.sendall(b"CONNECT site.test:443 HTTP/1.1\r\nHost: site.test:443\r\n\r\n")
        header = bytearray()
        while not header.endswith(b"\r\n\r\n"):
            chunk = sock.recv(1)
            if not chunk:
                raise AssertionError("CONNECT closed before response")
            header.extend(chunk)
        assert header.startswith(b"HTTP/1.1 200 ")
        with proxy.client_ssl_context().wrap_socket(
            sock, server_hostname="site.test",
        ) as secured:
            secured.sendall(request)
            response = http.client.HTTPResponse(secured)
            response.begin()
            response.read()
            return response.status
    finally:
        sock.close()


@pytest.mark.parametrize(
    ("raw", "expected"),
    (
        ("https://SITE.TEST:443/a%2Fb?b=2&a=%2f", "https://site.test/a%2Fb?b=2&a=%2f"),
        ("https://site.test:0443/a", "https://site.test/a"),
        ("https://site.test:443", "https://site.test/"),
        ("http://site.test:80/a", "http://site.test/a"),
        ("http://site.test:0080/a", "http://site.test/a"),
        ("https://site.test:8443/a", "https://site.test:8443/a"),
        ("https://[::1]:443/a", "https://[::1]/a"),
        ("https://[::1]:8443/a", "https://[::1]:8443/a"),
    ),
)
def test_proxy_target_authority_normalizes_only_host_and_default_port(
    raw: str, expected: str,
) -> None:
    parsed = urlsplit(raw)
    assert proxy_module._canonical_target_url(
        parsed, parsed.port or (443 if parsed.scheme == "https" else 80),
    ) == expected


@pytest.mark.parametrize(
    "different",
    (
        "https://site.test:8443/a?x=%2F&y=1",
        "https://site.test/b?x=%2F&y=1",
        "https://site.test/a?y=1&x=%2F",
        "https://site.test/a?x=%2f&y=1",
    ),
)
def test_nondefault_port_path_query_and_encoding_stay_distinct(different: str) -> None:
    original = urlsplit("https://site.test/a?x=%2F&y=1")
    changed = urlsplit(different)
    assert proxy_module._canonical_target_url(original, original.port or 443) != (
        proxy_module._canonical_target_url(changed, changed.port or 443)
    )


def test_equivalent_ipv6_route_spelling_cannot_escape_post_gate() -> None:
    gate = BolaPostGate(["https://[::1]:443/submit"])
    assert not gate.check(
        channel="proxy", run_id="worker", call_id="ungranted", method="POST",
        url="https://[0:0:0:0:0:0:0:1]/submit", headers=(), body=b"",
    )


def test_default_http_port_and_host_case_cannot_escape_post_gate() -> None:
    gate = BolaPostGate(["http://SITE.TEST:80/submit?mode=alias"])
    assert not gate.check(
        channel="proxy", run_id="worker", call_id="ungranted", method="POST",
        url="http://site.test/submit?mode=alias", headers=(), body=b"",
    )


@pytest.mark.parametrize(
    ("target", "expected_status"),
    (
        ("https://user@site.test/a", 403),
        ("https://site.test:/a", 400),
    ),
)
def test_proxy_rejects_ambiguous_authority_before_upstream(
    tmp_path: Path, target: str, expected_status: int,
) -> None:
    with TrafficStore(tmp_path / "traffic.sqlite3") as traffic, HttpForwardProxy(
        traffic, allowed_hosts=("site.test",),
    ) as proxy:
        connection = http.client.HTTPConnection(proxy.host, proxy.port, timeout=5)
        try:
            connection.request("GET", target, headers={"Host": "site.test"})
            response = connection.getresponse()
            assert response.status == expected_status
            response.read()
        finally:
            connection.close()


def test_https_default_port_capture_matches_tool_and_inventory(
    tmp_path: Path, monkeypatch,
) -> None:
    """The real CONNECT parser, durable proxy row, and tool digest agree."""
    with _local_upstream(monkeypatch), TrafficStore(tmp_path / "traffic.sqlite3") as traffic:
        store = TransactionStore(durable_sink=traffic)
        with HttpForwardProxy(
            traffic, allowed_hosts=("site.test",),
            secret_capture_observer=store.observe_proxy_secret_capture,
        ) as proxy:
            store.bind_worker("worker", "run", "inventory")
            request = next(tool for tool in http_tools(
                store, ToolLimits(), proxy=proxy,
            ) if tool.name == "http_request")
            output = request.handler(
                {"url": "https://site.test/app.js"},
                ToolContext("worker", "script"),
            )
            assert not output.is_error
            entry = traffic.get(
                run_id="run", worker_run_id="worker", transaction_id="script",
            )
            assert entry is not None
            assert entry.url == "https://site.test/app.js"
            assert entry.record["execution"]["proxy_request_sha256"] == (
                store.get("worker", "script")["execution"]["prepared_request_sha256"]
            )
            assert store.run_secret_index_state("worker") == (True, 1)
            data = json.loads(api_inventory_tool(store).handler(
                {"origin": "https://site.test"},
                ToolContext("worker", "inventory", frozenset({"script"})),
            ).content)
            assert data["analysis_status"] == "completed"
            assert [row["url"] for row in data["endpoints"]] == [
                "https://site.test/api/accounts/{object}",
            ]


def test_https_default_port_post_cannot_bypass_exact_proxy_gate(
    tmp_path: Path, monkeypatch,
) -> None:
    """A default-port CONNECT request remains on the protected POST route."""
    with _local_upstream(monkeypatch) as writes, TrafficStore(
        tmp_path / "traffic.sqlite3"
    ) as traffic:
        url = "https://site.test/submit?mode=alias"
        body = b'{"account_id":"A","nickname":"check"}'
        headers = {"Authorization": "Bearer B", "Content-Type": "application/json"}
        with httpx.Client(timeout=5) as client:
            prepared = client.build_request("POST", url, headers=headers, content=body)
        grant = ExactPostGrant(
            run_id="worker", call_id="cross", purpose="cross", method="POST", url=url,
            body_sha256=hashlib.sha256(body).hexdigest(),
            request_sha256=prepared_request_digest(
                prepared.method, str(prepared.url), prepared.headers.multi_items(),
                prepared.content,
            ),
            principal_id="B", auth_context_id="b", auth_snapshot_id="snapshot",
            source_transaction_id="source", source_sha256="f" * 64,
            candidate_id="candidate", selector="/account_id",
        )
        gate = BolaPostGate([url], [grant])
        seen: list[tuple[str, str, str]] = []
        original_check = gate.check

        def capture_check(**kwargs):
            seen.append((
                kwargs["call_id"], kwargs["url"], prepared_request_digest(
                    kwargs["method"], kwargs["url"], kwargs["headers"], kwargs["body"],
                ),
            ))
            return original_check(**kwargs)

        gate.check = capture_check
        policy = PolicyConfig(
            allowed_hosts=("site.test",),
            approvals=(Approval("proxy-post", "http_proxy", "POST", url, max_calls=3),),
        )
        with HttpForwardProxy(
            traffic, policy=policy, guard=DefaultPolicyGuard(policy),
            bola_post_gate=gate,
        ) as proxy, httpx.Client(
            proxy=proxy.proxy_url, verify=proxy.client_ssl_context(), timeout=5,
            trust_env=False,
        ) as client:
            correlation = {
                "X-Harness-Run-Id": "run",
                "X-Harness-Worker-Run-Id": "worker",
                **headers,
            }
            denied = client.post(
                url, content=b"",
                headers={**correlation, "X-Harness-Transaction-Id": "other"},
            )
            assert denied.status_code == 403
            assert writes == []
            alias_denied = _raw_https_status(proxy, (
                b"POST https://SITE.TEST:0443/submit?mode=alias HTTP/1.1\r\n"
                b"Host: SITE.TEST:0443\r\n"
                b"X-Harness-Run-Id: run\r\n"
                b"X-Harness-Worker-Run-Id: worker\r\n"
                b"X-Harness-Transaction-Id: other-alias\r\n"
                b"Content-Length: 0\r\nConnection: close\r\n\r\n"
            ))
            assert alias_denied == 403
            assert writes == []
            ticket = proxy.register_binding_ticket(
                "worker", "cross", "POST", url, grant.request_sha256,
                "run", "",
            )
            with client.stream(
                "POST", url, content=body,
                headers={
                    **correlation,
                    "X-Harness-Transaction-Id": "cross",
                    "X-Harness-Binding-Ticket": ticket,
                },
            ) as allowed:
                assert allowed.status_code == 200, (seen, grant.request_sha256)
            assert writes == [body]
            assert gate.proxy_attested("worker", "cross")
            entry = traffic.get(
                run_id="run", worker_run_id="worker", transaction_id="cross",
            )
            assert entry is not None
            assert entry.url == url
            assert seen[-1][:2] == ("cross", url)
            assert seen[-1][2] == grant.request_sha256


@pytest.mark.parametrize(
    ("guarded", "canonical", "dynamic"),
    (
        ("https://site.test:443/submit?mode=alias", "https://site.test/submit?mode=alias", False),
        ("https://SITE.TEST:0443/submit?mode=alias", "https://site.test/submit?mode=alias", True),
        ("https://site.test:443", "https://site.test/", False),
    ),
)
def test_explicit_default_port_guard_still_blocks_canonical_proxy_post(
    tmp_path: Path, monkeypatch, guarded: str, canonical: str, dynamic: bool,
) -> None:
    """A reviewed route spelling cannot disappear when CONNECT omits :443."""
    with _local_upstream(monkeypatch) as writes, TrafficStore(
        tmp_path / "traffic.sqlite3"
    ) as traffic:
        policy = PolicyConfig(
            allowed_hosts=("site.test",),
            approvals=(Approval("proxy-post", "http_proxy", "POST", canonical),),
        )
        gate = BolaPostGate([] if dynamic else [guarded])
        if dynamic:
            gate.guard_url(guarded)
        with HttpForwardProxy(
            traffic, policy=policy, guard=DefaultPolicyGuard(policy),
            bola_post_gate=gate,
        ) as proxy, httpx.Client(
            proxy=proxy.proxy_url, verify=proxy.client_ssl_context(), timeout=5,
            trust_env=False,
        ) as client:
            response = client.post(canonical, content=b"", headers={
                "X-Harness-Run-Id": "run",
                "X-Harness-Worker-Run-Id": "worker",
                "X-Harness-Transaction-Id": "ungranted",
            })
            assert response.status_code == 403
            assert writes == []
