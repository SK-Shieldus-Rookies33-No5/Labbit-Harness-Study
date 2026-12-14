"""Tests for HttpForwardProxy using strictly local synthetic HTTP fixtures."""

from __future__ import annotations

import hashlib
import http.client
import http.server
import json
import socket
import sqlite3
import ssl
import threading
import time
from collections.abc import Iterator
from concurrent.futures import ThreadPoolExecutor
from contextlib import closing, contextmanager, suppress
from dataclasses import dataclass, field
from pathlib import Path
from types import SimpleNamespace
from typing import Any

import httpx
import pytest

from base_harness.bola_post_gate import BolaPostGate, ExactPostGrant, prepared_request_digest
from base_harness.bola_read_gate import BolaReadGate
from base_harness.config import Approval, PolicyConfig, ToolLimits
from base_harness.policy import DefaultPolicyGuard
from base_harness.tools.auth import AuthContextStore
from base_harness.tools.builtin.bola.provenance import attested_capture
from base_harness.tools.builtin.common.http import http_tools
from base_harness.tools.transactions import TransactionStore
from base_harness.traffic import (
    CORRELATION_HEADER_INTENT_ID,
    CORRELATION_HEADER_RUN_ID,
    CORRELATION_HEADER_TRANSACTION_ID,
    CORRELATION_HEADER_WORKER_RUN_ID,
    MASK,
    HttpForwardProxy,
    ProxyConfig,
    ProxyConfigError,
    TrafficStore,
)
from base_harness.types import ScopeSpec, ToolContext


def test_upstream_tls_loads_public_roots_when_python_has_none(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    import base_harness.traffic.proxy as proxy_module

    def empty_default_context(*, cafile: str | None = None) -> ssl.SSLContext:
        assert cafile is None
        context = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
        context.verify_mode = ssl.CERT_REQUIRED
        context.check_hostname = True
        return context

    monkeypatch.setattr(proxy_module.ssl, "create_default_context", empty_default_context)
    context = proxy_module._upstream_tls_context(None)
    assert context.verify_mode == ssl.CERT_REQUIRED
    assert context.check_hostname is True
    assert context.cert_store_stats()["x509_ca"] > 0


@dataclass
class _CapturedUpstreamRequest:
    method: str
    path: str
    headers: list[tuple[str, str]]
    body: bytes


@dataclass
class _FixtureState:
    requests: list[_CapturedUpstreamRequest] = field(default_factory=list)
    lock: threading.Lock = field(default_factory=threading.Lock)
    mode: str = "ok"
    slow_gate: threading.Event | None = None
    slow_entered: threading.Event | None = None
    redirect_location: str = ""


class _LocalUpstreamServer(http.server.ThreadingHTTPServer):
    daemon_threads = True
    allow_reuse_address = True

    def __init__(self, state: _FixtureState) -> None:
        self.state = state
        super().__init__(("127.0.0.1", 0), _LocalUpstreamHandler)


class _LocalUpstreamHandler(http.server.BaseHTTPRequestHandler):
    protocol_version = "HTTP/1.1"
    server: _LocalUpstreamServer

    def log_message(self, *_: Any) -> None:
        return

    def _serve(self) -> None:
        length = int(self.headers.get("Content-Length", "0"))
        body = self.rfile.read(length) if length > 0 else b""
        with self.server.state.lock:
            self.server.state.requests.append(
                _CapturedUpstreamRequest(
                    method=self.command,
                    path=self.path,
                    headers=list(self.headers.items()),
                    body=body,
                )
            )
            mode = self.server.state.mode
            slow_gate = self.server.state.slow_gate
            slow_entered = self.server.state.slow_entered
            redirect_location = self.server.state.redirect_location

        if mode == "slow":
            if slow_entered is not None:
                slow_entered.set()
            if slow_gate is not None:
                slow_gate.wait(timeout=5.0)

        if mode == "framing":
            size = {"/short": 40, "/over": 101}.get(self.path, 100)
            payload = b"x" * size
            self.send_response(204 if self.path == "/empty" else 200)
            if self.path == "/chunked":
                self.send_header("Transfer-Encoding", "chunked")
                payload = b"64\r\n" + payload + b"\r\n0\r\n\r\n"
            elif self.path != "/unknown":
                self.send_header("Content-Length", "101" if self.path == "/over" else "100")
            self.send_header("Connection", "close")
            self.end_headers()
            if self.command != "HEAD" and self.path != "/empty":
                self.wfile.write(payload)
            return

        if self.path == "/storage-fixture":
            payload = b"<script></script>"
            self.send_response(200)
            self.send_header("Content-Type", "text/html")
            self.send_header("Content-Length", str(len(payload)))
            self.end_headers()
            self.wfile.write(payload)
            return

        if mode == "redirect":
            self.send_response(302, "Found")
            self.send_header("Location", redirect_location)
            self.send_header("Content-Length", "0")
            self.send_header("Connection", "close")
            self.end_headers()
            return

        if mode == "no_content":
            self.send_response(204, "No Content")
            self.send_header("Connection", "close")
            self.end_headers()
            return

        if mode == "trickle_body":
            payload = b"abcdefghij"
            self.send_response(200, "OK")
            self.send_header("Content-Type", "text/plain")
            self.send_header("Content-Length", str(len(payload)))
            self.send_header("Connection", "close")
            self.end_headers()
            for byte in [payload[i : i + 1] for i in range(len(payload))]:
                try:
                    self.wfile.write(byte)
                    self.wfile.flush()
                except OSError:
                    return
                time.sleep(0.06)
            return

        if mode == "large":
            payload = b"Z" * 1024
            self.send_response(200, "OK")
            self.send_header("Content-Type", "text/plain")
            self.send_header("Content-Length", str(len(payload)))
            self.send_header("Connection", "close")
            self.end_headers()
            if self.command != "HEAD":
                self.wfile.write(payload)
            return

        if mode == "echo_secret":
            auth = self.headers.get("Authorization", "")
            cookie = self.headers.get("Cookie", "")
            resp_payload = json.dumps(
                {"echo_auth": auth, "echo_cookie": cookie, "body": body.decode("utf-8", "replace")}
            ).encode("utf-8")
            self.send_response(200, "OK")
            self.send_header("Content-Type", "application/json")
            self.send_header("Set-Cookie", "session=resp-cookie-secret-999; HttpOnly; Path=/")
            self.send_header("Content-Length", str(len(resp_payload)))
            self.send_header("Connection", "close")
            self.end_headers()
            if self.command != "HEAD":
                self.wfile.write(resp_payload)
            return

        resp_payload = json.dumps(
            {
                "method": self.command,
                "path": self.path,
                "body": body.decode("utf-8", "replace"),
            }
        ).encode("utf-8")
        self.send_response(200, "OK")
        self.send_header("Content-Type", "application/json")
        self.send_header("X-Upstream-Header", "seen")
        self.send_header("Content-Length", str(len(resp_payload)))
        self.send_header("Connection", "close")
        self.end_headers()
        if self.command != "HEAD":
            self.wfile.write(resp_payload)

    do_GET = _serve
    do_HEAD = _serve
    do_POST = _serve
    do_PUT = _serve
    do_DELETE = _serve
    do_OPTIONS = _serve


@contextmanager
def _local_upstream(state: _FixtureState | None = None) -> Iterator[tuple[str, _FixtureState]]:
    st = state if state is not None else _FixtureState()
    srv = _LocalUpstreamServer(st)
    thread = threading.Thread(target=srv.serve_forever, daemon=True)
    thread.start()
    host, port = srv.server_address
    try:
        yield f"{host}:{port}", st
    finally:
        srv.shutdown()
        srv.server_close()
        thread.join(timeout=2.0)


def _unused_local_port() -> int:
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as sock:
        sock.bind(("127.0.0.1", 0))
        return int(sock.getsockname()[1])


def _trusted_proxy_request(
    proxy: HttpForwardProxy, client: httpx.Client, method: str, url: str,
    headers: dict[str, str], body: bytes = b"",
) -> httpx.Response:
    request = client.build_request(method, url, headers=headers, content=body)
    digest = prepared_request_digest(
        request.method, str(request.url), request.headers.multi_items(), request.content,
    )
    request.headers["X-Harness-Binding-Ticket"] = proxy.register_binding_ticket(
        headers[CORRELATION_HEADER_WORKER_RUN_ID],
        headers[CORRELATION_HEADER_TRANSACTION_ID], method, str(request.url), digest,
        headers[CORRELATION_HEADER_RUN_ID],
        headers.get(CORRELATION_HEADER_INTENT_ID, ""),
    )
    return client.send(request)


def test_bound_post_proxy_requires_one_use_sender_ticket(tmp_path: Path) -> None:
    body = b'{"note":"test"}'
    with (
        _local_upstream() as (authority, upstream),
        TrafficStore(tmp_path / "binding.sqlite3") as store,
    ):
        url = f"http://{authority}/api/alias"
        guard = DefaultPolicyGuard(PolicyConfig(allowed_hosts=(authority,)))
        guard.set_worker_intent_resolver({
            "worker-a": "intent-a", "worker-b": "intent-b",
        }.get)
        guard.grant_approval(
            Approval("POST-A", "http_proxy", "POST", url, max_calls=2),
            intent_id="intent-a",
        )
        with HttpForwardProxy(
            store, allowed_hosts=(authority,), guard=guard,
        ) as proxy, httpx.Client(proxy=proxy.proxy_url, timeout=5.0) as client:
            def prepared(worker_id: str, transaction_id: str) -> httpx.Request:
                return client.build_request(
                    "POST", url, content=body,
                    headers={
                        CORRELATION_HEADER_RUN_ID: "run",
                        CORRELATION_HEADER_WORKER_RUN_ID: worker_id,
                        CORRELATION_HEADER_TRANSACTION_ID: transaction_id,
                        "Content-Type": "application/json",
                    },
                )

            # A client-controlled worker header alone cannot spend A's grant.
            assert client.send(prepared("worker-a", "spoof")).status_code == 403
            assert upstream.requests == []

            request = prepared("worker-a", "valid")
            digest = prepared_request_digest(
                request.method, str(request.url),
                request.headers.multi_items(), request.content,
            )
            ticket = proxy.register_binding_ticket(
                "worker-a", "valid", "POST", url, digest, "run", "",
            )
            request.headers["X-Harness-Binding-Ticket"] = ticket
            assert client.send(request).status_code == 200
            assert len(upstream.requests) == 1
            assert client.send(request).status_code == 403  # replay

            cross = prepared("worker-b", "cross")
            cross_digest = prepared_request_digest(
                cross.method, str(cross.url),
                cross.headers.multi_items(), cross.content,
            )
            cross.headers["X-Harness-Binding-Ticket"] = proxy.register_binding_ticket(
                "worker-a", "cross", "POST", url, cross_digest, "run", "",
            )
            assert client.send(cross).status_code == 403
            wrong_run = prepared("worker-a", "wrong-run")
            wrong_run_digest = prepared_request_digest(
                wrong_run.method, str(wrong_run.url),
                wrong_run.headers.multi_items(), wrong_run.content,
            )
            wrong_run.headers["X-Harness-Binding-Ticket"] = proxy.register_binding_ticket(
                "worker-a", "wrong-run", "POST", url, wrong_run_digest,
                "different-run", "",
            )
            assert client.send(wrong_run).status_code == 403
            assert len(upstream.requests) == 1


def test_http_sender_registers_bound_post_ticket_before_proxy_dispatch(
    tmp_path: Path,
) -> None:
    with (
        _local_upstream() as (authority, upstream),
        TrafficStore(tmp_path / "sender-binding.sqlite3") as sink,
    ):
        url = f"http://{authority}/api/alias"
        store = TransactionStore(durable_sink=sink)
        store.bind_worker("worker-a", "run", "intent-a")
        store.bind_worker("worker-b", "run", "intent-b")
        guard = DefaultPolicyGuard(PolicyConfig(allowed_hosts=(authority,)))
        guard.set_worker_intent_resolver(
            lambda worker_id: (
                binding[1] if (binding := store.get_worker_binding(worker_id)) else None
            )
        )
        guard.grant_approval(
            Approval("POST-A", "http_proxy", "POST", url, max_calls=1),
            intent_id="intent-a",
        )
        with HttpForwardProxy(sink, allowed_hosts=(authority,), guard=guard) as proxy:
            send = {tool.name: tool for tool in http_tools(
                store, ToolLimits(), proxy=proxy,
            )}["http_send"]
            args = {"url": url, "method": "POST", "body": "test"}
            wrong = send.handler(args, ToolContext("worker-b", "tx-b"))
            assert not wrong.is_error
            assert store.get("worker-b", "tx-b")["response"]["status"] == 403
            assert upstream.requests == []
            good = send.handler(args, ToolContext("worker-a", "tx-a"))
            assert not good.is_error
            assert store.get("worker-a", "tx-a")["response"]["status"] == 200
        assert len(upstream.requests) == 1
        assert all(
            name.lower() != "x-harness-binding-ticket"
            for name, _value in upstream.requests[0].headers
        )


def test_spoofed_get_headers_cannot_create_worker_evidence(tmp_path: Path) -> None:
    with (
        _local_upstream() as (authority, upstream),
        TrafficStore(tmp_path / "get-binding.sqlite3") as sink,
    ):
        url = f"http://{authority}/api/accounts/A1"
        store = TransactionStore(durable_sink=sink)
        store.bind_worker("worker-a", "run", "intent-a")
        with HttpForwardProxy(sink, allowed_hosts=(authority,)) as proxy:
            with httpx.Client(proxy=proxy.proxy_url, timeout=5.0) as client:
                spoof = client.get(url, headers={
                    CORRELATION_HEADER_RUN_ID: "run",
                    CORRELATION_HEADER_INTENT_ID: "intent-a",
                    CORRELATION_HEADER_WORKER_RUN_ID: "worker-a",
                    CORRELATION_HEADER_TRANSACTION_ID: "fake-baseline",
                })
                assert spoof.status_code == 200
            assert sink.search(run_id="run", worker_run_id="worker-a") == ()
            untrusted = sink.search(run_id="run")
            assert len(untrusted) == 1
            assert untrusted[0].worker_run_id.startswith("untrusted-proxy-")
            assert untrusted[0].transaction_id != "fake-baseline"

            request = {tool.name: tool for tool in http_tools(
                store, ToolLimits(), proxy=proxy,
            )}["http_request"]
            output = request.handler({"url": url}, ToolContext("worker-a", "real-baseline"))
            assert not output.is_error
            assert store.get("worker-a", "real-baseline")["response"]["status"] == 200
        assert len(upstream.requests) == 2
        assert len(sink.search(run_id="run", worker_run_id="worker-a")) == 1


def test_direct_proxy_post_requires_exact_case_grant(tmp_path: Path) -> None:
    body = b'{"account_id":"A","note":"unique"}'
    with (
        _local_upstream() as (authority, upstream),
        TrafficStore(tmp_path / "gate.sqlite3") as store,
    ):
        url = f"http://{authority}/submit?view=one"
        policy = PolicyConfig(
            allowed_hosts=(authority,),
            approvals=(Approval("proxy-post", "http_proxy", "POST", url, max_calls=3),),
        )
        with httpx.Client(timeout=5.0) as client:
            request = client.build_request(
                "POST", url, content=body,
                headers={"Authorization": "Bearer B", "Content-Type": "application/json"},
            )
        grant = ExactPostGrant(
            run_id="worker", call_id="cross", purpose="cross", method="POST", url=url,
            body_sha256=hashlib.sha256(body).hexdigest(),
            request_sha256=prepared_request_digest(
                request.method, str(request.url), request.headers.multi_items(), request.content,
            ),
            principal_id="B", auth_context_id="b", auth_snapshot_id="snapshot",
            source_transaction_id="source", source_sha256="f" * 64,
            candidate_id="candidate", selector="/account_id",
        )
        gate = BolaPostGate([url], [grant])
        with HttpForwardProxy(
            store, policy=policy, guard=DefaultPolicyGuard(policy), bola_post_gate=gate,
        ) as proxy, httpx.Client(proxy=proxy.proxy_url, timeout=5.0) as client:
            headers = {
                CORRELATION_HEADER_RUN_ID: "run", CORRELATION_HEADER_WORKER_RUN_ID: "worker",
                "Authorization": "Bearer B", "Content-Type": "application/json",
            }
            assert _trusted_proxy_request(
                proxy, client, "POST", url,
                {**headers, CORRELATION_HEADER_TRANSACTION_ID: "other"}, body,
            ).status_code == 403
            assert _trusted_proxy_request(
                proxy, client, "POST", url,
                {**headers, CORRELATION_HEADER_TRANSACTION_ID: "cross"}, body + b" ",
            ).status_code == 403
            assert _trusted_proxy_request(
                proxy, client, "POST", url,
                {**headers, CORRELATION_HEADER_TRANSACTION_ID: "cross"}, body,
            ).status_code == 200
        assert len(upstream.requests) == 1
        assert gate.proxy_attested("worker", "cross")


@pytest.mark.parametrize("budget", [None, 1])
def test_read_proxy_rejects_wrong_auth_and_duplicate_call_before_upstream(
    tmp_path: Path, budget: int | None,
) -> None:
    with (
        _local_upstream() as (authority, upstream),
        TrafficStore(tmp_path / "read-gate.sqlite3") as sink,
    ):
        url = f"http://{authority}/accounts/a1"
        own = f"http://{authority}/accounts/b1"
        auth = AuthContextStore()
        auth.register("a", origin=f"http://{authority}", headers={"Authorization": "Bearer A"})
        auth.register("b", origin=f"http://{authority}", headers={"Authorization": "Bearer B"})
        claim = SimpleNamespace(
            run_id="run", candidate_id="case", intent_id="intent", approval_id="approval",
            owner_receipt_id="receipt-a", requester_receipt_id="receipt-b",
            owner_url=url, requester_url=own, owner_context_id="a", requester_context_id="b",
            owner_snapshot_id=auth.snapshot_id("a", url),
            requester_snapshot_id=auth.snapshot_id("b", own),
            approved_calls=((url, 2), (own, 1)),
            approved_grants=((url, "GET", 2, "approval"), (own, "GET", 1, "approval-b")),
        )

        class Receipts:
            def validate_claim(self, item):
                return item is claim

            def claim_for(self, worker_run_id):
                return claim if worker_run_id == "worker" else None

        gate = BolaReadGate(TransactionStore(), auth, Receipts())
        gate.arm("worker", claim)
        assert gate.check_tool("worker", "owner", "GET", url, "a", claim.owner_snapshot_id)
        with httpx.Client() as client:
            prepared = client.build_request("GET", url, headers={"Authorization": "Bearer A"})
        gate.bind_prepared("worker", "owner", prepared_request_digest(
            prepared.method, str(prepared.url), prepared.headers.multi_items(), prepared.content,
        ))
        policy = PolicyConfig(allowed_hosts=(authority,))
        with HttpForwardProxy(
            sink, policy=policy, bola_read_gate=gate,
            config=ProxyConfig(max_total_requests=budget),
        ) as proxy:
            correlation = {
                CORRELATION_HEADER_RUN_ID: "run",
                CORRELATION_HEADER_WORKER_RUN_ID: "worker",
                CORRELATION_HEADER_TRANSACTION_ID: "owner",
            }

            def request(token):
                with httpx.Client(proxy=proxy.proxy_url, timeout=5.0) as client:
                    return _trusted_proxy_request(
                        proxy, client, "GET", url,
                        {**correlation, "Authorization": token},
                    ).status_code

            assert request("Bearer B") == 403
            assert upstream.requests == []
            if budget == 1:
                assert request("Bearer A") == 429
                assert upstream.requests == []
                assert gate.dispatched_ids("worker") == ()
                assert gate.check_proxy(
                    "worker", "owner", "GET", url,
                    tuple(prepared.headers.multi_items()), prepared.content, reserve=True,
                )
            else:
                with ThreadPoolExecutor(max_workers=2) as pool:
                    statuses = list(pool.map(request, ("Bearer A", "Bearer A")))
                assert sorted(statuses) == [200, 403]
                assert len(upstream.requests) == 1
                assert gate.dispatched_ids("worker") == ("owner",)


def test_budget_denied_exact_post_has_no_dispatch_receipt_or_attempted_candidate(
    tmp_path: Path,
) -> None:
    body = '{"account_id":"A","note":"unique"}'
    with (
        _local_upstream() as (authority, upstream),
        TrafficStore(tmp_path / "budget-gate.sqlite3") as sink,
    ):
        url = f"http://{authority}/submit"
        auth = AuthContextStore()
        auth.register(
            "b", origin=f"http://{authority}",
            headers={"Authorization": "Bearer B"}, principal_id="B",
        )
        with httpx.Client() as client:
            request = client.build_request(
                "POST", url, content=body,
                headers=auth.inject("b", url, {"Content-Type": "application/json"}),
            )
        gate = BolaPostGate([url], [ExactPostGrant(
            run_id="worker", call_id="cross", purpose="cross", method="POST", url=url,
            body_sha256=hashlib.sha256(body.encode()).hexdigest(),
            request_sha256=prepared_request_digest(
                request.method, str(request.url), request.headers.multi_items(), request.content,
            ),
            principal_id="B", auth_context_id="b", auth_snapshot_id=auth.snapshot_id("b", url),
            source_transaction_id="source", source_sha256="f" * 64,
            candidate_id="candidate", selector="/account_id",
        )])
        policy = PolicyConfig(
            allowed_hosts=(authority,),
            approvals=(Approval("proxy-post", "http_proxy", "POST", url, max_calls=2),),
        )
        with HttpForwardProxy(
            sink, policy=policy, guard=DefaultPolicyGuard(policy),
            config=ProxyConfig(max_total_requests=1), bola_post_gate=gate,
        ) as proxy:
            with httpx.Client(proxy=proxy.proxy_url, timeout=5.0) as client:
                assert client.get(
                    f"http://{authority}/health",
                    headers={CORRELATION_HEADER_RUN_ID: "run"},
                ).status_code == 200
            store = TransactionStore(durable_sink=sink)
            tools = {tool.name: tool for tool in http_tools(
                store, ToolLimits(), auth_store=auth, proxy=proxy, bola_post_gate=gate,
            )}
            output = tools["http_send"].handler(
                {"url": url, "method": "POST", "auth_context_id": "b",
                 "headers": {"Content-Type": "application/json"}, "body": body},
                ToolContext("worker", "cross"),
            )
            record = store.get("worker", "cross")
            assert not output.is_error
            assert record["response"]["status"] == 429
            assert record["execution"]["upstream_dispatched"] is False
            assert record["execution"]["proxy_attested"] is False
            assert not attested_capture(store, auth, "worker", record)
        assert [item.method for item in upstream.requests] == ["GET"]
        assert not gate.proxy_attested("worker", "cross")
        assert gate.receipts("worker", "cross")[1] is None


@pytest.mark.parametrize("failed_write", ["endheaders", "send"])
def test_partial_upstream_request_write_has_no_dispatch_receipt(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, failed_write: str,
) -> None:
    import base_harness.traffic.proxy as proxy_module

    class FailingConnection:
        instances = []

        def __init__(self, *_args, **_kwargs):
            self.calls = []
            self.instances.append(self)

        def putrequest(self, *_args, **_kwargs):
            self.calls.append("putrequest")

        def putheader(self, *_args):
            self.calls.append("putheader")

        def connect(self):
            self.calls.append("connect")

        def endheaders(self):
            self.calls.append("endheaders")
            if failed_write == "endheaders":
                raise OSError("synthetic header write failure")

        def send(self, _body):
            self.calls.append("send")
            raise OSError("synthetic body write failure")

        def close(self):
            self.calls.append("close")

    monkeypatch.setattr(proxy_module, "_DeadlineHTTPConnection", FailingConnection)
    authority = "127.0.0.1:18991"
    url = f"http://{authority}/submit"
    body = '{"account_id":"A","note":"unique"}'
    auth = AuthContextStore()
    auth.register(
        "b", origin=f"http://{authority}",
        headers={"Authorization": "Bearer B"}, principal_id="B",
    )
    with httpx.Client() as client:
        prepared = client.build_request(
            "POST", url, content=body,
            headers=auth.inject("b", url, {"Content-Type": "application/json"}),
        )
    gate = BolaPostGate([url], [ExactPostGrant(
        run_id="worker", call_id="cross", purpose="cross", method="POST", url=url,
        body_sha256=hashlib.sha256(body.encode()).hexdigest(),
        request_sha256=prepared_request_digest(
            prepared.method, str(prepared.url), prepared.headers.multi_items(), prepared.content,
        ),
        principal_id="B", auth_context_id="b", auth_snapshot_id=auth.snapshot_id("b", url),
        source_transaction_id="source", source_sha256="f" * 64,
        candidate_id="candidate", selector="/account_id",
    )])
    policy = PolicyConfig(
        allowed_hosts=(authority,),
        approvals=(Approval("proxy-post", "http_proxy", "POST", url, max_calls=1),),
    )
    with TrafficStore(tmp_path / f"{failed_write}.sqlite3") as sink, HttpForwardProxy(
        sink, policy=policy, guard=DefaultPolicyGuard(policy), bola_post_gate=gate,
    ) as proxy:
        store = TransactionStore(durable_sink=sink)
        tools = {tool.name: tool for tool in http_tools(
            store, ToolLimits(), auth_store=auth, proxy=proxy, bola_post_gate=gate,
        )}
        tools["http_send"].handler(
            {"url": url, "method": "POST", "auth_context_id": "b",
             "headers": {"Content-Type": "application/json"}, "body": body},
            ToolContext("worker", "cross"),
        )
        record = store.get("worker", "cross")
        ingress = sink.get(run_id="worker", worker_run_id="worker", transaction_id="cross")
        assert record["response"]["status"] == 502
        assert record["execution"]["upstream_dispatched"] is False
        assert record["execution"]["proxy_attested"] is False
        assert ingress.record["execution"]["upstream_dispatched"] is False
        assert not attested_capture(store, auth, "worker", record)
        assert gate.receipts("worker", "cross")[1] is None
        assert not gate.proxy_attested("worker", "cross")
        assert len(FailingConnection.instances) == 1
        assert FailingConnection.instances[0].calls[-3:] == (
            ["connect", "endheaders", "close"] if failed_write == "endheaders"
            else ["endheaders", "send", "close"]
        )


@pytest.mark.parametrize("granted_role", [None, "reader"])
def test_proxy_rejects_added_or_changed_harness_role_before_upstream(
    tmp_path: Path, granted_role: str | None,
) -> None:
    body = b'{"account_id":"A"}'
    with (
        _local_upstream() as (authority, upstream),
        TrafficStore(tmp_path / "role-gate.sqlite3") as store,
    ):
        url = f"http://{authority}/submit"
        policy = PolicyConfig(
            allowed_hosts=(authority,),
            approvals=(Approval("proxy-post", "http_proxy", "POST", url, max_calls=3),),
        )
        grant_headers = {"Content-Type": "application/json"}
        if granted_role is not None:
            grant_headers["X-Harness-Role"] = granted_role
        with httpx.Client(timeout=5.0) as client:
            request = client.build_request("POST", url, content=body, headers=grant_headers)
        grant = ExactPostGrant(
            run_id="worker", call_id="cross", purpose="cross", method="POST", url=url,
            body_sha256=hashlib.sha256(body).hexdigest(),
            request_sha256=prepared_request_digest(
                request.method, str(request.url), request.headers.multi_items(), request.content,
            ),
            principal_id="B", auth_context_id="b", auth_snapshot_id="snapshot",
            source_transaction_id="source", source_sha256="f" * 64,
            candidate_id="candidate", selector="/account_id",
        )
        gate = BolaPostGate([url], [grant])
        with HttpForwardProxy(
            store, policy=policy, guard=DefaultPolicyGuard(policy), bola_post_gate=gate,
        ) as proxy, httpx.Client(proxy=proxy.proxy_url, timeout=5.0) as client:
            headers = {
                **grant_headers, CORRELATION_HEADER_RUN_ID: "run",
                CORRELATION_HEADER_WORKER_RUN_ID: "worker",
                CORRELATION_HEADER_TRANSACTION_ID: "cross",
            }
            assert _trusted_proxy_request(
                proxy, client, "POST", url,
                {**headers, "X-Harness-Role": "admin"}, body,
            ).status_code == 403
            assert upstream.requests == []
            if granted_role is not None:
                assert _trusted_proxy_request(
                    proxy, client, "POST", url,
                    {**headers, "Connection": "X-Harness-Role"}, body,
                ).status_code == 403
                assert upstream.requests == []
            assert _trusted_proxy_request(
                proxy, client, "POST", url, headers, body,
            ).status_code == 200
        assert len(upstream.requests) == 1
        assert gate.proxy_attested("worker", "cross")


def test_tool_and_proxy_request_hashes_attest_same_auth_snapshot(tmp_path: Path) -> None:
    with _local_upstream() as (authority, _), TrafficStore(tmp_path / "receipt.sqlite3") as sink:
        policy = PolicyConfig(allowed_hosts=(authority,))
        with HttpForwardProxy(sink, policy=policy, guard=DefaultPolicyGuard(policy)) as proxy:
            store = TransactionStore(durable_sink=sink)
            auth = AuthContextStore()
            auth.register(
                "a", origin=f"http://{authority}",
                headers={"Authorization": "Bearer principal-a"}, principal_id="A",
            )
            tools = {tool.name: tool for tool in http_tools(
                store, ToolLimits(), auth_store=auth, proxy=proxy,
            )}
            output = tools["http_request"].handler(
                {"url": f"http://{authority}/me", "auth_context_id": "a"},
                ToolContext("worker", "identity"),
            )
            assert not output.is_error
            record = store.get("worker", "identity")
            assert attested_capture(store, auth, "worker", record)
            auth.update_cookies(
                "a", f"http://{authority}/me",
                httpx.Response(
                    200, request=httpx.Request("GET", f"http://{authority}/me"),
                    headers={"Set-Cookie": "sid=rotated; Path=/"},
                ),
            )
            assert not attested_capture(store, auth, "worker", record)


def test_proxy_forwards_http_strips_internal_headers_and_captures_durably(
    tmp_path: Path,
) -> None:
    db_path = tmp_path / "proxy_traffic.sqlite3"
    with _local_upstream() as (authority, upstream), TrafficStore(db_path) as store:
        policy = PolicyConfig(
            allowed_hosts=(authority,),
            approvals=(
                Approval("A-POST", "http_proxy", "POST", f"http://{authority}/submit", max_calls=1),
                Approval(
                    "A-DEL", "http_proxy", "DELETE", f"http://{authority}/items/1", max_calls=1
                ),
            ),
        )
        with HttpForwardProxy(store, policy=policy, guard=DefaultPolicyGuard(policy)) as proxy:
            with httpx.Client(proxy=proxy.proxy_url, timeout=5.0) as client:
                resp_get = client.get(
                    f"http://{authority}/items?tag=a&tag=b",
                    headers={
                        CORRELATION_HEADER_RUN_ID: "run-1",
                        CORRELATION_HEADER_INTENT_ID: "intent-1",
                        CORRELATION_HEADER_WORKER_RUN_ID: "worker-1",
                        CORRELATION_HEADER_TRANSACTION_ID: "tx-get-1",
                        "X-Base-Harness-Internal": "strip-me",
                        "Proxy-Authorization": "Basic dXNlcjpwYXNz",
                        "Connection": "X-Custom-Hop, Keep-Alive",
                        "X-Custom-Hop": "hop-secret",
                        "X-Client-Header": "preserve-me",
                    },
                )
                assert resp_get.status_code == 200
                assert resp_get.headers["x-upstream-header"] == "seen"
                assert resp_get.json()["path"] == "/items?tag=a&tag=b"

                resp_post = client.post(
                    f"http://{authority}/submit",
                    content=b'{"action":"probe"}',
                    headers={
                        CORRELATION_HEADER_RUN_ID: "run-1",
                        CORRELATION_HEADER_INTENT_ID: "intent-1",
                        CORRELATION_HEADER_WORKER_RUN_ID: "worker-1",
                        CORRELATION_HEADER_TRANSACTION_ID: "tx-post-2",
                        "Content-Type": "application/json",
                    },
                )
                assert resp_post.status_code == 200
                assert resp_post.json()["body"] == '{"action":"probe"}'

                resp_head = client.head(
                    f"http://{authority}/items",
                    headers={CORRELATION_HEADER_RUN_ID: "run-1"},
                )
                assert resp_head.status_code == 200
                assert resp_head.content == b""

            # 204 No Content response
            upstream.mode = "no_content"
            with httpx.Client(proxy=proxy.proxy_url, timeout=5.0) as client:
                resp_204 = client.delete(
                    f"http://{authority}/items/1",
                    headers={CORRELATION_HEADER_RUN_ID: "run-1"},
                )
                assert resp_204.status_code == 204

        assert len(upstream.requests) == 4
        seen_header_names = {k.lower() for k, _ in upstream.requests[0].headers}
        assert "x-client-header" in seen_header_names
        for stripped in (
            "x-harness-run-id",
            "x-harness-intent-id",
            "x-harness-worker-run-id",
            "x-harness-transaction-id",
            "x-base-harness-internal",
            "proxy-authorization",
            "x-custom-hop",
            "keep-alive",
        ):
            assert stripped not in seen_header_names

    # Restart verification
    with TrafficStore(db_path) as reopened:
        entries = reopened.search(run_id="run-1")
        assert len(entries) == 4
        first = entries[0]
        assert first.source == "proxy"
        assert first.intent_id == ""
        assert first.worker_run_id.startswith("untrusted-proxy-")
        assert first.transaction_id != "tx-get-1"
        assert first.method == "GET"
        assert first.status_code == 200
        assert entries[1].method == "POST"
        assert entries[1].record["request"]["body"]["text"] == '{"action":"probe"}'


def test_proxy_redacts_secrets_before_persistence_while_forwarding_to_local_upstream(
    tmp_path: Path,
) -> None:
    db_path = tmp_path / "proxy_redact.sqlite3"
    state = _FixtureState(mode="echo_secret")
    with _local_upstream(state) as (authority, upstream), TrafficStore(db_path) as store:
        policy = PolicyConfig(
            allowed_hosts=(authority,),
            approvals=(
                Approval("A-AUTH", "http_proxy", "POST", f"http://{authority}/auth", max_calls=1),
            ),
        )
        with (
            HttpForwardProxy(
                store, policy=policy, guard=DefaultPolicyGuard(policy), run_id="run-sec"
            ) as proxy,
            httpx.Client(proxy=proxy.proxy_url, timeout=5.0) as client,
        ):
            resp = client.post(
                f"http://{authority}/auth?ok=1&api_key=proxy-qkey-777",
                content=b'{"user":"alice","password":"proxy-body-pw-666"}',
                headers={
                    "Authorization": "Bearer proxy-jwt-888",
                    "Cookie": "sid=proxy-cookie-555",
                    "Content-Type": "application/json",
                },
            )
            assert resp.status_code == 200
            # Upstream received actual headers/body over local loop
            assert resp.json()["echo_auth"] == "Bearer proxy-jwt-888"
            assert resp.json()["echo_cookie"] == "sid=proxy-cookie-555"

            entries = store.search(run_id="run-sec")
            assert len(entries) == 1
            rec_text = json.dumps(dict(entries[0].record))
            for secret in (
                "proxy-qkey-777",
                "proxy-body-pw-666",
                "proxy-jwt-888",
                "proxy-cookie-555",
                "resp-cookie-secret-999",
            ):
                assert secret not in rec_text
            assert MASK in rec_text
            resp_headers = {h["name"]: h["value"] for h in entries[0].record["response"]["headers"]}
            assert resp_headers["Set-Cookie"] == f"session={MASK}; HttpOnly; Path=/"
            assert len(upstream.requests) == 1


def test_proxy_scope_enforcement_and_policy_guard(tmp_path: Path) -> None:
    with (
        _local_upstream() as (allowed_auth, allowed_state),
        _local_upstream() as (forbidden_auth, forbidden_state),
        TrafficStore(tmp_path / "scope.sqlite3") as store,
    ):
        # Empty allowlist denies everything
        with (
            HttpForwardProxy(store, allowed_hosts=(), run_id="r-empty") as deny_all_proxy,
            httpx.Client(proxy=deny_all_proxy.proxy_url, timeout=5.0) as client,
        ):
            denied = client.get(f"http://{allowed_auth}/")
            assert denied.status_code == 403
            assert len(allowed_state.requests) == 0

        # Widening PolicyConfig raises ProxyConfigError
        policy = PolicyConfig(allowed_hosts=(allowed_auth,))
        with pytest.raises(ProxyConfigError):
            HttpForwardProxy(
                store,
                policy=policy,
                scope=ScopeSpec(allowed_hosts=(forbidden_auth,)),
            )

        # Narrowed scope + DefaultPolicyGuard enforces destination strictly
        guard = DefaultPolicyGuard(policy)
        with HttpForwardProxy(
            store,
            policy=policy,
            scope=ScopeSpec(target_urls=(f"http://{allowed_auth}/api",)),
            guard=guard,
            run_id="r-scoped",
        ) as proxy:
            with httpx.Client(proxy=proxy.proxy_url, timeout=5.0) as client:
                ok_resp = client.get(f"http://{allowed_auth}/api")
                assert ok_resp.status_code == 200
                denied_resp = client.get(f"http://{forbidden_auth}/secret")
                assert denied_resp.status_code == 403

            # Userinfo in wire request URL rejected (httpx strips userinfo into Basic Auth)
            conn = http.client.HTTPConnection(proxy.host, proxy.port, timeout=5.0)
            try:
                conn.request(
                    "GET",
                    f"http://bob:pw@{allowed_auth}/api",
                    headers={"Host": allowed_auth},
                )
                userinfo_resp = conn.getresponse()
                assert userinfo_resp.status == 403
                userinfo_resp.read()
            finally:
                conn.close()

            # Host header smuggling mismatch rejected with 400
            conn = http.client.HTTPConnection(proxy.host, proxy.port, timeout=5.0)
            try:
                conn.request(
                    "GET",
                    f"http://{allowed_auth}/api",
                    headers={"Host": "evil.example"},
                )
                bad_host_resp = conn.getresponse()
                assert bad_host_resp.status == 400
                bad_host_resp.read()
            finally:
                conn.close()

        assert len(allowed_state.requests) == 1
        assert len(forbidden_state.requests) == 0
        assert store.count(run_id="r-scoped") == 1


def test_proxy_rejects_unsupported_protocols_non_loopback_and_does_not_follow_redirects(
    tmp_path: Path,
) -> None:
    with TrafficStore(tmp_path / "proto.sqlite3") as store:
        # Non-loopback binding rejected unless explicit allow_non_loopback=True
        with pytest.raises(ProxyConfigError, match="non-loopback"):
            HttpForwardProxy(store, config=ProxyConfig(bind_host="0.0.0.0"))

        with (
            _local_upstream() as (upstream_auth, upstream_state),
            _local_upstream() as (redir_target_auth, redir_target_state),
        ):
            upstream_state.mode = "redirect"
            upstream_state.redirect_location = f"http://{redir_target_auth}/steal"

            with HttpForwardProxy(store, allowed_hosts=(upstream_auth,), run_id="r-proto") as proxy:
                # CONNECT accepts TLS inspection
                conn = http.client.HTTPConnection(proxy.host, proxy.port, timeout=5.0)
                try:
                    conn.request("CONNECT", f"{upstream_auth}")
                    connect_resp = conn.getresponse()
                    assert connect_resp.status == 200

                finally:
                    conn.close()

                # Unsupported FTP scheme returns 501
                for unsupported_url in (f"ftp://{upstream_auth}/file",):
                    conn = http.client.HTTPConnection(proxy.host, proxy.port, timeout=5.0)
                    try:
                        conn.request("GET", unsupported_url, headers={"Host": upstream_auth})
                        proto_resp = conn.getresponse()
                        assert proto_resp.status == 501
                        proto_resp.read()
                    finally:
                        conn.close()

                # Redirects are NOT followed by proxy
                with httpx.Client(
                    proxy=proxy.proxy_url, follow_redirects=False, timeout=5.0
                ) as client:
                    redir_resp = client.get(f"http://{upstream_auth}/start")
                    assert redir_resp.status_code == 302
                    assert redir_resp.headers["location"] == f"http://{redir_target_auth}/steal"

            assert len(redir_target_state.requests) == 0
            entries = store.search(run_id="r-proto")
            assert len(entries) == 1
            assert entries[0].status_code == 302


def test_proxy_does_not_relay_incomplete_fixed_length_as_success(tmp_path):
    with (
        _local_upstream(_FixtureState(mode="framing")) as (authority, _),
        TrafficStore(tmp_path / "framing.db") as store,
        HttpForwardProxy(
            store, run_id="r", allowed_hosts=(authority,),
            config=ProxyConfig(max_response_body_bytes=100),
        ) as proxy,
        httpx.Client(proxy=proxy.proxy_url, timeout=3) as client,
    ):
        for name, status, size in [
            ("short", 502, 40), ("exact", 200, 100), ("unknown", 200, 100),
            ("head", 200, 0), ("empty", 204, 0), ("chunked", 200, 100), ("over", 200, 100),
        ]:
            response = client.request(
                "HEAD" if name == "head" else "GET", f"http://{authority}/{name}",
                headers={CORRELATION_HEADER_TRANSACTION_ID: name},
            )
            assert response.status_code == status
            record = store.get("r", "", name).record
            assert bool(record["execution"]["error"]) == (name == "short")
            body = record["response"]["body"]
            assert body["truncated"] == (name in ("short", "over"))
            assert body["bytes"] == size
            if status != 502:
                assert response.content == b"x" * size


def test_proxy_pending_key_excludes_second_writer_without_blocking_other_keys(tmp_path):
    gate, entered = threading.Event(), threading.Event()
    state = _FixtureState(mode="slow", slow_gate=gate, slow_entered=entered)
    path = tmp_path / "race.db"
    with (
        _local_upstream(state) as (authority, _),
        TrafficStore(path) as store,
        TrafficStore(path) as peer,
        HttpForwardProxy(store, run_id="r", allowed_hosts=(authority,)) as first,
        HttpForwardProxy(peer, run_id="r", allowed_hosts=(authority,)) as second,
        httpx.Client(proxy=first.proxy_url) as client,
        httpx.Client(proxy=second.proxy_url) as other,
        ThreadPoolExecutor(max_workers=1) as pool,
    ):
        url = f"http://{authority}/race"
        headers = {CORRELATION_HEADER_TRANSACTION_ID: "first"}
        pending = pool.submit(client.get, url, headers=headers)
        try:
            assert entered.wait(2)
            with state.lock:
                state.mode = "ok"
            for requester in (client, other):
                assert requester.get(url, headers=headers).status_code == 409
            assert len(state.requests) == 1
            second_headers = {CORRELATION_HEADER_TRANSACTION_ID: "second"}
            assert other.get(url, headers=second_headers).status_code == 200
            assert peer.count(run_id="r") == 1
        finally:
            gate.set()
        assert pending.result(timeout=2).status_code == 200
        assert len(state.requests) == store.count(run_id="r") == 2


@pytest.mark.parametrize("failure", ["busy", "released", "disk", "constraint"])
def test_proxy_storage_failure_after_send_never_replays(tmp_path, failure, monkeypatch):
    gate, entered = threading.Event(), threading.Event()
    state = _FixtureState(mode="slow", slow_gate=gate, slow_entered=entered)
    path = tmp_path / "failure.db"
    with (
        _local_upstream(state) as (authority, _),
        TrafficStore(path) as store,
        HttpForwardProxy(store, run_id="r", allowed_hosts=(authority,)) as proxy,
        httpx.Client(proxy=proxy.proxy_url) as client,
        closing(sqlite3.connect(path)) as peer,
        ThreadPoolExecutor(max_workers=1) as pool,
    ):
        url = f"http://{authority}/storage-fixture"
        headers = {CORRELATION_HEADER_TRANSACTION_ID: "tx"}
        storing = threading.Event()
        append = store.append

        def observed_append(**kwargs):
            storing.set()
            if failure == "disk":
                raise sqlite3.OperationalError("synthetic disk write failure")
            return append(**kwargs)

        monkeypatch.setattr(store, "append", observed_append)
        store._conn.execute("PRAGMA busy_timeout=200")
        pending = pool.submit(client.get, url, headers=headers)
        assert entered.wait(2)
        if failure == "constraint":
            peer.execute("CREATE TRIGGER reject AFTER INSERT ON capture_script_elements BEGIN "
                         "SELECT RAISE(ABORT, 'auxiliary failure'); END")
        if failure in ("busy", "released"):
            peer.execute("BEGIN IMMEDIATE")
        gate.set()
        assert storing.wait(2)
        if failure == "released":
            peer.rollback()
        result = pending.result(timeout=3)
        peer.rollback()
        if failure == "released":
            assert result.status_code == 200
            assert store.count(run_id="r") == 1
            assert peer.execute("SELECT seq FROM capture_script_elements").fetchall() == [(1,)]
        else:
            assert result.status_code == (503 if failure == "busy" else 500)
            assert result.json()["transaction_id"] == "tx"
            assert result.json()["dispatch"] == "sent"
            assert result.json()["storage"] == "failed"
            assert store.count(run_id="r") == 0
            assert peer.execute("SELECT * FROM capture_script_elements").fetchall() == []
        assert client.get(url, headers=headers).status_code == 409
        assert len(state.requests) == 1


def test_proxy_correlation_checks_and_duplicate_tx_rejection(tmp_path: Path) -> None:
    with (
        _local_upstream() as (authority, upstream),
        TrafficStore(tmp_path / "corr.sqlite3") as store,
    ):
        # Shared proxy without pinned run_id requires X-Harness-Run-Id
        with HttpForwardProxy(store, allowed_hosts=(authority,)) as shared_proxy:
            with httpx.Client(proxy=shared_proxy.proxy_url, timeout=5.0) as client:
                missing_run = client.get(f"http://{authority}/no-run")
                assert missing_run.status_code == 400

                first = client.get(
                    f"http://{authority}/one",
                    headers={
                        CORRELATION_HEADER_RUN_ID: "run-shared",
                        CORRELATION_HEADER_TRANSACTION_ID: "dup-tx",
                    },
                )
                assert first.status_code == 200
                dup = client.get(
                    f"http://{authority}/two",
                    headers={
                        CORRELATION_HEADER_RUN_ID: "run-shared",
                        CORRELATION_HEADER_TRANSACTION_ID: "dup-tx",
                    },
                )
                assert dup.status_code == 409

            with (
                shared_proxy.bind_context(
                    run_id="run-bound", intent_id="int-bound", worker_run_id="w-bound"
                ),
                httpx.Client(proxy=shared_proxy.proxy_url, timeout=5.0) as client,
            ):
                ok_bound = client.get(f"http://{authority}/bound")
                assert ok_bound.status_code == 200
                spoofed = client.get(
                    f"http://{authority}/spoof",
                    headers={CORRELATION_HEADER_RUN_ID: "other-run"},
                )
                assert spoofed.status_code == 403

        assert len(upstream.requests) == 2
        assert store.count(run_id="run-shared") == 1
        bound_entries = store.search(run_id="run-bound")
        assert len(bound_entries) == 1
        assert bound_entries[0].intent_id == ""
        assert bound_entries[0].worker_run_id.startswith("untrusted-proxy-")


def test_proxy_resource_bounds_timeouts_errors_and_concurrency_cap(tmp_path: Path) -> None:
    dead_port = _unused_local_port()
    dead_auth = f"127.0.0.1:{dead_port}"

    gate = threading.Event()
    entered_1 = threading.Event()
    slow_state = _FixtureState(mode="slow", slow_gate=gate, slow_entered=entered_1)

    with (
        _local_upstream(slow_state) as (authority, upstream),
        TrafficStore(tmp_path / "bounds.sqlite3") as store,
    ):
        policy = PolicyConfig(
            allowed_hosts=(authority, dead_auth),
            approvals=(
                Approval("A-BIG", "http_proxy", "POST", f"http://{authority}/big", max_calls=1),
                Approval("A-CHK", "http_proxy", "POST", f"http://{authority}/chunked", max_calls=1),
            ),
        )
        cfg = ProxyConfig(
            max_concurrent_clients=1,
            max_request_body_bytes=32,
            max_response_body_bytes=64,
            upstream_timeout_s=0.35,
            client_timeout_s=2.0,
            max_total_requests=4,
        )
        with HttpForwardProxy(
            store,
            policy=policy,
            guard=DefaultPolicyGuard(policy),
            run_id="r-bounds",
            config=cfg,
        ) as proxy:
            # 1. Oversized request body -> 413 without hitting upstream
            with httpx.Client(proxy=proxy.proxy_url, timeout=5.0) as client:
                too_big = client.post(f"http://{authority}/big", content=b"x" * 64)
                assert too_big.status_code == 413

            # 2. Chunked Transfer-Encoding -> 400
            conn = http.client.HTTPConnection(proxy.host, proxy.port, timeout=5.0)
            try:
                conn.request(
                    "POST",
                    f"http://{authority}/chunked",
                    body="1\r\na\r\n0\r\n\r\n",
                    headers={"Host": authority, "Transfer-Encoding": "chunked"},
                )
                chunked_resp = conn.getresponse()
                assert chunked_resp.status == 400
                chunked_resp.read()
            finally:
                conn.close()

            assert len(upstream.requests) == 0

            # 3. Concurrency cap: hold 1 slow request, verify 2nd concurrent gets 503
            holder: list[int] = []

            def run_first() -> None:
                with httpx.Client(proxy=proxy.proxy_url, timeout=5.0) as client:
                    res = client.get(
                        f"http://{authority}/hold",
                        headers={CORRELATION_HEADER_TRANSACTION_ID: "tx-hold"},
                    )
                    holder.append(res.status_code)

            upstream.mode = "slow"
            t = threading.Thread(target=run_first)
            t.start()
            assert entered_1.wait(timeout=2.0)

            # Second client arrives while first holds the single concurrency slot -> 503
            with httpx.Client(proxy=proxy.proxy_url, timeout=5.0) as client:
                busy = client.get(f"http://{authority}/busy")
                assert busy.status_code == 503

            # Do not release gate yet -> first request hits upstream_timeout_s (0.35s) -> 504
            t.join(timeout=3.0)
            gate.set()
            assert holder == [504]

            # 4. Large response is capped at max_response_body_bytes (64)
            upstream.mode = "large"
            with httpx.Client(proxy=proxy.proxy_url, timeout=5.0) as client:
                capped = client.get(
                    f"http://{authority}/large",
                    headers={CORRELATION_HEADER_TRANSACTION_ID: "tx-large"},
                )
                assert capped.status_code == 200
                assert len(capped.content) == 64

            # 5. Dead upstream -> 502 recorded with error
            with httpx.Client(proxy=proxy.proxy_url, timeout=5.0) as client:
                bad_gw = client.get(
                    f"http://{dead_auth}/dead",
                    headers={CORRELATION_HEADER_TRANSACTION_ID: "tx-dead"},
                )
                assert bad_gw.status_code == 502

            # 6. Budget limit (max_total_requests=4): 3 used so far (tx-hold, tx-large, tx-dead)
            upstream.mode = "ok"
            with httpx.Client(proxy=proxy.proxy_url, timeout=5.0) as client:
                fourth = client.get(
                    f"http://{authority}/fourth",
                    headers={CORRELATION_HEADER_TRANSACTION_ID: "tx-4"},
                )
                assert fourth.status_code == 200
                fifth = client.get(f"http://{authority}/fifth")
                assert fifth.status_code == 429

        timeout_entry = store.get("r-bounds", "", "tx-hold")
        assert timeout_entry is not None
        assert timeout_entry.record["execution"]["timeout"] is True
        assert timeout_entry.record["response"] is None

        large_entry = store.get("r-bounds", "", "tx-large")
        assert large_entry is not None
        assert large_entry.record["response"]["body"]["truncated"] is True
        assert large_entry.record["response"]["body"]["bytes"] == 64

        dead_entry = store.get("r-bounds", "", "tx-dead")
        assert dead_entry is not None
        assert dead_entry.record["response"] is None
        assert dead_entry.record["execution"]["error"]


def test_proxy_denies_mutating_methods_by_default_and_enforces_guard_method_approvals(
    tmp_path: Path,
) -> None:
    with (
        _local_upstream() as (authority, upstream),
        TrafficStore(tmp_path / "mutating.sqlite3") as store,
    ):
        # Without a PolicyGuard, read-only succeeds while all non-read methods are denied
        with (
            HttpForwardProxy(store, allowed_hosts=(authority,), run_id="r-noguard") as no_guard,
            httpx.Client(proxy=no_guard.proxy_url, timeout=5.0) as client,
        ):
            assert client.get(f"http://{authority}/items").status_code == 200
            for method in ("POST", "PUT", "PATCH", "DELETE"):
                denied = client.request(method, f"http://{authority}/items", content=b"x=1")
                assert denied.status_code == 403
        assert len(upstream.requests) == 1

        # With DefaultPolicyGuard, only the explicitly approved method + URL + budget passes
        seen_checks: list[tuple[bool, str, str]] = []
        inner_guard = DefaultPolicyGuard(
            PolicyConfig(
                allowed_hosts=(authority,),
                approvals=(
                    Approval(
                        "A-PUT",
                        "http_proxy",
                        "PUT",
                        f"http://{authority}/items/1",
                        max_calls=1,
                    ),
                ),
            )
        )

        class _SpyGuard:
            def check(self, spec: Any, arguments: dict[str, Any]) -> Any:
                seen_checks.append(
                    (spec.mutating, str(arguments.get("method", "")), str(arguments.get("url", "")))
                )
                return inner_guard.check(spec, arguments)

        with (
            HttpForwardProxy(
                store,
                allowed_hosts=(authority,),
                guard=_SpyGuard(),
                run_id="r-guarded",
            ) as guarded,
            httpx.Client(proxy=guarded.proxy_url, timeout=5.0) as client,
        ):
            assert client.get(f"http://{authority}/items/1").status_code == 200
            assert client.post(f"http://{authority}/items/1", content=b"a").status_code == 403
            assert client.delete(f"http://{authority}/items/1").status_code == 403
            assert client.put(f"http://{authority}/items/1", content=b"ok").status_code == 200
            # Budget of 1 exhausted on second PUT
            assert client.put(f"http://{authority}/items/1", content=b"again").status_code == 403

        assert (False, "GET", f"http://{authority}/items/1") in seen_checks
        assert (True, "POST", f"http://{authority}/items/1") in seen_checks
        assert (True, "DELETE", f"http://{authority}/items/1") in seen_checks
        assert (True, "PUT", f"http://{authority}/items/1") in seen_checks
        assert len(upstream.requests) == 3


def test_proxy_bounds_connections_before_header_read_and_caps_slow_trickles(
    tmp_path: Path,
) -> None:
    with (
        _local_upstream(_FixtureState(mode="trickle_body")) as (authority, upstream),
        TrafficStore(tmp_path / "slow.sqlite3") as store,
    ):
        cfg = ProxyConfig(
            max_concurrent_clients=1,
            client_timeout_s=1.0,
            upstream_timeout_s=1.0,
            max_request_duration_s=0.22,
        )
        with HttpForwardProxy(
            store, allowed_hosts=(authority,), run_id="r-slow", config=cfg
        ) as proxy:
            # 1. Slow-header client holds the single accepted slot before headers finish
            slow_sock = socket.create_connection((proxy.host, proxy.port), timeout=2.0)
            try:
                slow_sock.sendall(f"GET http://{authority}/slow HTTP/1.1\r\nHost: ".encode("ascii"))
                # Second client must be rejected immediately with 503 before spawning a handler
                with httpx.Client(proxy=proxy.proxy_url, timeout=2.0) as client:
                    busy = client.get(f"http://{authority}/fast")
                    assert busy.status_code == 503

                # Slow-trickle headers exceed max_request_duration_s (0.22s < client_timeout_s 1.0s)
                deadline = time.monotonic() + 0.5
                while time.monotonic() < deadline:
                    try:
                        slow_sock.sendall(b"a")
                    except OSError:
                        break
                    time.sleep(0.05)
                slow_sock.settimeout(1.0)
                raw_resp = b""
                while True:
                    try:
                        chunk = slow_sock.recv(1024)
                    except OSError:
                        break
                    if not chunk:
                        break
                    raw_resp += chunk
                assert b"408" in raw_resp
            finally:
                slow_sock.close()

            assert len(upstream.requests) == 0

            # 2. Slow-trickle upstream body exceeds max_request_duration_s (0.22s < 1.0s)
            with httpx.Client(proxy=proxy.proxy_url, timeout=2.0) as client:
                trickle_resp = client.get(
                    f"http://{authority}/trickle",
                    headers={CORRELATION_HEADER_TRANSACTION_ID: "tx-trickle"},
                )
                assert trickle_resp.status_code == 504

        entry = store.get("r-slow", "", "tx-trickle")
        assert entry is not None
        assert entry.record["execution"]["timeout"] is True
        assert entry.record["response"] is None


@pytest.mark.parametrize("wait_at", ["upstream", "append", "timeout"])
def test_concurrent_close_owns_resources_until_last_handler(tmp_path, monkeypatch, wait_at):
    import base_harness.traffic.proxy as proxy_module

    entered, release = threading.Event(), threading.Event()
    state = _FixtureState(mode="slow" if wait_at == "upstream" else "ok",
                          slow_gate=release, slow_entered=entered)
    path = tmp_path / "close.db"
    callbacks = []
    with (
        _local_upstream(state) as (authority, _),
        TrafficStore(path) as store,
        HttpForwardProxy(
            store, run_id="r", allowed_hosts=(authority,),
            secret_capture_observer=lambda *_: callbacks.append("stored"),
        ) as proxy,
        httpx.Client(proxy=proxy.proxy_url, timeout=8) as client,
        ThreadPoolExecutor(max_workers=3) as pool,
    ):
        append = store.append
        ca = Path(proxy.ca_file)

        def delayed(**kwargs):
            if wait_at != "upstream":
                entered.set()
                assert release.wait(7)
            return append(**kwargs)

        def request():
            # Forced shutdown may terminate the downstream connection.
            with suppress(httpx.HTTPError):
                client.get(f"http://{authority}/wait")

        monkeypatch.setattr(store, "append", delayed)
        if wait_at == "timeout":
            monkeypatch.setattr(proxy_module, "_HANDLER_CLOSE_TIMEOUT", 0.2)
        caller = pool.submit(request)
        try:
            assert entered.wait(2)
            if wait_at == "upstream":
                assert len(proxy._state.snapshot_active()[1]) == 2
            closing = [pool.submit(proxy.close) for _ in range(2)]
            if wait_at == "append":
                time.sleep(0.7)
                assert not any(f.done() for f in closing)
                assert ca.exists()
                release.set()
            for future in closing:
                if wait_at == "timeout":
                    with pytest.raises(TimeoutError, match="handlers"):
                        future.result(timeout=2)
                else:
                    future.result(timeout=4)
            if wait_at == "timeout":
                assert ca.exists()
                release.set()
                proxy.close()
            assert not ca.exists()
            assert proxy._state.snapshot_active() == ([], [])
            assert proxy._state._active_clients == 0
            assert callbacks == ["stored"]
            store.close()
        finally:
            release.set()
        caller.result(timeout=2)
        assert callbacks == ["stored"]
    with TrafficStore(path, read_only=True) as reopened:
        assert reopened.count(run_id="r") == 1


def test_tls_cleanup_serializes_with_leaf_creation(monkeypatch):
    from base_harness.traffic.tls import ProxyTLS

    tls = ProxyTLS()
    entered, release = threading.Event(), threading.Event()
    original = Path.write_bytes

    def delayed(path, data):
        if path.name == "leaf.pem":
            entered.set()
            assert release.wait(3)
        return original(path, data)

    monkeypatch.setattr(Path, "write_bytes", delayed)
    with ThreadPoolExecutor(max_workers=3) as pool:
        creator = pool.submit(tls.server_context, "localhost")
        try:
            assert entered.wait(2)
            closes = [pool.submit(tls.close) for _ in range(2)]
            with pytest.raises(TimeoutError):
                closes[0].result(timeout=0.1)
            assert Path(tls.ca_file).exists()
        finally:
            release.set()
        creator.result(timeout=2)
        for future in closes:
            future.result(timeout=2)
        assert not Path(tls.ca_file).exists()


def test_proxy_close_settles_active_handlers_before_store_close(tmp_path: Path) -> None:
    gate = threading.Event()
    entered = threading.Event()
    slow_state = _FixtureState(mode="slow", slow_gate=gate, slow_entered=entered)

    with _local_upstream(slow_state) as (authority, _upstream):
        store = TrafficStore(tmp_path / "settle.sqlite3")
        proxy = HttpForwardProxy(
            store,
            allowed_hosts=(authority,),
            run_id="r-settle",
            config=ProxyConfig(upstream_timeout_s=0.4, max_request_duration_s=0.8),
        ).start()
        result_codes: list[int] = []

        def run_req() -> None:
            try:
                with httpx.Client(proxy=proxy.proxy_url, timeout=3.0) as client:
                    resp = client.get(
                        f"http://{authority}/slow",
                        headers={CORRELATION_HEADER_TRANSACTION_ID: "tx-settle"},
                    )
                    result_codes.append(resp.status_code)
            except httpx.HTTPError:
                result_codes.append(-1)

        worker = threading.Thread(target=run_req)
        worker.start()
        assert entered.wait(timeout=2.0)
        # Close proxy while handler is in-flight; handler must settle before store.close()
        proxy.close()
        gate.set()
        store.close()
        worker.join(timeout=3.0)

        assert result_codes in ([504], [-1])
        with TrafficStore(tmp_path / "settle.sqlite3") as reopened:
            assert reopened.count(run_id="r-settle") == 1


def test_https_inspection_and_certificate_verification(tmp_path: Path) -> None:
    from base_harness.traffic.tls import ProxyTLS

    tls = ProxyTLS()
    state = _FixtureState()
    server = _LocalUpstreamServer(state)
    server.socket = tls.server_context("127.0.0.1").wrap_socket(server.socket, server_side=True)
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()
    authority = f"127.0.0.1:{server.server_port}"
    try:
        with TrafficStore(tmp_path / "tls.sqlite3") as store:
            with HttpForwardProxy(
                store,
                allowed_hosts=(authority,),
                run_id="tls",
                config=ProxyConfig(upstream_ca_file=tls.ca_file),
            ) as proxy:
                with httpx.Client(
                    proxy=proxy.proxy_url,
                    verify=proxy.client_ssl_context(),
                    timeout=5,
                ) as client:
                    response = client.get(f"https://{authority}/hello")
                    assert response.status_code == 200
                    assert client.post(f"https://{authority}/write").status_code == 403
                from base_harness.config import ToolLimits
                from base_harness.tools.builtin import http_tools
                from base_harness.tools.transactions import TransactionStore
                from base_harness.types import ToolContext

                transactions = TransactionStore()
                request = http_tools(transactions, ToolLimits(), proxy=lambda: proxy)[0]
                result = request.handler(
                    {"url": f"https://{authority}/tool"},
                    ToolContext("tls", "tls-tool", timeout_s=5),
                )
                assert not result.is_error
                assert transactions.get("tls", "tls-tool")["response"]["status"] == 200
                entries = store.search(run_id="tls")
                assert len(entries) == 2
                assert entries[0].record["request"]["url"] == f"https://{authority}/hello"
                assert entries[0].record["response"]["status"] == 200
                with (
                    httpx.Client(proxy=proxy.proxy_url, timeout=5) as client,
                    pytest.raises(httpx.ConnectError),
                ):
                    client.get(f"https://{authority}/hello")
            with HttpForwardProxy(
                store,
                allowed_hosts=(authority,),
                run_id="untrusted",
            ) as proxy:
                with httpx.Client(
                    proxy=proxy.proxy_url,
                    verify=proxy.client_ssl_context(),
                    timeout=5,
                ) as client:
                    assert client.get(f"https://{authority}/hello").status_code == 502
                assert store.search(run_id="untrusted")[0].record["response"] is None
    finally:
        server.shutdown()
        server.server_close()
        thread.join()
        tls.close()


def test_session_credential_attributes_http_and_https_captures_to_its_worker(
    tmp_path: Path,
) -> None:
    """Iter67 contract (owner: HttpForwardProxy sessions): a host-issued `bh-session-*`
    credential files the capture under its worker, run and intent (over plain HTTP and inside
    a CONNECT tunnel), overrides client correlation headers, never makes a verified sender,
    and a revoked or wrong one is 407 with nothing stored or sent upstream."""
    from base_harness.traffic.tls import ProxyTLS

    tls = ProxyTLS()
    tls_state = _FixtureState()
    tls_server = _LocalUpstreamServer(tls_state)
    tls_server.socket = tls.server_context("127.0.0.1").wrap_socket(
        tls_server.socket, server_side=True,
    )
    tls_thread = threading.Thread(target=tls_server.serve_forever, daemon=True)
    tls_thread.start()
    tls_authority = f"127.0.0.1:{tls_server.server_port}"
    try:
        with (
            _local_upstream() as (authority, upstream),
            TrafficStore(tmp_path / "session.sqlite3") as sink,
            HttpForwardProxy(
                sink, allowed_hosts=(authority, tls_authority),
                config=ProxyConfig(upstream_ca_file=tls.ca_file),
            ) as proxy,
        ):
            user, password = proxy.register_session(
                worker_run_id="worker-a", parent_run_id="run", intent_id="intent-a",
                label="sandbox",
            )
            host = proxy.proxy_url.removeprefix("http://")
            spoof = {
                CORRELATION_HEADER_WORKER_RUN_ID: "worker-b",
                CORRELATION_HEADER_TRANSACTION_ID: "tx-spoof",
            }
            with httpx.Client(
                proxy=f"http://{user}:{password}@{host}", verify=proxy.client_ssl_context(),
                timeout=5.0,
            ) as client:
                assert client.get(f"http://{authority}/plain", headers=spoof).status_code == 200
                assert client.get(f"https://{tls_authority}/tunnel").status_code == 200
                # Another run's header is refused, not re-attributed.
                assert client.get(
                    f"http://{authority}/x", headers={CORRELATION_HEADER_RUN_ID: "other"},
                ).status_code == 403
            entries = sink.search(run_id="run", worker_run_id="worker-a")
            assert [e.url for e in entries] == [
                f"http://{authority}/plain", f"https://{tls_authority}/tunnel",
            ]
            for entry in entries:
                assert entry.intent_id == "intent-a"
                assert entry.transaction_id.startswith("sandbox-")
                assert entry.record["execution"]["session_binding"] == "sandbox"
                assert entry.record["execution"]["sender_binding_verified"] is False
                assert not any(
                    h["name"].lower() == "proxy-authorization"
                    for h in entry.record["request"]["headers"]
                )
            assert all(
                name.lower() != "proxy-authorization"
                for request in upstream.requests for name, _ in request.headers
            )
            assert sink.search(run_id="run", worker_run_id="worker-b") == ()

            proxy.revoke_session(user)
            for credential in (f"{user}:{password}", f"{user}:wrong", "bh-session-x:y"):
                with httpx.Client(proxy=f"http://{credential}@{host}", timeout=5.0) as client:
                    assert client.get(f"http://{authority}/denied").status_code == 407
            with (
                httpx.Client(
                    proxy=f"http://{user}:{password}@{host}",
                    verify=proxy.client_ssl_context(), timeout=5.0,
                ) as client,
                pytest.raises(httpx.ProxyError),
            ):
                client.get(f"https://{tls_authority}/denied")
            assert len(sink.search(run_id="run")) == 2
            assert [r.path for r in upstream.requests] == ["/plain"]
            assert [r.path for r in tls_state.requests] == ["/tunnel"]
            with pytest.raises(ValueError):
                proxy.register_session(worker_run_id="w", parent_run_id="run", label="Bad-Label")
    finally:
        tls_server.shutdown()
        tls_server.server_close()
        tls_thread.join()
        tls.close()
