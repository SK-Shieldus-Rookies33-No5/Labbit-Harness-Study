"""A scoped proxy may hand one PHP session to XSS without persisting it."""

from __future__ import annotations

import http.server
import json
from collections.abc import Iterator
from contextlib import contextmanager
from threading import Thread

import httpx
import pytest

from base_harness.config import PolicyConfig
from base_harness.policy import DefaultPolicyGuard
from base_harness.tools.auth import AuthContextError, AuthContextStore
from base_harness.tools.proxy_cookie_auth import (
    ProxyCookieCaptureError,
    ProxyCookieHandoff,
    capture_phpsessid_via_proxy,
)
from base_harness.traffic import (
    HttpForwardProxy,
    ProxyConfig,
    ProxyCookieObservation,
    TrafficStore,
)
from base_harness.traffic.tls import ProxyTLS


class _Handler(http.server.BaseHTTPRequestHandler):
    def log_message(self, *_: object) -> None:
        return

    def do_GET(self) -> None:
        payload = b"<html>local fixture</html>"
        self.send_response(200)
        self.send_header("Content-Type", "text/html")
        self.send_header("Content-Length", str(len(payload)))
        self.end_headers()
        self.wfile.write(payload)


@contextmanager
def _upstream() -> Iterator[str]:
    server = http.server.ThreadingHTTPServer(("127.0.0.1", 0), _Handler)
    thread = Thread(target=server.serve_forever, daemon=True)
    thread.start()
    try:
        yield f"127.0.0.1:{server.server_port}"
    finally:
        server.shutdown()
        server.server_close()
        thread.join(timeout=2)


def test_exact_proxy_cookie_handoff_is_one_shot_and_traffic_is_redacted() -> None:
    first = "0123456789abcdef0123456789abcdef"
    second = "abcdef0123456789abcdef0123456789"
    auth_store = AuthContextStore()
    with _upstream() as host, TrafficStore(":memory:") as traffic:
        target = f"http://{host}/search?q=one"
        handoff = ProxyCookieHandoff(
            run_id="capture-run",
            target_url=target,
            auth_store=auth_store,
            context_id="operator-session",
            expected_marker="local fixture",
        )
        policy = PolicyConfig(allowed_hosts=(host,), allowed_url_paths=("/search",))
        with (
            HttpForwardProxy(
                traffic,
                policy=policy,
                guard=DefaultPolicyGuard(policy),
                run_id="capture-run",
                cookie_handoff=handoff,
            ) as proxy,
            httpx.Client(proxy=proxy.proxy_url, trust_env=False, timeout=5) as client,
        ):
            assert client.get(
                f"http://{host}/other", headers={"Cookie": f"PHPSESSID={first}"}
            ).status_code == 403
            assert client.get(
                f"http://{host}/search?q=other", headers={"Cookie": f"PHPSESSID={first}"}
            ).status_code == 200
            assert client.get(
                target, headers={"Cookie": "tracking=only"}
            ).status_code == 200
            assert client.get(
                target, headers={"Cookie": f"PHPSESSID={first}; PHPSESSID={second}"}
            ).status_code == 200
            assert client.get(
                target,
                headers={"Cookie": f"PHPSESSID={first}", "X-Harness-Run-Id": "wrong"},
            ).status_code == 403
            assert not handoff.wait(0)

            handoff(
                ProxyCookieObservation(
                    run_id="capture-run", method="GET", url=target, status=302,
                    cookie_headers=(f"PHPSESSID={first}",), media_type="text/html",
                    body_text="local fixture", body_truncated=False,
                )
            )
            assert not handoff.wait(0)

            assert client.get(
                target, headers={"Cookie": f"PHPSESSID={first}; tracking=other"}
            ).status_code == 200
            assert handoff.wait(0.1)
            assert client.get(
                target, headers={"Cookie": f"PHPSESSID={second}"}
            ).status_code == 200
            assert auth_store.inject("operator-session", target, {})["Cookie"] == (
                f"PHPSESSID={first}"
            )
            assert auth_store.metadata("operator-session")["cookie_names"] == ["PHPSESSID"]
            with pytest.raises(AuthContextError):
                auth_store.inject("operator-session", "http://other.invalid/search?q=one", {})
            retained = json.dumps(
                [dict(item.record) for item in traffic.search(run_id="capture-run")]
            )
            assert first not in retained
            assert second not in retained
            assert "[masked]" in retained


def test_capture_helper_uses_proxy_and_returns_only_auth_context() -> None:
    secret = "0123456789abcdef0123456789abcdef"
    auth_store = AuthContextStore()
    with _upstream() as host:
        target = f"http://{host}/search?q=one"
        announced: list[tuple[str, str]] = []

        def visit(proxy_url: str, ca_file: str) -> None:
            announced.append((proxy_url, ca_file))
            with httpx.Client(proxy=proxy_url, trust_env=False, timeout=5) as client:
                assert client.get(
                    target, headers={"Cookie": f"PHPSESSID={secret}"}
                ).status_code == 200

        assert capture_phpsessid_via_proxy(
            target, auth_store, "operator-session", expected_marker="local fixture",
            timeout_s=2, on_ready=visit
        ) is None
        assert announced[0][0].startswith("http://127.0.0.1:")
        assert auth_store.inject("operator-session", target, {})["Cookie"] == (
            f"PHPSESSID={secret}"
        )


def test_https_connect_capture_with_temporary_ca() -> None:
    secret = "0123456789abcdef0123456789abcdef"
    tls = ProxyTLS()
    server = http.server.ThreadingHTTPServer(("127.0.0.1", 0), _Handler)
    server.socket = tls.server_context("127.0.0.1").wrap_socket(
        server.socket, server_side=True
    )
    thread = Thread(target=server.serve_forever, daemon=True)
    thread.start()
    try:
        host = f"127.0.0.1:{server.server_port}"
        target = f"https://{host}/search?q=one"
        auth_store = AuthContextStore()
        handoff = ProxyCookieHandoff(
            run_id="tls-capture", target_url=target, auth_store=auth_store,
            context_id="operator-session", expected_marker="local fixture",
        )
        policy = PolicyConfig(allowed_hosts=(host,), allowed_url_paths=("/search",))
        with (
            TrafficStore(":memory:") as traffic,
            HttpForwardProxy(
                traffic, policy=policy, guard=DefaultPolicyGuard(policy),
                run_id="tls-capture", config=ProxyConfig(upstream_ca_file=tls.ca_file),
                cookie_handoff=handoff,
            ) as proxy,
        ):
            with httpx.Client(
                proxy=proxy.proxy_url, verify=proxy.client_ssl_context(),
                trust_env=False, timeout=5,
            ) as client:
                assert client.get(
                    target, headers={"Cookie": f"PHPSESSID={secret}"}
                ).status_code == 200
            assert handoff.wait(0.1)
            assert auth_store.inject("operator-session", target, {})["Cookie"] == (
                f"PHPSESSID={secret}"
            )
            assert secret not in json.dumps(
                [dict(item.record) for item in traffic.search(run_id="tls-capture")]
            )
    finally:
        server.shutdown()
        server.server_close()
        thread.join(timeout=2)
        tls.close()


def test_capture_helper_times_out_without_registered_cookie() -> None:
    auth_store = AuthContextStore()
    with _upstream() as host, pytest.raises(ProxyCookieCaptureError, match="no PHPSESSID"):
        capture_phpsessid_via_proxy(
            f"http://{host}/search?q=one",
            auth_store,
            "operator-session",
            expected_marker="local fixture",
            timeout_s=1,
            on_ready=lambda _proxy, _ca: None,
        )
    assert not auth_store.exists("operator-session")


def test_capture_rejects_page_without_authenticated_marker() -> None:
    auth_store = AuthContextStore()
    with _upstream() as host:
        target = f"http://{host}/search?q=one"

        def visit(proxy_url: str, _ca_file: str) -> None:
            with httpx.Client(proxy=proxy_url, trust_env=False, timeout=5) as client:
                assert client.get(
                    target, headers={"Cookie": "PHPSESSID=0123456789abcdef0123456789abcdef"}
                ).status_code == 200

        with pytest.raises(ProxyCookieCaptureError, match="no PHPSESSID"):
            capture_phpsessid_via_proxy(
                target, auth_store, "operator-session", expected_marker="authenticated only",
                timeout_s=1, on_ready=visit,
            )
    assert not auth_store.exists("operator-session")


def test_markerless_capture_requires_operator_confirmation() -> None:
    with pytest.raises(ProxyCookieCaptureError, match="operator confirmation"):
        ProxyCookieHandoff(
            run_id="capture-run",
            target_url="https://site.test/search?q=one",
            auth_store=AuthContextStore(),
            context_id="operator-session",
            expected_marker=None,
        )
