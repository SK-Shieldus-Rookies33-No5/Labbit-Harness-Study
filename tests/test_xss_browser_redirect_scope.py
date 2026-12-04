"""Browser GET redirects stop at their first approved network hop."""

from __future__ import annotations

from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from threading import Thread

import pytest

from base_harness.config import PolicyConfig
from base_harness.tools.builtin.xss import browser_runtime as runtime
from base_harness.tools.builtin.xss.browser_runtime import (
    BrowserObservationRequest,
    _result_valid,
    playwright_browser_observer,
)


PROBE_ID = "__xss_probe_12345678"
PAYLOAD = f'<svg onload="window.{PROBE_ID}=1"></svg>'


def _serve(handler: type[BaseHTTPRequestHandler]) -> tuple[ThreadingHTTPServer, Thread]:
    server = ThreadingHTTPServer(("127.0.0.1", 0), handler)
    thread = Thread(target=server.serve_forever, daemon=True)
    thread.start()
    return server, thread


def _close(server: ThreadingHTTPServer, thread: Thread) -> None:
    server.shutdown()
    server.server_close()
    thread.join(timeout=3)


def test_same_origin_get_redirect_never_reaches_second_server() -> None:
    pytest.importorskip("playwright.sync_api")
    second_hop: list[str] = []

    class Receiver(BaseHTTPRequestHandler):
        def do_GET(self) -> None:
            second_hop.append(self.path)
            self.send_response(200)
            self.end_headers()

        def log_message(self, _format: str, *_args: object) -> None:
            pass

    receiver, receiver_thread = _serve(Receiver)
    destination = f"http://127.0.0.1:{receiver.server_port}/unapproved"

    class Target(BaseHTTPRequestHandler):
        def do_GET(self) -> None:
            if self.path == "/redirect.css":
                self.send_response(302)
                self.send_header("Location", destination)
                self.end_headers()
                return
            if self.path != "/":
                self.send_error(404)
                return
            body = (
                '<!doctype html><link rel="icon" href="data:,">'
                '<link rel="stylesheet" href="/redirect.css"><body>'
                + PAYLOAD + "</body>"
            ).encode()
            self.send_response(200)
            self.send_header("Content-Type", "text/html")
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            self.wfile.write(body)

        def log_message(self, _format: str, *_args: object) -> None:
            pass

    target, target_thread = _serve(Target)
    try:
        origin = f"http://127.0.0.1:{target.server_port}"
        request = BrowserObservationRequest(
            display_url=origin + "/", probe_id=PROBE_ID, observed_value=PAYLOAD,
            policy=PolicyConfig(
                allowed_hosts=(f"127.0.0.1:{target.server_port}",),
                allowed_url_paths=("/", "/redirect.css"),
            ),
            timeout_s=12, max_requests=20, record_blocked_requests=True,
        )
        result = playwright_browser_observer(request)
        assert result.probe_executed and result.dom_element_created
        assert result.blocked_requests > 0
        assert ("browser_get_redirect", 2) in result.blocked_reason_counts
        assert not _result_valid(result, 20)
        assert second_hop == []
    finally:
        _close(target, target_thread)
        _close(receiver, receiver_thread)


def test_registered_external_css_redirect_never_reaches_third_server(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    pytest.importorskip("playwright.sync_api")
    second_hop: list[str] = []
    first_hop_headers: list[tuple[str | None, str | None]] = []
    root_auth_headers: list[str | None] = []

    class Receiver(BaseHTTPRequestHandler):
        def do_GET(self) -> None:
            second_hop.append(self.path)
            self.send_response(200)
            self.end_headers()

        def log_message(self, _format: str, *_args: object) -> None:
            pass

    receiver, receiver_thread = _serve(Receiver)
    destination = f"http://127.0.0.1:{receiver.server_port}/unapproved"

    class Styles(BaseHTTPRequestHandler):
        def do_GET(self) -> None:
            first_hop_headers.append((
                self.headers.get("Authorization"), self.headers.get("Cookie"),
            ))
            self.send_response(302)
            self.send_header("Location", destination)
            self.end_headers()

        def log_message(self, _format: str, *_args: object) -> None:
            pass

    styles, styles_thread = _serve(Styles)
    styles_origin = f"http://127.0.0.1:{styles.server_port}"
    css_url = styles_origin + "/style.css"

    class Target(BaseHTTPRequestHandler):
        def do_GET(self) -> None:
            root_auth_headers.append(self.headers.get("Authorization"))
            body = (
                '<!doctype html><link rel="icon" href="data:,">'
                f'<link rel="stylesheet" href="{css_url}"><body>'
                + PAYLOAD + "</body>"
            ).encode()
            self.send_response(200)
            self.send_header("Content-Type", "text/html")
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            self.wfile.write(body)

        def log_message(self, _format: str, *_args: object) -> None:
            pass

    target, target_thread = _serve(Target)
    # The production origin validator accepts only DNS HTTPS. This local
    # Chromium test substitutes one exact loopback origin to exercise the
    # approved external stylesheet route without depending on DNS or TLS.
    monkeypatch.setattr(runtime, "normalize_external_static_origin", lambda value: value)
    original_check = runtime._browser_route_block_reason

    def allow_test_stylesheet(request, target_url, method, display_origin, kind, seen):
        if target_url == css_url and method == "GET" and kind == "stylesheet":
            return None
        return original_check(request, target_url, method, display_origin, kind, seen)

    monkeypatch.setattr(runtime, "_browser_route_block_reason", allow_test_stylesheet)
    try:
        origin = f"http://127.0.0.1:{target.server_port}"
        result = playwright_browser_observer(BrowserObservationRequest(
            display_url=origin + "/", probe_id=PROBE_ID, observed_value=PAYLOAD,
            policy=PolicyConfig(
                allowed_hosts=(f"127.0.0.1:{target.server_port}",),
                allowed_url_paths=("/",),
            ),
            timeout_s=12, max_requests=20, record_blocked_requests=True,
            external_static_origins=(styles_origin,),
            auth_headers={"Authorization": "Bearer private-test-token"},
        ))
        assert result.probe_executed
        assert ("browser_get_redirect", 2) in result.blocked_reason_counts
        assert root_auth_headers == ["Bearer private-test-token"] * 2
        assert first_hop_headers == [(None, None), (None, None)]
        assert second_hop == []
        cookie_result = playwright_browser_observer(BrowserObservationRequest(
            display_url=origin + "/", probe_id=PROBE_ID, observed_value=PAYLOAD,
            policy=PolicyConfig(
                allowed_hosts=(f"127.0.0.1:{target.server_port}",),
                allowed_url_paths=("/",),
            ),
            timeout_s=12, max_requests=20, record_blocked_requests=True,
            external_static_origins=(styles_origin,),
            auth_headers={"Cookie": "APPSESSID=private-cookie"},
        ))
        assert ("other_origin", 2) in cookie_result.blocked_reason_counts
        assert first_hop_headers == [(None, None), (None, None)]
        assert second_hop == []
    finally:
        _close(target, target_thread)
        _close(styles, styles_thread)
        _close(receiver, receiver_thread)
