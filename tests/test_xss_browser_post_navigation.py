"""A browser POST observation sends one approved form body and observes that response."""

from __future__ import annotations

import hashlib
from dataclasses import replace
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from threading import Thread
from urllib.parse import parse_qs, quote_plus

import pytest

from base_harness.config import PolicyConfig
from base_harness.tools.builtin.xss.browser_runtime import (
    BrowserObservationRequest,
    _approved_post_document,
    _post_navigation_payload,
    _result_valid,
    playwright_browser_observer,
)


def _request(url: str, *, body: str = "probe=plain") -> BrowserObservationRequest:
    from urllib.parse import urlsplit

    parts = urlsplit(url)
    return BrowserObservationRequest(
        display_url=url,
        probe_id="__xss_probe_12345678",
        observed_value="plain",
        policy=PolicyConfig(
            allowed_hosts=(parts.netloc,),
            allowed_url_paths=(parts.path,),
        ),
        request_method="POST",
        request_body=body,
        request_content_type="application/x-www-form-urlencoded",
        post_replay_approval_ref="approval-1",
        navigation_headers={"X-CSRF-Token": "csrf-test"},
        auth_headers={"Cookie": "APPSESSID=private-test"},
    )


def test_post_requires_separate_approval_and_rejects_json() -> None:
    request = _request("http://127.0.0.1:18283/submit")
    with pytest.raises(ValueError, match="separate approval"):
        _post_navigation_payload(replace(request, post_replay_approval_ref=""))
    with pytest.raises(ValueError, match="form-urlencoded"):
        _post_navigation_payload(replace(request, request_content_type="application/json"))
    with pytest.raises(ValueError, match="navigation headers"):
        _post_navigation_payload(
            replace(request, navigation_headers={"Authorization": "Bearer secret"})
        )
    with pytest.raises(ValueError, match="GET browser observation"):
        _post_navigation_payload(replace(request, request_method="GET"))


def test_post_navigation_is_exactly_one_top_level_document() -> None:
    request = _request("http://127.0.0.1:18283/submit?step=1")
    permitted = dict(
        target=request.display_url,
        method="POST",
        resource_type="document",
        is_navigation=True,
        is_main_frame=True,
        sent_count=0,
    )
    assert _approved_post_document(request, **permitted)
    for difference in (
        {"target": "http://127.0.0.1:18283/submit?step=2"},
        {"target": "http://other.invalid/submit?step=1"},
        {"method": "GET"},
        {"resource_type": "fetch"},
        {"is_navigation": False},
        {"is_main_frame": False},
        {"sent_count": 1},
    ):
        assert not _approved_post_document(request, **(permitted | difference))
    assert not _approved_post_document(
        replace(request, post_replay_approval_ref=""), **permitted
    )


def test_form_post_response_executes_once_without_reload() -> None:
    sync_api = pytest.importorskip("playwright.sync_api")
    with sync_api.sync_playwright() as playwright:
        try:
            browser = playwright.chromium.launch(headless=True, channel="chrome")
        except Exception:
            try:
                browser = playwright.chromium.launch(headless=True)
            except Exception as exc:
                pytest.skip(f"local Chromium unavailable: {type(exc).__name__}")
        browser.close()

    seen: list[tuple[str, str, str, str, str]] = []
    probe_id = "__xss_probe_12345678"

    class Handler(BaseHTTPRequestHandler):
        def do_GET(self) -> None:
            seen.append(("GET", self.path, "", "", ""))
            self.send_error(405)

        def do_POST(self) -> None:
            body = self.rfile.read(int(self.headers.get("content-length", "0"))).decode()
            seen.append((
                "POST",
                self.path,
                body,
                self.headers.get("origin", ""),
                self.headers.get("x-csrf-token", ""),
            ))
            if self.headers.get("cookie") != "APPSESSID=private-test":
                self.send_error(403)
                return
            value = parse_qs(body).get("probe", [""])[0]
            html = (
                '<!doctype html><link rel="icon" href="data:,"><body>'
                + value
                + "</body>"
            ).encode()
            self.send_response(200)
            self.send_header("Content-Type", "text/html; charset=utf-8")
            self.send_header("Content-Length", str(len(html)))
            self.end_headers()
            self.wfile.write(html)

        def log_message(self, _format: str, *args: object) -> None:
            del args

    with ThreadingHTTPServer(("127.0.0.1", 0), Handler) as server:
        worker = Thread(target=server.serve_forever, daemon=True)
        worker.start()
        try:
            url = f"http://127.0.0.1:{server.server_port}/submit"
            payload = f'<svg onload="window.{probe_id}=1"></svg>'
            body = "probe=" + quote_plus(payload)
            result = playwright_browser_observer(
                replace(_request(url, body=body), observed_value=payload)
            )
        finally:
            server.shutdown()
            worker.join(timeout=2)

    assert [item[0] for item in seen] == ["POST"]
    assert seen[0][1:] == ("/submit", body, url.rsplit("/", 1)[0], "csrf-test")
    assert result.probe_executed
    assert result.dom_element_created
    assert not result.reproduced_after_reload
    assert result.probe_after_reload is None
    assert result.navigation_method == "POST"
    assert result.navigation_post_count == 1
    expected_html = '<!doctype html><link rel="icon" href="data:,"><body>' + payload + '</body>'
    assert result.navigation_response_body_sha256 == hashlib.sha256(
        expected_html.encode()
    ).hexdigest()
    assert result.requests_seen >= 1
    assert _result_valid(result, 60)


def test_script_in_post_response_cannot_send_another_post() -> None:
    pytest.importorskip("playwright.sync_api")
    seen: list[str] = []

    class Handler(BaseHTTPRequestHandler):
        def do_POST(self) -> None:
            seen.append(self.path)
            self.rfile.read(int(self.headers.get("content-length", "0")))
            body = (
                b'<!doctype html><link rel="icon" href="data:,">'
                b'<script>window.__xss_probe_12345678=1;'
                b"fetch('/submit',{method:'POST',body:'again=1'}).catch(()=>{});"
                b"</script>"
            )
            self.send_response(200)
            self.send_header("Content-Type", "text/html; charset=utf-8")
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            self.wfile.write(body)

        def log_message(self, _format: str, *args: object) -> None:
            del args

    with ThreadingHTTPServer(("127.0.0.1", 0), Handler) as server:
        worker = Thread(target=server.serve_forever, daemon=True)
        worker.start()
        try:
            result = playwright_browser_observer(
                replace(
                    _request(f"http://127.0.0.1:{server.server_port}/submit"),
                    record_blocked_requests=True,
                )
            )
        finally:
            server.shutdown()
            worker.join(timeout=2)

    assert seen == ["/submit"]
    assert result.probe_executed
    assert result.navigation_post_count == 1
    assert result.blocked_requests >= 1
    assert ("post_replay_limit", 1) in result.blocked_reason_counts


def test_post_redirect_does_not_forward_body_to_next_path() -> None:
    sync_api = pytest.importorskip("playwright.sync_api")
    seen: list[str] = []

    class Handler(BaseHTTPRequestHandler):
        def do_POST(self) -> None:
            seen.append(self.path)
            self.rfile.read(int(self.headers.get("content-length", "0")))
            self.send_response(307)
            self.send_header("Location", "/other")
            self.end_headers()

        def log_message(self, _format: str, *args: object) -> None:
            del args

    with ThreadingHTTPServer(("127.0.0.1", 0), Handler) as server:
        worker = Thread(target=server.serve_forever, daemon=True)
        worker.start()
        try:
            with pytest.raises((RuntimeError, sync_api.Error)):
                playwright_browser_observer(
                    _request(f"http://127.0.0.1:{server.server_port}/submit")
                )
        finally:
            server.shutdown()
            worker.join(timeout=2)

    assert seen == ["/submit"]
