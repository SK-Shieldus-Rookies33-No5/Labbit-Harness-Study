"""Dedicated login handoff exposes status, never the PHP session value."""

from __future__ import annotations

import time
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from threading import Event, Thread
from types import SimpleNamespace

import pytest

from base_harness.auth_contract import CapturedCookie
from base_harness.server.session_capture import (
    LocalSessionCaptureBroker,
    SessionCaptureError,
    _capture_from_login_browser,
)

TARGET = "https://example.test:8443/search?keyword=one"
ORIGIN = "https://example.test:8443"
SESSION = "0123456789abcdef0123456789abcdef"


def _wait_status(broker: LocalSessionCaptureBroker, ticket: str, expected: str) -> dict:
    deadline = time.monotonic() + 2.0
    while time.monotonic() < deadline:
        status = broker.status(ticket)
        if status["status"] == expected:
            return status
        time.sleep(0.01)
    raise AssertionError(f"session capture never reached {expected}")


def test_confirmed_browser_session_is_one_time_and_origin_bound() -> None:
    calls: list[str] = []

    def capture(
        target: str, confirmed: Event, cancelled: Event, opened: Event, timeout_s: float
    ) -> str:
        calls.append(target)
        opened.set()
        assert confirmed.wait(timeout_s)
        assert not cancelled.is_set()
        return SESSION

    with_broker = LocalSessionCaptureBroker(capture_func=capture)
    try:
        ticket = with_broker.start(TARGET)
        assert len(ticket) == 32
        waiting = _wait_status(with_broker, ticket, "waiting")
        assert waiting == {"id": ticket, "status": "waiting"}
        assert calls == [TARGET]
        with pytest.raises(SessionCaptureError) as not_ready:
            with_broker.consume(ticket, ORIGIN)
        assert not_ready.value.code == "capture_not_ready"
        with_broker.confirm(ticket)
        ready = _wait_status(with_broker, ticket, "ready")
        assert SESSION not in str(ready) + repr(with_broker)
        with pytest.raises(SessionCaptureError) as wrong_origin:
            with_broker.consume(ticket, "https://other.test")
        assert wrong_origin.value.code == "invalid_origin"
        assert with_broker.consume(ticket, ORIGIN) == SESSION
        with pytest.raises(SessionCaptureError) as reused:
            with_broker.consume(ticket, ORIGIN)
        assert reused.value.code == "capture_not_found"
    finally:
        with_broker.close()


def test_cancel_and_expire_discard_unconsumed_session() -> None:
    def capture(
        _target: str, confirmed: Event, cancelled: Event, opened: Event, timeout_s: float
    ) -> str:
        opened.set()
        confirmed.wait(timeout_s)
        if cancelled.is_set():
            raise SessionCaptureError("cancelled", "session capture cancelled")
        return SESSION

    broker = LocalSessionCaptureBroker(capture_func=capture, ready_ttl_s=0.05)
    try:
        ticket = broker.start(TARGET)
        _wait_status(broker, ticket, "waiting")
        cancelled = broker.cancel(ticket)
        assert cancelled["status"] == "cancelled"
        with pytest.raises(SessionCaptureError):
            broker.consume(ticket, ORIGIN)
        deadline = time.monotonic() + 2.0
        while time.monotonic() < deadline:
            try:
                next_ticket = broker.start(TARGET)
                break
            except SessionCaptureError as exc:
                assert exc.code == "capture_busy"
                time.sleep(0.01)
        else:
            raise AssertionError("cancelled browser worker did not stop")
        _wait_status(broker, next_ticket, "waiting")
        broker.confirm(next_ticket)
        _wait_status(broker, next_ticket, "ready")
        time.sleep(0.06)
        assert broker.status(next_ticket)["status"] == "expired"
        with pytest.raises(SessionCaptureError):
            broker.consume(next_ticket, ORIGIN)
    finally:
        broker.close()


def test_invalid_target_and_capture_failure_never_expose_secrets() -> None:
    def fail(
        _target: str, _confirmed: Event, _cancelled: Event, opened: Event, _timeout: float
    ) -> str:
        opened.set()
        raise RuntimeError("secret from target: " + SESSION)

    broker = LocalSessionCaptureBroker(capture_func=fail)
    try:
        for target in ("https://user:pass@example.test/", "https://example.test/\\bad"):
            with pytest.raises(SessionCaptureError) as invalid:
                broker.start(target)
            assert invalid.value.code == "invalid_target"
        ticket = broker.start(TARGET)
        failed = _wait_status(broker, ticket, "failed")
        assert failed["reason_code"] == "capture_failed"
        assert SESSION not in str(failed) + repr(broker)
    finally:
        broker.close()


@pytest.mark.parametrize(
    ("target", "cookie_path", "cookie_secure", "expected_error"),
    [
        (TARGET, "/", True, None),
        (TARGET, "/search", True, None),
        ("http://example.test:8080/search?keyword=one", "/", True, None),
        ("http://example.test:8080/search?keyword=one", "/", False, None),
    ],
)
def test_visible_browser_reads_only_exact_target_php_cookie(
    monkeypatch, target: str, cookie_path: str, cookie_secure: bool, expected_error: str | None
) -> None:
    playwright_sync = pytest.importorskip("playwright.sync_api")
    visits: list[str] = []
    cookie_urls: list[list[str]] = []
    closed: list[str] = []

    class FakePage:
        url = "about:blank"

        def set_content(self, html, **_kwargs):
            assert "주소창" in html
            assert "example.test" in html

        def bring_to_front(self):
            return None

        def wait_for_timeout(self, _timeout):
            return None

        def goto(self, target: str, **_kwargs):
            visits.append(target)
            self.url = target
            return SimpleNamespace(status=200, url=target)

    class FakeContext:
        def new_page(self):
            return FakePage()

        def cookies(self, urls=None):
            cookie_urls.append(urls)
            return [
                {"name": "PHPSESSID", "value": SESSION, "httpOnly": True,
                 "path": cookie_path, "secure": cookie_secure, "domain": "example.test"},
                {"name": "other", "value": "private-other-value", "path": "/",
                 "domain": "example.test"},
                {"name": "LOGIN_ONLY", "value": "do-not-transfer", "path": "/",
                 "domain": "login.example.test"},
            ]

        def close(self):
            closed.append("context")

    class FakeBrowser:
        def new_context(self, **kwargs):
            assert kwargs == {}
            return FakeContext()

        def close(self):
            closed.append("browser")

    class FakeChromium:
        def launch(self, **kwargs):
            assert kwargs == {"headless": False, "channel": "chrome"}
            return FakeBrowser()

    class FakePlaywright:
        chromium = FakeChromium()

        def __enter__(self):
            return self

        def __exit__(self, *_args):
            return False

    monkeypatch.setattr(playwright_sync, "sync_playwright", FakePlaywright)
    confirmed, cancelled, opened = Event(), Event(), Event()
    confirmed.set()
    if expected_error is None:
        captured = _capture_from_login_browser(target, confirmed, cancelled, opened, 1)
        expected = [("PHPSESSID", SESSION), ("other", "private-other-value")]
        if target.startswith("http://") and cookie_secure:
            expected = expected[1:]
        assert [(cookie.name, cookie.value) for cookie in captured] == expected
        assert all(cookie.domain == "example.test" and cookie.host_only for cookie in captured)
        if len(captured) == 2:
            assert captured[0].path == cookie_path
    else:
        with pytest.raises(SessionCaptureError) as caught:
            _capture_from_login_browser(target, confirmed, cancelled, opened, 1)
        assert caught.value.code == expected_error
        assert SESSION not in str(caught.value)
    assert opened.is_set()
    assert visits == []
    assert cookie_urls == [None]
    assert closed == ["context", "browser"]


def test_real_browser_captures_httponly_cookie_after_local_login(capsys) -> None:
    pytest.importorskip("playwright.sync_api")
    ready = Event()
    requests: list[tuple[str, str]] = []
    posts: list[str] = []

    class Handler(BaseHTTPRequestHandler):
        def log_message(self, *_args):
            return

        def do_GET(self):  # noqa: N802
            cookie = self.headers.get("Cookie", "")
            if self.path == "/target?keyword=one":
                requests.append((self.path, cookie))
                if f"PHPSESSID={SESSION}" in cookie:
                    body = b"<html>authenticated fixture</html>"
                else:
                    body = b"<html>unauthenticated fixture</html>"
                content_type = "text/html"
            elif self.path == "/login-page":
                body = (
                    b"<html><script>fetch('/login',{method:'POST'})"
                    b".then(()=>fetch('/ready'))</script>login fixture</html>"
                )
                content_type = "text/html"
            elif self.path == "/ready":
                if f"PHPSESSID={SESSION}" in cookie:
                    ready.set()
                body, content_type = b"ok", "text/plain"
            else:
                self.send_error(404)
                return
            self.send_response(200)
            self.send_header("Content-Type", content_type)
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            self.wfile.write(body)

        def do_POST(self):  # noqa: N802
            if self.path != "/login":
                self.send_error(404)
                return
            posts.append(self.path)
            self.send_response(204)
            self.send_header("Set-Cookie", f"PHPSESSID={SESSION}; Path=/; HttpOnly")
            self.send_header("Content-Length", "0")
            self.end_headers()

    server = ThreadingHTTPServer(("127.0.0.1", 0), Handler)
    server_thread = Thread(target=server.serve_forever, daemon=True)
    server_thread.start()
    target = f"http://127.0.0.1:{server.server_port}/target?keyword=one"
    login_page = f"http://127.0.0.1:{server.server_port}/login-page"
    confirmed, cancelled, opened = Event(), Event(), Event()
    result: list[tuple[CapturedCookie, ...]] = []
    errors: list[Exception] = []

    def run_capture() -> None:
        try:
            result.append(_capture_from_login_browser(
                target, confirmed, cancelled, opened, 10.0, headless=True,
                operator_action=lambda page: page.goto(login_page),
            ))
        except Exception as exc:
            errors.append(exc)

    capture_thread = Thread(target=run_capture, daemon=True)
    try:
        capture_thread.start()
        assert opened.wait(10)
        assert ready.wait(10), ([(path, bool(cookie)) for path, cookie in requests], posts)
        assert requests == []
        confirmed.set()
        capture_thread.join(timeout=15)
        assert not capture_thread.is_alive()
        assert not errors
        assert len(result) == 1
        assert [(cookie.name, cookie.value) for cookie in result[0]] == [
            ("PHPSESSID", SESSION)
        ]
        assert requests == []
        output = capsys.readouterr()
        assert SESSION not in output.out + output.err
    finally:
        cancelled.set()
        confirmed.set()
        capture_thread.join(timeout=2)
        server.shutdown()
        server.server_close()
        server_thread.join(timeout=2)


def test_real_browser_allows_operator_cross_origin_login_then_targets_cookie() -> None:
    pytest.importorskip("playwright.sync_api")
    ready = Event()
    login_seen = Event()
    callback_seen = Event()
    target_requests: list[str] = []

    class LoginHandler(BaseHTTPRequestHandler):
        def log_message(self, *_args):
            return

        def do_GET(self):  # noqa: N802
            if self.path != "/login-start":
                self.send_error(404)
                return
            login_seen.set()
            self.send_response(302)
            self.send_header("Set-Cookie", "LOGIN_SESSION=local-fixture; Path=/; HttpOnly")
            self.send_header("Location", f"{target_origin}/auth/callback")
            self.send_header("Content-Length", "0")
            self.end_headers()

    login_server = ThreadingHTTPServer(("127.0.0.1", 0), LoginHandler)
    login_thread = Thread(target=login_server.serve_forever, daemon=True)
    login_thread.start()
    login_url = f"http://127.0.0.1:{login_server.server_port}/login-start"

    class TargetHandler(BaseHTTPRequestHandler):
        def log_message(self, *_args):
            return

        def do_GET(self):  # noqa: N802
            if self.path == "/target":
                target_requests.append(self.headers.get("Cookie", ""))
                body = b"<html>authenticated fixture</html>"
                self.send_response(200)
                self.send_header("Content-Type", "text/html")
                self.send_header("Content-Length", str(len(body)))
                self.end_headers()
                self.wfile.write(body)
            elif self.path == "/auth/callback":
                callback_seen.set()
                self.send_response(302)
                self.send_header("Set-Cookie", f"PHPSESSID={SESSION}; Path=/; HttpOnly")
                self.send_header("Location", "/authorized")
                self.send_header("Content-Length", "0")
                self.end_headers()
            elif self.path == "/authorized":
                ready.set()
                self.send_response(200)
                self.send_header("Content-Type", "text/html")
                self.send_header("Content-Length", "0")
                self.end_headers()
            else:
                self.send_error(404)

    target_server = ThreadingHTTPServer(("127.0.0.1", 0), TargetHandler)
    target_thread = Thread(target=target_server.serve_forever, daemon=True)
    target_thread.start()
    target_origin = f"http://127.0.0.1:{target_server.server_port}"
    target = f"http://127.0.0.1:{target_server.server_port}/target"
    confirmed, cancelled, opened = Event(), Event(), Event()
    result: list[tuple[CapturedCookie, ...]] = []
    errors: list[Exception] = []

    def run_capture() -> None:
        try:
            result.append(_capture_from_login_browser(
                target, confirmed, cancelled, opened, 10.0, headless=True,
                operator_action=lambda page: page.goto(login_url),
            ))
        except Exception as exc:
            errors.append(exc)

    capture_thread = Thread(target=run_capture, daemon=True)
    try:
        capture_thread.start()
        assert opened.wait(10)
        assert login_seen.wait(10)
        assert callback_seen.wait(10)
        assert ready.wait(10)
        assert target_requests == []
        confirmed.set()
        capture_thread.join(timeout=15)
        assert not capture_thread.is_alive()
        assert not errors
        assert len(result) == 1
        assert {(cookie.name, cookie.value) for cookie in result[0]} == {
            ("LOGIN_SESSION", "local-fixture"), ("PHPSESSID", SESSION)
        }
        assert target_requests == []
    finally:
        cancelled.set()
        confirmed.set()
        capture_thread.join(timeout=2)
        target_server.shutdown()
        target_server.server_close()
        target_thread.join(timeout=2)
        login_server.shutdown()
        login_server.server_close()
        login_thread.join(timeout=2)


def test_real_browser_does_not_fetch_target_or_capture_guest_cookie() -> None:
    pytest.importorskip("playwright.sync_api")

    class Handler(BaseHTTPRequestHandler):
        def log_message(self, *_args):
            return

        def do_GET(self):  # noqa: N802
            if self.path == "/target":
                body = b"<script>location.replace('/error')</script>"
                self.send_response(200)
                self.send_header("Set-Cookie", f"PHPSESSID={SESSION}; Path=/; HttpOnly")
            elif self.path == "/error":
                body = b"session required"
                self.send_response(200)
            else:
                self.send_error(404)
                return
            self.send_header("Content-Type", "text/html")
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            self.wfile.write(body)

    server = ThreadingHTTPServer(("127.0.0.1", 0), Handler)
    server_thread = Thread(target=server.serve_forever, daemon=True)
    server_thread.start()
    target = f"http://127.0.0.1:{server.server_port}/target"
    confirmed, cancelled, opened = Event(), Event(), Event()
    errors: list[Exception] = []

    def run_capture() -> None:
        try:
            _capture_from_login_browser(target, confirmed, cancelled, opened, 5, headless=True)
        except Exception as exc:
            errors.append(exc)

    worker = Thread(target=run_capture, daemon=True)
    try:
        worker.start()
        assert opened.wait(10)
        confirmed.set()
        worker.join(timeout=15)
        assert not worker.is_alive()
        assert len(errors) == 1
        assert isinstance(errors[0], SessionCaptureError)
        assert errors[0].code == "session_missing"
    finally:
        cancelled.set()
        confirmed.set()
        worker.join(timeout=2)
        server.shutdown()
        server.server_close()
        server_thread.join(timeout=2)
