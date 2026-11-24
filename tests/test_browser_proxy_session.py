"""A browser-assisted PHP session enters XSS through the scoped proxy."""

from __future__ import annotations

import http.server
import json
from collections.abc import Iterator
from contextlib import contextmanager
from threading import Thread
from types import SimpleNamespace

import pytest

from base_harness.browser_proxy_session import (
    _safe_upstream_reason,
    capture_phpsessid_with_browser,
)
from base_harness.proxy_cookie_auth import ProxyCookieCaptureError
from base_harness.tools.auth import AuthContextError, AuthContextStore
from base_harness.traffic.tls import ProxyTLS


@contextmanager
def _authenticated_html(
    secret: str, *, https: bool = False
) -> Iterator[tuple[str, list[tuple[str, str]], str | None]]:
    requests: list[tuple[str, str]] = []

    class Handler(http.server.BaseHTTPRequestHandler):
        def log_message(self, *_: object) -> None:
            return

        def do_GET(self) -> None:
            cookie = self.headers.get("Cookie", "")
            requests.append((self.path, cookie))
            if self.path != "/search?q=one":
                status, payload = 404, b"<html>missing</html>"
            elif f"PHPSESSID={secret}" in cookie.split("; "):
                status, payload = 200, b"<html>authenticated local fixture</html>"
            else:
                status, payload = 401, b"<html>login required</html>"
            self.send_response(status)
            self.send_header("Content-Type", "text/html")
            self.send_header("Content-Length", str(len(payload)))
            self.end_headers()
            self.wfile.write(payload)

    server = http.server.ThreadingHTTPServer(("127.0.0.1", 0), Handler)
    tls = ProxyTLS() if https else None
    if tls is not None:
        server.socket = tls.server_context("127.0.0.1").wrap_socket(
            server.socket, server_side=True
        )
    thread = Thread(target=server.serve_forever, daemon=True)
    thread.start()
    try:
        scheme = "https" if https else "http"
        yield f"{scheme}://127.0.0.1:{server.server_port}", requests, (
            tls.ca_file if tls is not None else None
        )
    finally:
        server.shutdown()
        server.server_close()
        thread.join(timeout=2)
        if tls is not None:
            tls.close()


def test_browser_login_cookie_is_captured_and_kept_in_memory(
    tmp_path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    secret = "0123456789abcdef0123456789abcdef"
    auth_store = AuthContextStore()
    monkeypatch.chdir(tmp_path)
    with _authenticated_html(secret) as (origin, requests, _):
        target = origin + "/search?q=one"

        def confirm_login(page) -> None:
            page.context.add_cookies(
                [
                    {"name": "PHPSESSID", "value": secret, "url": origin + "/"},
                    {"name": "unrelated", "value": "discard-this", "url": origin + "/"},
                ]
            )

        assert capture_phpsessid_with_browser(
            target,
            auth_store,
            "operator-session",
            confirm_login=confirm_login,
            headless=True,
            timeout_s=15,
        ) is None
        assert requests
        assert any("unrelated=discard-this" in cookie for _, cookie in requests)
        assert any(
            path == "/search?q=one" and cookie == f"PHPSESSID={secret}"
            for path, cookie in requests
        )  # The proxied capture replays only PHPSESSID.
        assert auth_store.inject("operator-session", target, {}) == {
            "Cookie": f"PHPSESSID={secret}"
        }
        assert auth_store.metadata("operator-session")["cookie_names"] == ["PHPSESSID"]
        with pytest.raises(AuthContextError):
            auth_store.inject("operator-session", "http://other.invalid/search?q=one", {})

    output = capsys.readouterr()
    assert secret not in output.out + output.err
    assert secret not in json.dumps(auth_store.metadata("operator-session"))
    assert not list(tmp_path.rglob("*"))


def test_browser_capture_uses_separate_scoped_browser_for_https(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    from playwright.sync_api import BrowserType

    secret = "0123456789abcdef0123456789abcdef"
    auth_store = AuthContextStore()
    real_launch = BrowserType.launch
    launched: list[tuple[str, object]] = []

    def launch(self, **kwargs):
        if "proxy" in kwargs:
            mode = "capture"
            assert "--ignore-certificate-errors" in kwargs.get("args", [])
        else:
            mode = "login"
            assert "--ignore-certificate-errors" not in kwargs.get("args", [])
            # Only the local test server has a private CA. The production
            # login browser still verifies the target's real certificate.
            kwargs["args"] = [*kwargs.get("args", []), "--ignore-certificate-errors"]
        browser = real_launch(self, **kwargs)
        # The optional Chrome channel can fail before Chromium starts.
        # Only a successful launch creates a browser whose isolation we can test.
        launched.append((mode, browser))
        return browser

    monkeypatch.setattr(BrowserType, "launch", launch)
    with _authenticated_html(secret, https=True) as (origin, requests, ca_file):
        assert ca_file is not None
        monkeypatch.setenv("SSL_CERT_FILE", ca_file)
        target = origin + "/search?q=one"

        def confirm_login(page) -> None:
            page.context.add_cookies(
                [{"name": "PHPSESSID", "value": secret, "url": origin + "/"}]
            )

        capture_phpsessid_with_browser(
            target, auth_store, "operator-session",
            confirm_login=confirm_login, headless=True, timeout_s=15,
        )
        assert [mode for mode, _ in launched] == ["login", "capture"]
        assert launched[0][1] is not launched[1][1]
        assert any(
            path == "/search?q=one" and cookie == f"PHPSESSID={secret}"
            for path, cookie in requests
        )
        assert auth_store.inject("operator-session", target, {}) == {
            "Cookie": f"PHPSESSID={secret}"
        }


def test_browser_capture_rejects_missing_session_without_waiting_for_proxy(
    tmp_path, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.chdir(tmp_path)
    auth_store = AuthContextStore()
    with (
        _authenticated_html("0123456789abcdef0123456789abcdef") as (origin, _, _ca),
        pytest.raises(ProxyCookieCaptureError),
    ):
        capture_phpsessid_with_browser(
            origin + "/search?q=one",
            auth_store,
            "operator-session",
            confirm_login=lambda _page: None,
            headless=True,
            timeout_s=3,
        )
    assert not auth_store.exists("operator-session")


def test_browser_capture_rejects_wrong_origin_before_opening_browser() -> None:
    auth_store = AuthContextStore()
    with pytest.raises(ProxyCookieCaptureError):
        capture_phpsessid_with_browser(
            "file:///tmp/search",
            auth_store,
            "operator-session",
            confirm_login=lambda _page: None,
            headless=True,
            timeout_s=3,
        )
    assert not auth_store.exists("operator-session")


def test_proxy_failure_reason_omits_raw_error_details() -> None:
    response = SimpleNamespace(
        json=lambda: {
            "error": "SSLCertVerificationError: CERTIFICATE_VERIFY_FAILED session=secret123"
        }
    )
    assert _safe_upstream_reason(response) == "upstream_certificate_verification_failed"
