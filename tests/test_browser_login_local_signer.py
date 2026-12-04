"""The customer login browser may read only the opt-in LabbitSign status URL."""

from __future__ import annotations

import json
import shutil
import ssl
import subprocess
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from threading import Thread

import pytest

from base_harness.config import PolicyConfig
from base_harness.tools.builtin.common import browser_login as login
from base_harness.tools.builtin.xss import local_signer_status as signer


NONCE = "1234567890abcdef"
STATUS = f"http://127.0.0.1:18443/status?nonce={NONCE}"


@pytest.mark.parametrize(
    ("method", "url", "resource_type", "allowed"),
    [
        ("GET", STATUS, "fetch", True),
        ("OPTIONS", STATUS, "fetch", True),
        ("POST", STATUS, "fetch", False),
        ("GET", STATUS, "script", False),
        ("GET", STATUS.replace("/status", "/sign"), "fetch", False),
        ("GET", STATUS.replace(":18443", ":18444"), "fetch", False),
        ("GET", STATUS.replace("127.0.0.1", "localhost"), "fetch", False),
        ("GET", STATUS + "&extra=1", "fetch", False),
        ("GET", STATUS.replace(NONCE, "short"), "fetch", False),
    ],
)
def test_local_signer_match_is_exact(
    method: str, url: str, resource_type: str, allowed: bool,
) -> None:
    assert login._local_signer_status_request(method, url, resource_type) is allowed


def test_login_tab_waits_for_validated_local_status_in_real_chromium(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path,
) -> None:
    """A blocked status GET hides the tab; a bounded fulfilled one reveals it."""
    playwright = pytest.importorskip("playwright.sync_api")
    if shutil.which("openssl") is None:
        pytest.skip("OpenSSL is required for isolated HTTPS fixture")
    cert, key = tmp_path / "cert.pem", tmp_path / "key.pem"
    subprocess.run(
        ["openssl", "req", "-x509", "-newkey", "rsa:2048", "-nodes",
         "-keyout", str(key), "-out", str(cert), "-days", "1",
         "-subj", "/CN=127.0.0.1", "-addext", "subjectAltName=IP:127.0.0.1"],
        check=True, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL,
    )
    posts: list[str] = []

    class Handler(BaseHTTPRequestHandler):
        def do_GET(self) -> None:
            body = ("""<!doctype html><html><body>
              <button id="tab" type="button" style="display:none">Password</button>
              <script>
                fetch('http://127.0.0.1:18443/status?nonce=1234567890abcdef',
                      {mode:'cors', credentials:'omit'})
                  .then(r => { if (r.ok) document.querySelector('#tab').style.display='block'; });
              </script></body></html>""").encode()
            self.send_response(200)
            self.send_header("Content-Type", "text/html")
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            self.wfile.write(body)

        def do_POST(self) -> None:
            posts.append(self.path)
            self.send_error(405)

        def log_message(self, *_args: object) -> None:
            pass

    server = ThreadingHTTPServer(("127.0.0.1", 0), Handler)
    tls = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    tls.load_cert_chain(str(cert), str(key))
    server.socket = tls.wrap_socket(server.socket, server_side=True)
    thread = Thread(target=server.serve_forever, daemon=True)
    thread.start()
    origin = f"https://127.0.0.1:{server.server_port}"
    observed: list[tuple[str, str]] = []

    def fake_status(
        nonce: str, trusted_origin: str, *, method: str = "GET",
        pna_requested: bool = False,
    ) -> tuple[int, dict[str, str], bytes]:
        observed.append((method, nonce))
        assert nonce == NONCE and trusted_origin == origin
        if method == "OPTIONS":
            headers = {
                "access-control-allow-origin": origin,
                "access-control-allow-methods": "GET,OPTIONS",
            }
            if pna_requested:
                headers["access-control-allow-private-network"] = "true"
            return 204, headers, b""
        body = json.dumps({
            "service": "LabbitSign", "version": "0.4.2", "protocol": 1,
            "running": True, "nonce": nonce,
        }).encode()
        return 200, {
            "access-control-allow-origin": origin,
            "content-type": "application/json",
        }, body

    monkeypatch.setattr(signer, "fetch_local_signer_status", fake_status)
    original_context = playwright.Browser.new_context

    def fixture_context(browser, **kwargs):
        return original_context(browser, ignore_https_errors=True, **kwargs)

    monkeypatch.setattr(playwright.Browser, "new_context", fixture_context)
    args = {
        "url": origin + "/api/login", "page_url": origin + "/login",
        "user_id": "fixture", "password": "fixture-only", "user_selector": "#missing-user",
        "password_selector": "#missing-pass", "submit_selector": "#missing-submit",
        "form_activation_selector": "#tab", "storage_key": "fixture",
        "token_field": "accessToken", "context_id": "fixture", "method": "POST",
    }
    try:
        with pytest.raises(login.BrowserLoginError) as failed:
            login._browser_login(
                args, PolicyConfig(allowed_hosts=(f"127.0.0.1:{server.server_port}",)),
                22, local_signer_status=True,
            )
        assert failed.value.stage != "login_form_activation"
        assert observed and any(method == "GET" for method, _ in observed)
        assert posts == []
    finally:
        server.shutdown()
        server.server_close()
