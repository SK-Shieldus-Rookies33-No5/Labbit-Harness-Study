"""Exercise a managed XSS probe in a real browser against local-only servers."""

from __future__ import annotations

import html
import threading
import time
from collections.abc import Iterator
from contextlib import contextmanager
from http import HTTPStatus
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

import pytest

from base_harness.xss_fire import XssFireStore, probe_script_url
from base_harness.xss_fire.collector import XssFireCollector


@contextmanager
def _page_server(script_url: str) -> Iterator[str]:
    page = (
        "<!doctype html><html><head><title>Local XSS fire fixture</title>"
        f'<script src="{html.escape(script_url, quote=True)}"></script>'
        "</head><body><h1 id=fixture-marker>Managed probe fired</h1></body></html>"
    ).encode()

    class Handler(BaseHTTPRequestHandler):
        def log_message(self, _format: str, *_args: object) -> None:
            return

        def do_GET(self) -> None:  # noqa: N802
            if self.path != "/fixture":
                self.send_error(HTTPStatus.NOT_FOUND)
                return
            self.send_response(HTTPStatus.OK)
            self.send_header("Content-Type", "text/html; charset=utf-8")
            self.send_header("Content-Length", str(len(page)))
            self.send_header("Set-Cookie", "synthetic_session=FIXTURE_COOKIE; Path=/; SameSite=Lax")
            self.end_headers()
            self.wfile.write(page)

    try:
        server = ThreadingHTTPServer(("127.0.0.1", 0), Handler)
    except OSError as exc:
        pytest.skip(f"loopback page server unavailable: {type(exc).__name__}")
    server.daemon_threads = True
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()
    try:
        yield f"http://127.0.0.1:{server.server_address[1]}/fixture"
    finally:
        server.shutdown()
        thread.join(timeout=5)
        server.server_close()


def _wait_for_artifacts(store: XssFireStore, probe_id: str, timeout_s: float = 20) -> dict:
    deadline = time.monotonic() + timeout_s
    last: dict | None = None
    while time.monotonic() < deadline:
        fires = store.list_fires(probe_id=probe_id)
        if fires:
            last = fires[0]
            statuses = last["artifacts"]
            if all(
                statuses[kind]["status"] == "complete"
                for kind in ("dom", "cookies", "screenshot")
            ):
                return last
            if statuses["screenshot"]["status"] == "failed":
                break
        time.sleep(0.1)
    raise AssertionError(f"probe evidence incomplete: {last['artifacts'] if last else 'no fire'}")


def test_real_chrome_probe_captures_fire_dom_cookie_and_png(tmp_path) -> None:
    playwright = pytest.importorskip("playwright.sync_api")
    store = XssFireStore(tmp_path / "fires.sqlite3")
    probe = store.issue_probe(
        run_id="browser-e2e",
        worker_run_id="browser-e2e",
        candidate_id="input_aaaaaaaaaaaaaaaa",
        template_id="script_src_v1",
    )
    probe_id = probe["probe_id"]
    try:
        collector_context = XssFireCollector(store, host="127.0.0.1", port=0)
    except OSError as exc:
        pytest.skip(f"loopback collector unavailable: {type(exc).__name__}")
    with collector_context as collector:
        script_url = probe_script_url(probe_id, collector.public_base_url)
        with _page_server(script_url) as page_url, playwright.sync_playwright() as driver:
            try:
                browser = driver.chromium.launch(channel="chrome", headless=True)
            except playwright.Error as exc:
                pytest.skip(f"Chrome launch unavailable: {str(exc).splitlines()[0]}")
            try:
                context = browser.new_context()
                page = context.new_page()
                posts: list[str] = []
                page.on(
                    "request",
                    lambda request: posts.append(request.url)
                    if request.method == "POST" else None,
                )
                fire_url = f"{collector.public_base_url}/fire/{probe_id}"
                evidence_url = f"{fire_url}/evidence"
                with (
                    page.expect_request(
                        lambda request: request.method == "POST" and request.url == fire_url,
                        timeout=15000,
                    ),
                    page.expect_request(
                        lambda request: request.method == "POST" and request.url == evidence_url,
                        timeout=15000,
                    ),
                ):
                    page.goto(page_url, wait_until="load", timeout=15000)
                    page.wait_for_function(
                        "probeId => window[probeId] === 1", arg=probe_id, timeout=10000
                    )
                fire = _wait_for_artifacts(store, probe_id)
                assert fire["page_uri"] == page_url
                assert fire["origin"] == page_url.rsplit("/", 1)[0]
                assert fire["source_kind"] == "self_reported_callback"
                assert fire["remote_ip"] == "127.0.0.1"
                assert fire["user_agent"]
                assert fire["browser_time"]
                assert fire["in_iframe"] is False
                assert fire_url in posts
                assert evidence_url in posts
                assert posts.index(fire_url) < posts.index(evidence_url)

                dom = store.get_artifact(fire["fire_id"], "dom")
                cookies = store.get_artifact(fire["fire_id"], "cookies")
                screenshot = store.get_artifact(fire["fire_id"], "screenshot")
                assert dom is not None and b"Managed probe fired" in dom[1]
                assert cookies is not None and b"synthetic_session=FIXTURE_COOKIE" in cookies[1]
                assert screenshot is not None and screenshot[0] == "image/png"
                assert screenshot[1].startswith(b"\x89PNG\r\n\x1a\n")
            finally:
                browser.close()
