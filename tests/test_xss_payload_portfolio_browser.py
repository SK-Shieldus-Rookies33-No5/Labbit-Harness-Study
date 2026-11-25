"""Verify vetted XSS signals in a local, network-isolated browser document."""

from __future__ import annotations

from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from threading import Thread

import pytest

from base_harness.config import PolicyConfig
from base_harness.tools.builtin.xss.browser_runtime import (
    BrowserObservationRequest,
    playwright_browser_observer,
)
from base_harness.tools.builtin.xss.payload_portfolio import candidate_templates


def test_automatic_payloads_execute_without_external_requests() -> None:
    sync_api = pytest.importorskip("playwright.sync_api")
    with sync_api.sync_playwright() as playwright:
        try:
            browser = playwright.chromium.launch(headless=True)
        except Exception as exc:  # Browser binaries or OS permissions may be absent.
            pytest.skip(f"local Chromium unavailable: {type(exc).__name__}")
        try:
            context = browser.new_context()
            seen_network: list[str] = []
            context.on(
                "request",
                lambda request: seen_network.append(request.url)
                if request.url.startswith(("http://", "https://"))
                else None,
            )
            context.route("**/*", lambda route: route.abort())
            page = context.new_page()
            serial = 0
            for kind in ("html_text", "quoted_attr", "dom_query", "dom_fragment"):
                for template in candidate_templates(kind):
                    serial += 1
                    probe_id = f"__xss_probe_{serial:012x}"
                    payload = template.render(
                        probe_id, quote='"' if kind == "quoted_attr" else ""
                    )
                    if kind.startswith("dom_"):
                        page.set_content('<div id="root"></div>')
                        page.evaluate(
                            '(markup) => { document.querySelector("#root").innerHTML = markup; }',
                            payload,
                        )
                    else:
                        page.set_content(
                            '<input value="' + payload + '">'
                            if kind == "quoted_attr" else payload
                        )
                    try:
                        page.wait_for_function(
                            "(id) => window[id] === 1", arg=probe_id, timeout=1500
                        )
                    except sync_api.TimeoutError as exc:
                        pytest.fail(f"{kind}: {template.template_id} did not execute: {exc}")
                    assert page.evaluate("(id) => window[id] === 1", probe_id), (
                        kind, template.template_id
                    )
            assert not seen_network
            context.close()
        finally:
            browser.close()


@pytest.mark.parametrize(
    "template_id", ("video_source_onerror_v1", "audio_source_onerror_v1")
)
def test_nested_media_source_is_observed_as_executing_html(template_id: str) -> None:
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

    template = next(
        item for item in candidate_templates("html_text") if item.template_id == template_id
    )
    probe_id = "__xss_probe_123456789abc"
    payload = template.render(probe_id)
    html = ('<!doctype html><link rel="icon" href="data:,"><body>' + payload + '</body>')

    class Handler(BaseHTTPRequestHandler):
        def do_GET(self) -> None:
            if self.path != "/view":
                self.send_error(404)
                return
            body = html.encode("utf-8")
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
                BrowserObservationRequest(
                    display_url=f"http://127.0.0.1:{server.server_port}/view",
                    probe_id=probe_id,
                    observed_value=payload,
                    policy=PolicyConfig(
                        allowed_hosts=(f"127.0.0.1:{server.server_port}",),
                        allowed_url_paths=("/view",),
                    ),
                )
            )
        finally:
            server.shutdown()
            worker.join(timeout=2)

    assert result.observation_complete
    assert result.dom_element_created
    assert result.render_mode == "html"
    assert result.probe_executed
    assert result.reproduced_after_reload
    assert result.blocked_requests == 0
