"""Verify vetted XSS signals in a local, network-isolated browser document."""

from __future__ import annotations

import pytest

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
            for kind in ("html_text", "quoted_attr", "dom_query"):
                for template in candidate_templates(kind):
                    serial += 1
                    probe_id = f"__xss_probe_{serial:012x}"
                    payload = template.render(
                        probe_id, quote='"' if kind == "quoted_attr" else ""
                    )
                    if kind == "dom_query":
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
                    page.wait_for_timeout(300)
                    assert page.evaluate("(id) => window[id] === 1", probe_id), (
                        kind, template.template_id
                    )
            assert not seen_network
            context.close()
        finally:
            browser.close()
