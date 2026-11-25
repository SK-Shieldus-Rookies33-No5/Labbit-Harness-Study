"""Expanded inline-script signals execute without an external request."""

from __future__ import annotations

import pytest


@pytest.mark.parametrize("mode", ["string", "numeric"])
@pytest.mark.parametrize("receiver", ["self_single", "this_double"])
def test_expanded_script_receiver_executes_in_isolated_chromium(
    mode: str, receiver: str
) -> None:
    sync_api = pytest.importorskip("playwright.sync_api")
    with sync_api.sync_playwright() as playwright:
        try:
            browser = playwright.chromium.launch(headless=True)
        except Exception as exc:
            pytest.skip(f"local Chromium unavailable: {type(exc).__name__}")
        try:
            context = browser.new_context()
            network: list[str] = []
            context.on(
                "request",
                lambda request: network.append(request.url)
                if request.url.startswith(("http://", "https://"))
                else None,
            )
            context.route("**/*", lambda route: route.abort())
            page = context.new_page()
            probe_id = "__xss_probe_abcdef012345"
            expression = (
                f"self['{probe_id}']=1"
                if receiver == "self_single" else f'this["{probe_id}"]=1'
            )
            if mode == "string":
                baseline = "<script>function f(){x='17';}</script>"
                value = (
                    "17';}" + expression
                    + f";function __harness_resume_{probe_id}(){{var _='"
                )
                probe = f"<script>function f(){{x='{value}';}}</script>"
            else:
                baseline = "<script>function f(){x=21;}</script>"
                value = "21;}" + expression + ";{"
                probe = f"<script>function f(){{x={value};}}</script>"
            page.set_content(baseline)
            assert page.evaluate("(id) => window[id] === undefined", probe_id)
            page.set_content(probe)
            page.wait_for_function("(id) => window[id] === 1", arg=probe_id, timeout=1500)
            assert not network
            context.close()
        finally:
            browser.close()
