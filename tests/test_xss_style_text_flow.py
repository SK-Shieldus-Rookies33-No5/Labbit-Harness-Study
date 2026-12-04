"""A fixed style close probe needs natural browser execution and linked evidence."""

from __future__ import annotations

import json
from html import escape
from urllib.parse import quote

import pytest

from base_harness.config import PolicyConfig
from base_harness.tools.builtin.xss.browser_runtime import BrowserObservationResult
from base_harness.tools.builtin.xss.reflected_dom import (
    xss_browser_probe_tool,
    xss_verify_reflected_tool,
)
from base_harness.tools.builtin.xss.verdict import XssObservationStore
from base_harness.tools.transactions import TransactionStore
from base_harness.types import ToolContext, Verdict

TARGET = "https://site.test/print"
MARKER = "STYLE_MARKER_2468"
PROBE_ID = "__xss_probe_abcdef012345"
VALUE = (
    '</style><img src="data:image/png;base64,AA" '
    f'onerror="window.{PROBE_ID}=1"><style>'
)
BASELINE_URL = TARGET + "?accent=" + MARKER
PROBE_URL = TARGET + "?accent=" + quote(VALUE, safe="")
BASELINE_HTML = f"<html><head><style>:root{{--accent:{MARKER};}}</style></head></html>"
PROBE_HTML = f"<html><head><style>:root{{--accent:{VALUE};}}</style></head></html>"


def _record(call_id: str, url: str, body: str, second: int) -> dict:
    return {
        "run_id": "run",
        "transaction_id": call_id,
        "request": {
            "method": "GET", "url": url, "auth_context_id": "", "headers": [],
            "body": {"state": "not_applicable", "text": "", "truncated": False},
        },
        "response": {
            "status": 200,
            "headers": [{"name": "Content-Type", "value": "text/html"}],
            "body": {"state": "captured", "text": body, "truncated": False},
        },
        "execution": {
            "error": None, "timeout": False, "redirects": [],
            "sent_at": f"2026-11-21T00:00:{second:02d}+00:00",
        },
    }


def _linked_verdict(*, executed: bool, probe_html: str = PROBE_HTML,
                    reload_executed: bool | None = None) -> tuple[Verdict, str]:
    store, observations = TransactionStore(), XssObservationStore()
    store.add("run", _record("baseline", BASELINE_URL, BASELINE_HTML, 0))
    store.add("run", _record("probe", PROBE_URL, probe_html, 1))
    seen = []

    def observe(request):
        seen.append(request)
        active = len(seen) == 2 and executed
        reload_active = active if reload_executed is None else reload_executed
        return BrowserObservationResult(
            observation_complete=True,
            render_mode="html" if active else "undetermined",
            literal_value_visible=False,
            dom_element_created=active,
            probe_executed=active,
            reproduced_after_reload=True,
            probe_before_render=None,
            probe_after_render=1 if active else None,
            probe_after_reload=1 if reload_active else None,
            requests_seen=2,
            observation_window_ms=1500,
        )

    browser = xss_browser_probe_tool(
        store, observations, observe,
        policy=PolicyConfig(allowed_hosts=("site.test",)),
    ).handler(
        {
            "baseline_call_id": "baseline", "probe_call_id": "probe",
            "mode": "reflected", "probe_id": PROBE_ID, "parameter": "accent",
        },
        ToolContext("run", "browser", frozenset({"baseline", "probe"})),
    )
    assert not browser.is_error, browser.content
    assert len(seen) == 2
    verified = xss_verify_reflected_tool(store, observations).handler(
        {
            "baseline_call_id": "baseline", "probe_call_id": "probe",
            "observation_call_id": "browser", "probe_id": PROBE_ID,
            "parameter": "accent",
        },
        ToolContext("run", "verify", frozenset({"baseline", "probe", "browser"})),
    )
    assert not verified.is_error, verified.content
    assert len(verified.findings) == 1
    return verified.findings[0].verdict, json.loads(verified.content)["reason_code"]


def test_style_breakout_needs_browser_execution_and_reload_to_fail() -> None:
    assert _linked_verdict(executed=True) == (Verdict.FAIL, "XSS_BROWSER_EXECUTION")
    no_execution = _linked_verdict(
        executed=False, probe_html=PROBE_HTML.replace(VALUE, escape(VALUE)),
    )
    assert no_execution[0] is Verdict.REVIEW
    assert _linked_verdict(executed=True, reload_executed=False)[0] is Verdict.REVIEW


def test_fixed_style_probe_executes_without_external_requests_in_chromium() -> None:
    sync_api = pytest.importorskip("playwright.sync_api")
    with sync_api.sync_playwright() as playwright:
        try:
            browser = playwright.chromium.launch(headless=True)
        except Exception as exc:
            pytest.skip(f"local Chromium unavailable: {type(exc).__name__}")
        try:
            context = browser.new_context()
            external_requests: list[str] = []
            context.on("request", lambda request: external_requests.append(request.url)
                       if request.url.startswith(("http://", "https://")) else None)
            context.route("**/*", lambda route: route.abort())
            page = context.new_page()
            page.set_content(BASELINE_HTML)
            assert page.evaluate("(id) => window[id] === undefined", PROBE_ID)
            page.set_content(PROBE_HTML)
            page.wait_for_function("(id) => window[id] === 1", arg=PROBE_ID, timeout=1500)
            assert page.locator("img").count() == 1
            inert = context.new_page()
            inert.set_content(PROBE_HTML.replace(VALUE, escape(VALUE)))
            assert inert.locator("img").count() == 0
            assert inert.evaluate("(id) => window[id] === undefined", PROBE_ID)
            assert not external_requests
            context.close()
        finally:
            browser.close()
