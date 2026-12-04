"""An admin login page inspection is passive and requires exact HTML GET scope."""

from __future__ import annotations

import json
from dataclasses import replace
from datetime import UTC, datetime

import pytest

from base_harness.config import PolicyConfig
from base_harness.redaction import sanitize_output
from base_harness.tools.builtin.xss.admin_page import xss_admin_page_inspect_tool
from base_harness.tools.builtin.xss.browser_runtime import (
    BrowserObservationRequest, BrowserObservationResult, LoginFormSnapshot,
    _browser_block_reason, _visible_login_form,
)
from base_harness.tools.transactions import TransactionStore
from base_harness.types import ToolContext

PAGE = "https://bank.example:8443/console/login"
POST = "https://bank.example:8443/admin/auth/login"
FORM = LoginFormSnapshot(
    'input[id="loginId"]', 'input[id="password"]',
    'button[type="submit"]', POST,
)
POLICY = PolicyConfig(
    allowed_hosts=("bank.example:8443",),
    allowed_url_paths=("/console/login",),
    repeat_safe_get_targets=(PAGE,),
)


def _record(url: str = PAGE) -> dict:
    return {
        "run_id": "worker", "transaction_id": "source",
        "request": {"method": "GET", "url": url, "auth_context_id": ""},
        "response": {
            "status": 200,
            "headers": [{"name": "Content-Type", "value": "text/html"}],
            "body": {"state": "captured", "truncated": False, "text": "<html></html>"},
        },
        "execution": {
            "error": None, "timeout": False, "redirects": [],
            "sent_at": datetime.now(UTC).isoformat(),
        },
    }


def _result(form: LoginFormSnapshot | None = FORM) -> BrowserObservationResult:
    return BrowserObservationResult(
        observation_complete=True, render_mode="undetermined",
        literal_value_visible=False, dom_element_created=False,
        probe_executed=False, reproduced_after_reload=True,
        probe_before_render=None, probe_after_render=None, probe_after_reload=None,
        requests_seen=2, observation_window_ms=1500,
        visible_login_form=form, login_form_stable_after_reload=form is not None,
    )


def test_admin_page_inspect_returns_only_stable_selectors_and_explicit_post_lead() -> None:
    store = TransactionStore()
    store.add("worker", _record())
    seen: list[BrowserObservationRequest] = []

    def observe(request: BrowserObservationRequest) -> BrowserObservationResult:
        seen.append(request)
        return _result()

    output = xss_admin_page_inspect_tool(store, observe, policy=POLICY).handler(
        {"source_call_id": "source", "page_url": PAGE},
        ToolContext("worker", "inspect", frozenset({"source"})),
    )
    assert not output.is_error
    assert json.loads(output.content) == {
        "status": "OBSERVED", "reason_code": "XSS_ADMIN_LOGIN_FORM_OBSERVED",
        "page_url": PAGE, "source_call_id": "source",
        "user_selector": FORM.user_selector,
        "password_selector": FORM.password_selector,
        "submit_selector": FORM.submit_selector,
        "selector_leads": [
            {"purpose": "user", "css": FORM.user_selector},
            {"purpose": "password", "css": FORM.password_selector},
            {"purpose": "submit", "css": FORM.submit_selector},
        ],
        "post_url": POST, "requires_exact_post_approval": True,
        "login_not_attempted": True,
    }
    public = sanitize_output(output.content)
    assert isinstance(public, str)
    model_visible = json.loads(public)
    assert model_visible["password_selector"] == "[masked]"
    assert model_visible["selector_leads"][1] == {
        "purpose": "password", "css": FORM.password_selector,
    }
    assert len(seen) == 1
    assert seen[0].display_url == PAGE
    assert seen[0].request_method == "GET"
    assert seen[0].inspect_login_form and seen[0].inspect_visible_controls
    assert seen[0].exact_display_or_queryless_get
    assert seen[0].require_queryless_subrequests
    assert seen[0].post_replay_approval_ref == ""


def test_admin_page_inspect_blocks_unapproved_query_and_reports_review() -> None:
    store = TransactionStore()
    store.add("worker", _record())

    def observe(request: BrowserObservationRequest) -> BrowserObservationResult:
        origin = ("https", "bank.example", 8443)
        assert _browser_block_reason(
            request, PAGE + "?secret=private", "GET", origin,
        ) == "query_not_allowed"
        assert _browser_block_reason(
            request, PAGE, "HEAD", origin,
        ) == "query_not_allowed"
        return replace(
            _result(), blocked_requests=1,
            blocked_request_paths=("/console/login",),
        )

    output = xss_admin_page_inspect_tool(store, observe, policy=POLICY).handler(
        {"source_call_id": "source", "page_url": PAGE},
        ToolContext("worker", "inspect", frozenset({"source"})),
    )
    assert not output.is_error
    result = json.loads(output.content)
    assert result["status"] == "REVIEW"
    assert result["reason_code"] == "XSS_ADMIN_PAGE_INSPECTION_INCOMPLETE"
    assert result["blocked_requests"] == 1


@pytest.mark.parametrize("source_url", [
    "https://bank.example:8443/console/other",
    "https://bank.example/console/login",
])
def test_admin_page_inspect_requires_same_exact_source(source_url: str) -> None:
    store = TransactionStore()
    store.add("worker", _record(source_url))
    output = xss_admin_page_inspect_tool(
        store, lambda _: pytest.fail("browser must not run"), policy=POLICY,
    ).handler(
        {"source_call_id": "source", "page_url": PAGE},
        ToolContext("worker", "inspect", frozenset({"source"})),
    )
    assert output.is_error


def test_admin_page_inspect_keeps_js_transport_unknown_and_blocks_forged_form() -> None:
    store = TransactionStore()
    store.add("worker", _record())
    no_action = replace(FORM, post_url="")
    tool = xss_admin_page_inspect_tool(store, lambda _: _result(no_action), policy=POLICY)
    context = ToolContext("worker", "inspect", frozenset({"source"}))
    output = tool.handler({"source_call_id": "source", "page_url": PAGE}, context)
    assert not output.is_error
    assert json.loads(output.content)["reason_code"] == "XSS_ADMIN_LOGIN_TRANSPORT_UNOBSERVED"
    assert json.loads(output.content)["post_url"] is None
    forged = replace(FORM, user_selector='input[id="x"] > script')
    output = xss_admin_page_inspect_tool(
        store, lambda _: _result(forged), policy=POLICY,
    ).handler({"source_call_id": "source", "page_url": PAGE}, context)
    assert json.loads(output.content)["status"] == "REVIEW"
    blocked = replace(_result(), blocked_requests=1)
    output = xss_admin_page_inspect_tool(
        store, lambda _: blocked, policy=POLICY,
    ).handler({"source_call_id": "source", "page_url": PAGE}, context)
    assert json.loads(output.content)["status"] == "REVIEW"


def test_real_chromium_login_form_snapshot_reads_no_values() -> None:
    sync_api = pytest.importorskip("playwright.sync_api")
    with sync_api.sync_playwright() as playwright:
        browser = playwright.chromium.launch(headless=True)
        try:
            page = browser.new_page()
            page.set_content(
                '<form method="post" action="/admin/auth/login">'
                '<input id="loginId" type="text" value="private-user">'
                '<input id="password" type="password" value="private-password">'
                '<button type="submit">로그인</button></form>'
            )
            result = _visible_login_form(page, PAGE)
            assert result == FORM
            assert "private-user" not in repr(result)
            assert "private-password" not in repr(result)
            page.set_content(
                '<form><input id="loginId" type="text">'
                '<input id="password" type="password">'
                '<button type="submit">로그인</button></form>'
            )
            assert _visible_login_form(page, PAGE) == replace(FORM, post_url="")
        finally:
            browser.close()


def test_real_chromium_admin_login_with_disabled_submit_is_selector_lead() -> None:
    """An empty React login form disables submit until credentials are entered."""
    sync_api = pytest.importorskip("playwright.sync_api")
    with sync_api.sync_playwright() as playwright:
        browser = playwright.chromium.launch(headless=True)
        try:
            page = browser.new_page()
            page.set_content(
                '<form class="login-card">'
                '<label>아이디<input autocomplete="username"></label>'
                '<label>비밀번호<input type="password" '
                'autocomplete="current-password" value="private-password"></label>'
                '<button type="submit" disabled>로그인</button></form>'
            )
            form = _visible_login_form(page, PAGE)
            assert form == LoginFormSnapshot(
                'input:not([type])', 'input[type="password"]',
                'button[type="submit"]', '',
            )
            assert "private-password" not in repr(form)
        finally:
            browser.close()

    store = TransactionStore()
    store.add("worker", _record())
    output = xss_admin_page_inspect_tool(
        store, lambda _: _result(form), policy=POLICY,
    ).handler(
        {"source_call_id": "source", "page_url": PAGE},
        ToolContext("worker", "inspect", frozenset({"source"})),
    )
    assert not output.is_error
    result = json.loads(output.content)
    assert result["status"] == "REVIEW"
    assert result["reason_code"] == "XSS_ADMIN_LOGIN_TRANSPORT_UNOBSERVED"
    assert result["post_url"] is None
    assert result["selector_leads"] == [
        {"purpose": "user", "css": 'input:not([type])'},
        {"purpose": "password", "css": 'input[type="password"]'},
        {"purpose": "submit", "css": 'button[type="submit"]'},
    ]
