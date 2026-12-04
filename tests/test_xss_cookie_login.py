"""Synthetic contracts for the XSS-only, origin-bound cookie login path."""

from __future__ import annotations

import json
import sys
import types

import httpx
import pytest

from base_harness.config import Approval, CredentialReference, PolicyConfig, ToolLimits
from base_harness.policy import DefaultPolicyGuard
from base_harness.tools.auth import AuthContextError, AuthContextStore
from base_harness.tools.builtin import default_tools
from base_harness.tools.builtin.xss.cookie_login import (
    CookieLoginResult,
    XssCookieLoginError,
    _capture_cookies,
    _prepare_cookie_submit,
    _playwright_cookie_login,
    _route_allowed,
    _safe_landing_url,
    xss_browser_cookie_login_tool,
    xss_cookie_session_handoff_tool,
)
from base_harness.tools.transactions import TransactionStore
from base_harness.types import ToolContext


ORIGIN = "https://portal.example.test:8443"
CUSTOMER = "https://portal.example.test"
PAGE = ORIGIN + "/console/login"
POST = ORIGIN + "/admin/auth/login"
VERIFY = ORIGIN + "/admin/auth/me"
POLICY = PolicyConfig(allowed_hosts=("portal.example.test", "portal.example.test:8443"))
SECRET = "private-admin-password"
REFERENCE = CredentialReference("admin", "admin-user", SECRET, ORIGIN)
ARGS = {
    "credential_id": "admin", "method": "POST", "page_url": PAGE,
    "url": POST, "verification_url": VERIFY,
    "user_selector": "input[name=user]", "password_selector": "input[type=password]",
    "submit_selector": "button[type=submit]",
}


def _session_cookie() -> httpx.Cookies:
    return _capture_cookies([
        (POST, "LABBIT_ADMIN=opaque-private-value; Path=/; Secure; HttpOnly; SameSite=Lax"),
        (POST, "ADMIN_CSRF=csrf-private-value; Path=/admin; Secure; SameSite=Strict"),
    ], ORIGIN)


def test_xss_cookie_login_preserves_cookie_attributes_and_hands_off_across_workers() -> None:
    traffic = TransactionStore()
    auth = AuthContextStore()
    seen: list[str] = []

    def runner(args, ref, policy, timeout):
        seen.append(ref.password)
        assert args["url"] == POST
        return CookieLoginResult(_session_cookie(), VERIFY, 401, 200)

    login = xss_browser_cookie_login_tool(
        auth, POLICY, traffic, {"admin": REFERENCE}, runner=runner,
    )
    handoff = xss_cookie_session_handoff_tool(auth, traffic, {"admin": REFERENCE})
    assert "password" not in login.parameters["properties"]
    assert login.parameters["properties"]["credential_id"]["enum"] == ["admin"]
    traffic.bind_worker("worker-login", "planner-run")
    traffic.bind_worker("worker-read", "planner-run")
    output = login.handler(ARGS, ToolContext("worker-login", "login-call"))
    assert not output.is_error
    assert SECRET not in output.content
    assert "opaque-private-value" not in output.content
    context_id = json.loads(output.content)["auth_context_id"]
    assert seen == [SECRET]
    cookies = auth.xss_browser_cookies(context_id, VERIFY)
    assert [(row["name"], row["path"]) for row in cookies] == [
        ("LABBIT_ADMIN", "/"), ("ADMIN_CSRF", "/admin"),
    ]
    assert cookies[0]["secure"] is True
    assert cookies[0]["httpOnly"] is True
    assert cookies[0]["sameSite"] == "Lax"
    assert cookies[1]["httpOnly"] is False
    assert cookies[1]["sameSite"] == "Strict"
    assert "LABBIT_ADMIN=opaque-private-value" in auth.inject(context_id, PAGE, {})["Cookie"]
    assert "ADMIN_CSRF" not in auth.inject(context_id, PAGE, {})["Cookie"]
    assert "ADMIN_CSRF=csrf-private-value" in auth.inject(context_id, VERIFY, {})["Cookie"]
    acquired = handoff.handler(
        {"credential_id": "admin", "origin": ORIGIN}, ToolContext("worker-read", "read-call"),
    )
    assert json.loads(acquired.content)["auth_context_id"] == context_id
    assert SECRET not in acquired.content
    with pytest.raises(AuthContextError):
        auth.inject(context_id, CUSTOMER + "/admin/auth/me", {})
    with pytest.raises(AuthContextError):
        auth.xss_browser_cookies(context_id, CUSTOMER + "/")
    auth.invalidate(context_id)
    assert handoff.handler(
        {"credential_id": "admin", "origin": ORIGIN}, ToolContext("worker-read", "again"),
    ).is_error


def test_cookie_login_records_only_safe_browser_landing_path() -> None:
    landing = ORIGIN + "/console/inquiries"
    assert _safe_landing_url(PAGE, landing) == landing
    assert _safe_landing_url(PAGE, PAGE) == ""
    assert _safe_landing_url(PAGE, landing + "?token=private") == ""
    assert _safe_landing_url(PAGE, landing + "#/detail") == ""
    assert _safe_landing_url(PAGE, CUSTOMER + "/console/inquiries") == ""
    assert _safe_landing_url(PAGE, ORIGIN + "/console/0123456789abcdef01234567") == ""

    traffic = TransactionStore()
    auth = AuthContextStore()
    login = xss_browser_cookie_login_tool(
        auth, POLICY, traffic, {"admin": REFERENCE},
        runner=lambda *_: CookieLoginResult(_session_cookie(), VERIFY, 401, 200, landing),
    )
    output = login.handler(ARGS, ToolContext("run", "login"))
    assert not output.is_error
    document = json.loads(output.content)
    assert document["landing_url_lead"] == landing
    assert auth.xss_cookie_landing_url(document["auth_context_id"]) == landing

    bad = xss_browser_cookie_login_tool(
        AuthContextStore(), POLICY, TransactionStore(), {"admin": REFERENCE},
        runner=lambda *_: CookieLoginResult(
            _session_cookie(), VERIFY, 401, 200, landing + "?token=private",
        ),
    ).handler(ARGS, ToolContext("other-run", "login"))
    assert not bad.is_error
    assert json.loads(bad.content)["landing_url_lead"] is None
    assert "private" not in bad.content


def test_cookie_login_requires_exact_post_approval_and_origin() -> None:
    tool = xss_browser_cookie_login_tool(
        AuthContextStore(), POLICY, TransactionStore(), {"admin": REFERENCE},
        runner=lambda *_: CookieLoginResult(_session_cookie(), VERIFY, 401, 200),
    )
    guard = DefaultPolicyGuard(POLICY)
    assert not guard.check(tool, ARGS).allowed
    guard.grant_approval(Approval("xss-admin", tool.name, "POST", POST, max_calls=1))
    assert guard.check(tool, ARGS).allowed
    assert not guard.check(tool, ARGS).allowed
    assert not _route_allowed("POST", CUSTOMER + "/admin/auth/login", origin=ORIGIN,
                              login_url=POST, policy=POLICY, submitted=True, post_count=1)
    assert not _route_allowed("POST", POST, origin=ORIGIN, login_url=POST,
                              policy=POLICY, submitted=True, post_count=2)
    assert not _route_allowed("POST", POST, origin=ORIGIN, login_url=POST,
                              policy=POLICY, submitted=False, post_count=1)
    assert _route_allowed("GET", ORIGIN + "/console/login", origin=ORIGIN,
                          login_url=POST, policy=POLICY, submitted=False, post_count=0)
    assert not _route_allowed("GET", ORIGIN + "/console/login?next=admin", origin=ORIGIN,
                              login_url=POST, policy=POLICY, submitted=False, post_count=0)
    for method in ("HEAD", "OPTIONS", "DELETE"):
        assert not _route_allowed(method, ORIGIN + "/console/login", origin=ORIGIN,
                                  login_url=POST, policy=POLICY, submitted=False, post_count=0)


def test_xss_cookie_login_rejects_other_origin_and_masks_runner_errors() -> None:
    auth = AuthContextStore()
    traffic = TransactionStore()
    tool = xss_browser_cookie_login_tool(
        auth, POLICY, traffic, {"admin": REFERENCE},
        runner=lambda *_: (_ for _ in ()).throw(RuntimeError(SECRET)),
    )
    wrong = tool.handler(
        {**ARGS, "page_url": CUSTOMER + "/console/login"}, ToolContext("run", "one"),
    )
    assert wrong.is_error and SECRET not in wrong.content
    failed = tool.handler(ARGS, ToolContext("run", "two"))
    assert failed.is_error and SECRET not in failed.content
    assert "browser_error" in failed.content
    assert not auth._contexts  # failed login cannot register a session


def test_cookie_session_rejects_unverified_result_and_foreign_cookie_domain() -> None:
    auth = AuthContextStore()
    traffic = TransactionStore()
    login = xss_browser_cookie_login_tool(
        auth, POLICY, traffic, {"admin": REFERENCE},
        runner=lambda *_: CookieLoginResult(_session_cookie(), VERIFY, 200, 200),
    )
    output = login.handler(ARGS, ToolContext("run", "login"))
    assert output.is_error
    assert "session_verification_failed" in output.content
    assert not auth._contexts
    foreign = httpx.Cookies()
    foreign.set("FOREIGN", "private-foreign", domain="evil.test", path="/")
    auth.begin_xss_cookie_login("run", ORIGIN, "admin")
    try:
        with pytest.raises(AuthContextError, match="domain outside approved host"):
            auth.register_xss_cookie_session(
                "foreign", run_id="run", origin=ORIGIN, credential_id="admin",
                verification_url=VERIFY, cookies=foreign,
            )
    finally:
        auth.finish_xss_cookie_login("run", ORIGIN, "admin")
    assert not auth._contexts


def test_verified_cookie_session_never_grants_bola_account_identity(monkeypatch) -> None:
    from base_harness.tools import auth as auth_module

    clock = [100.0]
    monkeypatch.setattr(auth_module, "time", types.SimpleNamespace(monotonic=lambda: clock[0]))
    auth = AuthContextStore()
    auth.begin_xss_cookie_login("run", ORIGIN, "admin")
    auth.register_xss_cookie_session(
        "xss-admin", run_id="run", origin=ORIGIN, credential_id="admin",
        verification_url=VERIFY, cookies=_session_cookie(), lease_seconds=5,
    )
    auth.finish_xss_cookie_login("run", ORIGIN, "admin")
    with pytest.raises(AuthContextError):
        auth.acquire_account("run", ORIGIN, "admin")
    assert auth.principal_id("xss-admin") == ""
    clock[0] = 106.0
    with pytest.raises(AuthContextError, match="verification expired"):
        auth.inject("xss-admin", VERIFY, {})
    with pytest.raises(AuthContextError):
        auth.acquire_xss_cookie_session("run", ORIGIN, "admin")


def test_xss_cookie_tools_are_conditional_and_do_not_replace_bearer_tools() -> None:
    auth = AuthContextStore()
    traffic = TransactionStore()
    without = {tool.name for tool in default_tools(
        traffic, ToolLimits(), auth_store=auth, browser_login_policy=POLICY,
    )}
    assert {"browser_login", "auth_context_handoff"} <= without
    assert "xss_browser_cookie_login" not in without
    with_credentials = {tool.name for tool in default_tools(
        traffic, ToolLimits(), auth_store=auth, browser_login_policy=POLICY,
        xss_login_credentials={"admin": REFERENCE},
    )}
    assert {"browser_login", "auth_context_handoff", "xss_browser_cookie_login",
            "xss_cookie_session_handoff"} <= with_credentials


def test_chromium_disabled_submit_requires_fields_before_any_post() -> None:
    sync_api = pytest.importorskip("playwright.sync_api")
    selectors = {
        **ARGS,
        "user_selector": "input:not([type])",
        "password_selector": 'input[type="password"]',
        "submit_selector": 'button[type="submit"]',
    }
    with sync_api.sync_playwright() as playwright:
        browser = playwright.chromium.launch(headless=True)
        try:
            for stays_disabled in (False, True):
                page = browser.new_page()
                requests: list[str] = []

                def intercept(route):
                    requests.append(route.request.method)
                    route.fulfill(status=200, content_type="text/html", body="ok")

                page.route("https://bank.example/api/admin/auth/login", intercept)
                enabling_script = "" if stays_disabled else '''
                  <script>
                    const form = document.querySelector('form');
                    form.addEventListener('input', () => {
                      form.querySelector('button').disabled =
                        !form.querySelector('input:not([type])').value ||
                        !form.querySelector('input[type="password"]').value;
                    });
                  </script>'''
                page.set_content(
                    '<form method="post" '
                    'action="https://bank.example/api/admin/auth/login">'
                    '<input autocomplete="username">'
                    '<input type="password" autocomplete="current-password">'
                    '<button type="submit" disabled>로그인</button></form>'
                    + enabling_script
                )
                if stays_disabled:
                    with pytest.raises(XssCookieLoginError, match="form_ambiguous"):
                        _prepare_cookie_submit(page, selectors, REFERENCE, 3000)
                    assert requests == []
                else:
                    submit = _prepare_cookie_submit(page, selectors, REFERENCE, 3000)
                    assert submit.is_enabled()
                    with page.expect_request(lambda request: request.method == "POST"):
                        submit.click()
                    assert requests == ["POST"]
                page.close()
        finally:
            browser.close()


def test_chromium_cookie_login_waits_for_reactive_form_and_enabled_submit() -> None:
    sync_api = pytest.importorskip("playwright.sync_api")
    selectors = {
        **ARGS,
        "user_selector": "input:not([type])",
        "password_selector": 'input[type="password"]',
        "submit_selector": 'button[type="submit"]',
    }
    with sync_api.sync_playwright() as playwright:
        browser = playwright.chromium.launch(headless=True)
        try:
            page = browser.new_page()
            page.set_content('''
              <div id="root"></div>
              <script>
                setTimeout(() => {
                  document.querySelector('#root').innerHTML =
                    '<form><input><input type="password">' +
                    '<button type="submit" disabled>Login</button></form>';
                  const form = document.querySelector('form');
                  form.addEventListener('input', () => setTimeout(() => {
                    form.querySelector('button').disabled =
                      !form.querySelector('input:not([type])').value ||
                      !form.querySelector('input[type="password"]').value;
                  }, 50));
                }, 50);
              </script>
            ''')
            submit = _prepare_cookie_submit(page, selectors, REFERENCE, 2000)
            assert submit.is_enabled()
            assert page.locator('input:not([type])').input_value() == REFERENCE.user_id
            assert page.locator('input[type="password"]').input_value() == SECRET
        finally:
            browser.close()


@pytest.mark.parametrize(
    ("mode", "expected"),
    [
        ("normal", None),
        ("landing", None),
        ("extra_post", "login_post_failed"),
        ("external_get", "blocked_browser_request"),
        ("redirect", "login_post_failed"),
    ],
)
def test_synthetic_playwright_cookie_login_enforces_browser_boundaries(
    monkeypatch, mode: str, expected: str | None,
) -> None:
    """Exercise the actual browser runner without a network or a real server."""
    from base_harness.tools.builtin.xss.cookie_login import XssCookieLoginError

    class FakeResponse:
        def __init__(self, url: str, status: int, method: str = "GET"):
            self.url, self.status = url, status
            self.request = types.SimpleNamespace(method=method)

        def header_values(self, name):
            return []

        def header_value(self, name):
            return "application/json" if self.url == VERIFY else "text/html"

        def json(self):
            return {"id": "admin-1"}

    class FakeRequest:
        def __init__(self, method: str, url: str):
            self.method, self.url = method, url
            self.headers = {}
            self.post_data_buffer = b""

    class FakeRoute:
        def __init__(self, request: FakeRequest, browser_context):
            self.request = request
            self.browser_context = browser_context

        def abort(self):
            return None

        def continue_(self):
            return None

        def fetch(self, **kwargs):
            status = 302 if mode == "redirect" else 200
            return types.SimpleNamespace(
                status=status,
                headers_array=[{"name": "Set-Cookie", "value":
                                "LABBIT_ADMIN=opaque-private-value; Path=/; Secure; "
                                "HttpOnly; SameSite=Lax"}],
            )

        def fulfill(self, *, response=None, status=None, body=None):
            selected = response.status if response is not None else status
            result = FakeResponse(self.request.url, selected, self.request.method)
            self.browser_context.last_response = result
            for callback in self.browser_context.response_callbacks:
                callback(result)

    class FakeHandle:
        def evaluate(self, script, fields=None):
            return True

        def is_visible(self):
            return True

        def is_enabled(self):
            return True

        def click(self, **kwargs):
            page.submit()

    class FakeLocator:
        def __init__(self, selector):
            self.selector = selector

        def count(self):
            return 1

        def wait_for(self, **kwargs):
            return None

        def is_visible(self):
            return True

        def is_enabled(self):
            return True

        def get_attribute(self, name):
            return "password" if self.selector == ARGS["password_selector"] else "text"

        def element_handles(self):
            return [FakeHandle()]

        def fill(self, value, **kwargs):
            return None

    class FakePending:
        @property
        def value(self):
            return browser_context.last_response

        def __enter__(self):
            return FakePending()

        def __exit__(self, *args):
            return False

    class FakePage:
        def __init__(self, browser_context):
            self.browser_context = browser_context
            self.url = "about:blank"
            self.verify_reads = 0

        def goto(self, url, **kwargs):
            self.url = url
            self.browser_context.route_callback(FakeRoute(FakeRequest("GET", url), self.browser_context))
            if url == PAGE and mode == "external_get":
                self.browser_context.route_callback(FakeRoute(
                    FakeRequest("GET", CUSTOMER + "/style.css"), self.browser_context,
                ))
            if url == VERIFY:
                self.verify_reads += 1
                status = 401 if self.verify_reads == 1 else 200
            else:
                status = 200
            response = FakeResponse(url, status)
            for callback in self.browser_context.response_callbacks:
                callback(response)
            return response

        def locator(self, selector):
            return FakeLocator(selector)

        def expect_response(self, predicate, **kwargs):
            return FakePending()

        def submit(self):
            self.browser_context.route_callback(FakeRoute(FakeRequest("POST", POST), self.browser_context))
            if mode == "landing":
                self.url = ORIGIN + "/console/inquiries"
            if mode == "extra_post":
                self.browser_context.route_callback(FakeRoute(FakeRequest("POST", POST), self.browser_context))

        def wait_for_url(self, condition, **kwargs):
            if not condition(self.url):
                raise TimeoutError("no client-side navigation")

    class FakeContext:
        def __init__(self):
            self.response_callbacks = []
            self.route_callback = None
            self.last_response = None

        def on(self, name, callback):
            self.response_callbacks.append(callback)

        def route(self, pattern, callback):
            self.route_callback = callback

        def route_web_socket(self, pattern, callback):
            return None

        def new_page(self):
            return page

    browser_context = FakeContext()
    page = FakePage(browser_context)
    browser = types.SimpleNamespace(new_context=lambda **_: browser_context, close=lambda: None)
    chromium = types.SimpleNamespace(launch=lambda **_: browser)
    playwright = types.SimpleNamespace(chromium=chromium)

    class FakePlaywright:
        def __enter__(self):
            return playwright

        def __exit__(self, *args):
            return False

    monkeypatch.setitem(sys.modules, "playwright", types.ModuleType("playwright"))
    monkeypatch.setitem(sys.modules, "playwright.sync_api", types.SimpleNamespace(
        sync_playwright=FakePlaywright,
    ))
    if expected is None:
        result = _playwright_cookie_login(ARGS, REFERENCE, POLICY, 30)
        assert result.authenticated_status == 200
        assert result.anonymous_status == 401
        assert list(result.cookies) == ["LABBIT_ADMIN"]
        assert result.landing_url == (
            ORIGIN + "/console/inquiries" if mode == "landing" else ""
        )
    else:
        with pytest.raises(XssCookieLoginError) as failure:
            _playwright_cookie_login(ARGS, REFERENCE, POLICY, 30)
        assert failure.value.code == expected
