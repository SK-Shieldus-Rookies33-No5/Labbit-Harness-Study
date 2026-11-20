"""Browser login registration and request scope without a live browser."""

import sys
import types

import pytest

from base_harness.config import Approval, PolicyConfig, ToolLimits
from base_harness.policy import DefaultPolicyGuard
from base_harness.tools.auth import AuthContextError, AuthContextStore
from base_harness.tools.builtin import default_tools
from base_harness.tools.builtin.common import browser_login as module
from base_harness.tools.transactions import TransactionStore
from base_harness.types import ToolContext

ORIGIN = "https://bank.test"
LOGIN = ORIGIN + "/auth/login/password"
POLICY = PolicyConfig(allowed_hosts=("bank.test",))


def _base_args(**overrides):
    args = {
        "url": LOGIN,
        "page_url": ORIGIN + "/login",
        "user_id": "test1",
        "password": "super-secret-password",
        "user_selector": "#username",
        "password_selector": "#password",
        "submit_selector": "button[type=submit]",
        "storage_key": "auth",
        "token_field": "accessToken",
        "context_id": "test",
        "method": "POST",
    }
    args.update(overrides)
    return args


def _install_fake_playwright(
    monkeypatch,
    *,
    has_ws: bool = True,
    landed_url: str = ORIGIN + "/login",
    perform_post: bool = True,
    post_url: str = LOGIN,
    token: object = "jwt-secret-token",
    on_goto=None,
    on_evaluate=None,
):
    class FakeRequest:
        def __init__(self, method: str, url: str) -> None:
            self.method = method
            self.url = url

    class FakeRoute:
        def __init__(self, method: str, url: str) -> None:
            self.request = FakeRequest(method, url)
            self.aborted = False

        def abort(self) -> None:
            self.aborted = True

        def continue_(self) -> None:
            pass

    class FakeLocator:
        def __init__(self, click_fn) -> None:
            self._click_fn = click_fn

        def fill(self, value: str, *, timeout: int = 0) -> None:
            pass

        def click(self, *, timeout: int = 0) -> None:
            self._click_fn()

    class FakePage:
        def __init__(self, route_holder: dict) -> None:
            self.url = "about:blank"
            self._route_holder = route_holder

        def goto(self, url: str, *, wait_until: str = "load", timeout: int = 0) -> None:
            self.url = landed_url
            if on_goto is not None:
                on_goto()

        def locator(self, selector: str) -> FakeLocator:
            def do_click() -> None:
                handler = self._route_holder.get("route")
                if perform_post and handler is not None:
                    handler(FakeRoute("POST", post_url))

            return FakeLocator(do_click)

        def wait_for_function(self, script: str, *, arg=None, timeout: int = 0) -> None:
            pass

        def evaluate(self, script: str, arg=None):
            if on_evaluate is not None:
                on_evaluate()
            return token

    class FakeContext:
        def __init__(self) -> None:
            self._route_holder: dict = {}
            if has_ws:
                self.route_web_socket = lambda pattern, handler: None

        def route(self, pattern: str, handler) -> None:
            self._route_holder["route"] = handler

        def new_page(self) -> FakePage:
            return FakePage(self._route_holder)

    class FakeBrowser:
        def __init__(self) -> None:
            self.closed = False

        def new_context(self, **kwargs) -> FakeContext:
            return FakeContext()

        def close(self) -> None:
            self.closed = True

    class FakeChromium:
        executable_path = __file__

        def launch(self, **kwargs) -> FakeBrowser:
            return FakeBrowser()

    class FakePlaywright:
        def __init__(self) -> None:
            self.chromium = FakeChromium()

        def __enter__(self):
            return self

        def __exit__(self, exc_type, exc, tb) -> None:
            return None

    fake_pkg = types.ModuleType("playwright")
    fake_sync_api = types.ModuleType("playwright.sync_api")
    fake_sync_api.sync_playwright = lambda: FakePlaywright()
    fake_pkg.sync_api = fake_sync_api
    monkeypatch.setitem(sys.modules, "playwright", fake_pkg)
    monkeypatch.setitem(sys.modules, "playwright.sync_api", fake_sync_api)


def test_browser_route_allows_same_origin_reads_and_only_one_login_endpoint() -> None:
    allowed = module._allowed_request
    assert allowed("GET", ORIGIN + "/security/e2e-keys", ORIGIN, LOGIN, POLICY)
    assert allowed("POST", LOGIN, ORIGIN, LOGIN, POLICY)
    assert not allowed("POST", ORIGIN + "/auth/other", ORIGIN, LOGIN, POLICY)
    assert not allowed("GET", "https://other.test/", ORIGIN, LOGIN, POLICY)


def test_browser_login_registers_token_without_returning_it(monkeypatch) -> None:
    store = AuthContextStore()
    monkeypatch.setattr(module, "_browser_login", lambda args, policy, timeout: "private-token")
    tool = module.browser_login_tool(store, POLICY)
    args = {"url": LOGIN, "context_id": "test", "method": "POST"}
    output = tool.handler(args, ToolContext("run", "call"))
    assert not output.is_error
    assert "private-token" not in output.content
    assert "run-test" in output.content
    assert store.inject("run-test", ORIGIN + "/inquiries", {}) == {
        "Authorization": "Bearer private-token"
    }
    assert tool.mutating and tool.url_params == ("url",)


def test_browser_login_reports_failure_stage_without_leaking_exception_text(monkeypatch) -> None:
    def missing_dependency(args, policy, timeout):
        raise module.BrowserLoginError("dependency", "Playwright is not installed")

    monkeypatch.setattr(module, "_browser_login", missing_dependency)
    tool = module.browser_login_tool(AuthContextStore(), POLICY)
    output = tool.handler({"url": LOGIN, "context_id": "test"}, ToolContext("run", "call"))
    assert output.is_error
    assert "dependency: Playwright is not installed" in output.content

    def unsafe_exception(args, policy, timeout):
        raise RuntimeError("password=private-secret")

    monkeypatch.setattr(module, "_browser_login", unsafe_exception)
    output = tool.handler({"url": LOGIN, "context_id": "test"}, ToolContext("run", "call"))
    assert "unexpected_error: RuntimeError" in output.content
    assert "private-secret" not in output.content


def test_browser_login_is_in_run_catalog_and_requires_post_approval() -> None:
    tools = default_tools(
        TransactionStore(), ToolLimits(), auth_store=AuthContextStore(),
        browser_login_policy=POLICY,
    )
    tool = next(item for item in tools if item.name == "browser_login")
    args = {"url": LOGIN, "method": "POST"}
    guard = DefaultPolicyGuard(POLICY)
    assert not guard.check(tool, args).allowed
    guard.grant_approval(
        Approval("test", "browser_login", "POST", LOGIN, max_calls=1)
    )
    assert guard.check(tool, args).allowed


@pytest.mark.parametrize(
    ("overrides", "expected_reason"),
    [
        ({"url": "ftp://bank.test/login"}, "invalid browser URL"),
        (
            {"page_url": "https://other.test/login"},
            "login page is outside approved origin or scope",
        ),
        (
            {"url": LOGIN + "?next=/home"},
            "login endpoint must not contain query or fragment",
        ),
        (
            {"url": LOGIN + "#frag"},
            "login endpoint must not contain query or fragment",
        ),
    ],
)
def test_browser_login_reports_input_validation_stage(overrides, expected_reason) -> None:
    tool = module.browser_login_tool(AuthContextStore(), POLICY)
    output = tool.handler(_base_args(**overrides), ToolContext("run", "call"))
    assert output.is_error
    assert f"Browser login failed at input_validation: {expected_reason}" in output.content
    assert "super-secret-password" not in output.content


def test_browser_login_reports_websocket_routing_stage(monkeypatch) -> None:
    _install_fake_playwright(monkeypatch, has_ws=False)
    tool = module.browser_login_tool(AuthContextStore(), POLICY)
    output = tool.handler(_base_args(), ToolContext("run", "call"))
    assert output.is_error
    assert (
        "Browser login failed at websocket_routing: WebSocket routing is required"
        in output.content
    )


@pytest.mark.parametrize("landed_url", ["https://evil.test/login", "about:blank"])
def test_browser_login_reports_origin_check_stage(monkeypatch, landed_url) -> None:
    _install_fake_playwright(monkeypatch, landed_url=landed_url)
    tool = module.browser_login_tool(AuthContextStore(), POLICY)
    output = tool.handler(_base_args(), ToolContext("run", "call"))
    assert output.is_error
    assert "Browser login failed at origin_check: login page left approved origin" in output.content


def test_browser_login_reports_session_verification_stage(monkeypatch) -> None:
    _install_fake_playwright(monkeypatch, perform_post=False, token="jwt-secret-token")
    tool = module.browser_login_tool(AuthContextStore(), POLICY)
    output = tool.handler(_base_args(), ToolContext("run", "call"))
    assert output.is_error
    assert (
        "Browser login failed at session_verification: "
        "login did not perform exactly one approved POST"
    ) in output.content

    _install_fake_playwright(monkeypatch, perform_post=True, token="")
    output = tool.handler(_base_args(), ToolContext("run", "call"))
    assert output.is_error
    assert (
        "Browser login failed at session_verification: "
        "login did not produce an approved authenticated session"
    ) in output.content


def test_browser_login_reports_deadline_stage_inside_and_after_at_stage(monkeypatch) -> None:
    clock = [0.0]
    monkeypatch.setattr(module.time, "monotonic", lambda: clock[0])

    _install_fake_playwright(monkeypatch, on_goto=lambda: clock.__setitem__(0, 100.0))
    tool = module.browser_login_tool(AuthContextStore(), POLICY)
    output = tool.handler(_base_args(), ToolContext("run", "call"))
    assert output.is_error
    assert "Browser login failed at deadline: browser login deadline exceeded" in output.content

    clock[0] = 0.0
    _install_fake_playwright(monkeypatch, on_evaluate=lambda: clock.__setitem__(0, 100.0))
    output = tool.handler(_base_args(), ToolContext("run", "call"))
    assert output.is_error
    assert "Browser login failed at deadline: browser login deadline exceeded" in output.content


def test_browser_login_reports_auth_registration_stage(monkeypatch) -> None:
    _install_fake_playwright(monkeypatch, token="jwt-secret-token")
    store = AuthContextStore()

    def reject_register(*args, **kwargs):
        raise AuthContextError("jwt-secret-token must not appear")

    monkeypatch.setattr(store, "register", reject_register)
    tool = module.browser_login_tool(store, POLICY)
    output = tool.handler(_base_args(), ToolContext("run", "call"))
    assert output.is_error
    assert "Browser login failed at auth_registration: AuthContextError" in output.content
    assert "jwt-secret-token" not in output.content
    assert not store.exists("run-test")
