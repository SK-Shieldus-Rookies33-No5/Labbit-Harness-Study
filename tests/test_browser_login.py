"""Browser login registration, failure diagnosis, and auth handoff verification."""

import http.server
import json
import socketserver
import sys
import threading
import types

import pytest

from base_harness.config import Approval, PolicyConfig, ToolLimits
from base_harness.policy import DefaultPolicyGuard
from base_harness.tools.auth import AuthContextError, AuthContextStore
from base_harness.tools.builtin import default_tools, http_tools
from base_harness.tools.builtin.common import browser_login as module
from base_harness.tools.builtin.common.e2e_body import prepare_e2e_body_tool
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
    activation_selector: str | None = None,
    activation_sequence: tuple[str, ...] = (),
    post_during_activation: bool = False,
    redirect_on_activation: str | None = None,
    actions: list[str] | None = None,
    grants: list[tuple[list[str], str]] | None = None,
    missing_selectors: set[str] | tuple[str, ...] = (),
    hidden_selectors: set[str] | tuple[str, ...] = (),
    visible_selectors: set[str] | tuple[str, ...] = (),
    multiple_selectors: set[str] | tuple[str, ...] = (),
    disabled_selectors: set[str] | tuple[str, ...] = (),
    unrelated_form_selectors: set[str] | tuple[str, ...] = (),
    post_during_fill: bool = False,
    routes: list | None = None,
    response_set_cookie: str | None = None,
    post_response_status: int | None = None,
    prerequisite_get_url: str | None = None,
    prerequisite_get_status: int = 200,
    wait_for_token: bool = True,
    storage_key_present: bool = False,
    token_field_present: bool = False,
    storage_entries: dict[str, dict] | None = None,
    storage_before: dict[str, dict] | None = None,
    late_storage_entries: dict[str, dict] | None = None,
    post_body: bytes | None = None,
    post_content_type: str = "application/json",
):
    candidate_reads = 0
    class FakeRequest:
        def __init__(self, method: str, url: str) -> None:
            self.method = method
            self.url = url
            if method == "POST" and post_body is not None:
                self.post_data_buffer = post_body
                self.headers = {"content-type": post_content_type}

    class FakeRoute:
        def __init__(self, method: str, url: str) -> None:
            self.request = FakeRequest(method, url)
            self.aborted = False
            self.continued = False
            self.fulfilled = False
            if routes is not None:
                routes.append(self)

        def abort(self) -> None:
            self.aborted = True

        def continue_(self) -> None:
            self.continued = True

        def fetch(self, *, max_redirects: int | None = None, **kwargs):
            status_code = post_response_status if post_response_status is not None else 200
            headers = (
                [{"name": "set-cookie", "value": response_set_cookie}]
                if response_set_cookie is not None
                else []
            )

            class _FakeAPIResponse:
                status = status_code
                headers_array = headers

                def dispose(self) -> None:
                    pass

            return _FakeAPIResponse()

        def fulfill(self, *, response=None, status: int | None = None, **kwargs) -> None:
            self.fulfilled = True

    class FakeLocator:
        def __init__(self, selector, click_fn, fill_fn, count_fn, visible_fn) -> None:
            self.selector = selector
            self._click_fn = click_fn
            self._fill_fn = fill_fn
            self._count_fn = count_fn
            self._visible_fn = visible_fn

        def count(self) -> int:
            return self._count_fn()

        def element_handles(self) -> list["FakeLocator"]:
            return [self] * self.count()

        def nth(self, index: int) -> "FakeLocator":
            return self

        @property
        def first(self) -> "FakeLocator":
            return self

        def wait_for(self, *, state: str, timeout: int) -> None:
            assert state == "visible"
            if not self.is_visible():
                raise TimeoutError("element not visible")

        def is_visible(self) -> bool:
            return self._visible_fn()

        def is_enabled(self) -> bool:
            return self.selector not in disabled_selectors

        def evaluate(self, script: str, arg=None) -> bool:
            return self.selector not in unrelated_form_selectors

        def fill(self, value: str, *, timeout: int = 0) -> None:
            self._fill_fn()

        def click(self, *, timeout: int = 0) -> None:
            self._click_fn()

    class FakePage:
        def __init__(self, route_holder: dict) -> None:
            self.url = "about:blank"
            self._route_holder = route_holder
            self._activation_index = 0
            self._form_active = activation_selector is None and not activation_sequence

        def goto(self, url: str, *, wait_until: str = "load", timeout: int = 0) -> None:
            self.url = landed_url
            if on_goto is not None:
                on_goto()

        def locator(self, selector: str) -> FakeLocator:
            def is_missing() -> bool:
                return selector in missing_selectors

            def is_multiple() -> bool:
                return selector in multiple_selectors

            def is_hidden() -> bool:
                return selector in hidden_selectors or (
                    selector != activation_selector
                    and selector not in visible_selectors
                    and not (
                        self._activation_index < len(activation_sequence)
                        and selector == activation_sequence[self._activation_index]
                    )
                    and not self._form_active
                )

            def do_click() -> None:
                if is_missing():
                    raise TimeoutError("element not found")
                if is_multiple():
                    raise RuntimeError("strict mode violation")
                if is_hidden():
                    raise TimeoutError("element not visible")
                if actions is not None:
                    actions.append(f"click:{selector}")
                if selector == activation_selector:
                    self._form_active = True
                    if redirect_on_activation is not None:
                        self.url = redirect_on_activation
                    return
                if (
                    self._activation_index < len(activation_sequence)
                    and selector == activation_sequence[self._activation_index]
                ):
                    self._activation_index += 1
                    self._form_active = self._activation_index == len(activation_sequence)
                    if redirect_on_activation is not None:
                        self.url = redirect_on_activation
                    if post_during_activation:
                        handler = self._route_holder.get("route")
                        if handler is not None:
                            handler(FakeRoute("POST", post_url))
                    return
                handler = self._route_holder.get("route")
                if prerequisite_get_url is not None and handler is not None:
                    prerequisite = FakeRoute("GET", prerequisite_get_url)
                    handler(prerequisite)
                    response_handler = self._route_holder.get("response")
                    if not prerequisite.aborted and response_handler is not None:
                        class FakePrerequisiteResponse:
                            request = FakeRequest("GET", prerequisite_get_url)
                            status = prerequisite_get_status

                            def header_values(self, name):
                                assert name == "set-cookie"
                                return []

                        response_handler(FakePrerequisiteResponse())
                if perform_post and handler is not None:
                    route = FakeRoute("POST", post_url)
                    handler(route)
                    response_handler = self._route_holder.get("response")
                    if not route.aborted and response_handler is not None:
                        class FakeResponse:
                            request = FakeRequest("POST", post_url)
                            url = post_url
                            status = (
                                post_response_status if post_response_status is not None else 200
                            )

                            def header_values(self, name):
                                assert name == "set-cookie"
                                return (
                                    [response_set_cookie] if response_set_cookie is not None else []
                                )

                        response = FakeResponse()
                        response_handler(response)
                        self._route_holder["latest_response"] = response

            def do_fill() -> None:
                if is_missing():
                    raise TimeoutError("element not found")
                if is_multiple():
                    raise RuntimeError("strict mode violation")
                if is_hidden():
                    raise TimeoutError("login form is hidden")
                if actions is not None:
                    actions.append(f"fill:{selector}")
                if post_during_fill and selector == "#password":
                    self._route_holder["route"](FakeRoute("POST", post_url))

            return FakeLocator(
                selector,
                do_click,
                do_fill,
                lambda: 0 if is_missing() else (2 if is_multiple() else 1),
                lambda: not is_missing() and not is_hidden(),
            )

        def wait_for_function(self, script: str, *, arg=None, timeout: int = 0) -> None:
            if not wait_for_token:
                raise TimeoutError("simulated session storage timeout")

        def wait_for_timeout(self, timeout: int) -> None:
            assert 0 <= timeout <= 200

        def expect_response(self, predicate, *, timeout: int):
            holder = self._route_holder

            class PendingResponse:
                def __enter__(self):
                    return self

                def __exit__(self, exc_type, exc, tb):
                    if exc_type is None and "latest_response" not in holder:
                        raise TimeoutError("login response not observed")
                    return False

                @property
                def value(self):
                    response = holder["latest_response"]
                    assert predicate(response)
                    return response

            return PendingResponse()

        def evaluate(self, script: str, arg=None):
            nonlocal candidate_reads
            if script == module._STORAGE_SNAPSHOT:
                # Model equality of the production SHA-256 fingerprints without
                # exposing or depending on digest encoding in this fake browser.
                return {
                    key: json.dumps(value, sort_keys=True)
                    for key, value in (storage_before or {}).items()
                }
            if script == module._STORAGE_CANDIDATES:
                candidate_reads += 1
                key, field, before = arg
                entries = (
                    late_storage_entries
                    if late_storage_entries is not None and candidate_reads > 1
                    else storage_entries
                )
                if entries is None:
                    entries = {"auth": {"accessToken": token}} if wait_for_token else {}

                def valid(value):
                    return (
                        isinstance(value, dict)
                        and isinstance(value.get(field), str)
                        and bool(value[field])
                    )

                if key in entries:
                    changed = before.get(key) != json.dumps(entries[key], sort_keys=True)
                    return {
                        "explicit_present": True,
                        "explicit_valid": valid(entries[key]) and changed,
                        "candidates": [],
                    }
                candidates = [
                    candidate for candidate, value in entries.items()
                    if valid(value) and before.get(candidate) != json.dumps(value, sort_keys=True)
                ]
                return {
                    "explicit_present": False,
                    "explicit_valid": False,
                    "candidates": candidates,
                }
            if "Object.prototype.hasOwnProperty.call" in script:
                return {
                    "key_present": storage_key_present,
                    "field_present": token_field_present,
                }
            if on_evaluate is not None:
                on_evaluate()
            if "typeof value?.user?.id" in script:
                entries = storage_entries or {}
                return (entries.get(arg[0]) or {}).get("user", {}).get("id")
            if storage_entries is not None:
                return storage_entries[arg[0]][arg[1]]
            return token

    class FakeContext:
        def __init__(self) -> None:
            self._route_holder: dict = {}
            if has_ws:
                self.route_web_socket = lambda pattern, handler: None

        def route(self, pattern: str, handler) -> None:
            self._route_holder["route"] = handler

        def on(self, event: str, handler) -> None:
            assert event == "response"
            self._route_holder["response"] = handler

        def grant_permissions(self, permissions: list[str], *, origin: str) -> None:
            if grants is not None:
                grants.append((permissions, origin))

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
    companion_policy = PolicyConfig(allowed_hosts=("bank.test", "127.0.0.1"))
    assert allowed(
        "GET", "http://127.0.0.1:18443/status?nonce=abc", ORIGIN, LOGIN,
        companion_policy,
    )
    assert not allowed("POST", "http://127.0.0.1:18443/authenticate", ORIGIN, LOGIN,
                       companion_policy)


def test_browser_login_grants_local_access_for_approved_companion(monkeypatch) -> None:
    grants: list[tuple[list[str], str]] = []
    _install_fake_playwright(monkeypatch, grants=grants)
    companion_policy = PolicyConfig(allowed_hosts=("bank.test", "127.0.0.1"))

    assert module._browser_login(_base_args(), companion_policy, 20) == "jwt-secret-token"
    assert grants == [(["local-network-access"], ORIGIN)]


def test_browser_login_supports_pre_click_selector_alias(monkeypatch) -> None:
    actions: list[str] = []
    selector = "[data-tab=password]"
    _install_fake_playwright(monkeypatch, activation_selector=selector, actions=actions)
    assert module._browser_login(_base_args(pre_click_selector=selector), POLICY, 20)
    assert actions == [
        f"click:{selector}", "fill:#username", "fill:#password",
        "click:button[type=submit]",
    ]


def test_browser_login_registers_token_without_returning_it(monkeypatch) -> None:
    store = AuthContextStore()
    monkeypatch.setattr(
        module, "_browser_login", lambda args, policy, timeout, **kwargs: "private-token"
    )
    tool = module.browser_login_tool(store, POLICY)
    args = {
        "url": LOGIN,
        "user_id": "test1",
        "password": "secret-password",
        "context_id": "test",
        "method": "POST",
    }
    output = tool.handler(args, ToolContext("run", "call"))
    assert not output.is_error
    assert "private-token" not in output.content
    assert "run-test" in output.content
    assert store.exists("run-test")
    assert store._get("run-test").headers == {"Authorization": "Bearer private-token"}
    assert store._get("run-test").account_id == "test1"
    assert tool.mutating and tool.url_params == ("url",)


def test_browser_login_keeps_observed_spa_storage_metadata_private(monkeypatch) -> None:
    user_id = "b4084b45-c3e5-529e-91e1-5c70fca6e1e8"
    _install_fake_playwright(monkeypatch, storage_entries={
        "auth": {"accessToken": "jwt-secret-token", "user": {"id": user_id}},
    })
    auth = AuthContextStore()
    output = module.browser_login_tool(auth, POLICY).handler(
        _base_args(), ToolContext("run", "call"),
    )
    assert not output.is_error
    context = auth._get("run-test")
    assert context.spa_storage_key == "auth"
    assert context.spa_token_field == "accessToken"
    assert context.spa_user_id == user_id
    assert "jwt-secret-token" not in output.content
    assert user_id not in output.content
    assert "jwt-secret-token" not in repr(context)


def test_browser_login_accepts_unusual_storage_key_without_spa_bootstrap(monkeypatch) -> None:
    user_id = "b4084b45-c3e5-529e-91e1-5c70fca6e1e8"
    _install_fake_playwright(monkeypatch, storage_entries={
        "auth:odd": {"accessToken": "jwt-secret-token", "user": {"id": user_id}},
    })
    auth = AuthContextStore()
    output = module.browser_login_tool(auth, POLICY).handler(
        _base_args(storage_key="auth:odd"), ToolContext("run", "call"),
    )
    assert not output.is_error
    context = auth._get("run-test")
    assert context.headers == {"Authorization": "Bearer jwt-secret-token"}
    assert context.spa_storage_key == ""


def test_browser_login_without_refs_rejects_missing_password_before_lock(monkeypatch) -> None:
    store = AuthContextStore()
    called = []
    monkeypatch.setattr(
        module, "_browser_login", lambda *a, **kw: called.append(True) or "private-token"
    )
    tool = module.browser_login_tool(store, POLICY)
    args = {
        "url": LOGIN,
        "page_url": ORIGIN + "/login",
        "user_id": "test1",
        "context_id": "test",
        "method": "POST",
    }
    output = tool.handler(args, ToolContext("run", "call"))
    assert output.is_error
    assert "input_validation" in output.content
    assert called == []
    # No account reservation was left behind.
    store.begin_account_login("run", ORIGIN, "test1")
    store.finish_account_login("run", ORIGIN, "test1", None)


def test_browser_login_activates_observed_password_tab_before_filling(monkeypatch) -> None:
    actions: list[str] = []
    selector = 'button[role="tab"]:has-text("아이디·비밀번호")'
    _install_fake_playwright(
        monkeypatch, activation_selector=selector, actions=actions,
    )
    tool = module.browser_login_tool(AuthContextStore(), POLICY)
    args = _base_args(form_activation_selector=selector)
    output = tool.handler(args, ToolContext("run", "call"))
    assert not output.is_error
    assert actions == [
        f"click:{selector}", "fill:#username", "fill:#password",
        "click:button[type=submit]",
    ]

    output = tool.handler(_base_args(), ToolContext("second-run", "call"))
    assert output.is_error
    assert (
        "Browser login failed at login_user_input: "
        "TimeoutError (element present but not visible)"
    ) in output.content


def test_browser_login_replays_two_gates_before_fields_and_one_post(monkeypatch) -> None:
    gates = ("#open-login", "#password-tab")
    actions: list[str] = []
    routes: list = []
    _install_fake_playwright(
        monkeypatch, activation_sequence=gates, actions=actions, routes=routes,
    )
    output = module.browser_login_tool(AuthContextStore(), POLICY).handler(
        _base_args(form_activation_selectors=list(gates)), ToolContext("run", "call")
    )
    assert not output.is_error
    assert actions == [
        "click:#open-login", "click:#password-tab", "fill:#username",
        "fill:#password", "click:button[type=submit]",
    ]
    assert len(routes) == 1 and routes[0].request.method == "POST"
    assert not routes[0].aborted


def test_browser_login_blocks_post_during_activation(monkeypatch) -> None:
    routes: list = []
    _install_fake_playwright(
        monkeypatch, activation_sequence=("#open-login", "#password-tab"),
        post_during_activation=True, routes=routes,
    )
    output = module.browser_login_tool(AuthContextStore(), POLICY).handler(
        _base_args(form_activation_selectors=["#open-login", "#password-tab"]),
        ToolContext("run", "call"),
    )
    assert output.is_error
    assert "session_verification" in output.content
    assert len(routes) >= 2
    assert all(route.aborted for route in routes[:2])


@pytest.mark.parametrize("activation", [
    {"form_activation_selector": "#open-login"},
    {"form_activation_selectors": ["#open-login", "#password-tab"]},
])
def test_browser_login_stops_after_activation_leaves_origin(monkeypatch, activation):
    actions: list[str] = []
    routes: list = []
    _install_fake_playwright(
        monkeypatch, activation_selector="#open-login"
        if "form_activation_selector" in activation else None,
        activation_sequence=("#open-login", "#password-tab")
        if "form_activation_selectors" in activation else (),
        redirect_on_activation="https://other.test/login", actions=actions, routes=routes,
    )
    output = module.browser_login_tool(AuthContextStore(), POLICY).handler(
        _base_args(**activation), ToolContext("run", "call"),
    )
    assert output.is_error
    assert "origin_check" in output.content
    assert actions == ["click:#open-login"]
    assert routes == []


@pytest.mark.parametrize("activation", [
    {"form_activation_selector": "#a", "form_activation_selectors": ["#a"]},
    {"form_activation_selectors": ["#a", "#b", "#c", "#d"]},
    {"form_activation_selectors": ["#a", ""]},
])
def test_browser_login_rejects_invalid_activation_before_submit(monkeypatch, activation):
    routes: list = []
    _install_fake_playwright(monkeypatch, routes=routes)
    output = module.browser_login_tool(AuthContextStore(), POLICY).handler(
        _base_args(**activation), ToolContext("run", "call"),
    )
    assert output.is_error
    assert "input_validation" in output.content
    assert routes == []


@pytest.mark.parametrize(
    ("selector_key", "expected_stage"),
    [
        ("form_activation_selector", "login_form_activation"),
        ("user_selector", "login_user_input"),
        ("password_selector", "login_password_input"),
        ("submit_selector", "login_submit"),
    ],
)
@pytest.mark.parametrize(
    ("state_kwarg", "expected_reason"),
    [
        ("missing_selectors", "TimeoutError (element not found)"),
        ("hidden_selectors", "TimeoutError (element present but not visible)"),
        ("multiple_selectors", "RuntimeError (multiple matches (2))"),
    ],
)
def test_browser_login_separates_form_stages_and_element_visibility(
    monkeypatch, selector_key, expected_stage, state_kwarg, expected_reason
) -> None:
    target_selector = "#activation-tab" if selector_key == "form_activation_selector" else None
    args = _base_args(
        **({"form_activation_selector": "#activation-tab"} if target_selector else {})
    )
    failing_selector = target_selector or args[selector_key]
    _install_fake_playwright(monkeypatch, **{state_kwarg: (failing_selector,)})
    tool = module.browser_login_tool(AuthContextStore(), POLICY)
    output = tool.handler(args, ToolContext("run", "call"))
    assert output.is_error
    if selector_key == "submit_selector":
        expected_reason = {
            "missing_selectors": "element not found",
            "hidden_selectors": "element present but not visible",
            "multiple_selectors": "multiple matches (2)",
        }[state_kwarg]
    assert f"Browser login failed at {expected_stage}: {expected_reason}" in output.content
    assert "super-secret-password" not in output.content
    assert "test1" not in output.content


@pytest.mark.parametrize(
    ("state", "reason"),
    [
        ("disabled_selectors", "element is disabled"),
        ("unrelated_form_selectors", "control is not the submit for both login fields"),
    ],
)
def test_browser_login_rejects_unusable_form_submit(monkeypatch, state, reason) -> None:
    _install_fake_playwright(monkeypatch, **{state: ("button[type=submit]",)})
    output = module.browser_login_tool(AuthContextStore(), POLICY).handler(
        _base_args(), ToolContext("run", "call")
    )
    assert output.is_error
    assert f"login_submit: {reason}" in output.content


def test_browser_login_blocks_post_triggered_by_password_fill(monkeypatch) -> None:
    routes: list = []
    _install_fake_playwright(monkeypatch, post_during_fill=True, routes=routes)
    output = module.browser_login_tool(AuthContextStore(), POLICY).handler(
        _base_args(), ToolContext("run", "call")
    )
    assert output.is_error
    assert "session_verification" in output.content
    assert len(routes) == 2
    assert routes[0].aborted
    assert routes[1].aborted
    assert "super-secret-password" not in output.content


def test_browser_login_reports_failure_stage_without_leaking_exception_text(monkeypatch) -> None:
    def missing_dependency(args, policy, timeout, **kwargs):
        raise module.BrowserLoginError("dependency", "Playwright is not installed")

    monkeypatch.setattr(module, "_browser_login", missing_dependency)
    tool = module.browser_login_tool(AuthContextStore(), POLICY)
    base_call = {
        "url": LOGIN,
        "user_id": "test1",
        "password": "secret-password",
        "context_id": "test",
    }
    output = tool.handler(base_call, ToolContext("run", "call"))
    assert output.is_error
    assert "dependency: Playwright is not installed" in output.content

    def unsafe_exception(args, policy, timeout, **kwargs):
        raise RuntimeError("password=private-secret")

    monkeypatch.setattr(module, "_browser_login", unsafe_exception)
    output = tool.handler(base_call, ToolContext("run", "call"))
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
        "Browser login failed at session_token: "
        "configured storage entry lacks a valid token field"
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


def test_browser_login_indexes_password_token_and_set_cookie_for_parent_run(monkeypatch):
    _install_fake_playwright(
        monkeypatch, token="jwt-secret-token",
        response_set_cookie="sid=browser-cookie-123; Path=/; HttpOnly",
    )
    transactions = TransactionStore()
    transactions.bind_worker("login-worker", "main", "login")
    auth = AuthContextStore()
    tool = module.browser_login_tool(auth, POLICY, transactions)
    output = tool.handler(_base_args(), ToolContext("login-worker", "call"))
    assert not output.is_error
    assert transactions.run_secret_index_state("login-worker") == (True, 0)
    transactions.discard("login-worker")
    transactions.bind_worker("later-worker", "main", "inventory")
    for secret in ("super-secret-password", "jwt-secret-token", "browser-cookie-123"):
        assert transactions.candidate_contains_run_secret(
            "later-worker", f"/api/{secret}/accounts"
        ) is True
        assert secret not in output.content


def test_browser_login_marks_unparseable_set_cookie_as_unattested(monkeypatch):
    _install_fake_playwright(monkeypatch, response_set_cookie="malformed-cookie")
    transactions = TransactionStore()
    transactions.bind_worker("login-worker", "main", "login")
    output = module.browser_login_tool(
        AuthContextStore(), POLICY, transactions
    ).handler(_base_args(), ToolContext("login-worker", "call"))
    assert not output.is_error
    assert transactions.run_secret_index_state("login-worker") == (False, 0)


def test_browser_login_recovers_unique_new_storage_entry_without_leaking_it(monkeypatch):
    _install_fake_playwright(
        monkeypatch,
        storage_entries={"observed-app-auth": {"accessToken": "jwt-secret-token"}},
    )
    auth = AuthContextStore()
    output = module.browser_login_tool(auth, POLICY).handler(
        _base_args(storage_key="wrong-key"), ToolContext("run", "call")
    )
    assert not output.is_error
    assert json.loads(output.content)["auth_context_id"] == "run-test"
    assert "observed-app-auth" not in output.content
    assert "jwt-secret-token" not in output.content


@pytest.mark.parametrize(
    ("entries", "expected_count"),
    [
        ({"a": {"accessToken": "one"}, "b": {"accessToken": "two"}}, 2),
        ({"a": {"otherField": "one"}}, 0),
    ],
)
def test_browser_login_fails_closed_on_ambiguous_or_missing_field(
    monkeypatch, entries, expected_count,
):
    _install_fake_playwright(monkeypatch, storage_entries=entries)
    auth = AuthContextStore()
    output = module.browser_login_tool(auth, POLICY).handler(
        _base_args(storage_key="wrong-key"), ToolContext("run", "call")
    )
    assert output.is_error
    diagnostic = json.loads(output.content.split("diagnostic: ", 1)[1])
    assert diagnostic["storage_candidate_count"] == expected_count
    assert diagnostic["approved_login_post_count"] == 1
    assert not auth.exists("run-test")
    assert "one" not in output.content and "two" not in output.content


def test_browser_login_does_not_reuse_unchanged_prelogin_token(monkeypatch):
    entry = {"accessToken": "stale-token"}
    _install_fake_playwright(
        monkeypatch, storage_before={"auth": entry}, storage_entries={"auth": entry},
    )
    auth = AuthContextStore()
    output = module.browser_login_tool(auth, POLICY).handler(
        _base_args(), ToolContext("run", "call")
    )
    assert output.is_error
    assert not auth.exists("run-test")
    assert "stale-token" not in output.content


def test_browser_login_rejects_failed_post_even_with_token_candidate(monkeypatch):
    _install_fake_playwright(
        monkeypatch, post_response_status=401,
        storage_entries={"new-key": {"accessToken": "secret-token"}},
    )
    auth = AuthContextStore()
    output = module.browser_login_tool(auth, POLICY).handler(
        _base_args(storage_key="wrong-key"), ToolContext("run", "call")
    )
    assert output.is_error
    assert "approved login POST did not return success" in output.content
    assert "secret-token" not in output.content
    assert not auth.exists("run-test")


def test_browser_login_rejects_later_second_candidate(monkeypatch):
    one = {"a": {"accessToken": "one"}}
    _install_fake_playwright(
        monkeypatch, storage_entries=one,
        late_storage_entries={**one, "b": {"accessToken": "two"}},
    )
    auth = AuthContextStore()
    output = module.browser_login_tool(auth, POLICY).handler(
        _base_args(storage_key="wrong-key"), ToolContext("run", "call")
    )
    assert output.is_error
    assert "ambiguous" in output.content
    assert not auth.exists("run-test")


@pytest.mark.parametrize(
    ("perform_post", "post_status", "key_present", "field_present", "expected_count"),
    [
        (False, None, False, False, 0),
        (True, 401, False, False, 1),
        (True, 200, False, False, 1),
        (True, 200, True, False, 1),
        (True, 200, True, True, 1),
    ],
)
def test_browser_login_timeout_emits_only_bounded_diagnostic(
    monkeypatch, perform_post, post_status, key_present, field_present, expected_count,
):
    _install_fake_playwright(
        monkeypatch, perform_post=perform_post,
        post_response_status=post_status, wait_for_token=False,
        storage_key_present=key_present, token_field_present=field_present,
        response_set_cookie="sid=private-cookie-token; Path=/; HttpOnly",
    )
    auth = AuthContextStore()
    output = module.browser_login_tool(auth, POLICY, TransactionStore()).handler(
        _base_args(), ToolContext("run", "call", timeout_s=30),
    )
    assert output.is_error
    if perform_post and post_status != 401:
        assert "Browser login failed at session_token: TimeoutError" in output.content
    else:
        assert "Browser login failed at session_verification" in output.content
    diagnostic = json.loads(output.content.split("diagnostic: ", 1)[1])
    assert diagnostic["approved_login_post_count"] == expected_count
    assert diagnostic["login_post_response_status"] == post_status
    token_waited = perform_post and post_status != 401
    assert diagnostic["session_storage_key_present"] is (
        key_present if token_waited else None
    )
    assert diagnostic["token_field_present"] is (
        field_present if token_waited else None
    )
    assert diagnostic["timeout_type"] == ("TimeoutError" if post_status != 401 else None)
    if token_waited:
        assert type(diagnostic["stage_durations_ms"]["session_token_wait"]) is int
    assert "super-secret-password" not in output.content
    assert "jwt-secret-token" not in output.content
    assert "private-cookie-token" not in output.content
    assert "accessToken" not in output.content
    assert not auth.exists("run-test")


def test_wrong_aad_login_url_reports_observed_blocked_transport_and_stops_repeat(
    monkeypatch,
) -> None:
    actual_post = ORIGIN + "/api/auth/login/password"
    routes = []
    _install_fake_playwright(
        monkeypatch,
        post_url=actual_post,
        prerequisite_get_url=ORIGIN + "/api/security/e2e-keys?secret=never-log-this",
        prerequisite_get_status=503,
        routes=routes,
    )
    auth = AuthContextStore()
    tool = module.browser_login_tool(auth, POLICY)
    first = tool.handler(_base_args(), ToolContext("run", "first"))
    assert first.is_error
    diagnostic = json.loads(first.content.split("diagnostic: ", 1)[1])
    assert diagnostic["submit_started"] is True
    assert diagnostic["attempted_post_count"] == 1
    assert diagnostic["approved_login_post_count"] == 0
    assert diagnostic["blocked_requests"] == [{
        "method": "POST", "path": "/api/auth/login/password",
        "reason": "unexpected_post_target", "phase": "after_submit",
        "query_present": False,
    }]
    assert diagnostic["get_responses"] == [{
        "method": "GET", "path": "/api/security/e2e-keys", "status": 503,
    }]
    assert "never-log-this" not in first.content
    assert "super-secret-password" not in first.content
    assert not auth.exists("run-test")
    assert sum(route.request.method == "POST" and not route.aborted for route in routes) == 0

    prior_count = len(routes)
    repeated = tool.handler(_base_args(context_id="again"), ToolContext("run", "second"))
    assert repeated.is_error
    assert "same endpoint and selectors" in repeated.content
    assert len(routes) == prior_count

    corrected = tool.handler(
        _base_args(url=actual_post, context_id="corrected"),
        ToolContext("run", "corrected"),
    )
    assert not corrected.is_error, corrected.content
    assert auth.exists("run-corrected")
    assert sum(route.request.method == "POST" and not route.aborted for route in routes) == 1


def test_dynamic_post_path_is_redacted_and_activation_ambiguity_does_not_retry(
    monkeypatch,
) -> None:
    routes = []
    _install_fake_playwright(
        monkeypatch, post_url=ORIGIN + "/api/auth/login/password/shortsecret?token=private",
        routes=routes,
    )
    tool = module.browser_login_tool(AuthContextStore(), POLICY)
    output = tool.handler(_base_args(), ToolContext("run", "first"))
    assert output.is_error
    diagnostic = json.loads(output.content.split("diagnostic: ", 1)[1])
    assert diagnostic["blocked_requests"][0]["path"] == "[redacted]"
    assert diagnostic["blocked_requests"][0]["query_present"] is True
    assert "shortsecret" not in output.content
    assert "private" not in output.content

    _install_fake_playwright(monkeypatch, multiple_selectors={"#password-tab"}, routes=routes)
    ambiguous_args = _base_args(form_activation_selector="#password-tab")
    ambiguous = tool.handler(ambiguous_args, ToolContext("run", "ambiguous"))
    assert ambiguous.is_error
    assert "multiple matches" in ambiguous.content
    previous = len(routes)
    repeated = tool.handler(
        {**ambiguous_args, "context_id": "ambiguous-retry"},
        ToolContext("run", "ambiguous-retry"),
    )
    assert repeated.is_error
    assert len(routes) == previous


@pytest.mark.parametrize(
    "activation_key", ["form_activation_selector", "form_activation_selectors"]
)
def test_login_narrows_ambiguous_plain_text_to_unique_exact_tab(
    monkeypatch, activation_key,
) -> None:
    broad = "text=아이디·비밀번호"
    exact = 'button[role="tab"]:text-is("아이디·비밀번호")'
    actions: list[str] = []
    routes: list = []
    _install_fake_playwright(
        monkeypatch, activation_selector=exact,
        multiple_selectors={broad}, visible_selectors={broad, exact},
        actions=actions, routes=routes,
    )
    value = broad if activation_key == "form_activation_selector" else [broad]
    output = module.browser_login_tool(AuthContextStore(), POLICY).handler(
        _base_args(**{activation_key: value}), ToolContext("run", "narrowed"),
    )
    assert not output.is_error, output.content
    assert f"click:{exact}" in actions
    assert sum(route.request.method == "POST" and not route.aborted for route in routes) == 1


@pytest.mark.parametrize("unavailable", ["multiple", "hidden", "disabled"])
def test_login_rejects_ambiguous_or_unavailable_exact_tab_without_post(
    monkeypatch, unavailable,
) -> None:
    broad = "text=아이디·비밀번호"
    exact = 'button[role="tab"]:text-is("아이디·비밀번호")'
    actions: list[str] = []
    routes: list = []
    _install_fake_playwright(
        monkeypatch, activation_selector=exact,
        multiple_selectors={broad, exact} if unavailable == "multiple" else {broad},
        hidden_selectors={exact} if unavailable == "hidden" else (),
        visible_selectors={broad, exact},
        disabled_selectors={exact} if unavailable == "disabled" else (),
        actions=actions, routes=routes,
    )
    output = module.browser_login_tool(AuthContextStore(), POLICY).handler(
        _base_args(form_activation_selector=broad), ToolContext("run", "unavailable"),
    )
    assert output.is_error
    assert "multiple matches" in output.content
    assert actions == []
    assert all(route.request.method != "POST" for route in routes)


def test_ordered_ambiguous_activation_is_not_retried_across_workers(
    monkeypatch,
) -> None:
    store = TransactionStore()
    store.bind_worker("worker-one", "planner-run")
    store.bind_worker("worker-two", "planner-run")
    auth = AuthContextStore()
    tool = module.browser_login_tool(auth, POLICY, store)
    original_login = module._browser_login
    launches: list[str] = []

    def counted_login(args, policy, timeout, **kwargs):
        launches.append(args["form_activation_selectors"][0])
        return original_login(args, policy, timeout, **kwargs)

    monkeypatch.setattr(module, "_browser_login", counted_login)
    _install_fake_playwright(
        monkeypatch,
        activation_sequence=("#password-tab",),
        multiple_selectors={"#password-tab"},
    )
    ambiguous = _base_args(form_activation_selectors=["#password-tab"])
    first = tool.handler(ambiguous, ToolContext("worker-one", "first"))
    assert first.is_error
    assert "activation selector matched 2 controls" in first.content
    assert launches == ["#password-tab"]

    repeated = tool.handler(
        {**ambiguous, "context_id": "again"},
        ToolContext("worker-two", "repeat"),
    )
    assert repeated.is_error
    assert "same endpoint and selectors" in repeated.content
    assert launches == ["#password-tab"]

    _install_fake_playwright(
        monkeypatch, activation_sequence=("#unique-password-tab",),
    )
    corrected = tool.handler(
        _base_args(form_activation_selectors=["#unique-password-tab"],
                   context_id="corrected"),
        ToolContext("worker-two", "corrected"),
    )
    assert not corrected.is_error, corrected.content
    assert launches == ["#password-tab", "#unique-password-tab"]


class _LocalServer(socketserver.ThreadingMixIn, http.server.HTTPServer):
    daemon_threads = True
    allow_reuse_address = True


def _start_local_login_app(*, submit_variant="button", nesting_depth=0,
                           api_wrapper=False, duplicate_tab_label=False,
                           submit_enable_delay_ms=None):
    expected_user = "test1"
    expected_password = "fixture1!@"
    issued_token = "live-test-bearer-token-991"
    account_payload = {"account_id": "acct-test1-001", "user_id": expected_user}

    login_html = """<!doctype html>
<html lang="ko">
  <head><meta charset="utf-8"><title>Local Login</title></head>
  <body>
    <button type="button" id="global-login">로그인</button>
    <div role="tablist">
      <button type="button" role="tab" id="open-password-tab">아이디·비밀번호</button>
    </div>
    <form id="password-form" hidden>
      <input id="login-user-id" name="username" type="text" />
      <input id="login-password" name="password" type="password" />
      <button id="login-submit" type="submit">로그인</button>
    </form>
    <script>
      const tab = document.getElementById("open-password-tab");
      const form = document.getElementById("password-form");
      tab.addEventListener("click", () => {
        form.hidden = false;
      });
      form.addEventListener("submit", async (event) => {
        event.preventDefault();
        const userId = document.getElementById("login-user-id").value;
        const password = document.getElementById("login-password").value;
        const resp = await fetch("/auth/login/password", {
          method: "POST",
          headers: { "Content-Type": "application/json" },
          body: JSON.stringify({ user_id: userId, password }),
        });
        if (!resp.ok) return;
        const data = await resp.json();
        sessionStorage.setItem(
          "labbit.tokens",
          JSON.stringify({ accessToken: data.accessToken })
        );
      });
    </script>
  </body>
</html>
"""
    if duplicate_tab_label:
        login_html = login_html.replace(
            '<form id="password-form" hidden>',
            '<p>아이디·비밀번호</p><form id="password-form" hidden>',
        )
    if api_wrapper:
        login_html = login_html.replace(
            'const resp = await fetch("/auth/login/password", {',
            'const cryptoAdditionalData = "POST /auth/login/password";\n'
            '        const resp = await fetch("/api" + "/auth/login/password", {',
        )
    expected_login_path = (
        "/api/auth/login/password" if api_wrapper else "/auth/login/password"
    )
    submit_html = '<button id="login-submit" type="submit">로그인</button>'
    if submit_variant == "input":
        login_html = login_html.replace(
            submit_html, '<input id="login-submit" type="submit" value="로그인" />'
        )
    elif submit_variant == "external":
        login_html = login_html.replace(submit_html, "")
        login_html = login_html.replace(
            "</form>",
            '</form><button id="login-submit" type="submit" '
            'form="password-form">로그인</button>',
        )
    if nesting_depth:
        login_html = login_html.replace(
            '<form id="password-form" hidden>',
            "<div>" * nesting_depth + '<form id="password-form" hidden>',
        ).replace("</form>", "</form>" + "</div>" * nesting_depth)
    if submit_enable_delay_ms is not None:
        login_html = login_html.replace(
            '<button id="login-submit" type="submit">',
            '<button id="login-submit" type="submit" disabled>',
        )
        login_html = login_html.replace(
            'form.addEventListener("submit", async (event) => {',
            f'''const submit = document.getElementById("login-submit");
      const user = document.getElementById("login-user-id");
      const password = document.getElementById("login-password");
      let enableTimer = null;
      function maybeEnable() {{
        if (user.value && password.value && enableTimer === null &&
            {submit_enable_delay_ms} >= 0) {{
          enableTimer = setTimeout(() => {{ submit.disabled = false; }},
                                   {submit_enable_delay_ms});
        }}
      }}
      user.addEventListener("input", maybeEnable);
      password.addEventListener("input", maybeEnable);
      form.addEventListener("submit", async (event) => {{''',
        )

    class Handler(http.server.BaseHTTPRequestHandler):
        protocol_version = "HTTP/1.1"

        def log_message(self, *args) -> None:
            return

        def _send_bytes(self, status: int, content_type: str, data: bytes) -> None:
            self.send_response(status)
            self.send_header("Content-Type", content_type)
            self.send_header("Content-Length", str(len(data)))
            self.send_header("Connection", "close")
            self.end_headers()
            self.wfile.write(data)

        def do_GET(self) -> None:  # noqa: N802
            if self.path == "/login":
                self._send_bytes(200, "text/html; charset=utf-8", login_html.encode("utf-8"))
                return
            if self.path == "/api/me":
                auth = self.headers.get("Authorization")
                if auth != f"Bearer {issued_token}":
                    self._send_bytes(
                        401,
                        "application/json",
                        json.dumps({"error": "unauthorized"}).encode("utf-8"),
                    )
                    return
                self._send_bytes(
                    200,
                    "application/json",
                    json.dumps(account_payload).encode("utf-8"),
                )
                return
            if self.path == "/api/users/me":
                if self.headers.get("Authorization") != f"Bearer {issued_token}":
                    self._send_bytes(401, "application/json", b'{"error":"unauthorized"}')
                    return
                self._send_bytes(
                    200, "application/json", json.dumps({"id": expected_user}).encode("utf-8")
                )
                return
            self._send_bytes(404, "application/json", b'{"error":"not_found"}')

        def do_POST(self) -> None:  # noqa: N802
            server.post_count += 1
            if self.path != expected_login_path:
                self._send_bytes(404, "application/json", b'{"error":"not_found"}')
                return
            length = int(self.headers.get("Content-Length", "0"))
            raw = self.rfile.read(length) if length > 0 else b"{}"
            payload = json.loads(raw.decode("utf-8"))
            if (
                payload.get("user_id") != expected_user
                or payload.get("password") != expected_password
            ):
                self._send_bytes(401, "application/json", b'{"error":"invalid_credentials"}')
                return
            self._send_bytes(
                200,
                "application/json",
                json.dumps({"accessToken": issued_token}).encode("utf-8"),
            )

    server = _LocalServer(("127.0.0.1", 0), Handler)
    server.post_count = 0
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()
    return server, thread, expected_user, expected_password, issued_token


@pytest.mark.parametrize(
    ("enable_delay_ms", "should_login"), [(450, True), (-1, False)],
)
def test_live_reference_login_waits_for_disabled_submit_only_after_fields(
    monkeypatch, enable_delay_ms, should_login,
) -> None:
    from base_harness.config import CredentialReference

    _require_local_chromium()
    monkeypatch.setenv("NO_PROXY", "127.0.0.1,localhost")
    monkeypatch.setenv("no_proxy", "127.0.0.1,localhost")
    server, thread, user_id, password, _ = _start_local_login_app(
        submit_enable_delay_ms=enable_delay_ms,
    )
    try:
        origin = f"http://127.0.0.1:{server.server_address[1]}"
        policy = PolicyConfig(allowed_hosts=(f"127.0.0.1:{server.server_address[1]}",))
        refs = {"fixture": CredentialReference("fixture", user_id, password, origin)}
        auth = AuthContextStore()
        output = module.browser_login_tool(
            auth, policy, login_credentials=refs,
        ).handler({
            "url": origin + "/auth/login/password",
            "page_url": origin + "/login",
            "credential_id": "fixture",
            "user_selector": "#login-user-id",
            "password_selector": "#login-password",
            "submit_selector": "#login-submit",
            "form_activation_selector": "#open-password-tab",
            "storage_key": "labbit.tokens",
            "token_field": "accessToken",
            "context_id": "disabled-submit",
            "method": "POST",
        }, ToolContext("run-disabled-submit", "call", timeout_s=18))
        if should_login:
            assert not output.is_error, output.content
            assert server.post_count == 1
            assert auth.exists("run-disabled-submit-disabled-submit")
        else:
            assert output.is_error
            assert "login_submit: element is disabled" in output.content
            assert server.post_count == 0
    finally:
        server.shutdown()
        thread.join(timeout=5)
        server.server_close()


def test_live_login_distinguishes_crypto_aad_from_actual_api_post(monkeypatch) -> None:
    monkeypatch.setenv("NO_PROXY", "127.0.0.1,localhost")
    monkeypatch.setenv("no_proxy", "127.0.0.1,localhost")
    server, thread, user_id, password, _ = _start_local_login_app(api_wrapper=True)
    try:
        base_url = f"http://127.0.0.1:{server.server_address[1]}"
        policy = PolicyConfig(allowed_hosts=(f"127.0.0.1:{server.server_address[1]}",))
        auth = AuthContextStore()
        tool = module.browser_login_tool(auth, policy)
        args = {
            "url": f"{base_url}/auth/login/password",
            "page_url": f"{base_url}/login",
            "user_id": user_id,
            "password": password,
            "user_selector": "#login-user-id",
            "password_selector": "#login-password",
            "submit_selector": "#login-submit",
            "form_activation_selector": "#open-password-tab",
            "storage_key": "labbit.tokens",
            "token_field": "accessToken",
            "context_id": "wrong",
            "method": "POST",
        }
        wrong = tool.handler(args, ToolContext("run", "wrong", timeout_s=25))
        assert wrong.is_error
        diagnostic = json.loads(wrong.content.split("diagnostic: ", 1)[1])
        assert diagnostic["approved_login_post_count"] == 0
        assert diagnostic["blocked_requests"] == [{
            "method": "POST", "path": "/api/auth/login/password",
            "reason": "unexpected_post_target", "phase": "after_submit",
            "query_present": False,
        }]
        assert server.post_count == 0
        assert password not in wrong.content

        corrected = tool.handler(
            {**args, "url": f"{base_url}/api/auth/login/password",
             "context_id": "corrected"},
            ToolContext("run", "corrected", timeout_s=25),
        )
        assert not corrected.is_error, corrected.content
        assert server.post_count == 1
        assert auth.exists("run-corrected")
    finally:
        server.shutdown()
        server.server_close()
        thread.join(timeout=5)


@pytest.mark.parametrize(
    ("submit_variant", "nesting_depth"),
    [("input", 30), ("external", 0)],
)
def test_live_inspect_and_login_support_form_submit_variants(
    monkeypatch, submit_variant, nesting_depth
) -> None:
    monkeypatch.setenv("NO_PROXY", "127.0.0.1,localhost")
    monkeypatch.setenv("no_proxy", "127.0.0.1,localhost")
    server, thread, user_id, password, _ = _start_local_login_app(
        submit_variant=submit_variant, nesting_depth=nesting_depth
    )
    try:
        port = server.server_address[1]
        base_url = f"http://127.0.0.1:{port}"
        policy = PolicyConfig(allowed_hosts=(f"127.0.0.1:{port}",))
        inspected = prepare_e2e_body_tool(policy).handler(
            {
                "mode": "inspect", "page_url": f"{base_url}/login",
                "form_activation_selector": "#open-password-tab",
            },
            ToolContext("run", "inspect", timeout_s=25),
        )
        assert not inspected.is_error, inspected.content
        submit = next(
            item for item in json.loads(inspected.content)["controls"]
            if item["id"] == "login-submit"
        )
        assert submit["form_selector"]
        assert 0 < len(submit["submit_selector"]) <= 200
        assert submit["submit_match_count"] == 1
        assert server.post_count == 0
        assert password not in inspected.content

        result = module.browser_login_tool(AuthContextStore(), policy).handler(
            {
                "url": f"{base_url}/auth/login/password",
                "page_url": f"{base_url}/login",
                "user_id": user_id,
                "password": password,
                "user_selector": "css=#login-user-id",
                "password_selector": 'xpath=//input[@id="login-password"]',
                "submit_selector": submit["submit_selector"],
                "form_activation_selector": "#open-password-tab",
                "storage_key": "labbit.tokens",
                "token_field": "accessToken",
                "context_id": "variant",
                "method": "POST",
            },
            ToolContext("run", "login", timeout_s=25),
        )
        assert not result.is_error, result.content
        assert server.post_count == 1
    finally:
        server.shutdown()
        server.server_close()
        thread.join(timeout=5)


def test_live_inspect_scopes_duplicate_login_buttons_and_login_rejects_ambiguity(
    monkeypatch,
) -> None:
    monkeypatch.setenv("NO_PROXY", "127.0.0.1,localhost")
    monkeypatch.setenv("no_proxy", "127.0.0.1,localhost")
    server, thread, user_id, password, _ = _start_local_login_app()
    try:
        port = server.server_address[1]
        base_url = f"http://127.0.0.1:{port}"
        policy = PolicyConfig(allowed_hosts=(f"127.0.0.1:{port}",))
        inspected = prepare_e2e_body_tool(policy).handler(
            {
                "mode": "inspect",
                "page_url": f"{base_url}/login",
                "form_activation_selector": "#open-password-tab",
            },
            ToolContext("run", "inspect", timeout_s=25),
        )
        assert not inspected.is_error, inspected.content
        controls = json.loads(inspected.content)["controls"]
        login_buttons = [item for item in controls if item["text"] == "로그인"]
        assert len(login_buttons) == 2
        submit = next(item for item in login_buttons if item["id"] == "login-submit")
        assert submit["form_selector"]
        assert submit["submit_selector"].startswith(submit["form_selector"] + " >> ")
        assert submit["submit_match_count"] == 1
        assert next(item for item in login_buttons if item["id"] == "global-login")[
            "submit_selector"
        ] == ""
        assert server.post_count == 0
        assert password not in inspected.content

        args = {
            "url": f"{base_url}/auth/login/password",
            "page_url": f"{base_url}/login",
            "user_id": user_id,
            "password": password,
            "user_selector": "#login-user-id",
            "password_selector": "#login-password",
            "submit_selector": "button:has-text('로그인')",
            "form_activation_selector": "#open-password-tab",
            "storage_key": "labbit.tokens",
            "token_field": "accessToken",
            "context_id": "ambiguous",
            "method": "POST",
        }
        result = module.browser_login_tool(AuthContextStore(), policy).handler(
            args, ToolContext("run", "ambiguous", timeout_s=25)
        )
        assert result.is_error
        assert "login_submit: multiple matches (2)" in result.content
        assert server.post_count == 0

        scoped = module.browser_login_tool(AuthContextStore(), policy).handler(
            {**args, "submit_selector": submit["submit_selector"], "context_id": "scoped"},
            ToolContext("run", "scoped", timeout_s=25),
        )
        assert not scoped.is_error, scoped.content
        assert server.post_count == 1
    finally:
        server.shutdown()
        server.server_close()
        thread.join(timeout=5)


def test_live_ambiguous_plain_text_uses_unique_password_tab(monkeypatch) -> None:
    monkeypatch.setenv("NO_PROXY", "127.0.0.1,localhost")
    monkeypatch.setenv("no_proxy", "127.0.0.1,localhost")
    server, thread, user_id, password, _ = _start_local_login_app(
        duplicate_tab_label=True
    )
    try:
        base_url = f"http://127.0.0.1:{server.server_address[1]}"
        policy = PolicyConfig(allowed_hosts=(f"127.0.0.1:{server.server_address[1]}",))
        broad = "text=아이디·비밀번호"
        inspected = prepare_e2e_body_tool(policy).handler(
            {"mode": "inspect", "page_url": f"{base_url}/login",
             "form_activation_selector": broad},
            ToolContext("inspect", "call", timeout_s=20.0),
        )
        assert not inspected.is_error, inspected.content
        inspected_inputs = json.loads(inspected.content)["inputs"]
        assert any(field["id"] == "login-user-id" for field in inspected_inputs)
        assert server.post_count == 0

        logged_in = module.browser_login_tool(AuthContextStore(), policy).handler(
            {
                "url": f"{base_url}/auth/login/password",
                "page_url": f"{base_url}/login",
                "user_id": user_id,
                "password": password,
                "user_selector": "#login-user-id",
                "password_selector": "#login-password",
                "submit_selector": "#login-submit",
                "form_activation_selector": broad,
                "storage_key": "labbit.tokens",
                "token_field": "accessToken",
                "context_id": "local-unique-tab",
                "method": "POST",
            },
            ToolContext("login", "call", timeout_s=20.0),
        )
        assert not logged_in.is_error, logged_in.content
        assert server.post_count == 1
    finally:
        server.shutdown()
        thread.join(timeout=5)
        server.server_close()


def test_live_local_browser_login_and_auth_context_handoff(monkeypatch) -> None:
    monkeypatch.setenv("NO_PROXY", "127.0.0.1,localhost")
    monkeypatch.setenv("no_proxy", "127.0.0.1,localhost")
    server, thread, user_id, password, issued_token = _start_local_login_app()
    try:
        port = server.server_address[1]
        base_url = f"http://127.0.0.1:{port}"
        policy = PolicyConfig(allowed_hosts=(f"127.0.0.1:{port}",))
        auth_store = AuthContextStore()
        login_tool = module.browser_login_tool(auth_store, policy)

        base_live_args = {
            "url": f"{base_url}/auth/login/password",
            "page_url": f"{base_url}/login",
            "user_id": user_id,
            "password": password,
            "user_selector": "#login-user-id",
            "password_selector": "#login-password",
            "submit_selector": "#login-submit",
            "storage_key": "labbit.tokens",
            "token_field": "accessToken",
            "context_id": "test1_ctx",
            "method": "POST",
        }

        hidden_fail = login_tool.handler(
            {**base_live_args, "context_id": "diag_hidden"},
            ToolContext("diag-hidden", "call", timeout_s=5.0),
        )
        assert hidden_fail.is_error
        assert (
            "Browser login failed at login_user_input: "
            "TimeoutError (element present but not visible)"
        ) in hidden_fail.content
        assert password not in hidden_fail.content

        missing_fail = login_tool.handler(
            {
                **base_live_args,
                "form_activation_selector": "#open-password-tab",
                "user_selector": "#nonexistent-user",
                "context_id": "diag_missing",
            },
            ToolContext("diag-missing", "call", timeout_s=5.0),
        )
        assert missing_fail.is_error
        assert (
            "Browser login failed at login_user_input: "
            "TimeoutError (element not found)"
        ) in missing_fail.content
        assert password not in missing_fail.content

        multiple_fail = login_tool.handler(
            {
                **base_live_args,
                "form_activation_selector": "#open-password-tab",
                "user_selector": "input",
                "context_id": "diag_multiple",
            },
            ToolContext("diag-multiple", "call", timeout_s=5.0),
        )
        assert multiple_fail.is_error
        assert "Browser login failed at login_user_input:" in multiple_fail.content
        assert "(multiple matches (2))" in multiple_fail.content
        assert password not in multiple_fail.content

        login_output = login_tool.handler(
            {**base_live_args, "form_activation_selector": "#open-password-tab"},
            ToolContext("run1", "login_call", timeout_s=20.0),
        )
        assert not login_output.is_error, login_output.content
        assert issued_token not in login_output.content
        assert password not in login_output.content
        login_payload = json.loads(login_output.content)
        assert login_payload["authenticated"] is True
        auth_context_id = login_payload["auth_context_id"]
        assert auth_context_id == "run1-test1_ctx"

        tx_store = TransactionStore()
        tools = http_tools(tx_store, ToolLimits(), auth_store=auth_store)
        http_request = next(t for t in tools if t.name == "http_request")
        http_extract = next(t for t in tools if t.name == "http_extract")

        unauth_output = http_request.handler(
            {"url": f"{base_url}/api/me"},
            ToolContext("run1", "me_unauth"),
        )
        assert not unauth_output.is_error
        unauth_record = tx_store.get("run1", "me_unauth")
        assert unauth_record is not None
        assert unauth_record["response"]["status"] == 401
        assert "acct-test1-001" not in unauth_record["response"]["body"]["text"]

        before_identity = http_request.handler(
            {"url": f"{base_url}/api/me", "auth_context_id": auth_context_id},
            ToolContext("run1", "me_before_identity"),
        )
        assert before_identity.is_error
        before_record = tx_store.get("run1", "me_before_identity")
        assert before_record is not None
        assert before_record["execution"]["error"] == (
            "AuthContextError: identity GET is required before account reuse"
        )

        identity_output = http_request.handler(
            {"url": f"{base_url}/api/users/me", "auth_context_id": auth_context_id},
            ToolContext("run1", "identity"),
        )
        assert not identity_output.is_error, identity_output.content
        assert tx_store.get("run1", "identity")["response"]["status"] == 200
        auth_store.verify_account(
            "run1", base_url, user_id, auth_context_id,
            principal_id=user_id, proof_id="run1:identity",
        )

        auth_output = http_request.handler(
            {"url": f"{base_url}/api/me", "auth_context_id": auth_context_id},
            ToolContext("run1", "me_auth"),
        )
        assert not auth_output.is_error, auth_output.content
        assert issued_token not in auth_output.content
        assert password not in auth_output.content
        auth_record = tx_store.get("run1", "me_auth")
        assert auth_record is not None
        assert auth_record["response"]["status"] == 200

        acct_extract = http_extract.handler(
            {"transaction_id": "me_auth", "part": "json", "pointer": "/account_id"},
            ToolContext("run1", "extract_acct"),
        )
        user_extract = http_extract.handler(
            {"transaction_id": "me_auth", "part": "json", "pointer": "/user_id"},
            ToolContext("run1", "extract_user"),
        )
        assert not acct_extract.is_error and json.loads(acct_extract.content) == "acct-test1-001"
        assert not user_extract.is_error and json.loads(user_extract.content) == "test1"
    finally:
        server.shutdown()
        server.server_close()
        thread.join(timeout=3.0)


def test_browser_login_records_e2e_observation_on_success_and_401_failure(monkeypatch) -> None:
    import hashlib

    cipher = hashlib.sha256(b"pass-secret").hexdigest()
    body = json.dumps({"userId": "test1", "encryptedPassword": cipher}).encode("utf-8")

    # 1) Success records field_verdicts + e2e_observation
    _install_fake_playwright(monkeypatch, post_body=body)
    ok_out = module.browser_login_tool(AuthContextStore(), POLICY).handler(
        _base_args(password="pass-secret"), ToolContext("run", "ok-call")
    )
    assert not ok_out.is_error
    ok_data = json.loads(ok_out.content)
    assert ok_data["e2e_observation"] == {
        "url": LOGIN,
        "fields": [
            {"selector": "#username", "verdict": "plain"},
            {"selector": "#password", "verdict": "transformed"},
        ],
    }

    # 2) Approved POST returning 401 still records e2e_observation in diagnostic
    _install_fake_playwright(monkeypatch, post_body=body, post_response_status=401)
    fail_out = module.browser_login_tool(AuthContextStore(), POLICY).handler(
        _base_args(password="pass-secret"), ToolContext("run", "fail-call")
    )
    assert fail_out.is_error
    diag = json.loads(fail_out.content.split("diagnostic: ", 1)[1])
    assert diag["approved_login_post_count"] == 1
    assert diag["e2e_observation"] == {
        "url": LOGIN,
        "fields": [
            {"selector": "#username", "verdict": "plain"},
            {"selector": "#password", "verdict": "transformed"},
        ],
    }

    # 3) unexpected_post_target (unapproved POST) does NOT record e2e_observation
    _install_fake_playwright(
        monkeypatch, post_url=ORIGIN + "/api/other/login", post_body=body
    )
    blocked_out = module.browser_login_tool(AuthContextStore(), POLICY).handler(
        _base_args(password="pass-secret"), ToolContext("run", "blocked-call")
    )
    assert blocked_out.is_error
    blocked_diag = json.loads(blocked_out.content.split("diagnostic: ", 1)[1])
    assert blocked_diag["approved_login_post_count"] == 0
    assert "e2e_observation" not in blocked_diag


def test_browser_login_n1_verdict_exception_does_not_block_approved_post(monkeypatch) -> None:
    routes: list = []
    _install_fake_playwright(
        monkeypatch,
        routes=routes,
        post_body=b'{"userId":"test1","password":"secret"}',
    )
    monkeypatch.setattr(
        module,
        "evaluate_e2e_verdict",
        lambda **kwargs: (_ for _ in ()).throw(RuntimeError("boom")),
    )
    out = module.browser_login_tool(AuthContextStore(), POLICY).handler(
        _base_args(password="secret"), ToolContext("run", "exc-call")
    )
    assert not out.is_error, out.content
    data = json.loads(out.content)
    assert data["authenticated"] is True
    assert data["e2e_verdict_error"] == "RuntimeError"
    assert data["e2e_observation"] == {
        "url": LOGIN,
        "fields": [
            {"selector": "#username", "verdict": "unknown"},
            {"selector": "#password", "verdict": "unknown"},
        ],
    }
    post_routes = [r for r in routes if r.request.method == "POST"]
    assert len(post_routes) == 1
    assert post_routes[0].aborted is False
    assert post_routes[0].continued is True


def test_browser_login_n6_description_states_diagnostic_path_is_not_approval() -> None:
    desc = module.browser_login_tool(AuthContextStore(), POLICY).description
    assert "do not request approval for that path or expose request secrets" in desc


def test_browser_login_n10_password_literal_preserves_observation_after_masking(
    monkeypatch, tmp_path
) -> None:
    import hashlib

    from base_harness.app import _ForwardingEventSink
    from base_harness.audit.jsonl import JsonlEventLog
    from base_harness.types import EventType, ToolCall, ToolResult, ToolStatus

    cipher = hashlib.sha256(b"password").hexdigest()
    _install_fake_playwright(
        monkeypatch,
        post_body=json.dumps({"userId": "test1", "encryptedPassword": cipher}).encode("utf-8"),
    )
    out = module.browser_login_tool(AuthContextStore(), POLICY).handler(
        _base_args(password="password"), ToolContext("run", "n10-call")
    )
    assert not out.is_error, out.content

    sink = _ForwardingEventSink(
        JsonlEventLog(tmp_path / "events.jsonl", "run"),
        "worker-1",
        None,
        known_secrets=lambda: ("password",),
    )
    call = ToolCall("n10-call", "browser_login", {})
    res = ToolResult("n10-call", "browser_login", ToolStatus.OK, out.content)
    sink.capture_tool_result(res, ToolContext("run", "n10-call"), call)
    sink.emit(
        EventType.TOOL_RESULT,
        step=1,
        call_id="n10-call",
        name="browser_login",
        status=ToolStatus.OK,
        content=out.content,
    )
    assert len(sink.e2e_observations) == 1
    assert [(f.selector, f.verdict) for f in sink.e2e_observations[0].fields] == [
        ("#username", "plain"),
        ("#password", "transformed"),
    ]
    assert "[masked]" in sink.records[-1]["data"]["preview"]


def _cred_refs():
    from base_harness.config import CredentialReference

    return {
        "test1": CredentialReference("test1", "test1", "fixture1!", ORIGIN),
        "test2": CredentialReference("test2", "user_two", "OtherSecret!5678", None),
    }


def _ref_args(**overrides):
    args = _base_args(credential_id="test1")
    args.pop("password", None)
    args.pop("user_id", None)
    args.update(overrides)
    return args


def test_credential_ref_inv8_schema_frozen_and_baseline_unchanged_without_refs() -> None:
    expected_baseline_parameters = {
        "type": "object",
        "properties": {
            "url": {"type": "string", "description": "Observed login POST endpoint"},
            "page_url": {"type": "string", "description": "Observed login page URL"},
            "form_activation_selector": {
                "type": "string",
                "minLength": 1,
                "maxLength": 200,
                "description": (
                    "Observed tab or button selector that reveals the login form, if needed"
                ),
            },
            "form_activation_selectors": {
                "type": "array",
                "items": {"type": "string", "minLength": 1, "maxLength": 200},
                "minItems": 1,
                "maxItems": 3,
                "description": "Observed controls to reveal the form, clicked in order",
            },
            "user_id": {"type": "string", "minLength": 1},
            "password": {"type": "string", "minLength": 1},
            "user_selector": {"type": "string", "minLength": 1, "maxLength": 200},
            "pre_click_selector": {
                "type": "string",
                "minLength": 1,
                "maxLength": 200,
                "description": (
                    "Optional selector to click before filling, such as a password-login tab"
                ),
            },
            "password_selector": {"type": "string", "minLength": 1, "maxLength": 200},
            "submit_selector": {"type": "string", "minLength": 1, "maxLength": 200},
            "storage_key": {"type": "string", "minLength": 1, "maxLength": 100},
            "token_field": {"type": "string", "minLength": 1, "maxLength": 100},
            "context_id": {"type": "string", "pattern": "^[A-Za-z0-9_-]{1,32}$"},
            "method": {"const": "POST"},
        },
        "required": [
            "url",
            "page_url",
            "user_id",
            "password",
            "user_selector",
            "password_selector",
            "submit_selector",
            "storage_key",
            "token_field",
            "context_id",
            "method",
        ],
        "additionalProperties": False,
    }
    baseline = module.browser_login_tool(AuthContextStore(), POLICY)
    assert baseline.parameters == expected_baseline_parameters
    assert "credential_id" not in baseline.description

    mutable = _cred_refs()
    with_refs = module.browser_login_tool(
        AuthContextStore(), POLICY, login_credentials=mutable
    )
    mutable["extra"] = mutable["test1"]
    assert with_refs.parameters["properties"]["credential_id"]["enum"] == ["test1", "test2"]
    assert "password" not in with_refs.parameters["required"]
    assert "user_id" not in with_refs.parameters["required"]
    assert "Use credential_id for operator-provided accounts" in with_refs.description


def test_credential_ref_inv1_args_unmodified_and_secret_absent_from_events(
    monkeypatch, tmp_path
) -> None:
    from base_harness.audit.jsonl import JsonlEventLog
    from base_harness.config import LoopLimits
    from base_harness.loop import AgentLoop
    from base_harness.model.scripted import ScriptedClient
    from base_harness.tools import DefaultToolExecutor, ToolRegistry
    from base_harness.types import FinishReason, Message, ModelResponse, ToolCall

    _install_fake_playwright(monkeypatch)
    refs = _cred_refs()
    secret = refs["test1"].password
    tx_store = TransactionStore()
    auth_store = AuthContextStore()
    tool = module.browser_login_tool(
        auth_store, POLICY, tx_store, login_credentials=refs
    )
    args = _ref_args()
    snapshot = dict(args)
    out = tool.handler(args, ToolContext("run-inv1", "call-1"))
    assert not out.is_error, out.content
    assert args == snapshot
    assert "password" not in args

    # Also verify through AgentLoop + DefaultPolicyGuard that TOOL_CALL, APPROVAL_USED,
    # and TOOL_RESULT events contain neither the secret nor a mutated arguments dict.
    registry = ToolRegistry()
    registry.register(tool)
    policy = PolicyConfig(
        allowed_hosts=("bank.test",),
        approvals=(Approval("app-1", "browser_login", "POST", LOGIN, max_calls=2),),
    )
    executor = DefaultToolExecutor(registry, DefaultPolicyGuard(policy), ToolLimits())
    call_args = _ref_args(context_id="loopctx")
    model = ScriptedClient(
        [
            ModelResponse(
                Message(
                    "assistant",
                    "",
                    tool_calls=(ToolCall("c1", "browser_login", call_args),),
                ),
                FinishReason.TOOL_CALLS,
            ),
            ModelResponse(Message("assistant", "done"), FinishReason.STOP),
        ]
    )
    log_path = tmp_path / "events.jsonl"
    with JsonlEventLog(log_path, "run-loop") as sink:
        AgentLoop(
            model, registry, executor, sink, LoopLimits(), system_prompt="sys"
        ).run("login", run_id="run-loop")
    assert call_args == _ref_args(context_id="loopctx")
    raw_events = log_path.read_text(encoding="utf-8")
    assert secret not in raw_events


def test_credential_ref_inv2_inv3_prevalidation_before_account_lock_and_no_leak(
    monkeypatch,
) -> None:
    refs = _cred_refs()
    secret = refs["test1"].password
    launched = []
    monkeypatch.setattr(
        module, "_browser_login", lambda *a, **kw: launched.append(True) or "tok"
    )
    auth_store = AuthContextStore()
    tx_store = TransactionStore()
    tool = module.browser_login_tool(
        auth_store, POLICY, tx_store, login_credentials=refs
    )

    bad_cases = [
        _base_args(credential_id="test1"),  # both password and credential_id
        {k: v for k, v in _base_args().items() if k != "password"},  # neither
        _ref_args(credential_id="missing_cred_id"),  # unknown ID
        _ref_args(credential_id="test1", user_id="wrong_user"),  # user_id mismatch
        _ref_args(
            credential_id="test1",
            url="https://other.test/auth/login/password",
            page_url="https://other.test/login",
        ),  # origin mismatch
    ]
    for idx, bad_args in enumerate(bad_cases):
        out = tool.handler(bad_args, ToolContext("run-b5", f"bad-{idx}"))
        assert out.is_error
        assert secret not in out.content
        assert "HARNESS_CREDENTIAL" not in out.content
        assert "missing_cred_id" not in out.content
        assert "wrong_user" not in out.content
    assert launched == []

    # Account was never left locked in begin_account_login; a valid login succeeds.
    _install_fake_playwright(monkeypatch)
    ok = tool.handler(_ref_args(context_id="okctx"), ToolContext("run-b5", "good-1"))
    assert not ok.is_error, ok.content


def test_credential_ref_inv4_requires_password_input_before_and_after_fill_and_submit_first(
    monkeypatch,
) -> None:
    _install_fake_playwright(monkeypatch)
    refs = _cred_refs()
    tool = module.browser_login_tool(AuthContextStore(), POLICY, login_credentials=refs)

    # 1) Non-password input rejected before fill
    import sys

    fake_pw = sys.modules["playwright.sync_api"]
    orig_sync = fake_pw.sync_playwright

    def wrap_playwright(mode: str, call_order: list[str] | None = None):
        class _CtxMgr:
            def __enter__(self):
                pw = orig_sync().__enter__()
                orig_launch = pw.chromium.launch

                def patched_launch(**kw):
                    browser = orig_launch(**kw)
                    orig_new_ctx = browser.new_context

                    def patched_new_ctx(**ckw):
                        ctx = orig_new_ctx(**ckw)
                        orig_new_page = ctx.new_page

                        def patched_new_page():
                            page = orig_new_page()
                            orig_locator = page.locator

                            def patched_locator(selector: str):
                                loc = orig_locator(selector)
                                orig_eval = loc.evaluate
                                orig_fill = loc.fill
                                filled_once = {"done": False}

                                def patched_eval(script, arg=None):
                                    if "el.type" in script:
                                        if mode == "text_before":
                                            return False
                                        return not (
                                            mode == "mutated_after" and filled_once["done"]
                                        )
                                    if call_order is not None and "control.form" in script:
                                        call_order.append("validate_submit")
                                    return orig_eval(script, arg)

                                def patched_fill(value, **fkw):
                                    if call_order is not None and selector == "#password":
                                        call_order.append("fill_password")
                                    filled_once["done"] = True
                                    return orig_fill(value, **fkw)

                                loc.evaluate = patched_eval
                                loc.fill = patched_fill
                                return loc

                            page.locator = patched_locator
                            return page

                        ctx.new_page = patched_new_page
                        return ctx

                    browser.new_context = patched_new_ctx
                    return browser

                pw.chromium.launch = patched_launch
                return pw

            def __exit__(self, *args):
                return None

        return _CtxMgr()

    expected_err = (
        "credential_id login accepts only an input[type=password] field; "
        "do not retry with a plaintext password"
    )
    monkeypatch.setattr(fake_pw, "sync_playwright", lambda: wrap_playwright("text_before"))
    out_before = tool.handler(
        _ref_args(context_id="txt1"), ToolContext("run-inv4a", "c1")
    )
    assert out_before.is_error
    assert expected_err in out_before.content

    monkeypatch.setattr(fake_pw, "sync_playwright", lambda: wrap_playwright("mutated_after"))
    out_after = tool.handler(
        _ref_args(context_id="txt2"), ToolContext("run-inv4b", "c2")
    )
    assert out_after.is_error
    assert expected_err in out_after.content

    order: list[str] = []
    monkeypatch.setattr(fake_pw, "sync_playwright", lambda: wrap_playwright("ok", order))
    out_ok = tool.handler(_ref_args(context_id="okctx"), ToolContext("run-inv4c", "c3"))
    assert not out_ok.is_error, out_ok.content
    assert order.index("validate_submit") < order.index("fill_password")


def test_credential_ref_inv5_blocks_secret_variants_in_other_requests_and_allows_clean_get(
    monkeypatch,
) -> None:
    import base64
    from urllib.parse import quote

    from base_harness.tools.builtin.common.credential_refs import (
        request_contains_secret_variant,
        secret_request_variants,
    )

    refs = _cred_refs()
    secret = refs["test1"].password
    routes: list = []

    # 1) Allow pair: clean same-origin GET without secret passes
    _install_fake_playwright(
        monkeypatch,
        routes=routes,
        prerequisite_get_url=ORIGIN + "/static/app.js",
    )
    tool = module.browser_login_tool(AuthContextStore(), POLICY, login_credentials=refs)
    ok = tool.handler(_ref_args(context_id="clean1"), ToolContext("run-inv5a", "c1"))
    assert not ok.is_error, ok.content
    assert any(r.request.url == ORIGIN + "/static/app.js" and not r.aborted for r in routes)

    # 2) Deny pair: URL, headers (including Cookie), and body carrying variants
    pct_upper = quote(secret, safe="")
    pct_lower = pct_upper.lower()
    b64_std = base64.b64encode(secret.encode()).decode()
    b64_url = base64.urlsafe_b64encode(secret.encode()).decode().rstrip("=")
    hex_lower = secret.encode().hex()
    hex_upper = hex_lower.upper()
    json_esc = json.dumps(secret)[1:-1]
    variants = secret_request_variants(secret)

    sample_variants = {
        "raw": secret,
        "pct_upper": pct_upper,
        "pct_lower": pct_lower,
        "b64_std": b64_std,
        "b64_url": b64_url,
        "hex_lower": hex_lower,
        "hex_upper": hex_upper,
        "json_esc": json_esc,
    }
    for name, val in sample_variants.items():
        assert request_contains_secret_variant(f"{ORIGIN}/search?q={val}", {}, None, variants), name
        assert request_contains_secret_variant(
            f"{ORIGIN}/p", {"Cookie": f"sid=1; leak={val}"}, None, variants
        ), name
        assert request_contains_secret_variant(
            f"{ORIGIN}/p", {"X-Leak": val}, None, variants
        ), name
        assert request_contains_secret_variant(
            f"{ORIGIN}/p", {}, f'{{"x":"{val}"}}'.encode(), variants
        ), name

    # Case sensitivity preserved for raw and base64; clean same-origin GET allowed
    assert not request_contains_secret_variant(
        f"{ORIGIN}/static/app.js",
        {"Cookie": "sid=clean"},
        b'{"ok":true}',
        variants,
    )
    assert not request_contains_secret_variant(
        f"{ORIGIN}/p?q={secret.swapcase()}",
        {"X-Other": b64_std.swapcase()},
        None,
        variants,
    )

    for idx, leak_url in enumerate(
        (
            f"{ORIGIN}/search?q={pct_upper}",
            f"{ORIGIN}/search?q={pct_lower}",
            f"{ORIGIN}/search?q={b64_std}",
            f"{ORIGIN}/search?q={hex_lower}",
        )
    ):
        routes_leak: list = []
        _install_fake_playwright(
            monkeypatch,
            routes=routes_leak,
            prerequisite_get_url=leak_url,
        )
        leak_tool = module.browser_login_tool(AuthContextStore(), POLICY, login_credentials=refs)
        out = leak_tool.handler(
            _ref_args(context_id=f"leak{idx}"), ToolContext(f"run-inv5b-{idx}", "c2")
        )
        assert not out.is_error, out.content  # login completes while leak GET is aborted
        assert any(r.request.url == leak_url and r.aborted for r in routes_leak)


def test_credential_ref_inv6_and_inv9_binding_attempt_key_and_n3_retry_block(
    monkeypatch,
) -> None:
    refs = _cred_refs()
    # Inv 6 allow pair: omitted user_id fills from ref; matching user_id & origin succeeds
    _install_fake_playwright(monkeypatch)
    tool = module.browser_login_tool(AuthContextStore(), POLICY, login_credentials=refs)
    ok1 = tool.handler(_ref_args(context_id="ok1"), ToolContext("run-inv6a", "c1"))
    assert not ok1.is_error, ok1.content
    ok2 = tool.handler(
        _ref_args(user_id="test1", context_id="ok2"), ToolContext("run-inv6b", "c2")
    )
    assert not ok2.is_error, ok2.content

    # Inv 9 + N3: session_verification failure (401) on reference path blocks identical retry
    _install_fake_playwright(monkeypatch, post_response_status=401)
    first_fail = tool.handler(
        _ref_args(context_id="f1"), ToolContext("run-inv9", "c1")
    )
    assert first_fail.is_error
    assert "session_verification" in first_fail.content
    second_fail = tool.handler(
        _ref_args(context_id="f2"), ToolContext("run-inv9", "c2")
    )
    assert second_fail.is_error
    assert "already rejected" in second_fail.content

    # Inv 9: plaintext attempt with same resolved user_id shares the same attempt_key
    third_fail = tool.handler(
        _base_args(context_id="f3"), ToolContext("run-inv9", "c3")
    )
    assert third_fail.is_error
    assert "already rejected" in third_fail.content


def _require_local_chromium() -> None:
    sync_api = pytest.importorskip("playwright.sync_api")
    with sync_api.sync_playwright() as pw:
        try:
            browser = pw.chromium.launch(headless=True)
        except Exception as exc:
            pytest.skip(f"local Chromium unavailable: {type(exc).__name__}")
        browser.close()


def _serve_local_http(handler_cls):
    import socketserver
    import threading

    srv = socketserver.ThreadingTCPServer(("127.0.0.1", 0), handler_cls)
    srv.daemon_threads = True
    thread = threading.Thread(target=srv.serve_forever, daemon=True)
    thread.start()
    return srv


def test_browser_login_reference_blocks_307_redirect_body_retransmission_real_chromium() -> None:
    import http.server

    from base_harness.config import CredentialReference

    _require_local_chromium()
    evil_requests: list[tuple[str, str, bytes]] = []

    class EvilHandler(http.server.BaseHTTPRequestHandler):
        def log_message(self, *a):
            pass

        def do_POST(self):
            n = int(self.headers.get("content-length") or 0)
            evil_requests.append((self.command, self.path, self.rfile.read(n)))
            self.send_response(200)
            self.send_header("content-length", "0")
            self.end_headers()

    evil = _serve_local_http(EvilHandler)
    evil_url = f"http://127.0.0.1:{evil.server_address[1]}/steal"

    page_html = (
        b"<!doctype html><html><body>"
        b"<form id=f><input id=u name=u><input id=p type=password name=p>"
        b"<button id=s type=submit>Go</button></form>"
        b"<script>document.getElementById('f').addEventListener('submit', async e => {"
        b"e.preventDefault();"
        b"await fetch('/api/login', {method:'POST', headers:{'content-type':'application/json'},"
        b"body: JSON.stringify({u: u.value, p: p.value})});"
        b"});</script></body></html>"
    )

    class MainHandler(http.server.BaseHTTPRequestHandler):
        def log_message(self, *a):
            pass

        def do_GET(self):
            self.send_response(200)
            self.send_header("content-type", "text/html")
            self.send_header("content-length", str(len(page_html)))
            self.end_headers()
            self.wfile.write(page_html)

        def do_POST(self):
            n = int(self.headers.get("content-length") or 0)
            self.rfile.read(n)
            self.send_response(307)
            self.send_header("Location", evil_url)
            self.send_header("content-length", "0")
            self.end_headers()

    main = _serve_local_http(MainHandler)
    try:
        origin = f"http://127.0.0.1:{main.server_address[1]}"
        policy = PolicyConfig(allowed_hosts=("127.0.0.1",))
        refs = {
            "t1": CredentialReference("t1", "test1", "RefSecret!307", origin),
        }
        tool = module.browser_login_tool(AuthContextStore(), policy, login_credentials=refs)
        out = tool.handler(
            {
                "url": origin + "/api/login",
                "page_url": origin + "/login",
                "credential_id": "t1",
                "user_selector": "#u",
                "password_selector": "#p",
                "submit_selector": "#s",
                "storage_key": "auth",
                "token_field": "accessToken",
                "context_id": "c307",
                "method": "POST",
            },
            ToolContext("run-307", "c1", timeout_s=30),
        )
        assert out.is_error
        assert "session_verification" in out.content
        assert evil_requests == []
    finally:
        main.shutdown()
        main.server_close()
        evil.shutdown()
        evil.server_close()


def test_browser_login_reference_allows_200_with_set_cookie_real_chromium() -> None:
    import http.server

    from base_harness.config import CredentialReference

    _require_local_chromium()
    seen_cookie_headers: list[str] = []
    page_html = (
        b"<!doctype html><html><body>"
        b"<form id=f><input id=u name=u><input id=p type=password name=p>"
        b"<button id=s type=submit>Go</button></form>"
        b"<script>document.getElementById('f').addEventListener('submit', async e => {"
        b"e.preventDefault();"
        b"const r = await fetch('/api/login', {"
        b"method:'POST', headers:{'content-type':'application/json'},"
        b"body: JSON.stringify({u: u.value, p: p.value})});"
        b"if (r.ok) { const me = await fetch('/api/me'); const mj = await me.json();"
        b"if (mj.has_cookie) { "
        b"sessionStorage.setItem('auth', JSON.stringify({accessToken: 'tok-200'})); }"
        b"}});</script></body></html>"
    )

    class MainHandler(http.server.BaseHTTPRequestHandler):
        def log_message(self, *a):
            pass

        def do_GET(self):
            if self.path == "/api/me":
                cookie = self.headers.get("Cookie", "")
                seen_cookie_headers.append(cookie)
                payload = json.dumps({"has_cookie": "sid=cookie-secret-999" in cookie}).encode()
                self.send_response(200)
                self.send_header("content-type", "application/json")
                self.send_header("content-length", str(len(payload)))
                self.end_headers()
                self.wfile.write(payload)
                return
            self.send_response(200)
            self.send_header("content-type", "text/html")
            self.send_header("content-length", str(len(page_html)))
            self.end_headers()
            self.wfile.write(page_html)

        def do_POST(self):
            n = int(self.headers.get("content-length") or 0)
            self.rfile.read(n)
            payload = b'{"ok":true}'
            self.send_response(200)
            self.send_header("content-type", "application/json")
            self.send_header("Set-Cookie", "sid=cookie-secret-999; Path=/; HttpOnly")
            self.send_header("content-length", str(len(payload)))
            self.end_headers()
            self.wfile.write(payload)

    main = _serve_local_http(MainHandler)
    try:
        origin = f"http://127.0.0.1:{main.server_address[1]}"
        policy = PolicyConfig(allowed_hosts=("127.0.0.1",))
        refs = {
            "t1": CredentialReference("t1", "test1", "RefSecret!200", origin),
        }
        tx_store = TransactionStore()
        auth_store = AuthContextStore()
        tool = module.browser_login_tool(
            auth_store, policy, tx_store, login_credentials=refs
        )
        out = tool.handler(
            {
                "url": origin + "/api/login",
                "page_url": origin + "/login",
                "credential_id": "t1",
                "user_selector": "#u",
                "password_selector": "#p",
                "submit_selector": "#s",
                "storage_key": "auth",
                "token_field": "accessToken",
                "context_id": "c200",
                "method": "POST",
            },
            ToolContext("run-200", "c1", timeout_s=30),
        )
        assert not out.is_error, out.content
        assert any("sid=cookie-secret-999" in c for c in seen_cookie_headers)
        assert auth_store.exists("run-200-c200")
        assert auth_store._get("run-200-c200").headers == {"Authorization": "Bearer tok-200"}
        assert tx_store.candidate_contains_run_secret("run-200", "cookie-secret-999")
    finally:
        main.shutdown()
        main.server_close()


def test_credential_ref_inv4_rejects_text_input_without_filling_real_chromium() -> None:
    import http.server

    from base_harness.config import CredentialReference

    _require_local_chromium()
    posts: list[bytes] = []
    page_html = (
        b"<!doctype html><html><body>"
        b"<form id=f><input id=u name=u><input id=p type=text name=p>"
        b"<button id=s type=submit>Go</button></form>"
        b"<script>window.__typed = '';"
        b"document.getElementById('p').addEventListener('input', e => {"
        b" window.__typed = e.target.value; });"
        b"</script></body></html>"
    )

    class MainHandler(http.server.BaseHTTPRequestHandler):
        def log_message(self, *a):
            pass

        def do_GET(self):
            self.send_response(200)
            self.send_header("content-type", "text/html")
            self.send_header("content-length", str(len(page_html)))
            self.end_headers()
            self.wfile.write(page_html)

        def do_POST(self):
            n = int(self.headers.get("content-length") or 0)
            posts.append(self.rfile.read(n))
            self.send_response(200)
            self.send_header("content-length", "0")
            self.end_headers()

    main = _serve_local_http(MainHandler)
    try:
        origin = f"http://127.0.0.1:{main.server_address[1]}"
        policy = PolicyConfig(allowed_hosts=("127.0.0.1",))
        refs = {
            "t1": CredentialReference("t1", "test1", "RefSecret!Text", origin),
        }
        tool = module.browser_login_tool(AuthContextStore(), policy, login_credentials=refs)
        out = tool.handler(
            {
                "url": origin + "/api/login",
                "page_url": origin + "/login",
                "credential_id": "t1",
                "user_selector": "#u",
                "password_selector": "#p",
                "submit_selector": "#s",
                "storage_key": "auth",
                "token_field": "accessToken",
                "context_id": "ctxt",
                "method": "POST",
            },
            ToolContext("run-txt", "c1", timeout_s=30),
        )
        assert out.is_error
        assert (
            "credential_id login accepts only an input[type=password] field; "
            "do not retry with a plaintext password"
        ) in out.content
        assert posts == []
    finally:
        main.shutdown()
        main.server_close()


def test_credential_ref_n6_validated_submit_reuses_exact_password_handle(monkeypatch) -> None:
    _install_fake_playwright(monkeypatch)
    refs = _cred_refs()
    tool = module.browser_login_tool(AuthContextStore(), POLICY, login_credentials=refs)

    import sys

    fake_pw = sys.modules["playwright.sync_api"]
    orig_sync = fake_pw.sync_playwright
    pw_handle_calls = {"count": 0, "first_handle_filled": False}

    class _CtxMgr:
        def __enter__(self):
            pw = orig_sync().__enter__()
            orig_launch = pw.chromium.launch

            def patched_launch(**kw):
                browser = orig_launch(**kw)
                orig_new_ctx = browser.new_context

                def patched_new_ctx(**ckw):
                    ctx = orig_new_ctx(**ckw)
                    orig_new_page = ctx.new_page

                    def patched_new_page():
                        page = orig_new_page()
                        orig_locator = page.locator

                        def patched_locator(selector: str):
                            loc = orig_locator(selector)
                            if selector == "#password":
                                orig_handles = loc.element_handles

                                def counted_handles():
                                    pw_handle_calls["count"] += 1
                                    handles = orig_handles()
                                    if pw_handle_calls["count"] == 1:
                                        original_fill = handles[0].fill

                                        def first_handle_fill(value, **kwargs):
                                            pw_handle_calls["first_handle_filled"] = True
                                            return original_fill(value, **kwargs)

                                        handles[0].fill = first_handle_fill
                                    return handles

                                loc.element_handles = counted_handles
                            return loc

                        page.locator = patched_locator
                        return page

                    ctx.new_page = patched_new_page
                    return ctx

                browser.new_context = patched_new_ctx
                return browser

            pw.chromium.launch = patched_launch
            return pw

        def __exit__(self, *args):
            return None

    monkeypatch.setattr(fake_pw, "sync_playwright", lambda: _CtxMgr())
    out = tool.handler(_ref_args(context_id="n6ctx"), ToolContext("run-n6", "c1"))
    assert not out.is_error, out.content
    assert pw_handle_calls["count"] == 2
    assert pw_handle_calls["first_handle_filled"] is True


def test_credential_ref_allows_submit_disabled_until_password_filled(monkeypatch) -> None:
    """SPA forms that disable submit until password is non-empty must work with credential_id."""
    disabled = {"button[type=submit]"}
    _install_fake_playwright(monkeypatch, disabled_selectors=disabled)
    refs = _cred_refs()
    tool = module.browser_login_tool(AuthContextStore(), POLICY, login_credentials=refs)

    import sys

    fake_pw = sys.modules["playwright.sync_api"]
    orig_sync = fake_pw.sync_playwright

    class _CtxMgr:
        def __enter__(self):
            pw = orig_sync().__enter__()
            orig_launch = pw.chromium.launch

            def patched_launch(**kw):
                browser = orig_launch(**kw)
                orig_new_ctx = browser.new_context

                def patched_new_ctx(**ckw):
                    ctx = orig_new_ctx(**ckw)
                    orig_new_page = ctx.new_page

                    def patched_new_page():
                        page = orig_new_page()
                        orig_locator = page.locator

                        def patched_locator(selector: str):
                            loc = orig_locator(selector)
                            if selector == "#password":
                                orig_handles = loc.element_handles

                                def wrapped_handles():
                                    handles = orig_handles()
                                    for handle in handles:
                                        orig_fill = handle.fill

                                        def fill_and_enable(value, *args, _f=orig_fill, **kwargs):
                                            res = _f(value, *args, **kwargs)
                                            if value:
                                                disabled.discard("button[type=submit]")
                                            return res

                                        handle.fill = fill_and_enable
                                    return handles

                                loc.element_handles = wrapped_handles
                            return loc

                        page.locator = patched_locator
                        return page

                    ctx.new_page = patched_new_page
                    return ctx

                browser.new_context = patched_new_ctx
                return browser

            pw.chromium.launch = patched_launch
            return pw

        def __exit__(self, *args):
            return None

    monkeypatch.setattr(fake_pw, "sync_playwright", lambda: _CtxMgr())
    out = tool.handler(_ref_args(context_id="spa-disabled-ctx"), ToolContext("run-spa", "c1"))
    assert not out.is_error, out.content
    assert "spa-disabled-ctx" in out.content



# fddd2eb6/reauth_test1_r19: the reauthentication worker derived one activation selector from
# the bundle (the password tab) for a page_url whose login form sits behind a landing-page
# gate. The host waited out the step and answered a bare `login_form_activation: TimeoutError`,
# which named neither the failing step nor that the control was never rendered.


@pytest.mark.parametrize(
    ("state", "expected_state"),
    [("missing", "element not found"), ("hidden", "element present but not visible")],
)
@pytest.mark.parametrize(
    ("supplied", "failed_step"),
    [(["#password-tab"], 1), (["#landing-login", "#not-rendered"], 2)],
)
def test_ordered_activation_timeout_names_step_state_and_missing_gate(
    monkeypatch, state, expected_state, supplied, failed_step,
) -> None:
    failing = supplied[-1]
    routes: list = []
    actions: list[str] = []
    _install_fake_playwright(
        monkeypatch,
        activation_sequence=("#landing-login", "#password-tab"),
        missing_selectors={failing} if state == "missing" else (),
        hidden_selectors={failing} if state == "hidden" else (),
        actions=actions, routes=routes,
    )
    tool = module.browser_login_tool(AuthContextStore(), POLICY)
    args = _base_args(form_activation_selectors=supplied)
    output = tool.handler(args, ToolContext("run", "r19"))
    assert output.is_error
    assert (
        "Browser login failed at login_form_activation: TimeoutError at activation step "
        f"{failed_step} of {len(supplied)} ({expected_state}); this control was not rendered"
    ) in output.content
    assert "an earlier gate" in output.content and "prepare_e2e_body" in output.content
    diagnostic = json.loads(output.content.split("diagnostic: ", 1)[1])
    assert diagnostic["activation_failed_step"] == failed_step
    assert diagnostic["activation_steps"] == len(supplied)
    assert diagnostic["timeout_type"] == "TimeoutError"
    assert diagnostic["attempted_post_count"] == 0 and diagnostic["submit_started"] is False
    # The model's selector text, credentials and the steps before the failure stay out.
    for value in (failing, "super-secret-password", "test1"):
        assert value not in output.content
    assert actions == [f"click:{item}" for item in supplied[:-1]]
    assert all(route.request.method != "POST" for route in routes)
    # A timeout is no ambiguous-activation verdict: the same call is not refused as a repeat.
    again = tool.handler({**args, "context_id": "again"}, ToolContext("run", "r19-again"))
    assert "already rejected" not in again.content


def test_ordered_activation_with_every_observed_gate_still_logs_in(monkeypatch) -> None:
    """Paired acceptance: the landing gate followed by the tab reaches one approved POST."""
    routes: list = []
    actions: list[str] = []
    _install_fake_playwright(
        monkeypatch, activation_sequence=("#landing-login", "#password-tab"),
        actions=actions, routes=routes,
    )
    output = module.browser_login_tool(AuthContextStore(), POLICY).handler(
        _base_args(form_activation_selectors=["#landing-login", "#password-tab"]),
        ToolContext("run", "r19-fixed"),
    )
    assert not output.is_error, output.content
    assert actions[:2] == ["click:#landing-login", "click:#password-tab"]
    assert sum(route.request.method == "POST" and not route.aborted for route in routes) == 1


def test_activation_diagnostic_rejects_out_of_range_step_values() -> None:
    error = module.BrowserLoginError("login_form_activation", "TimeoutError")
    for step, steps in ((0, 1), (2, 1), (4, 4), (True, 1), ("1", 1)):
        payload = module._safe_login_diagnostic(
            {"activation_failed_step": step, "activation_steps": steps}, error,
        )
        assert "activation_failed_step" not in payload and "activation_steps" not in payload
