"""The app-driven E2E tool captures a prepared request without sending its POST."""

from __future__ import annotations

import base64
import hashlib
import http.server
import json
import sys
import threading
import types
from urllib.parse import quote

import pytest
from cryptography.hazmat.primitives.ciphers.aead import AESGCM

from base_harness.config import PolicyConfig
from base_harness.tools.builtin.common.e2e_body import (
    E2EPreparationError,
    _field_value,
    prepare_e2e_body_tool,
)
from base_harness.tools.transactions import TransactionStore
from base_harness.types import ToolContext

ORIGIN = "https://bank.test"
POST = ORIGIN + "/auth/login/password"
POLICY = PolicyConfig(allowed_hosts=("bank.test",))
CONTEXT = ToolContext("run", "call", timeout_s=20)


@pytest.mark.parametrize(
    "field",
    [
        {"selector": "#password", "value": "secret"},
        {"selector": "#password", "value_env": "OPENAI_API_KEY"},
    ],
)
def test_sensitive_inputs_require_dedicated_environment_name(field):
    with pytest.raises(E2EPreparationError):
        _field_value(field)


def _fake_playwright(
    monkeypatch, *, leak_plaintext: bool = False, activation_counts: dict[str, int] | None = None,
    activation_sequence: tuple[str, ...] = (),
    redirect_on_activation: str | None = None,
    hidden_selectors: frozenset[str] = frozenset(),
    disabled_selectors: frozenset[str] = frozenset(),
    encoding_mode: str = "sha256",
    custom_post_body: bytes | str | None = None,
    custom_content_type: str = "application/json",
):
    state: dict = {"routes": [], "fields": {}, "grants": [], "clicks": [], "init_scripts": []}

    class Request:
        def __init__(self, method: str, url: str, body: bytes | str | None = None):
            self.method, self.url = method, url
            if isinstance(body, bytes):
                self.post_data_buffer = body
                self.post_data = None
            else:
                self.post_data = body
            ct = custom_content_type if method == "POST" else "application/json"
            self.headers = {"content-type": ct}
            if encoding_mode == "gzip" and method == "POST":
                self.headers["content-encoding"] = "gzip"

    class Route:
        def __init__(self, request: Request):
            self.request = request
            self.action = ""
            state["routes"].append(self)

        def abort(self):
            self.action = "aborted"

        def continue_(self):
            self.action = "continued"

    class Locator:
        def __init__(self, selector: str):
            self.selector = selector

        def count(self):
            if self.selector == "input,textarea,select":
                return int(state["clicks"] == list(activation_sequence))
            return (activation_counts or {}).get(self.selector, 1)

        @property
        def first(self):
            return self

        def wait_for(self, *, state: str, timeout: int):
            assert state == "visible"
            if self.selector in activation_sequence:
                assert state_map[self.selector] == len(outer_state["clicks"])

        def is_visible(self):
            return self.selector not in hidden_selectors

        def is_enabled(self):
            return self.selector not in disabled_selectors

        def fill(self, value: str, *, timeout: int):
            state["fields"][self.selector] = value

        def click(self, *, timeout: int):
            if self.selector in activation_sequence:
                assert state_map[self.selector] == len(state["clicks"])
            state["clicks"].append(self.selector)
            if self.selector in activation_sequence and redirect_on_activation is not None:
                page.url = redirect_on_activation
            if self.selector == "#submit":
                if custom_post_body is not None:
                    body: bytes | str = custom_post_body
                else:
                    secret = state["fields"]["#password"]
                    if encoding_mode == "b64":
                        encrypted = base64.b64encode(secret.encode()).decode()
                    elif encoding_mode == "b64_cipher":
                        encrypted = base64.b64encode(
                            hashlib.sha256(secret.encode()).digest()
                        ).decode()
                    else:
                        encrypted = hashlib.sha256(secret.encode()).hexdigest()
                    body = json.dumps({
                        "username": state["fields"]["#user"],
                        "encryptedPassword": secret if leak_plaintext else encrypted,
                    })
                state["handler"](Route(Request("POST", POST, body)))

        def evaluate_all(self, script: str):
            if self.selector == "input,textarea,select" and (
                activation_sequence and state["clicks"] != list(activation_sequence)
            ):
                return []
            return [{"tag": "input", "type": "password", "id": "password", "name": "password"}]

    class Page:
        url = ORIGIN + "/login"

        def add_init_script(self, *, script: str):
            state["init_scripts"].append(script)

        def goto(self, url: str, *, wait_until: str, timeout: int):
            state["handler"](Route(Request("GET", url)))

        def locator(self, selector: str):
            return Locator(selector)

        def wait_for_timeout(self, milliseconds: int):
            pass

    page = Page()
    state["page"] = page

    class BrowserContext:
        def grant_permissions(self, permissions, *, origin):
            state["grants"].append((permissions, origin))

        def route(self, pattern: str, handler):
            state["handler"] = handler

        def route_web_socket(self, pattern: str, handler):
            pass

        def new_page(self):
            return page

    class Browser:
        def new_context(self, **kwargs):
            assert kwargs == {"service_workers": "block"}
            return BrowserContext()

        def close(self):
            pass

    class Chromium:
        def launch(self, **kwargs):
            return Browser()

    class Playwright:
        chromium = Chromium()

        def __enter__(self):
            return self

        def __exit__(self, *args):
            pass

    fake_api = types.ModuleType("playwright.sync_api")
    state_map = {selector: index for index, selector in enumerate(activation_sequence)}
    outer_state = state
    fake_api.sync_playwright = lambda: Playwright()
    fake_pkg = types.ModuleType("playwright")
    fake_pkg.sync_api = fake_api
    monkeypatch.setitem(sys.modules, "playwright", fake_pkg)
    monkeypatch.setitem(sys.modules, "playwright.sync_api", fake_api)
    def dispatch(method: str, url: str) -> str:
        route = Route(Request(method, url))
        state["handler"](route)
        return route.action
    state["dispatch"] = dispatch
    return state


@pytest.mark.parametrize("token_in_body", [False, True])
def test_authenticated_prepare_uses_verified_spa_session_without_exposing_token(
    monkeypatch, token_in_body
):
    captured_body = (
        json.dumps({"username": "test1", "encryptedPassword": "ciphertext",
                    "extra": "verified-token-value"})
        if token_in_body else None
    )
    state = _fake_playwright(monkeypatch, custom_post_body=captured_body)
    monkeypatch.setenv("HARNESS_E2E_DEMO_PASSWORD", "private-value-xyz")

    class AuthStore:
        def acquire_spa_session(self, run_id, origin, account_id):
            assert (run_id, origin, account_id) == ("run", ORIGIN, "test1")
            return ("ctx-1", "session", "accessToken", "00000000-0000-0000-0000-000000000001")

        def usable_for(self, context_id, *, run_id, origin):
            return (context_id, run_id, origin) == ("ctx-1", "run", ORIGIN)

        def inject(self, context_id, url, headers):
            assert (context_id, url, headers) == ("ctx-1", ORIGIN + "/login", {})
            return {"Authorization": "Bearer verified-token-value"}

    output = prepare_e2e_body_tool(POLICY, TransactionStore(), auth_store=AuthStore()).handler(
        {"mode": "prepare", "page_url": ORIGIN + "/login", "account_id": "test1",
         "request_url": POST, "fields": [
             {"selector": "#user", "value": "test1"},
             {"selector": "#password", "value_env": "HARNESS_E2E_DEMO_PASSWORD"},
         ], "submit_selector": "#submit"}, CONTEXT,
    )
    assert not output.is_error
    assert "verified-token-value" not in output.content
    result = json.loads(output.content)
    assert result["post_sent"] is False
    assert result["body_withheld"] is token_in_body
    assert len(state["init_scripts"]) == 1
    assert "verified-token-value" in state["init_scripts"][0]
    assert state["dispatch"]("GET", ORIGIN + "/unlisted") == "aborted"
    assert state["dispatch"]("GET", ORIGIN + "/login") == "continued"


class _SpaStore:
    """A published account context; `bound_run` is the planner run it belongs to."""

    def __init__(self, bound_run="run"):
        self.bound_run = bound_run
        self.injected = 0

    def acquire_spa_session(self, run_id, origin, account_id):
        return ("ctx-1", "session", "accessToken", "00000000-0000-0000-0000-000000000001")

    def usable_for(self, context_id, *, run_id, origin):
        return run_id == self.bound_run and origin == ORIGIN

    def inject(self, context_id, url, headers):
        self.injected += 1
        return {"Authorization": "Bearer verified-token-value"}


def _spa_prepare_args():
    return {"mode": "prepare", "page_url": ORIGIN + "/login", "account_id": "test1",
            "request_url": POST, "fields": [
                {"selector": "#user", "value": "test1"},
                {"selector": "#password", "value_env": "HARNESS_E2E_DEMO_PASSWORD"},
            ], "submit_selector": "#submit"}


@pytest.mark.parametrize("encoded", [
    base64.b64encode(b"verified-token-value").decode(),
    base64.urlsafe_b64encode(b"verified-token-value").decode().rstrip("="),
    b"verified-token-value".hex(),
    "verified%2Dtoken%2Dvalue",
    "Bearer%20verified-token-value",
])
def test_authenticated_prepare_withholds_encoded_bearer_forms(monkeypatch, encoded):
    # Regression (PR #22 review): only the literal token bytes were checked before.
    monkeypatch.setenv("HARNESS_E2E_DEMO_PASSWORD", "private-value-xyz")
    state = _fake_playwright(monkeypatch, custom_post_body=json.dumps({
        "username": "test1",
        "encryptedPassword": hashlib.sha256(b"private-value-xyz").hexdigest(),
        "extra": encoded,
    }))
    output = prepare_e2e_body_tool(POLICY, TransactionStore(), auth_store=_SpaStore()).handler(
        _spa_prepare_args(), CONTEXT,
    )
    assert not output.is_error, output.content
    result = json.loads(output.content)
    assert result["body_withheld"] is True
    assert "body" not in result
    assert encoded not in output.content
    assert state["init_scripts"]  # the session was restored; only the body is withheld


def _nested(token: str) -> dict[str, str]:
    escaped = "".join(f"\\u{ord(ch):04x}" if ch == "-" else ch for ch in token)
    inner_json = '{"auth":"' + escaped + '"}'
    return {
        "base64_json": base64.b64encode(json.dumps({"t": token}).encode()).decode(),
        "urlsafe_base64_of_percent": base64.urlsafe_b64encode(
            quote(token, safe="").encode(),
        ).decode().rstrip("="),
        "percent_encoded_json_escape": quote(inner_json, safe=""),
        "json_string_holding_json": json.dumps(inner_json),
        "base64_of_base64": base64.b64encode(
            base64.b64encode(token.encode()),
        ).decode(),
    }


@pytest.mark.parametrize("form", sorted(_nested("verified-token-value")))
def test_authenticated_prepare_withholds_token_nested_in_encoded_values(monkeypatch, form):
    # Regression (Astra round 2): a Bearer token inside an encoded structured value
    # (base64 of JSON, percent-encoded JSON with \u escapes, ...) was not detected.
    encoded = _nested("verified-token-value")[form]
    assert "verified-token-value" not in encoded
    monkeypatch.setenv("HARNESS_E2E_DEMO_PASSWORD", "private-value-xyz")
    _fake_playwright(monkeypatch, custom_post_body=json.dumps({
        "username": "test1",
        "encryptedPassword": hashlib.sha256(b"private-value-xyz").hexdigest(),
        "extra": encoded,
    }))
    output = prepare_e2e_body_tool(POLICY, TransactionStore(), auth_store=_SpaStore()).handler(
        _spa_prepare_args(), CONTEXT,
    )
    assert not output.is_error, output.content
    result = json.loads(output.content)
    assert result["body_withheld"] is True
    assert "body" not in result


def _layered(token: str, layers: int) -> str:
    value = token
    for index in range(layers):
        value = (
            base64.b64encode(value.encode()).decode() if index % 2 == 0
            else quote(json.dumps({"v": value}), safe="")
        )
    return value


@pytest.mark.parametrize("layers", [5, 7, 9])
def test_authenticated_prepare_fails_closed_beyond_decode_depth(monkeypatch, layers):
    # Regression (Astra round 3): at the 4-round decode limit the check returned False
    # although decoded values were still unexplored. One round can peel several layers,
    # so 5 layers are still decoded in full; 7 and 9 exceed the limit and must fail closed.
    encoded = _layered("verified-token-value", layers)
    assert "verified-token-value" not in encoded
    monkeypatch.setenv("HARNESS_E2E_DEMO_PASSWORD", "private-value-xyz")
    _fake_playwright(monkeypatch, custom_post_body=json.dumps({
        "username": "test1",
        "encryptedPassword": hashlib.sha256(b"private-value-xyz").hexdigest(),
        "extra": encoded,
    }))
    output = prepare_e2e_body_tool(POLICY, TransactionStore(), auth_store=_SpaStore()).handler(
        _spa_prepare_args(), CONTEXT,
    )
    assert not output.is_error, output.content
    result = json.loads(output.content)
    assert result["body_withheld"] is True
    assert "body" not in result


def test_decode_depth_limit_still_releases_plain_nested_values():
    # Paired accept case: deep nesting without the token, fully explored, is not flagged.
    from base_harness.tools.builtin.common.e2e_body import _contains_bearer_form

    body = json.dumps({"extra": _layered("harmless-value", 3)}).encode()
    assert _contains_bearer_form(body, "verified-token-value") is False


def test_page_gate_error_does_not_echo_navigation_query(monkeypatch):
    # Regression (Astra round 2): the page_gate diagnostic echoed the raw navigated URL.
    monkeypatch.setenv("HARNESS_E2E_DEMO_PASSWORD", "private-value-xyz")
    state = _fake_playwright(monkeypatch)
    state["page"].url = ORIGIN + "/next?session=leaky-session-value#frag-secret"
    output = prepare_e2e_body_tool(POLICY).handler(
        {"mode": "prepare", "page_url": ORIGIN + "/login", "request_url": POST,
         "fields": [{"selector": "#user", "value": "test1"}], "submit_selector": "#submit"},
        CONTEXT,
    )
    assert output.is_error
    assert "page_gate" in output.content
    assert ORIGIN + "/next" in output.content
    assert "leaky-session-value" not in output.content
    assert "frag-secret" not in output.content


def test_authenticated_prepare_keeps_body_without_any_bearer_form(monkeypatch):
    monkeypatch.setenv("HARNESS_E2E_DEMO_PASSWORD", "private-value-xyz")
    _fake_playwright(monkeypatch)  # the app's default transformed body
    output = prepare_e2e_body_tool(POLICY, TransactionStore(), auth_store=_SpaStore()).handler(
        _spa_prepare_args(), CONTEXT,
    )
    assert not output.is_error, output.content
    assert json.loads(output.content)["body_withheld"] is False


def test_authenticated_prepare_refuses_session_of_another_run(monkeypatch):
    # Regression (PR #22 review): a context bound to another (or a sibling's) run must
    # not be restored. The worker "run" is bound to planner run "planner-a"; the
    # context belongs to "planner-b".
    monkeypatch.setenv("HARNESS_E2E_DEMO_PASSWORD", "private-value-xyz")
    state = _fake_playwright(monkeypatch)
    store = TransactionStore()
    spa = _SpaStore(bound_run="planner-b")
    with store.worker_binding("run", "planner-a"):
        output = prepare_e2e_body_tool(POLICY, store, auth_store=spa).handler(
            _spa_prepare_args(), CONTEXT,
        )
    assert output.is_error
    assert "authentication" in output.content
    assert spa.injected == 0  # no Bearer value was ever obtained
    assert state["routes"] == [] and state["init_scripts"] == []


def test_authenticated_prepare_requires_run_binding_store(monkeypatch):
    monkeypatch.setenv("HARNESS_E2E_DEMO_PASSWORD", "private-value-xyz")
    state = _fake_playwright(monkeypatch)
    spa = _SpaStore()
    output = prepare_e2e_body_tool(POLICY, auth_store=spa).handler(
        _spa_prepare_args(), CONTEXT,
    )
    assert output.is_error
    assert "authentication" in output.content
    assert spa.injected == 0
    assert state["routes"] == []


def test_authenticated_prepare_rejects_missing_verified_account(monkeypatch):
    state = _fake_playwright(monkeypatch)
    output = prepare_e2e_body_tool(POLICY).handler(
        {"mode": "inspect", "page_url": ORIGIN + "/login", "account_id": "test1"},
        CONTEXT,
    )
    assert output.is_error
    assert "authentication" in output.content
    assert state["routes"] == []


def test_inspect_discovers_rendered_inputs(monkeypatch):
    state = _fake_playwright(monkeypatch)
    output = prepare_e2e_body_tool(POLICY).handler(
        {"mode": "inspect", "page_url": ORIGIN + "/login"}, CONTEXT
    )
    assert not output.is_error
    assert json.loads(output.content)["inputs"][0]["id"] == "password"
    assert state["routes"][0].action == "continued"


@pytest.mark.parametrize("matches", [0, 2])
def test_inspect_rejects_missing_or_ambiguous_login_activation(monkeypatch, matches):
    state = _fake_playwright(monkeypatch, activation_counts={"button": matches})
    output = prepare_e2e_body_tool(POLICY).handler(
        {"mode": "inspect", "page_url": ORIGIN + "/login", "form_activation_selector": "button"},
        CONTEXT,
    )
    assert output.is_error
    assert f"form_activation: activation selector matched {matches} controls" in output.content
    assert state["clicks"] == []


def test_inspect_uses_single_observed_login_activation(monkeypatch):
    selector = 'button:text-is("로그인")'
    state = _fake_playwright(monkeypatch, activation_counts={selector: 1})
    output = prepare_e2e_body_tool(POLICY).handler(
        {"mode": "inspect", "page_url": ORIGIN + "/login", "form_activation_selector": selector},
        CONTEXT,
    )
    assert not output.is_error
    assert state["clicks"] == [selector]


@pytest.mark.parametrize(
    "activation_key", ["form_activation_selector", "form_activation_selectors"]
)
def test_inspect_narrows_ambiguous_plain_text_to_unique_exact_tab(
    monkeypatch, activation_key,
):
    broad = "text=아이디·비밀번호"
    exact = 'button[role="tab"]:text-is("아이디·비밀번호")'
    state = _fake_playwright(
        monkeypatch, activation_counts={broad: 2, exact: 1}
    )
    activation = broad if activation_key == "form_activation_selector" else [broad]
    output = prepare_e2e_body_tool(POLICY).handler(
        {"mode": "inspect", "page_url": ORIGIN + "/login", activation_key: activation},
        CONTEXT,
    )
    assert not output.is_error
    assert state["clicks"] == [exact]
    assert all(route.request.method == "GET" for route in state["routes"])


@pytest.mark.parametrize("unavailable", ["multiple", "hidden", "disabled"])
def test_inspect_does_not_click_ambiguous_or_unavailable_exact_tab(
    monkeypatch, unavailable,
):
    broad = "text=아이디·비밀번호"
    exact = 'button[role="tab"]:text-is("아이디·비밀번호")'
    state = _fake_playwright(
        monkeypatch,
        activation_counts={broad: 2, exact: 2 if unavailable == "multiple" else 1},
        hidden_selectors=frozenset({exact}) if unavailable == "hidden" else frozenset(),
        disabled_selectors=frozenset({exact}) if unavailable == "disabled" else frozenset(),
    )
    output = prepare_e2e_body_tool(POLICY).handler(
        {"mode": "inspect", "page_url": ORIGIN + "/login",
         "form_activation_selector": broad}, CONTEXT,
    )
    assert output.is_error
    assert "activation selector matched 2 controls" in output.content
    assert state["clicks"] == []
    assert all(route.request.method == "GET" for route in state["routes"])


def test_inspect_replays_two_observed_gates_without_sending_post(monkeypatch):
    gates = ("#open-login", "#password-tab")
    state = _fake_playwright(monkeypatch, activation_sequence=gates)
    tool = prepare_e2e_body_tool(POLICY)
    first = tool.handler({"mode": "inspect", "page_url": ORIGIN + "/login"}, CONTEXT)
    assert json.loads(first.content)["inputs"] == []
    second = tool.handler(
        {"mode": "inspect", "page_url": ORIGIN + "/login",
         "form_activation_selectors": list(gates)}, CONTEXT,
    )
    assert not second.is_error
    assert json.loads(second.content)["inputs"][0]["id"] == "password"
    assert state["clicks"] == list(gates)
    assert all(route.request.method == "GET" for route in state["routes"])


def test_inspect_stops_when_activation_leaves_origin(monkeypatch):
    gates = ("#open-login", "#password-tab")
    state = _fake_playwright(
        monkeypatch, activation_sequence=gates,
        redirect_on_activation="https://other.test/login",
    )
    output = prepare_e2e_body_tool(POLICY).handler(
        {"mode": "inspect", "page_url": ORIGIN + "/login",
         "form_activation_selectors": list(gates)}, CONTEXT,
    )
    assert output.is_error
    assert "origin_check" in output.content
    assert state["clicks"] == [gates[0]]
    assert all(route.request.method == "GET" for route in state["routes"])


@pytest.mark.parametrize("activation", [
    {"form_activation_selector": "#a", "form_activation_selectors": ["#a"]},
    {"form_activation_selectors": ["#a", "#b", "#c", "#d"]},
    {"form_activation_selectors": ["#a", ""]},
])
def test_inspect_rejects_invalid_activation_sequence_before_click(monkeypatch, activation):
    state = _fake_playwright(monkeypatch)
    output = prepare_e2e_body_tool(POLICY).handler(
        {"mode": "inspect", "page_url": ORIGIN + "/login", **activation}, CONTEXT,
    )
    assert output.is_error
    assert "input_validation" in output.content
    assert state["clicks"] == []
    assert all(route.request.method == "GET" for route in state["routes"])


def test_inspect_grants_local_access_for_approved_companion(monkeypatch):
    state = _fake_playwright(monkeypatch)
    companion_policy = PolicyConfig(allowed_hosts=("bank.test", "127.0.0.1"))

    output = prepare_e2e_body_tool(companion_policy).handler(
        {"mode": "inspect", "page_url": ORIGIN + "/login"}, CONTEXT
    )

    assert not output.is_error
    assert state["grants"] == [(["local-network-access"], ORIGIN)]


def test_prepare_uses_app_body_and_aborts_post(monkeypatch):
    state = _fake_playwright(monkeypatch)
    monkeypatch.setenv("HARNESS_E2E_DEMO_PASSWORD", "private-value")
    args = {
        "mode": "prepare",
        "page_url": ORIGIN + "/login",
        "request_url": POST,
        "fields": [
            {"selector": "#user", "value": "test1"},
            {"selector": "#password", "value_env": "HARNESS_E2E_DEMO_PASSWORD"},
        ],
        "submit_selector": "#submit",
    }
    output = prepare_e2e_body_tool(POLICY).handler(args, CONTEXT)
    assert not output.is_error
    result = json.loads(output.content)
    assert result["post_sent"] is False
    assert result["url"] == POST
    assert result["body_withheld"] is False
    assert result["sensitive_inputs_absent"] is True
    assert result["field_verdicts"] == [
        {"selector": "#user", "verdict": "plain"},
        {"selector": "#password", "verdict": "transformed"},
    ]
    assert "private-value" not in result["body"]
    assert state["routes"][-1].action == "aborted"
    assert "private-value" not in json.dumps(args)


def test_prepare_withholds_plaintext_sensitive_body_without_error(monkeypatch):
    state = _fake_playwright(monkeypatch, leak_plaintext=True)
    monkeypatch.setenv("HARNESS_E2E_DEMO_PASSWORD", "private-value")
    output = prepare_e2e_body_tool(POLICY).handler(
        {
            "mode": "prepare",
            "page_url": ORIGIN + "/login",
            "request_url": POST,
            "fields": [
                {"selector": "#user", "value": "test1"},
                {"selector": "#password", "value_env": "HARNESS_E2E_DEMO_PASSWORD"},
            ],
            "submit_selector": "#submit",
        },
        CONTEXT,
    )
    assert not output.is_error
    result = json.loads(output.content)
    assert result["body_withheld"] is True
    assert "body" not in result
    assert "sensitive_inputs_absent" not in result
    assert result["field_verdicts"] == [
        {"selector": "#user", "verdict": "plain"},
        {"selector": "#password", "verdict": "plain"},
    ]
    assert "private-value" not in output.content
    assert state["routes"][-1].action == "aborted"


@pytest.mark.parametrize(
    ("encoding_mode", "expected_verdict"),
    [("b64", "plain"), ("gzip", "unknown")],
)
def test_prepare_withholds_base64_and_gzip_sensitive_bodies(
    monkeypatch, encoding_mode: str, expected_verdict: str
):
    _fake_playwright(monkeypatch, encoding_mode=encoding_mode)
    monkeypatch.setenv("HARNESS_E2E_DEMO_PASSWORD", "private-value")
    output = prepare_e2e_body_tool(POLICY).handler(
        {
            "mode": "prepare",
            "page_url": ORIGIN + "/login",
            "request_url": POST,
            "fields": [
                {"selector": "#user", "value": "test1"},
                {"selector": "#password", "value_env": "HARNESS_E2E_DEMO_PASSWORD"},
            ],
            "submit_selector": "#submit",
        },
        CONTEXT,
    )
    assert not output.is_error
    result = json.loads(output.content)
    assert result["body_withheld"] is True
    assert "body" not in result
    assert result["field_verdicts"][1]["verdict"] == expected_verdict


@pytest.mark.parametrize(
    ("case_name", "custom_body", "custom_ct", "expected_verdict"),
    [
        (
            "dup_json_key",
            '{"password":"private-value","password":"'
            + base64.b64encode(hashlib.sha256(b"cipher").digest()).decode()
            + '"}',
            "application/json",
            "plain",
        ),
        (
            "form_without_eq",
            "private-value&username=test1",
            "application/x-www-form-urlencoded",
            "unknown",
        ),
        (
            "secret_in_json_key",
            json.dumps({"private-value": "x", "username": "test1"}),
            "application/json",
            "unknown",
        ),
        (
            "prefixed_b64_under_password",
            json.dumps(
                {"password": base64.b64encode(b"alice.smith@example.co:private-value").decode()}
            ),
            "application/json",
            "plain",
        ),
    ],
)
def test_prepare_c1_rejects_and_withholds_leaking_bodies(
    monkeypatch, case_name: str, custom_body: str, custom_ct: str, expected_verdict: str
):
    _fake_playwright(
        monkeypatch, custom_post_body=custom_body, custom_content_type=custom_ct
    )
    monkeypatch.setenv("HARNESS_E2E_DEMO_PASSWORD", "private-value")
    output = prepare_e2e_body_tool(POLICY).handler(
        {
            "mode": "prepare",
            "page_url": ORIGIN + "/login",
            "request_url": POST,
            "fields": [
                {"selector": "#user", "value": "test1"},
                {"selector": "#password", "value_env": "HARNESS_E2E_DEMO_PASSWORD"},
            ],
            "submit_selector": "#submit",
        },
        CONTEXT,
    )
    assert not output.is_error, case_name
    result = json.loads(output.content)
    assert result["body_withheld"] is True
    assert "body" not in result
    assert result["field_verdicts"][1]["verdict"] == expected_verdict
    assert "private-value" not in output.content


def test_prepare_withholds_sensitive_not_sent_and_allows_real_b64_cipher(monkeypatch):
    # A missing sensitive value can also be an unrecognized encoding; keep the body private.
    _fake_playwright(
        monkeypatch,
        custom_post_body=json.dumps({"username": "test1"}),
        custom_content_type="application/json",
    )
    monkeypatch.setenv("HARNESS_E2E_DEMO_PASSWORD", "private-value")
    not_sent_out = prepare_e2e_body_tool(POLICY).handler(
        {
            "mode": "prepare",
            "page_url": ORIGIN + "/login",
            "request_url": POST,
            "fields": [
                {"selector": "#user", "value": "test1"},
                {"selector": "#password", "value_env": "HARNESS_E2E_DEMO_PASSWORD"},
            ],
            "submit_selector": "#submit",
        },
        CONTEXT,
    )
    assert not not_sent_out.is_error
    not_sent_res = json.loads(not_sent_out.content)
    assert not_sent_res["body_withheld"] is True
    assert "body" not in not_sent_res
    assert not_sent_res["field_verdicts"][1]["verdict"] == "not_sent"

    # 2) Real 32B base64 ciphertext returns body with transformed
    _fake_playwright(monkeypatch, encoding_mode="b64_cipher")
    cipher_out = prepare_e2e_body_tool(POLICY).handler(
        {
            "mode": "prepare",
            "page_url": ORIGIN + "/login",
            "request_url": POST,
            "fields": [
                {"selector": "#user", "value": "test1"},
                {"selector": "#password", "value_env": "HARNESS_E2E_DEMO_PASSWORD"},
            ],
            "submit_selector": "#submit",
        },
        CONTEXT,
    )
    assert not cipher_out.is_error
    cipher_res = json.loads(cipher_out.content)
    assert cipher_res["body_withheld"] is False
    assert "body" in cipher_res
    assert cipher_res["field_verdicts"][1]["verdict"] == "transformed"


def test_prepare_n1_verdict_exception_falls_back_to_unknown_and_withholds(monkeypatch):
    import base_harness.tools.builtin.common.e2e_body as e2e_body_mod

    _fake_playwright(monkeypatch)
    monkeypatch.setenv("HARNESS_E2E_DEMO_PASSWORD", "private-value")
    monkeypatch.setattr(
        e2e_body_mod,
        "evaluate_e2e_verdict",
        lambda **kwargs: (_ for _ in ()).throw(RuntimeError("boom")),
    )
    output = prepare_e2e_body_tool(POLICY).handler(
        {
            "mode": "prepare",
            "page_url": ORIGIN + "/login",
            "request_url": POST,
            "fields": [
                {"selector": "#user", "value": "test1"},
                {"selector": "#password", "value_env": "HARNESS_E2E_DEMO_PASSWORD"},
            ],
            "submit_selector": "#submit",
        },
        CONTEXT,
    )
    assert not output.is_error
    result = json.loads(output.content)
    assert result["body_withheld"] is True
    assert "body" not in result
    assert result["field_verdicts"] == [
        {"selector": "#user", "verdict": "unknown"},
        {"selector": "#password", "verdict": "unknown"},
    ]


def test_prepare_n7_non_utf8_body_without_sensitive_fields_withholds_cleanly(monkeypatch):
    _fake_playwright(
        monkeypatch,
        custom_post_body=b"\x80\xff\xfe",
        custom_content_type="application/json",
    )
    output = prepare_e2e_body_tool(POLICY).handler(
        {
            "mode": "prepare",
            "page_url": ORIGIN + "/login",
            "request_url": POST,
            "fields": [{"selector": "#user", "value": "test1"}],
            "submit_selector": "#submit",
        },
        CONTEXT,
    )
    assert not output.is_error
    result = json.loads(output.content)
    assert result["body_withheld"] is True
    assert "body" not in result
    assert result["field_verdicts"] == [{"selector": "#user", "verdict": "unknown"}]


def test_prepare_registers_run_secrets_with_transaction_store(monkeypatch):
    from base_harness.tools.transactions import TransactionStore

    _fake_playwright(monkeypatch)
    monkeypatch.setenv("HARNESS_E2E_DEMO_PASSWORD", "private-value-xyz")
    store = TransactionStore()
    output = prepare_e2e_body_tool(POLICY, store).handler(
        {
            "mode": "prepare",
            "page_url": ORIGIN + "/login",
            "request_url": POST,
            "fields": [
                {"selector": "#user", "value": "test1"},
                {"selector": "#password", "value_env": "HARNESS_E2E_DEMO_PASSWORD"},
            ],
            "submit_selector": "#submit",
        },
        CONTEXT,
    )
    assert not output.is_error
    assert store.candidate_contains_run_secret("run", "/api/private-value-xyz") is True


def test_prepare_plain_verdict_keeps_required_work_clean(monkeypatch):
    from base_harness.settlement import clean_tool_activities
    from base_harness.types import ToolActivitySummary, ToolStatus

    _fake_playwright(monkeypatch, leak_plaintext=True)
    monkeypatch.setenv("HARNESS_E2E_DEMO_PASSWORD", "private-value")
    output = prepare_e2e_body_tool(POLICY).handler(
        {
            "mode": "prepare",
            "page_url": ORIGIN + "/login",
            "request_url": POST,
            "fields": [
                {"selector": "#user", "value": "test1"},
                {"selector": "#password", "value_env": "HARNESS_E2E_DEMO_PASSWORD"},
            ],
            "submit_selector": "#submit",
        },
        CONTEXT,
    )
    assert not output.is_error
    activity = ToolActivitySummary(
        call_id="c1",
        tool_name="prepare_e2e_body",
        status=ToolStatus.OK,
        preview=output.content,
    )
    assert clean_tool_activities((activity,)) is True


def test_live_local_app_prepares_async_body_without_sending_post(monkeypatch):
    """Exercise a real browser and asynchronous app JavaScript on localhost."""
    monkeypatch.setenv("NO_PROXY", "127.0.0.1,localhost")
    monkeypatch.setenv("no_proxy", "127.0.0.1,localhost")
    posts: list[bytes] = []

    class Handler(http.server.BaseHTTPRequestHandler):
        def do_GET(self):
            if self.path != "/login":
                self.send_error(404)
                return
            body = b"""<!doctype html><html><body>
            <input id="user"><input id="password" type="password">
            <button id="submit">Submit</button>
            <script>
            document.querySelector('#submit').addEventListener('click', async () => {
              const user = document.querySelector('#user').value;
              const secret = document.querySelector('#password').value;
              await new Promise(resolve => setTimeout(resolve, 100));
              const buf = await crypto.subtle.digest('SHA-256', new TextEncoder().encode(secret));
              const encryptedPassword = Array.from(new Uint8Array(buf))
                .map(b => b.toString(16).padStart(2, '0')).join('');
              fetch('/auth/login/password', {
                method: 'POST', headers: {'Content-Type': 'application/json'},
                body: JSON.stringify({user, encryptedPassword})
              });
            });
            </script></body></html>"""
            self.send_response(200)
            self.send_header("Content-Type", "text/html")
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            self.wfile.write(body)

        def do_POST(self):
            posts.append(self.rfile.read(int(self.headers.get("Content-Length", "0"))))
            self.send_response(204)
            self.end_headers()

        def log_message(self, format, *args):
            pass

    server = http.server.ThreadingHTTPServer(("127.0.0.1", 0), Handler)
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()
    try:
        origin = f"http://127.0.0.1:{server.server_port}"
        monkeypatch.setenv("HARNESS_E2E_DEMO_PASSWORD", "private-value")
        tool = prepare_e2e_body_tool(PolicyConfig(allowed_hosts=("127.0.0.1",)))
        inspection = tool.handler(
            {"mode": "inspect", "page_url": origin + "/login"},
            ToolContext("run", "inspect", timeout_s=25),
        )
        assert not inspection.is_error, inspection.content
        inspected = json.loads(inspection.content)
        assert {field["id"] for field in inspected["inputs"]} == {"user", "password"}
        assert inspected["controls"][0]["id"] == "submit"

        output = tool.handler(
            {
                "mode": "prepare",
                "page_url": origin + "/login",
                "request_url": origin + "/auth/login/password",
                "fields": [
                    {"selector": "#user", "value": "test1"},
                    {"selector": "#password", "value_env": "HARNESS_E2E_DEMO_PASSWORD"},
                ],
                "submit_selector": "#submit",
            },
            ToolContext("run", "call", timeout_s=25),
        )
        assert not output.is_error, output.content
        result = json.loads(output.content)
        assert json.loads(result["body"]) == {
            "user": "test1",
            "encryptedPassword": hashlib.sha256(b"private-value").hexdigest(),
        }
        assert result["body_withheld"] is False
        assert result["field_verdicts"] == [
            {"selector": "#user", "verdict": "plain"},
            {"selector": "#password", "verdict": "transformed"},
        ]
        assert result["post_sent"] is False
        assert posts == []
    finally:
        server.shutdown()
        server.server_close()
        thread.join(timeout=5)


def test_live_local_authenticated_app_prepares_encrypted_post(monkeypatch):
    monkeypatch.setenv("NO_PROXY", "127.0.0.1,localhost")
    monkeypatch.setenv("no_proxy", "127.0.0.1,localhost")
    monkeypatch.setenv("HARNESS_E2E_TEST_PIN", "123456")
    posts: list[bytes] = []

    class Handler(http.server.BaseHTTPRequestHandler):
        def do_GET(self):
            if self.path != "/protected":
                self.send_error(404)
                return
            body = b"""<!doctype html><html><body>
            <input id="pin" type="password"><button id="submit">Send</button>
            <script>
            const session = JSON.parse(sessionStorage.getItem('session') || '{}');
            if (session.accessToken !== 'verified-token-value') location.href = '/login';
            document.querySelector('#submit').addEventListener('click', async () => {
              const raw = document.querySelector('#pin').value;
              const key = await crypto.subtle.importKey('raw',
                new Uint8Array(16).fill(7), {name: 'AES-GCM'}, false, ['encrypt']);
              const iv = crypto.getRandomValues(new Uint8Array(12));
              const cipher = await crypto.subtle.encrypt({name: 'AES-GCM', iv},
                key, new TextEncoder().encode(raw));
              const hex = bytes => Array.from(new Uint8Array(bytes))
                .map(b => b.toString(16).padStart(2, '0')).join('');
              fetch('/api/transfer', {method: 'POST',
                headers: {'Content-Type': 'application/json'},
                body: JSON.stringify({iv: hex(iv), encryptedPin: hex(cipher)})});
            });
            </script></body></html>"""
            self.send_response(200)
            self.send_header("Content-Type", "text/html")
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            self.wfile.write(body)

        def do_POST(self):
            posts.append(self.rfile.read(int(self.headers.get("Content-Length", "0"))))
            self.send_response(204)
            self.end_headers()

        def log_message(self, format, *args):
            pass

    server = http.server.ThreadingHTTPServer(("127.0.0.1", 0), Handler)
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()
    try:
        origin = f"http://127.0.0.1:{server.server_port}"

        class AuthStore:
            def acquire_spa_session(self, run_id, account_origin, account_id):
                assert (run_id, account_origin, account_id) == ("run", origin, "test1")
                return ("ctx", "session", "accessToken", "00000000-0000-0000-0000-000000000001")

            def usable_for(self, context_id, *, run_id, origin):
                return (context_id, run_id, origin) == ("ctx", "run", origin)

            def inject(self, context_id, url, headers):
                assert (context_id, url, headers) == ("ctx", origin + "/protected", {})
                return {"Authorization": "Bearer verified-token-value"}

        output = prepare_e2e_body_tool(
            PolicyConfig(allowed_hosts=("127.0.0.1",)), TransactionStore(),
            auth_store=AuthStore(),
        ).handler(
            {"mode": "prepare", "page_url": origin + "/protected", "account_id": "test1",
             "request_url": origin + "/api/transfer", "fields": [
                 {"selector": "#pin", "value_env": "HARNESS_E2E_TEST_PIN"}],
             "submit_selector": "#submit"},
            ToolContext("run", "call", timeout_s=25),
        )
        assert not output.is_error, output.content
        result = json.loads(output.content)
        assert result["post_sent"] is False
        assert result["body_withheld"] is False
        prepared = json.loads(result["body"])
        assert AESGCM(bytes([7]) * 16).decrypt(
            bytes.fromhex(prepared["iv"]), bytes.fromhex(prepared["encryptedPin"]), None
        ) == b"123456"
        assert "verified-token-value" not in output.content
        assert posts == []
    finally:
        server.shutdown()
        server.server_close()
        thread.join(timeout=5)


def test_prepare_value_env_registers_literal_secret_on_resolution(monkeypatch):
    _fake_playwright(monkeypatch)
    monkeypatch.setenv("HARNESS_E2E_DEMO_PASSWORD", "env-secret-value-123")
    registered: list[str] = []
    output = prepare_e2e_body_tool(
        POLICY,
        secret_registrar=registered.append,
    ).handler(
        {
            "mode": "prepare",
            "page_url": ORIGIN + "/login",
            "request_url": POST,
            "fields": [
                {"selector": "#user", "value": "test1"},
                {"selector": "#password", "value_env": "HARNESS_E2E_DEMO_PASSWORD"},
            ],
            "submit_selector": "#submit",
        },
        CONTEXT,
    )
    assert not output.is_error
    assert registered == ["env-secret-value-123"]
