"""The app-driven E2E tool captures a prepared request without sending its POST."""

from __future__ import annotations

import base64
import http.server
import json
import sys
import threading
import types

import pytest

from base_harness.config import PolicyConfig
from base_harness.tools.builtin.common.e2e_body import (
    E2EPreparationError,
    _field_value,
    prepare_e2e_body_tool,
)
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
):
    state: dict = {"routes": [], "fields": {}, "grants": [], "clicks": []}

    class Request:
        def __init__(self, method: str, url: str, body: str | None = None):
            self.method, self.url, self.post_data = method, url, body
            self.headers = {"content-type": "application/json"}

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
                secret = state["fields"]["#password"]
                encrypted = base64.b64encode(secret.encode()).decode()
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

        def goto(self, url: str, *, wait_until: str, timeout: int):
            state["handler"](Route(Request("GET", url)))

        def locator(self, selector: str):
            return Locator(selector)

        def wait_for_timeout(self, milliseconds: int):
            pass

    page = Page()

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
    return state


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
    assert "private-value" not in result["body"]
    assert state["routes"][-1].action == "aborted"
    assert "private-value" not in json.dumps(args)


def test_prepare_rejects_plaintext_sensitive_body(monkeypatch):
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
    assert output.is_error
    assert "plaintext_check" in output.content
    assert "private-value" not in output.content
    assert state["routes"][-1].action == "aborted"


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
              fetch('/auth/login/password', {
                method: 'POST', headers: {'Content-Type': 'application/json'},
                body: JSON.stringify({user, encryptedPassword: btoa(secret)})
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
            "encryptedPassword": base64.b64encode(b"private-value").decode(),
        }
        assert result["post_sent"] is False
        assert posts == []
    finally:
        server.shutdown()
        server.server_close()
        thread.join(timeout=5)
