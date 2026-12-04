"""A source-backed login tab can expose selectors without sending a login request."""

from __future__ import annotations

import json
from dataclasses import replace
from datetime import UTC, datetime, timedelta
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from threading import Thread

import pytest

from base_harness.config import PolicyConfig
from base_harness.redaction import sanitize_output
from base_harness.tools.builtin.xss.api_spa import xss_spa_inspect_tool
from base_harness.tools.builtin.xss.browser_runtime import (
    BrowserObservationRequest,
    BrowserObservationResult,
    LoginFormSnapshot,
    playwright_browser_observer,
)
from base_harness.tools.builtin.xss.verdict import XssObservationStore
from base_harness.tools.transactions import TransactionStore
from base_harness.types import ToolContext


def _source() -> dict:
    return {
        "run_id": "worker", "transaction_id": "js",
        "request": {"method": "GET", "url": "https://example.test/assets/app.js",
                    "auth_context_id": ""},
        "response": {"status": 200, "headers": [
            {"name": "Content-Type", "value": "application/javascript"},
        ], "body": {"state": "captured", "truncated": False,
                    "text": 'const loginRoute="/login";'}},
        "execution": {"error": None, "timeout": False, "redirects": [],
                      "sent_at": (datetime.now(UTC) - timedelta(seconds=10)).isoformat()},
    }


def _observation(**changes: object) -> BrowserObservationResult:
    return replace(BrowserObservationResult(
        observation_complete=True, render_mode="undetermined",
        literal_value_visible=False, dom_element_created=False,
        probe_executed=False, reproduced_after_reload=True,
        probe_before_render=None, probe_after_render=None,
        probe_after_reload=None, requests_seen=2,
        observation_window_ms=1000,
        visible_buttons=(("b" * 64, "button", "Password"),),
        visible_button_roles=("tab",),
    ), **changes)


def test_login_reveal_uses_only_same_run_observed_button_signature() -> None:
    store, observations = TransactionStore(), XssObservationStore()
    store.add("worker", _source())
    display = "https://example.test/#/login"
    seen: list[BrowserObservationRequest] = []

    def observer(request: BrowserObservationRequest) -> BrowserObservationResult:
        seen.append(request)
        if request.reveal_button_index is None:
            return _observation()
        return _observation(
            reproduced_after_reload=False,
            visible_login_form=LoginFormSnapshot(
                'input[id="username"]', 'input[id="password"]',
                'button[id="submit"]', "",
            ),
            reveal_button_clicked=True,
            reveal_button_selector='button[role="tab"]:text-is("Password")',
        )

    tool = xss_spa_inspect_tool(
        store, observations, observer,
        policy=PolicyConfig(
            allowed_hosts=("example.test",), allowed_url_paths=("/",),
            repeat_safe_get_targets=("https://example.test/",),
        ),
    )
    first = tool.handler(
        {"source_call_id": "js", "display_url": display},
        ToolContext("worker", "surface", frozenset({"js"})),
    )
    assert not first.is_error
    first_body = json.loads(first.content)
    assert first_body["buttons"][0]["label"] == "Password"
    assert first_body["buttons"][0]["role"] == "tab"
    assert first_body["observation_complete"] is True
    assert first_body["blocked_requests"] == 0

    for call_id, url, index, run in (
        ("surface", display, 1, "worker"),
        ("surface", "https://example.test/#/other", 0, "worker"),
        ("surface", display, 0, "other_worker"),
    ):
        denied = tool.handler(
            {"prior_surface_call_id": call_id, "display_url": url,
             "reveal_button_index": index},
            ToolContext(run, "denied", frozenset({"js", "surface"})),
        )
        assert denied.is_error and not denied.findings
    assert len(seen) == 1

    revealed = tool.handler(
        {"prior_surface_call_id": "surface", "display_url": display,
         "reveal_button_index": 0},
        ToolContext("worker", "revealed", frozenset({"js", "surface"})),
    )
    assert not revealed.is_error and not revealed.findings
    output = json.loads(revealed.content)
    assert output["status"] == "REVIEW"
    assert output["reason_code"] == "XSS_SPA_LOGIN_FORM_LOCAL_REVEAL"
    assert output["form_activation_selector"] == (
        'button[role="tab"]:text-is("Password")'
    )
    assert output["login_form"]["password_selector"] == 'input[id="password"]'
    assert output["selector_leads"] == [
        {"purpose": "user", "css": 'input[id="username"]'},
        {"purpose": "password", "css": 'input[id="password"]'},
        {"purpose": "submit", "css": 'button[id="submit"]'},
    ]
    public = sanitize_output(revealed.content)
    assert isinstance(public, str)
    model_visible = json.loads(public)
    assert model_visible["login_form"]["password_selector"] == "[masked]"
    assert model_visible["selector_leads"] == output["selector_leads"]
    assert output["single_local_click"] is True
    assert output["network_after_click"] is False
    assert seen[1].reveal_button_signature == "b" * 64
    assert observations.get("worker", "revealed")["source_surface_call_id"] == "surface"


def test_login_reveal_rejects_a_button_without_observed_tab_role() -> None:
    store, observations = TransactionStore(), XssObservationStore()
    store.add("worker", _source())
    seen = []

    def observer(request: BrowserObservationRequest) -> BrowserObservationResult:
        seen.append(request)
        return _observation(visible_button_roles=("",))

    tool = xss_spa_inspect_tool(
        store, observations, observer,
        policy=PolicyConfig(
            allowed_hosts=("example.test",), allowed_url_paths=("/",),
            repeat_safe_get_targets=("https://example.test/",),
        ),
    )
    display = "https://example.test/#/login"
    first = tool.handler(
        {"source_call_id": "js", "display_url": display},
        ToolContext("worker", "surface", frozenset({"js"})),
    )
    assert not first.is_error
    assert "role" not in json.loads(first.content)["buttons"][0]
    denied = tool.handler(
        {"prior_surface_call_id": "surface", "display_url": display,
         "reveal_button_index": 0},
        ToolContext("worker", "denied", frozenset({"js", "surface"})),
    )
    assert denied.is_error
    assert len(seen) == 1


@pytest.mark.parametrize("mode", ["safe", "noisy", "move", "submit"])
def test_local_login_tab_click_is_bounded_and_network_blocked(mode: str) -> None:
    seen: list[tuple[str, str]] = []

    class Handler(BaseHTTPRequestHandler):
        def do_GET(self) -> None:
            seen.append(("GET", self.path))
            if self.path != "/":
                self.send_error(404)
                return
            body = b'''<!doctype html><html><body>
              <button id="tab" role="tab" aria-selected="false"
                type="button">Password</button>
              <form id="login" style="display:none">
                <input id="username" type="text">
                <input id="password" type="password" value="NEVER_COLLECT_THIS">
                <button id="submit" type="submit" disabled>Login</button>
              </form>
              <script>
                const tab = document.querySelector('#tab');
                if (location.hash.includes('submit')) tab.type = 'submit';
                tab.onclick = () => {
                  document.querySelector('#login').style.display = 'block';
                  tab.setAttribute('aria-selected', 'true');
                  if (location.hash.includes('noisy')) fetch('/beacon');
                  if (location.hash.includes('move')) location.hash = '/other';
                };
              </script></body></html>'''
            self.send_response(200)
            self.send_header("Content-Type", "text/html")
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            self.wfile.write(body)

        def do_POST(self) -> None:
            seen.append(("POST", self.path))
            self.send_error(405)

        def log_message(self, _format: str, *_args: object) -> None:
            pass

    server = ThreadingHTTPServer(("127.0.0.1", 0), Handler)
    thread = Thread(target=server.serve_forever, daemon=True)
    thread.start()
    try:
        origin = f"http://127.0.0.1:{server.server_port}"
        display = origin + "/#/" + mode
        policy = PolicyConfig(
            allowed_hosts=(f"127.0.0.1:{server.server_port}",),
            allowed_url_paths=("/",), repeat_safe_get_targets=(origin + "/",),
        )
        common = dict(
            display_url=display, probe_id="__xss_probe_abcdef123456",
            observed_value="__surface__", policy=policy,
            timeout_s=12, max_requests=8, record_blocked_requests=True,
            exact_display_or_queryless_get=True,
        )
        initial = playwright_browser_observer(BrowserObservationRequest(
            **common, inspect_visible_controls=True,
        ))
        assert initial.visible_inputs == ()
        assert initial.visible_buttons[0][2] == "Password"
        assert initial.visible_button_roles[0] == "tab"
        reveal = BrowserObservationRequest(
            **common, inspect_visible_controls=True, inspect_login_form=True,
            reveal_button_index=0,
            reveal_button_signature=initial.visible_buttons[0][0],
        )
        if mode in {"move", "submit"}:
            with pytest.raises(RuntimeError, match=(
                "display URL" if mode == "move" else "safe login tab"
            )):
                playwright_browser_observer(reveal)
        else:
            result = playwright_browser_observer(reveal)
            assert result.reproduced_after_reload is False
            if mode == "safe":
                assert result.reveal_button_clicked is True
                assert result.reveal_button_selector == (
                    'button[role="tab"]:text-is("Password")'
                )
                assert result.visible_login_form == LoginFormSnapshot(
                    'input[id="username"]', 'input[id="password"]',
                    'button[id="submit"]', "",
                )
                assert result.blocked_requests == 0
                assert "NEVER_COLLECT_THIS" not in repr(result)
            else:
                assert result.blocked_requests > 0
                assert ("local_login_reveal_network", 1) in result.blocked_reason_counts
        assert ("GET", "/beacon") not in seen
        assert not any(method == "POST" for method, _ in seen)
    finally:
        server.shutdown()
        server.server_close()
        thread.join(timeout=3)
