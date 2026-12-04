"""Run-local, read-only customer SPA inspection with a verified Bearer login."""

from __future__ import annotations

import json
from dataclasses import replace
from datetime import UTC, datetime
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from threading import Thread
from uuid import NAMESPACE_DNS, uuid5

import httpx
import pytest

from base_harness.config import PolicyConfig, ToolLimits
from base_harness.tools.auth import AuthContextStore
from base_harness.tools.builtin.common.auth_handoff import auth_context_handoff_tool
from base_harness.tools.builtin.common.http import http_tools
from base_harness.tools.builtin.xss.api_spa import xss_spa_inspect_tool
from base_harness.tools.builtin.xss.browser_runtime import (
    BrowserObservationRequest, BrowserObservationResult, FormFieldSnapshot,
    XssSpaAuthRequired, _spa_bootstrap_script, playwright_browser_observer,
)
from base_harness.tools.builtin.xss.verdict import XssObservationStore
from base_harness.tools.transactions import TransactionStore
from base_harness.types import ToolContext

ORIGIN = "https://bank.test"
USER_ID = str(uuid5(NAMESPACE_DNS, "customer-spa"))
TOKEN = "PrivateBearerToken123"


def _source(call_id: str, origin: str, worker: str = "inspect-worker") -> dict:
    return {
        "run_id": worker, "transaction_id": call_id,
        "request": {"method": "GET", "url": origin + "/assets/app.js",
                    "auth_context_id": ""},
        "response": {
            "status": 200,
            "headers": [{"name": "Content-Type", "value": "application/javascript"}],
            "body": {"state": "captured", "truncated": False,
                     "text": 'const inquiryRoute="/support/inquiry/new";'},
        },
        "execution": {"error": None, "timeout": False, "redirects": [],
                      "sent_at": datetime.now(UTC).isoformat()},
    }


def _verified_context(*, principal: str = USER_ID) -> tuple[AuthContextStore, TransactionStore]:
    auth, traffic = AuthContextStore(), TransactionStore()
    traffic.bind_worker("login-worker", "shared-run")
    traffic.bind_worker("inspect-worker", "shared-run")
    auth.begin_account_login("shared-run", ORIGIN, "customer")
    auth.register(
        "login-context", origin=ORIGIN,
        headers={"Authorization": "Bearer " + TOKEN},
        spa_storage_key="synthetic.tokens", spa_token_field="accessToken",
        spa_user_id=USER_ID,
    )
    auth.finish_account_login("shared-run", ORIGIN, "customer", "login-context")
    identity = http_tools(
        traffic, ToolLimits(), auth_store=auth,
        transport=httpx.MockTransport(
            lambda _request: httpx.Response(200, json={"id": principal})
        ),
    )[0]
    assert not identity.handler(
        {"url": ORIGIN + "/api/users/me", "auth_context_id": "login-context"},
        ToolContext("login-worker", "identity"),
    ).is_error
    assert not auth_context_handoff_tool(auth, traffic).handler(
        {"action": "publish", "origin": ORIGIN, "account_id": "customer",
         "auth_context_id": "login-context", "transaction_id": "identity",
         "identity_field": "id"},
        ToolContext("login-worker", "publish"),
    ).is_error
    traffic.add("inspect-worker", _source("js", ORIGIN))
    return auth, traffic


def _observed(*, blocked: int = 0) -> BrowserObservationResult:
    return BrowserObservationResult(
        observation_complete=True, render_mode="text",
        literal_value_visible=False, dom_element_created=False,
        probe_executed=False, reproduced_after_reload=False,
        probe_before_render=None, probe_after_render=None, probe_after_reload=None,
        requests_seen=4, observation_window_ms=1500, blocked_requests=blocked,
        visible_inputs=(("a" * 64, "text", "Title"),),
        visible_buttons=(("b" * 64, "submit", "Submit"),),
        visible_form_fields=(
            FormFieldSnapshot(0, "input", "text", "inquiry-title", "", "Title", True),
            FormFieldSnapshot(0, "input", "file", "inquiry-file", "", "File", False),
        ),
    )


def test_authenticated_spa_inspection_uses_verified_run_context_and_redacts(tmp_path) -> None:
    auth, traffic = _verified_context()
    observations = XssObservationStore()
    seen: list[BrowserObservationRequest] = []

    def observer(request: BrowserObservationRequest) -> BrowserObservationResult:
        seen.append(request)
        return _observed()

    tool = xss_spa_inspect_tool(
        traffic, observations, observer,
        policy=PolicyConfig(
            allowed_hosts=("bank.test",), allowed_url_paths=("/",),
            repeat_safe_get_targets=(ORIGIN + "/",),
        ), auth_store=auth,
    )
    args = {"source_call_id": "js", "account_id": "customer",
            "display_url": ORIGIN + "/#/support/inquiry/new"}
    output = tool.handler(args, ToolContext("inspect-worker", "inspect", frozenset({"js"})))
    assert not output.is_error and not output.findings
    data = json.loads(output.content)
    assert data["status"] == "OBSERVED"
    assert data["authenticated_surface"] is True
    assert data["form_fields"][1] == {
        "form_index": 0, "tag": "input", "kind": "file",
        "element_id": "inquiry-file", "name": "", "label": "File",
        "visible": False,
    }
    assert "POST transport contract" in data["next_step"]
    assert len(seen) == 1
    assert seen[0].auth_headers == {"Authorization": "Bearer " + TOKEN}
    assert seen[0].spa_storage_key == "synthetic.tokens"
    assert seen[0].spa_user_id == USER_ID
    exported = tmp_path / "browser.jsonl"
    observations.export("inspect-worker", exported)
    public = output.content + exported.read_text(encoding="utf-8")
    assert TOKEN not in public and TOKEN not in repr(seen[0])
    assert USER_ID not in public and USER_ID not in repr(seen[0])
    assert "synthetic.tokens" not in public and "synthetic.tokens" not in repr(seen[0])

    blocked = xss_spa_inspect_tool(
        traffic, observations, lambda _request: _observed(blocked=1),
        policy=PolicyConfig(
            allowed_hosts=("bank.test",), allowed_url_paths=("/",),
            repeat_safe_get_targets=(ORIGIN + "/",),
        ), auth_store=auth,
    ).handler(args, ToolContext("inspect-worker", "blocked", frozenset({"js"})))
    assert json.loads(blocked.content)["status"] == "REVIEW"


def test_authenticated_spa_rejects_other_run_origin_and_unverified_principal() -> None:
    auth, traffic = _verified_context()
    seen: list[BrowserObservationRequest] = []
    policy = PolicyConfig(
        allowed_hosts=("bank.test",), allowed_url_paths=("/",),
        repeat_safe_get_targets=(ORIGIN + "/",),
    )
    tool = xss_spa_inspect_tool(
        traffic, XssObservationStore(), lambda request: seen.append(request) or _observed(),
        policy=policy, auth_store=auth,
    )
    args = {"source_call_id": "js", "account_id": "customer",
            "display_url": ORIGIN + "/#/support/inquiry/new"}
    traffic.bind_worker("other-worker", "other-run")
    traffic.add("other-worker", _source("js", ORIGIN, "other-worker"))
    denied = tool.handler(args, ToolContext("other-worker", "other", frozenset({"js"})))
    assert json.loads(denied.content)["reason_code"] == "XSS_SPA_AUTH_CONTEXT_UNAVAILABLE"
    assert not seen
    other_origin = "https://other.test"
    traffic.add("inspect-worker", _source("js-other", other_origin))
    other_tool = xss_spa_inspect_tool(
        traffic, XssObservationStore(),
        lambda request: seen.append(request) or _observed(),
        policy=PolicyConfig(
            allowed_hosts=("other.test",), allowed_url_paths=("/",),
            repeat_safe_get_targets=(other_origin + "/",),
        ), auth_store=auth,
    )
    cross_origin = other_tool.handler(
        {"source_call_id": "js-other", "account_id": "customer",
         "display_url": other_origin + "/#/support/inquiry/new"},
        ToolContext("inspect-worker", "other-origin", frozenset({"js-other"})),
    )
    assert json.loads(cross_origin.content)["reason_code"] == (
        "XSS_SPA_AUTH_CONTEXT_UNAVAILABLE"
    )
    assert not seen
    auth._get("login-context").verified_until = 0
    expired = tool.handler(args, ToolContext("inspect-worker", "expired", frozenset({"js"})))
    assert json.loads(expired.content)["status"] == "REVIEW"
    assert not seen
    auth.invalidate("login-context")
    denied = tool.handler(args, ToolContext("inspect-worker", "invalid", frozenset({"js"})))
    assert json.loads(denied.content)["status"] == "REVIEW"
    assert not seen

    wrong_auth, wrong_traffic = _verified_context(principal=str(uuid5(NAMESPACE_DNS, "other")))
    wrong = xss_spa_inspect_tool(
        wrong_traffic, XssObservationStore(),
        lambda request: seen.append(request) or _observed(),
        policy=policy, auth_store=wrong_auth,
    ).handler(args, ToolContext("inspect-worker", "wrong-principal", frozenset({"js"})))
    assert json.loads(wrong.content)["reason_code"] == "XSS_SPA_AUTH_CONTEXT_UNAVAILABLE"
    assert not seen

    mid_auth, mid_traffic = _verified_context()
    def expires_during_observation(_request: BrowserObservationRequest) -> BrowserObservationResult:
        mid_auth._get("login-context").verified_until = 0
        return _observed()
    mid = xss_spa_inspect_tool(
        mid_traffic, XssObservationStore(), expires_during_observation,
        policy=policy, auth_store=mid_auth,
    ).handler(args, ToolContext("inspect-worker", "mid-expiry", frozenset({"js"})))
    assert json.loads(mid.content)["reason_code"] == "XSS_SPA_AUTH_CONTEXT_UNAVAILABLE"
    assert not mid.findings


def test_spa_bootstrap_script_is_top_frame_same_origin_and_bearer_only() -> None:
    request = BrowserObservationRequest(
        display_url=ORIGIN + "/#/support/inquiry/new",
        probe_id="__xss_probe_abcdef123456", observed_value="marker",
        policy=PolicyConfig(allowed_hosts=("bank.test",)),
        auth_headers={"Authorization": "Bearer " + TOKEN},
        inspect_visible_controls=True,
        spa_storage_key="synthetic.tokens", spa_token_field="accessToken",
        spa_user_id=USER_ID,
    )
    script = _spa_bootstrap_script(request)
    assert "window !== window.top" in script
    assert 'location.origin !== "https://bank.test"' in script
    assert "refreshToken" not in script
    assert TOKEN in script and TOKEN not in repr(request)
    with pytest.raises(ValueError):
        _spa_bootstrap_script(replace(
            request, auth_headers={"Authorization": "Bearer invalid token"},
        ))


def test_authenticated_spa_bootstrap_in_real_chromium_is_get_only() -> None:
    pytest.importorskip("playwright.sync_api")
    seen: list[tuple[str, str]] = []

    class Handler(BaseHTTPRequestHandler):
        def do_GET(self) -> None:
            seen.append(("GET", self.path))
            if self.path == "/":
                body = b'''<!doctype html><html><body><script>
const pair=JSON.parse(sessionStorage.getItem('synthetic.tokens')||'null');
if(!pair?.accessToken||pair.user?.id!=='USER_ID')
  location.hash='/login?redirect=%2Fsupport%2Finquiry%2Fnew';
else fetch('/api/auth/introspect',{headers:{Authorization:'Bearer '+pair.accessToken}})
  .then(r=>r.ok?r.json():Promise.reject()).then(()=>{
    if(location.hash.includes('/post'))
      fetch('/api/write',{method:'POST'}).catch(()=>{});
    document.body.innerHTML='<form><label for="title">Title</label>'+
      '<input id="title" value="private-value"><textarea id="body"></textarea>'+
      '<select id="category"><option value="PRIVATE">Other</option></select>'+
      '<input id="upload" type="file" hidden><input type="password" value="secret">'+
      '<button type="submit">Send</button></form>';
  }).catch(()=>location.hash='/login?redirect=%2Fsupport%2Finquiry%2Fnew');
</script></body></html>'''.replace(b"USER_ID", USER_ID.encode())
            elif self.path == "/api/auth/introspect":
                if self.headers.get("Authorization") != "Bearer " + TOKEN:
                    self.send_error(401)
                    return
                body = b'{"ok":true}'
            else:
                self.send_error(404)
                return
            self.send_response(200)
            self.send_header("Content-Type", "text/html" if self.path == "/" else "application/json")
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
        policy = PolicyConfig(
            allowed_hosts=(f"127.0.0.1:{server.server_port}",),
            allowed_url_paths=("/",), repeat_safe_get_targets=(origin + "/",),
        )
        common = dict(
            display_url=origin + "/#/support/inquiry/new",
            probe_id="__xss_probe_abcdef123456", observed_value="marker",
            policy=policy, timeout_s=12, max_requests=20,
            inspect_visible_controls=True, record_blocked_requests=True,
            exact_display_or_queryless_get=True,
            repeat_safe_read_paths=("/api/auth/introspect",),
        )
        with pytest.raises(XssSpaAuthRequired):
            playwright_browser_observer(BrowserObservationRequest(**common))
        result = playwright_browser_observer(BrowserObservationRequest(
            **common, auth_headers={"Authorization": "Bearer " + TOKEN},
            spa_storage_key="synthetic.tokens", spa_token_field="accessToken",
            spa_user_id=USER_ID,
        ))
        assert result.blocked_requests == 0
        assert len(result.visible_inputs) == 2
        assert len(result.visible_form_fields) == 4
        assert [field.kind for field in result.visible_form_fields] == [
            "input", "textarea", "select", "file",
        ]
        assert all(field.name == "" for field in result.visible_form_fields)
        assert result.visible_form_fields[-1].visible is False
        assert "private-value" not in repr(result)
        assert "PRIVATE" not in repr(result)
        assert "secret" not in repr(result)
        blocked = playwright_browser_observer(BrowserObservationRequest(
            **{**common, "display_url": origin + "/#/post"},
            auth_headers={"Authorization": "Bearer " + TOKEN},
            spa_storage_key="synthetic.tokens", spa_token_field="accessToken",
            spa_user_id=USER_ID,
        ))
        assert blocked.blocked_requests > 0
        assert all(method == "GET" for method, _ in seen)
        assert ("GET", "/api/auth/introspect") in seen
    finally:
        server.shutdown()
        server.server_close()
        thread.join(timeout=3)


def test_authenticated_spa_blocks_redirect_before_external_request() -> None:
    pytest.importorskip("playwright.sync_api")
    external_seen: list[tuple[str, str | None]] = []
    target_seen: list[tuple[str, str | None]] = []

    class ExternalHandler(BaseHTTPRequestHandler):
        def do_GET(self) -> None:
            external_seen.append((self.path, self.headers.get("Authorization")))
            self.send_response(200)
            self.end_headers()

        def log_message(self, _format: str, *_args: object) -> None:
            pass

    external = ThreadingHTTPServer(("127.0.0.1", 0), ExternalHandler)
    external_thread = Thread(target=external.serve_forever, daemon=True)
    external_thread.start()
    destination = f"http://127.0.0.1:{external.server_port}/received"

    class TargetHandler(BaseHTTPRequestHandler):
        def do_GET(self) -> None:
            target_seen.append((self.path, self.headers.get("Authorization")))
            if self.path in {"/api/redirect", "/redirect-root"}:
                self.send_response(302)
                self.send_header("Location", destination)
                self.end_headers()
                return
            if self.path != "/":
                self.send_error(404)
                return
            body = b'''<!doctype html><html><body><script>
const pair=JSON.parse(sessionStorage.getItem('synthetic.tokens')||'null');
fetch('/api/redirect',{headers:{Authorization:'Bearer '+pair.accessToken}})
  .catch(()=>{});
document.body.innerHTML='<form><input id="title"><button>Send</button></form>';
</script></body></html>'''
            self.send_response(200)
            self.send_header("Content-Type", "text/html")
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            self.wfile.write(body)

        def log_message(self, _format: str, *_args: object) -> None:
            pass

    target = ThreadingHTTPServer(("127.0.0.1", 0), TargetHandler)
    target_thread = Thread(target=target.serve_forever, daemon=True)
    target_thread.start()
    try:
        origin = f"http://127.0.0.1:{target.server_port}"
        policy = PolicyConfig(
            allowed_hosts=(f"127.0.0.1:{target.server_port}",),
            allowed_url_paths=("/", "/redirect-root"),
            repeat_safe_get_targets=(origin + "/", origin + "/redirect-root"),
        )
        common = dict(
            probe_id="__xss_probe_abcdef123456", observed_value="marker",
            policy=policy, timeout_s=12, max_requests=20,
            inspect_visible_controls=True, record_blocked_requests=True,
            auth_headers={"Authorization": "Bearer " + TOKEN},
            spa_storage_key="synthetic.tokens", spa_token_field="accessToken",
            spa_user_id=USER_ID,
        )
        result = playwright_browser_observer(BrowserObservationRequest(
            **common, display_url=origin + "/#/support/inquiry/new",
            repeat_safe_read_paths=("/api/redirect",),
        ))
        assert result.blocked_requests > 0
        assert ("browser_get_redirect", 2) in result.blocked_reason_counts
        assert ("/", None) in target_seen
        assert ("/api/redirect", "Bearer " + TOKEN) in target_seen
        assert not external_seen
        try:
            root_result = playwright_browser_observer(BrowserObservationRequest(
                **common, display_url=origin + "/redirect-root#/support/inquiry/new",
            ))
        except Exception:
            pass  # The navigation can fail immediately after route.abort().
        else:
            assert root_result.blocked_requests > 0
        assert not external_seen
    finally:
        target.shutdown()
        target.server_close()
        target_thread.join(timeout=3)
        external.shutdown()
        external.server_close()
        external_thread.join(timeout=3)
