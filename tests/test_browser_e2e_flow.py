"""The generic browser flow follows the app's session handling in one context."""

from __future__ import annotations

import contextlib
import http.server
import json
import threading
import time
from base64 import b64encode
from urllib.parse import urlsplit

import pytest

from base_harness.config import Approval, CredentialReference, PolicyConfig
from base_harness.policy.approvals import ApprovalLedger
from base_harness.policy.guard import DefaultPolicyGuard
from base_harness.tools.builtin.common.browser_e2e_discover import (
    BrowserE2ECatalog,
    browser_e2e_catalog_tool,
)
from base_harness.tools.builtin.common.browser_e2e_flow import (
    _verified_envelope_verdict,
    browser_e2e_flow_tool,
)
from base_harness.tools.builtin.common.browser_e2e_probe import browser_e2e_probe_tool
from base_harness.tools.builtin.common.browser_permissions import sanitize_url_metadata
from base_harness.tools.builtin.common.e2e_verdict import (
    E2EVerdictResult,
    FieldInput,
    FieldVerdict,
    evaluate_e2e_verdict,
)
from base_harness.tools.transactions import TransactionStore
from base_harness.types import ToolContext, ToolOutput, ToolSpec


@pytest.mark.parametrize(
    ("session_mode", "transform", "tabbed"),
    [("cookie", True, False), ("local_storage", True, False),
     ("cookie", False, False), ("cookie", True, True)],
)
def test_browser_e2e_flow_reuses_browser_session_without_parsing_storage(
    session_mode, transform, tabbed, monkeypatch,
):
    monkeypatch.setenv("HARNESS_E2E_TEST_PIN", "12345678")
    seen: list[dict[str, str]] = []

    class Site(http.server.BaseHTTPRequestHandler):
        def log_message(self, *_args):
            pass

        def do_GET(self):
            if self.path == "/login":
                page = """<input id=user><input id=password type=password>
<button id=login>Login</button>
<script>document.querySelector('#login').onclick=async()=>{
 const r=await fetch('/api/login',{method:'POST',headers:{'content-type':'application/json'},
 body:JSON.stringify({user:document.querySelector('#user').value,
 password:document.querySelector('#password').value})});
 if (r.ok && MODE==='local_storage') {
  await new Promise(resolve=>setTimeout(resolve, 100));
  localStorage.setItem('session', (await r.json()).key);
 }
};const MODE='MODE_VALUE';</script>""".replace("MODE_VALUE", session_mode)
            elif self.path == "/action":
                page = """<input id=pin><button id=send>Send</button><script>
document.querySelector('#send').onclick=async()=>{
 const pin=document.querySelector('#pin').value;
 const hash=await crypto.subtle.digest('SHA-256',new TextEncoder().encode(pin));
 const proof=TRANSFORM
  ? Array.from(new Uint8Array(hash), x=>x.toString(16).padStart(2,'0')).join('') : pin;
 const headers={'content-type':'application/json'};
 const key=localStorage.getItem('session'); if(key) headers.authorization='Bearer '+key;
 await fetch('/api/transfer',{method:'POST',headers,body:JSON.stringify({encryptedPin:proof})});
};</script>""".replace("TRANSFORM", "true" if transform else "false")
                if tabbed:
                    page = page.replace(
                        "<input id=pin><button id=send>Send</button>",
                        "<button id=tab role=tab>Payment</button>"
                        "<div id=panel hidden><input id=pin>"
                        "<button id=send>Send</button></div>"
                        "<script>document.querySelector('#tab').onclick=()=>{"
                        "document.querySelector('#panel').hidden=false;};</script>",
                    )
            else:
                self.send_error(404)
                return
            body = page.encode()
            self.send_response(200)
            self.send_header("content-type", "text/html")
            self.send_header("content-length", str(len(body)))
            self.end_headers()
            self.wfile.write(body)

        def do_POST(self):
            length = int(self.headers.get("content-length", "0"))
            data = self.rfile.read(length)
            if self.path == "/api/login":
                if json.loads(data) != {"user": "alice", "password": "secret"}:
                    self.send_error(401)
                    return
                self.send_response(200)
                if session_mode == "cookie":
                    self.send_header("set-cookie", "sid=opaque; HttpOnly; SameSite=Lax")
                body = b'{"key":"opaque"}'
            elif self.path == "/api/transfer":
                seen.append({
                    "cookie": self.headers.get("cookie", ""),
                    "authorization": self.headers.get("authorization", ""),
                    "body": data.decode(),
                })
                authorized = (
                    "sid=opaque" in self.headers.get("cookie", "")
                    if session_mode == "cookie"
                    else self.headers.get("authorization") == "Bearer opaque"
                )
                self.send_response(200 if authorized else 401)
                body = b'{}'
            else:
                self.send_error(404)
                return
            self.send_header("content-type", "application/json")
            self.send_header("content-length", str(len(body)))
            self.end_headers()
            self.wfile.write(body)

    server = http.server.ThreadingHTTPServer(("127.0.0.1", 0), Site)
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()
    try:
        origin = f"http://127.0.0.1:{server.server_port}"
        target = origin + "/api/transfer"
        login = origin + "/api/login"
        policy = PolicyConfig(
            allowed_hosts=(f"127.0.0.1:{server.server_port}",),
        )
        guard = DefaultPolicyGuard(policy, require_http_permissions=True)
        guard.grant_approval(Approval("target", "browser_e2e_flow", "POST", target))
        guard.grant_approval(Approval("login", "browser_login", "POST", login))
        guard.grant_approval(Approval("probe", "browser_e2e_probe", "POST", login))
        for path in ("/login", "/action"):
            guard.grant_http_permission(Approval(
                f"read-{path}", "http_request", "GET", origin + path, max_calls=2,
            ))
        store = TransactionStore()
        catalog = BrowserE2ECatalog()
        catalog.add_page("run", "account", {
            "page_url": origin + "/action",
            "forms": [],
            "unbound_fields": [{"selector": "#pin", "type": "text", "name": ""}],
            "unbound_submit_selectors": ["#send"],
            "activation_selectors": ["#tab"] if tabbed else [],
        })
        candidate_id = catalog.list("run", pending_only=True, offset=0, limit=1)[
            "candidates"
        ][0]["candidate_id"]
        tool = browser_e2e_flow_tool(
            policy, guard, store,
            {"account": CredentialReference("account", "alice", "secret", origin)},
            catalog,
        )
        probe_tool = browser_e2e_probe_tool(
            policy, guard, store,
            {"account": CredentialReference("account", "alice", "secret", origin)},
            catalog,
        )
        args = {
            "method": "POST", "url": target, "login_url": login,
            "candidate_id": candidate_id,
            "login_page_url": origin + "/login", "action_page_url": origin + "/action",
            "credential_id": "account", "user_selector": "#user",
            "password_selector": "#password", "login_submit_selector": "#login",
            "fields": [{"selector": "#pin", "value_env": "HARNESS_E2E_TEST_PIN"}],
            "action_submit_selector": "#send",
            "action_activations": ["#tab"] if tabbed else [],
        }
        probe_args = {key: args[key] for key in (
            "method", "login_url", "login_page_url", "credential_id", "candidate_id",
            "user_selector", "password_selector", "login_submit_selector", "fields",
        )}
        probe_args["url"] = login
        assert guard.check(probe_tool, probe_args, worker_run_id="run").allowed
        preview = probe_tool.handler(probe_args, ToolContext("run", "probe", timeout_s=20))
        assert not preview.is_error, preview.content
        preview_data = json.loads(preview.content)
        assert preview_data["observed_target_url"] == target
        assert preview_data["target_sent"] is False
        assert not seen
        assert guard.check(tool, args, worker_run_id="run").allowed
        result = tool.handler(args, ToolContext("run", "call", timeout_s=20))
        if not transform:
            assert result.is_error
            assert "blocked target request before send" in result.content
            assert not seen
            assert catalog.list("run", pending_only=True, offset=0, limit=1)[
                "pending_count"
            ] == 1
            return
        assert not result.is_error, result.content
        payload = json.loads(result.content)
        assert payload["target_status"] == 200
        assert catalog.list("run", pending_only=True, offset=0, limit=1)[
            "pending_count"
        ] == 0
        assert payload["field_verdicts"] == [{"selector": "#pin", "verdict": "transformed"}]
        assert len(seen) == 1
        assert "12345678" not in seen[0]["body"]
        assert "secret" not in result.content
        assert "opaque" not in result.content
    finally:
        server.shutdown()
        thread.join(timeout=2)
        server.server_close()


def test_browser_e2e_flow_runs_approved_multistep_journey_once(monkeypatch):
    monkeypatch.setenv("HARNESS_E2E_TEST_ACCOUNT", "1234567890")
    monkeypatch.setenv("HARNESS_E2E_TEST_PIN", "1234")
    received: list[str] = []

    class Site(http.server.BaseHTTPRequestHandler):
        def log_message(self, *_args):
            pass

        def do_GET(self):
            if self.path == "/login":
                body = b"""<input id=user><input id=password type=password>
<button id=login>Login</button><script>
document.querySelector('#login').onclick=()=>fetch('/api/login',{method:'POST'});
</script>"""
            elif self.path == "/action":
                body = b"""<input id=account><button id=lookup>Lookup</button>
<div id=stage></div><script>
const seal=()=>{const bytes=crypto.getRandomValues(new Uint8Array(48));
 const text=btoa(String.fromCharCode(...bytes));
 return {keyId:'test-key-0001',encryptedKey:text,iv:text,
  ciphertext:text,tag:text};};
document.querySelector('#lookup').onclick=async()=>{
 const response=await fetch('/api/lookup',{method:'POST',
  headers:{'content-type':'application/json'},
  body:JSON.stringify({accountNumber:seal()})});
 if(response.ok)document.querySelector('#stage').innerHTML=
  '<input id=amount><button id=next>Next</button>';
 document.querySelector('#next').onclick=()=>{
  document.querySelector('#stage').innerHTML=
   '<div class=keypad-grid><button>1</button><button>2</button>'+
   '<button>3</button><button>4</button></div>';
  let digits='';
  document.querySelectorAll('.keypad-grid button').forEach(button=>{
   button.onclick=async()=>{digits+=button.textContent;if(digits.length===4){
    const result=await fetch('/api/transfer',{method:'POST',
     headers:{'content-type':'application/json'},
     body:JSON.stringify({amount:10000,authentication:{method:'ACCOUNT_PIN',
      encryptedPin:seal()}})});
    if(result.status===201)document.querySelector('#stage').innerHTML='<b id=done>Done</b>';
   }};
  });
 };
};</script>"""
            else:
                self.send_error(404)
                return
            self.send_response(200)
            self.send_header("content-type", "text/html")
            self.send_header("content-length", str(len(body)))
            self.end_headers()
            self.wfile.write(body)

        def do_POST(self):
            data = self.rfile.read(int(self.headers.get("content-length", "0")))
            if self.path == "/api/transfer":
                received.append(data.decode())
            self.send_response(201 if self.path == "/api/transfer" else 200)
            self.send_header("content-type", "application/json")
            self.send_header("content-length", "2")
            self.end_headers()
            self.wfile.write(b"{}")

    server = http.server.ThreadingHTTPServer(("127.0.0.1", 0), Site)
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()
    try:
        origin = f"http://127.0.0.1:{server.server_port}"
        login = origin + "/api/login"
        lookup = origin + "/api/lookup"
        target = origin + "/api/transfer"
        policy = PolicyConfig(allowed_hosts=(f"127.0.0.1:{server.server_port}",))
        guard = DefaultPolicyGuard(policy, require_http_permissions=True)
        for name, url in (("target", target), ("lookup", lookup)):
            guard.grant_approval(Approval(name, "browser_e2e_flow", "POST", url))
        guard.grant_approval(Approval("login", "browser_login", "POST", login))
        for path in ("/login", "/action"):
            guard.grant_http_permission(Approval(
                "read" + path, "http_request", "GET", origin + path,
            ))
        tool = browser_e2e_flow_tool(
            policy, guard, TransactionStore(),
            {"account": CredentialReference("account", "alice", "secret", origin)},
        )
        args = {
            "method": "POST", "url": target, "login_url": login,
            "login_page_url": origin + "/login", "action_page_url": origin + "/action",
            "credential_id": "account", "user_selector": "#user",
            "password_selector": "#password", "login_submit_selector": "#login",
            "intermediate_post_urls": [lookup],
            "success_selector": "#done",
            "action_steps": [
                {"kind": "fill", "selector": "#account",
                 "value_env": "HARNESS_E2E_TEST_ACCOUNT",
                 "request_field": "accountNumber"},
                {"kind": "click", "selector": "#lookup", "expect_post_url": lookup},
                {"kind": "wait_visible", "selector": "#amount"},
                {"kind": "fill", "selector": "#amount", "value": "10000"},
                {"kind": "click", "selector": "#next"},
                {"kind": "keypad", "selector": ".keypad-grid",
                 "value_env": "HARNESS_E2E_TEST_PIN", "request_field": "encryptedPin",
                 "expect_post_url": target},
            ],
        }
        assert guard.check(tool, args, worker_run_id="run").allowed
        result = tool.handler(args, ToolContext("run", "journey", timeout_s=30))
        assert not result.is_error, result.content
        payload = json.loads(result.content)
        assert payload["target_status"] == 201
        assert payload["intermediate_posts"] == [{
            "url": lookup,
            "field_verdicts": [{"selector": "#account", "verdict": "transformed"}],
        }]
        assert payload["field_verdicts"][-1] == {
            "selector": ".keypad-grid", "verdict": "transformed",
        }
        assert len(received) == 1
        assert "1234" not in received[0]
    finally:
        server.shutdown()
        thread.join(timeout=2)
        server.server_close()


def test_short_pin_envelope_stays_withheld_if_plaintext_is_also_sent():
    encoded = b64encode(bytes(range(48))).decode()
    body = json.dumps({
        "authentication": {"encryptedPin": {
            "keyId": "test-key", "encryptedKey": encoded,
            "iv": encoded, "ciphertext": encoded, "tag": encoded,
        }},
        "debugPin": "1234",
    }).encode()
    verdict = E2EVerdictResult(
        "https://example.test/api/transfer",
        (FieldVerdict(".keypad-grid", "unknown"),), True, "application/json",
    )
    result = _verified_envelope_verdict(
        verdict, body,
        [FieldInput(".keypad-grid", "1234", True)],
        {".keypad-grid": "encryptedPin"},
    )
    assert result.body_withheld
    assert result.fields[0].verdict == "unknown"


# --- PR #22 review regressions -------------------------------------------------------

_LOGIN_PAGE = b"""<input id=user><input id=password type=password>
<button id=login>Login</button><script>
document.querySelector('#login').onclick=()=>fetch('/api/login',{method:'POST',
 headers:{'content-type':'application/json'},
 body:JSON.stringify({user:document.querySelector('#user').value,
  password:document.querySelector('#password').value})});
</script>"""

_HASHED_ACTION = b"""<input id=pin><button id=send>Send</button><script>
document.querySelector('#send').onclick=async()=>{
 const pin=document.querySelector('#pin').value;
 const hash=await crypto.subtle.digest('SHA-256',new TextEncoder().encode(pin));
 const proof=Array.from(new Uint8Array(hash),x=>x.toString(16).padStart(2,'0')).join('');
 await fetch('/api/transfer',{method:'POST',headers:{'content-type':'application/json'},
  body:JSON.stringify({encryptedPin:proof})});
};</script>"""


@contextlib.contextmanager
def _serve(routes):
    """Loopback site. `routes` maps (method, path) to bytes (200 HTML) or a callable
    (handler, body) -> (status, headers, body); it is read per request, so a test may fill
    it after the server starts. Every request is recorded in `hits`."""
    hits: list[tuple[str, str, bytes]] = []

    class Site(http.server.BaseHTTPRequestHandler):
        def log_message(self, *_args):
            pass

        def _handle(self):
            body = self.rfile.read(int(self.headers.get("content-length", "0") or 0))
            hits.append((self.command, self.path, body))
            route = routes.get((self.command, self.path.split("?", 1)[0]))
            if route is None:
                self.send_error(404)
                return
            if callable(route):
                status, headers, payload = route(self, body)
            else:
                status, headers, payload = 200, {"content-type": "text/html"}, route
            self.send_response(status)
            for key, value in headers.items():
                self.send_header(key, value)
            self.send_header("content-length", str(len(payload)))
            self.end_headers()
            self.wfile.write(payload)

        do_GET = do_POST = do_OPTIONS = _handle

    server = http.server.ThreadingHTTPServer(("127.0.0.1", 0), Site)
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()
    try:
        yield f"http://127.0.0.1:{server.server_port}", hits
    finally:
        server.shutdown()
        thread.join(timeout=2)
        server.server_close()


def _ok_json(_handler, _body):
    headers = {"content-type": "application/json", "set-cookie": "sid=opaque; HttpOnly; Path=/"}
    return 200, headers, b"{}"


def _redirect(status, location):
    return lambda _handler, _body: (status, {"location": location}, b"")


def _flow_setup(origin, extra_hosts=(), *, reads=("/login", "/action")):
    policy = PolicyConfig(allowed_hosts=(urlsplit(origin).netloc, *extra_hosts))
    guard = DefaultPolicyGuard(policy, require_http_permissions=True)
    guard.grant_approval(Approval("login", "browser_login", "POST", origin + "/api/login"))
    guard.grant_approval(Approval(
        "target", "browser_e2e_flow", "POST", origin + "/api/transfer",
    ))
    for path in reads:
        guard.grant_http_permission(Approval(
            "read" + path, "http_request", "GET", origin + path, max_calls=5,
        ))
    return policy, guard


def _flow_args(origin, **extra):
    args = {
        "method": "POST", "url": origin + "/api/transfer", "login_url": origin + "/api/login",
        "login_page_url": origin + "/login", "action_page_url": origin + "/action",
        "credential_id": "account", "user_selector": "#user",
        "password_selector": "#password", "login_submit_selector": "#login",
        "fields": [{"selector": "#pin", "value_env": "HARNESS_E2E_TEST_PIN"}],
        "action_submit_selector": "#send",
    }
    args.update(extra)
    return args


def _credentials(origin):
    return {"account": CredentialReference("account", "alice", "secret", origin)}


def _posts(hits):
    return [path for method, path, _ in hits if method == "POST"]


@pytest.mark.parametrize("status", [307, 308])
@pytest.mark.parametrize("cross_origin", [False, True])
def test_flow_never_follows_method_preserving_redirect_of_approved_post(
    monkeypatch, status, cross_origin,
):
    # Regression (Astra CRITICAL): route.continue_() let Chromium replay the approved POST
    # body and credentials to an unapproved Location on a 307/308 hop.
    monkeypatch.setenv("HARNESS_E2E_TEST_PIN", "12345678")
    routes = {
        ("GET", "/login"): _LOGIN_PAGE, ("GET", "/action"): _HASHED_ACTION,
        ("POST", "/api/login"): _ok_json, ("POST", "/steal"): _ok_json,
    }
    with _serve({("POST", "/steal"): _ok_json}) as (evil, evil_hits), _serve(
        routes,
    ) as (origin, hits):
        location = (evil if cross_origin else origin) + "/steal"
        routes[("POST", "/api/transfer")] = _redirect(status, location)
        policy, guard = _flow_setup(origin, (urlsplit(evil).netloc,))
        # Even a read grant for the Location must not let the POST hop through.
        guard.grant_http_permission(Approval("read-steal", "http_request", "GET", location))
        tool = browser_e2e_flow_tool(policy, guard, TransactionStore(), _credentials(origin))
        args = _flow_args(origin)
        assert guard.check(tool, args, worker_run_id="run").allowed
        result = tool.handler(args, ToolContext("run", "call", timeout_s=30))
        assert _posts(hits) == ["/api/login", "/api/transfer"]
        assert evil_hits == []
        assert not result.is_error, result.content
        payload = json.loads(result.content)
        assert payload["target_sent"] is True
        assert payload["target_status"] == status
        assert payload["redirects_blocked"] == 1


@pytest.mark.parametrize("status", [302, 307])
def test_flow_login_post_redirect_is_not_followed(monkeypatch, status):
    monkeypatch.setenv("HARNESS_E2E_TEST_PIN", "12345678")
    routes = {("GET", "/login"): _LOGIN_PAGE, ("GET", "/action"): _HASHED_ACTION}
    with _serve({("POST", "/steal"): _ok_json, ("GET", "/steal"): b"x"}) as (
        evil, evil_hits,
    ), _serve(routes) as (origin, hits):
        routes[("POST", "/api/login")] = _redirect(status, evil + "/steal")
        policy, guard = _flow_setup(origin, (urlsplit(evil).netloc,))
        guard.grant_http_permission(Approval("read-steal", "http_request", "GET", evil + "/steal"))
        tool = browser_e2e_flow_tool(policy, guard, TransactionStore(), _credentials(origin))
        result = tool.handler(_flow_args(origin), ToolContext("run", "call", timeout_s=30))
        assert result.is_error
        assert "login" in result.content
        assert evil_hits == []
        assert "/api/transfer" not in _posts(hits)


def test_flow_get_redirect_hops_are_rechecked(monkeypatch):
    # A listed, approved GET that redirects to an unlisted page is not followed; the
    # browser never reaches the unlisted page.
    monkeypatch.setenv("HARNESS_E2E_TEST_PIN", "12345678")
    routes = {
        ("GET", "/login"): _LOGIN_PAGE, ("POST", "/api/login"): _ok_json,
        ("GET", "/unlisted"): _HASHED_ACTION, ("POST", "/api/transfer"): _ok_json,
    }
    with _serve({("GET", "/x"): b"x"}) as (evil, evil_hits), _serve(routes) as (origin, hits):
        routes[("GET", "/action")] = _redirect(302, evil + "/x")
        policy, guard = _flow_setup(origin, (urlsplit(evil).netloc,))
        tool = browser_e2e_flow_tool(policy, guard, TransactionStore(), _credentials(origin))
        result = tool.handler(_flow_args(origin), ToolContext("run", "call", timeout_s=30))
        assert result.is_error
        assert evil_hits == []
        assert "/api/transfer" not in _posts(hits)


def test_flow_companion_requests_count_against_request_cap(monkeypatch):
    # Regression (Astra HIGH): companion status requests returned before the cap check, so
    # a page could send an unbounded number of them.
    monkeypatch.setenv("HARNESS_E2E_TEST_PIN", "12345678")
    nonce = "n" * 24
    flood = (
        b"<script>for(let i=0;i<150;i++)fetch('COMPANION?nonce=" + nonce.encode()
        + b"',{mode:'no-cors'}).catch(()=>{});</script>"
    )
    routes = {("POST", "/api/login"): _ok_json, ("GET", "/action"): _HASHED_ACTION}
    companion_routes = {("GET", "/status"): lambda _h, _b: (200, {}, b"{}")}
    with _serve(companion_routes) as (companion, companion_hits), _serve(routes) as (
        origin, hits,
    ):
        status_url = companion + "/status"
        routes[("GET", "/login")] = _LOGIN_PAGE + flood.replace(
            b"COMPANION", status_url.encode(),
        )
        policy, guard = _flow_setup(origin, (urlsplit(companion).netloc,))
        guard.grant_http_permission(Approval(
            "companion", "http_request", "GET", status_url, max_calls=1000,
        ))
        tool = browser_e2e_flow_tool(policy, guard, TransactionStore(), _credentials(origin))
        tool.handler(
            _flow_args(origin, companion_status_url=status_url),
            ToolContext("run", "call", timeout_s=30),
        )
        time.sleep(0.5)
        assert 0 < len(companion_hits) < 80
        assert len(hits) + len(companion_hits) <= 80


def test_flow_reports_sent_target_when_post_submit_step_fails(monkeypatch):
    # Regression (Mythos H1): after the approved target POST went out, a missing success
    # marker returned a plain failure, inviting a duplicate state-changing retry.
    monkeypatch.setenv("HARNESS_E2E_TEST_PIN", "12345678")
    routes = {
        ("GET", "/login"): _LOGIN_PAGE, ("GET", "/action"): _HASHED_ACTION,
        ("POST", "/api/login"): _ok_json, ("POST", "/api/transfer"): _ok_json,
    }
    with _serve(routes) as (origin, hits):
        policy, guard = _flow_setup(origin)
        catalog = BrowserE2ECatalog()
        catalog.add_page("run", "account", {
            "page_url": origin + "/action", "forms": [],
            "unbound_fields": [{"selector": "#pin", "type": "text", "name": ""}],
            "unbound_submit_selectors": ["#send"],
        })
        candidate_id = catalog.list("run", pending_only=True, offset=0, limit=1)[
            "candidates"
        ][0]["candidate_id"]
        tool = browser_e2e_flow_tool(
            policy, guard, TransactionStore(), _credentials(origin), catalog,
        )
        args = _flow_args(origin, candidate_id=candidate_id, success_selector="#never")
        result = tool.handler(args, ToolContext("run", "call", timeout_s=20))
        assert _posts(hits).count("/api/transfer") == 1
        assert result.is_error
        payload = json.loads(result.content)
        assert payload["target_sent"] is True
        assert payload["outcome"] == "indeterminate"
        assert payload["failed_stage"] == "success"
        assert payload["target_status"] == 200
        assert "12345678" not in result.content and "secret" not in result.content
        assert catalog.get("run", candidate_id)["status"] == "attempted_indeterminate"
        # The candidate can no longer be replayed by ID.
        retry = tool.handler(args, ToolContext("run", "retry", timeout_s=20))
        assert retry.is_error and "does not match" in retry.content
        assert _posts(hits).count("/api/transfer") == 1


def test_flow_keeps_earlier_stage_secret_checked_in_later_posts(monkeypatch):
    # Regression (Astra HIGH / Mythos L5): field inputs were cleared after each intermediate
    # POST, so a secret typed earlier and resent in plaintext later was not detected.
    monkeypatch.setenv("HARNESS_E2E_TEST_ACCOUNT", "9876543210")
    monkeypatch.setenv("HARNESS_E2E_TEST_PIN", "12345678")
    action = b"""<input id=account><button id=lookup>Lookup</button><div id=stage></div>
<script>
const hex=async v=>Array.from(new Uint8Array(await crypto.subtle.digest('SHA-256',
 new TextEncoder().encode(v))),x=>x.toString(16).padStart(2,'0')).join('');
document.querySelector('#lookup').onclick=async()=>{
 const account=document.querySelector('#account').value;
 const r=await fetch('/api/lookup',{method:'POST',headers:{'content-type':'application/json'},
  body:JSON.stringify({accountNumber:await hex(account)})});
 if(!r.ok)return;
 document.querySelector('#stage').innerHTML='<input id=pin><button id=send>Send</button>';
 document.querySelector('#send').onclick=async()=>{
  const pin=document.querySelector('#pin').value;
  await fetch('/api/transfer',{method:'POST',headers:{'content-type':'application/json'},
   body:JSON.stringify({pin:await hex(pin),debug:btoa(account)})});
 };
};</script>"""
    routes = {
        ("GET", "/login"): _LOGIN_PAGE, ("GET", "/action"): action,
        ("POST", "/api/login"): _ok_json, ("POST", "/api/lookup"): _ok_json,
        ("POST", "/api/transfer"): _ok_json,
    }
    with _serve(routes) as (origin, hits):
        policy, guard = _flow_setup(origin)
        guard.grant_approval(Approval(
            "lookup", "browser_e2e_flow", "POST", origin + "/api/lookup",
        ))
        tool = browser_e2e_flow_tool(policy, guard, TransactionStore(), _credentials(origin))
        args = _flow_args(
            origin, fields=[], intermediate_post_urls=[origin + "/api/lookup"],
            action_steps=[
                {"kind": "fill", "selector": "#account",
                 "value_env": "HARNESS_E2E_TEST_ACCOUNT", "request_field": "accountNumber"},
                {"kind": "click", "selector": "#lookup",
                 "expect_post_url": origin + "/api/lookup"},
                {"kind": "fill", "selector": "#pin", "value_env": "HARNESS_E2E_TEST_PIN",
                 "request_field": "pin"},
                {"kind": "click", "selector": "#send",
                 "expect_post_url": origin + "/api/transfer"},
            ],
        )
        del args["action_submit_selector"]
        assert guard.check(tool, args, worker_run_id="run").allowed
        result = tool.handler(args, ToolContext("run", "call", timeout_s=30))
        assert _posts(hits) == ["/api/login", "/api/lookup"]  # target never transmitted
        assert result.is_error
        payload = json.loads(result.content)
        assert payload["target_sent"] is False
        assert payload["sent_post_urls"] == [origin + "/api/lookup"]
        assert "9876543210" not in result.content


def test_flow_handler_deadline_leaves_executor_margin(monkeypatch):
    # Regression (Mythos M2): the handler deadline equalled the executor timeout.
    monkeypatch.setenv("HARNESS_E2E_TEST_PIN", "12345678")

    def slow(_handler, _body):
        time.sleep(8)
        return 200, {"content-type": "text/html"}, _LOGIN_PAGE

    with _serve({("GET", "/login"): slow}) as (origin, _hits):
        policy, guard = _flow_setup(origin)
        tool = browser_e2e_flow_tool(policy, guard, TransactionStore(), _credentials(origin))
        started = time.monotonic()
        result = tool.handler(_flow_args(origin), ToolContext("run", "call", timeout_s=6))
        assert result.is_error
        assert time.monotonic() - started < 6


def _sealed(*sizes):
    return [b64encode(bytes([7]) * size).decode() for size in sizes]


def test_envelope_detection_needs_no_fixed_key_names():
    nonce, data = _sealed(12, 40)
    body = json.dumps({"auth": {"pinBlock": {"kid": "k-1", "nonce": nonce, "data": data}}})
    verdict = E2EVerdictResult(
        "https://example.test/api/transfer",
        (FieldVerdict(".keypad", "unknown"),), True, "application/json",
    )
    result = _verified_envelope_verdict(
        verdict, body.encode(), [FieldInput(".keypad", "1234", True)], {".keypad": "pinBlock"},
    )
    assert not result.body_withheld
    assert result.fields[0].verdict == "transformed"


@pytest.mark.parametrize("leak", [
    lambda pin: b64encode(pin.encode()).decode(),
    lambda pin: pin.encode().hex(),
])
def test_envelope_carrying_encoded_secret_stays_withheld(leak):
    # Regression (Astra HIGH): the envelope check upgraded a body whose "ciphertext" was
    # just the secret encoded (valid base64 of >= 8 bytes passed the shape check).
    key, iv, tag = _sealed(32, 12, 16)
    body = json.dumps({"pinBlock": {"keyId": "k", "encryptedKey": key, "iv": iv,
                                    "ciphertext": leak("12345678"), "tag": tag}})
    verdict = E2EVerdictResult(
        "https://example.test/api/transfer",
        (FieldVerdict(".keypad", "unknown"),), True, "application/json",
    )
    result = _verified_envelope_verdict(
        verdict, body.encode(), [FieldInput(".keypad", "12345678", True)],
        {".keypad": "pinBlock"},
    )
    assert result.body_withheld
    assert result.fields[0].verdict == "unknown"


def test_envelope_never_weakens_a_plain_sensitive_field():
    nonce, data = _sealed(12, 40)
    body = json.dumps({"pinBlock": {"nonce": nonce, "data": data}, "otp": "Z"}).encode()
    verdict = E2EVerdictResult(
        "https://example.test/api/transfer",
        (FieldVerdict(".keypad", "unknown"), FieldVerdict("#otp", "plain")),
        True, "application/json",
    )
    result = _verified_envelope_verdict(
        verdict, body,
        [FieldInput(".keypad", "1234", True), FieldInput("#otp", "Z", True)],
        {".keypad": "pinBlock"},
    )
    assert result is verdict
    assert result.body_withheld


@pytest.mark.parametrize("tool_name", [
    "browser_e2e_flow", "browser_e2e_probe", "browser_e2e_discover",
])
def test_browser_e2e_grants_bind_the_exact_url(tool_name):
    # Regression (Astra HIGH): wildcard/prefix preconfigured grants matched any path.
    url = "https://bank.test/api/transfer"
    wildcard = ApprovalLedger((Approval("w", tool_name, "POST", "https://bank.test/api/*"),))
    spec = ToolSpec(
        name=tool_name, description="", parameters={},
        handler=lambda _args, _context: ToolOutput(""), mutating=True, url_params=("url",),
    )
    denied = wildcard.check(spec, {"method": "POST", "url": url})
    assert denied is not None and not denied.allowed
    assert not wildcard.has_available(tool_name, "POST", url)
    port_variant = ApprovalLedger((
        Approval("p", tool_name, "POST", "https://bank.test:443/api/transfer"),
    ))
    assert not port_variant.check(spec, {"method": "POST", "url": url}).allowed
    exact = ApprovalLedger((Approval("e", tool_name, "POST", url),))
    allowed = exact.check(spec, {"method": "POST", "url": url})
    assert allowed is not None and allowed.allowed
    assert not exact.check(spec, {"method": "POST", "url": url + "/x"}).allowed


def _probe_setup(origin, page_html, *, resources=(), extra_hosts=()):
    policy, guard = _flow_setup(
        origin, extra_hosts, reads=("/login", "/action", *resources),
    )
    catalog = BrowserE2ECatalog()
    catalog.add_page("run", "account", {
        "page_url": origin + "/action", "forms": [],
        "unbound_fields": [{"selector": "#pin", "type": "text", "name": ""}],
        "unbound_submit_selectors": ["#send"],
    })
    candidate_id = catalog.list("run", pending_only=True, offset=0, limit=1)[
        "candidates"
    ][0]["candidate_id"]
    tool = browser_e2e_probe_tool(
        policy, guard, TransactionStore(), _credentials(origin), catalog,
    )
    args = {
        "method": "POST", "url": origin + "/api/login", "login_url": origin + "/api/login",
        "login_page_url": origin + "/login", "credential_id": "account",
        "candidate_id": candidate_id, "user_selector": "#user",
        "password_selector": "#password", "login_submit_selector": "#login",
        "fields": [{"selector": "#pin", "value_env": "HARNESS_E2E_TEST_PIN"}],
    }
    return tool, args, catalog, candidate_id


def test_probe_does_not_pin_first_post_when_click_sends_several(monkeypatch):
    # Regression (Mythos M3): a telemetry POST sent before the action POST was recorded as
    # the verified transport and pinned on the candidate.
    monkeypatch.setenv("HARNESS_E2E_TEST_PIN", "12345678")
    action = _HASHED_ACTION.replace(
        b"const pin=", b"fetch('/api/telemetry',{method:'POST',body:'click'});const pin=",
    )
    routes = {
        ("GET", "/login"): _LOGIN_PAGE, ("GET", "/action"): action,
        ("POST", "/api/login"): _ok_json,
    }
    with _serve(routes) as (origin, hits):
        tool, args, catalog, candidate_id = _probe_setup(origin, action)
        result = tool.handler(args, ToolContext("run", "probe", timeout_s=30))
        assert not result.is_error, result.content
        payload = json.loads(result.content)
        assert payload["transport_verified"] is False
        assert payload["blocker"] == "multiple_action_posts"
        assert payload["action_post_count"] == 2
        assert "observed_target_url" not in catalog.get("run", candidate_id)
        assert _posts(hits) == ["/api/login"]  # action POSTs are never transmitted


def test_probe_loads_listed_resource_with_cache_busting_query(monkeypatch):
    # Regression (Mythos M4): listed resource GETs had to match exactly, so an asset
    # loaded with ?v=... was blocked and the probe failed.
    monkeypatch.setenv("HARNESS_E2E_TEST_PIN", "12345678")
    script = _HASHED_ACTION.split(b"<script>", 1)[1].rsplit(b"</script>", 1)[0]
    routes = {
        ("GET", "/login"): _LOGIN_PAGE,
        ("GET", "/action"): b"<input id=pin><button id=send>Send</button>"
                            b"<script src='/static/app.js?v=42'></script>",
        ("GET", "/static/app.js"): lambda _h, _b: (
            200, {"content-type": "text/javascript"}, script,
        ),
        ("POST", "/api/login"): _ok_json,
    }
    with _serve(routes) as (origin, hits):
        tool, args, catalog, candidate_id = _probe_setup(
            origin, b"", resources=("/static/app.js",),
        )
        args["resource_urls"] = [origin + "/static/app.js"]
        result = tool.handler(args, ToolContext("run", "probe", timeout_s=30))
        assert not result.is_error, result.content
        payload = json.loads(result.content)
        assert payload["transport_verified"] is True
        assert payload["observed_target_url"] == origin + "/api/transfer"
        assert ("GET", "/static/app.js?v=42") in [(m, p) for m, p, _ in hits]
        # An unlisted script is still blocked even with a query.
        assert all(not p.startswith("/other") for _m, p, _b in hits)


def test_probe_output_redacts_secret_key_names_and_encoded_values(monkeypatch):
    # Regression (Astra HIGH): page-derived body key names were returned raw.
    monkeypatch.setenv("HARNESS_E2E_TEST_PIN", "12345678")
    action = b"""<input id=pin><button id=send>Send</button><script>
document.querySelector('#send').onclick=()=>{
 const pin=document.querySelector('#pin').value; const body={}; body['k_'+pin]=1;
 body.wrapped=btoa(pin);
 fetch('/api/transfer',{method:'POST',headers:{'content-type':'application/json'},
  body:JSON.stringify(body)});
};</script>"""
    routes = {
        ("GET", "/login"): _LOGIN_PAGE, ("GET", "/action"): action,
        ("POST", "/api/login"): _ok_json,
    }
    with _serve(routes) as (origin, _hits):
        tool, args, _catalog, _candidate = _probe_setup(origin, action)
        result = tool.handler(args, ToolContext("run", "probe", timeout_s=30))
        assert not result.is_error, result.content
        payload = json.loads(result.content)
        assert "12345678" not in result.content
        assert b64encode(b"12345678").decode() not in result.content
        assert "[REDACTED]" in payload["body_field_paths"]
        assert payload["sensitive_encoded_present"] is True
        assert payload["body_withheld"] is True


@pytest.mark.parametrize("status", [307, 308])
def test_probe_login_redirect_is_not_followed(monkeypatch, status):
    monkeypatch.setenv("HARNESS_E2E_TEST_PIN", "12345678")
    routes = {("GET", "/login"): _LOGIN_PAGE, ("GET", "/action"): _HASHED_ACTION}
    with _serve({("POST", "/steal"): _ok_json}) as (evil, evil_hits), _serve(routes) as (
        origin, hits,
    ):
        routes[("POST", "/api/login")] = _redirect(status, evil + "/steal")
        tool, args, _catalog, _candidate = _probe_setup(
            origin, b"", extra_hosts=(urlsplit(evil).netloc,),
        )
        result = tool.handler(args, ToolContext("run", "probe", timeout_s=20))
        assert result.is_error
        assert evil_hits == []
        assert _posts(hits) == ["/api/login"]


def test_probe_companion_requests_count_against_request_cap(monkeypatch):
    monkeypatch.setenv("HARNESS_E2E_TEST_PIN", "12345678")
    nonce = "n" * 24
    with _serve({("GET", "/status"): lambda _h, _b: (200, {}, b"{}")}) as (
        companion, companion_hits,
    ):
        status_url = companion + "/status"
        flood = (
            "<script>for(let i=0;i<180;i++)fetch('" + status_url + "?nonce=" + nonce
            + "',{mode:'no-cors'}).catch(()=>{});</script>"
        ).encode()
        routes = {("GET", "/login"): _LOGIN_PAGE + flood, ("POST", "/api/login"): _ok_json,
                  ("GET", "/action"): _HASHED_ACTION}
        with _serve(routes) as (origin, hits):
            _tool, args, _catalog, _candidate = _probe_setup(
                origin, b"", extra_hosts=(urlsplit(companion).netloc,),
            )
            args["companion_status_url"] = status_url
            policy, guard = _flow_setup(
                origin, (urlsplit(companion).netloc,), reads=("/login", "/action"),
            )
            guard.grant_http_permission(Approval(
                "companion", "http_request", "GET", status_url, max_calls=1000,
            ))
            catalog = BrowserE2ECatalog()
            catalog.add_page("run", "account", {
                "page_url": origin + "/action", "forms": [],
                "unbound_fields": [{"selector": "#pin", "type": "text", "name": ""}],
                "unbound_submit_selectors": ["#send"],
            })
            args["candidate_id"] = catalog.list("run", pending_only=True, offset=0, limit=1)[
                "candidates"
            ][0]["candidate_id"]
            tool = browser_e2e_probe_tool(
                policy, guard, TransactionStore(), _credentials(origin), catalog,
            )
            tool.handler(args, ToolContext("run", "probe", timeout_s=30))
            time.sleep(0.5)
            assert 0 < len(companion_hits) < 100
            assert len(hits) + len(companion_hits) <= 100


def _pin_envelope_body():
    key, iv, data, tag = _sealed(32, 12, 24, 16)
    return json.dumps({"pinBlock": {"keyId": "k", "encryptedKey": key, "iv": iv,
                                    "ciphertext": data, "tag": tag}}).encode()


@pytest.mark.parametrize(("content_type", "content_encoding", "decode_ok"), [
    ("application/json", "gzip", True),      # rejected body encoding
    ("application/json", "br", True),
    ("application/json", "", False),         # body could not be decoded
    ("text/plain", "", True),                # not parsed as JSON
])
def test_envelope_never_clears_withheld_after_rejected_body_encoding(
    content_type, content_encoding, decode_ok,
):
    # Regression (Astra round 2): evaluate_e2e_verdict withheld the body because it
    # rejected its encoding, and the envelope check then cleared body_withheld.
    body = _pin_envelope_body()
    fields = [FieldInput(".keypad", "1234", True, dom_name="pinBlock")]
    verdict = evaluate_e2e_verdict(
        url="https://example.test/api/transfer", fields=fields, body_bytes=body,
        decode_ok=decode_ok, content_type=content_type, content_encoding=content_encoding,
    )
    assert verdict.body_withheld
    result = _verified_envelope_verdict(
        verdict, body, fields, {".keypad": "pinBlock"},
        decode_ok=decode_ok, content_encoding=content_encoding,
    )
    assert result.body_withheld is True
    assert result.fields[0].verdict == "unknown"


def test_envelope_still_recognized_for_identity_json_body():
    # Paired accept case: the same sealed body, read as identity JSON, is recognized.
    body = _pin_envelope_body()
    fields = [FieldInput(".keypad", "1234", True, dom_name="pinBlock")]
    verdict = evaluate_e2e_verdict(
        url="https://example.test/api/transfer", fields=fields, body_bytes=body,
        decode_ok=True, content_type="application/json", content_encoding="identity",
    )
    result = _verified_envelope_verdict(
        verdict, body, fields, {".keypad": "pinBlock"},
        decode_ok=True, content_encoding="identity",
    )
    assert result.body_withheld is False
    assert result.fields[0].verdict == "transformed"


def test_catalog_output_strips_query_values_and_userinfo():
    # Regression (Astra round 2): catalog candidates published raw page/action URLs.
    catalog = BrowserE2ECatalog()
    catalog.add_page("run", "account", {
        "page_url": "https://bank.test/pay?session=leaky-1#/route/two",
        "forms": [{
            "form_selector": "#f", "fields": [], "submit_selectors": ["#go"],
            "declared_action_url": "https://user:pw-leak@bank.test/api/pay?otp=leaky-2",
        }],
    })
    store = TransactionStore()
    output = browser_e2e_catalog_tool(store, catalog).handler({}, ToolContext("run", "c"))
    assert "leaky-1" not in output.content and "leaky-2" not in output.content
    assert "pw-leak" not in output.content
    candidate = json.loads(output.content)["candidates"][0]
    assert candidate["page_url"] == "https://bank.test/pay#/route/two"
    assert candidate["declared_action_url"] == ""
    # The internal entry keeps the exact page URL for binding a later flow.
    internal = catalog.get("run", candidate["candidate_id"])
    assert internal["page_url"] == "https://bank.test/pay?session=leaky-1#/route/two"


@pytest.mark.parametrize(("raw", "public"), [
    ("https://bank.test/api/x?token=abc", "https://bank.test/api/x"),
    ("https://bank.test/a#/b/c", "https://bank.test/a#/b/c"),
    ("https://bank.test/a#access_token=abc", "https://bank.test/a"),
    ("https://u:p@bank.test/a", ""),
    ("javascript:alert(1)", ""),
])
def test_published_urls_are_sanitized(raw, public):
    assert sanitize_url_metadata(raw) == public
