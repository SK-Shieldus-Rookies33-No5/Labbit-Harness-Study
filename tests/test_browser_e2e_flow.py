"""The generic browser flow follows the app's session handling in one context."""

from __future__ import annotations

import http.server
import json
import threading
from base64 import b64encode

import pytest

from base_harness.config import Approval, CredentialReference, PolicyConfig
from base_harness.policy.guard import DefaultPolicyGuard
from base_harness.tools.builtin.common.browser_e2e_discover import BrowserE2ECatalog
from base_harness.tools.builtin.common.browser_e2e_flow import (
    _verified_envelope_verdict,
    browser_e2e_flow_tool,
)
from base_harness.tools.builtin.common.browser_e2e_probe import browser_e2e_probe_tool
from base_harness.tools.builtin.common.e2e_verdict import (
    E2EVerdictResult,
    FieldInput,
    FieldVerdict,
)
from base_harness.tools.transactions import TransactionStore
from base_harness.types import ToolContext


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
