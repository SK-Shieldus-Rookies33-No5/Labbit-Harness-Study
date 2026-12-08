"""Authenticated browser inventory resumes traversal and never sends action POSTs."""

from __future__ import annotations

import http.server
import json
import threading

from base_harness.config import Approval, CredentialReference, PolicyConfig
from base_harness.policy.guard import DefaultPolicyGuard
from base_harness.tools.builtin.common.browser_e2e_discover import (
    BrowserE2ECatalog,
    browser_e2e_catalog_tool,
    browser_e2e_discover_tool,
)
from base_harness.tools.transactions import TransactionStore
from base_harness.types import ToolContext


def test_discovery_crawls_all_links_in_batches_and_blocks_action_posts():
    action_posts: list[str] = []

    class Site(http.server.BaseHTTPRequestHandler):
        def log_message(self, *_args):
            pass

        def do_GET(self):
            if self.path == "/login":
                body = b"""<input id=user><input id=password type=password>
<button id=login>Log in</button><script>
document.querySelector('#login').onclick=async()=>{
 await fetch('/api/login',{method:'POST',body:'ok'});
};</script>"""
            elif self.path == "/dashboard":
                body = b"""<a href="/one">One</a><a href="/two">Two</a>
<header><nav><button id=menu>Menu</button></nav>
<div id=panel hidden><button id=menu-one onclick="location.href='/one'">One</button></div>
</header><button id=refresh>Refresh</button>
<script>document.querySelector('#menu').onclick=()=>{
 document.querySelector('#panel').hidden=false;
};</script>"""
            elif self.path == "/one":
                body = b"""<form action="/api/one" method="post">
<input name=amount><button type=submit disabled>Send</button></form>
<script>fetch('/api/sideeffect',{method:'POST',body:'must-block'});</script>"""
            elif self.path == "/two":
                body = b"""<button id=tab role=tab aria-controls=panel>Payment</button>
<div id=panel hidden><input id=pin><button id=send>Send</button>
<button id=preview>Preview</button></div>
<script>document.querySelector('#tab').onclick=()=>{
 document.querySelector('#panel').hidden=false;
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
            self.rfile.read(int(self.headers.get("content-length", "0")))
            if self.path == "/api/login":
                self.send_response(200)
                self.send_header("set-cookie", "sid=opaque; HttpOnly")
            else:
                action_posts.append(self.path)
                self.send_response(200)
            self.send_header("content-length", "2")
            self.end_headers()
            self.wfile.write(b"{}")

    server = http.server.ThreadingHTTPServer(("127.0.0.1", 0), Site)
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()
    try:
        origin = f"http://127.0.0.1:{server.server_port}"
        login = origin + "/api/login"
        policy = PolicyConfig(
            allowed_hosts=(f"127.0.0.1:{server.server_port}",),
        )
        guard = DefaultPolicyGuard(policy, require_http_permissions=True)
        guard.grant_approval(Approval(
            "discover", "browser_e2e_discover", "POST", login, max_calls=3,
        ))
        for path in ("/login", "/dashboard", "/one"):
            guard.grant_http_permission(Approval(
                f"read-{path}", "http_request", "GET", origin + path, max_calls=3,
            ))
        catalog = BrowserE2ECatalog()
        store = TransactionStore()
        tool = browser_e2e_discover_tool(
            policy, guard, store,
            {"account": CredentialReference("account", "alice", "secret", origin)},
            catalog,
        )
        args = {
            "method": "POST", "url": login, "login_url": login,
            "login_page_url": origin + "/login", "seed_urls": [origin + "/dashboard"],
            "credential_id": "account", "user_selector": "#user",
            "password_selector": "#password", "login_submit_selector": "#login",
            "max_pages": 1,
        }
        assert guard.check(tool, args, worker_run_id="run").allowed
        first = tool.handler(args, ToolContext("run", "first", timeout_s=20))
        assert not first.is_error, first.content
        first_data = json.loads(first.content)
        assert [p["page_url"] for p in first_data["pages"]] == [origin + "/dashboard"]
        assert first_data["pages"][0]["navigation_route_count"] >= 1
        assert first_data["pending_count"] == 2
        assert first_data["truncated"]

        args["max_pages"] = 2
        assert guard.check(tool, args, worker_run_id="run").allowed
        second = tool.handler(args, ToolContext("run", "second", timeout_s=20))
        assert not second.is_error, second.content
        second_data = json.loads(second.content)
        pages = {p["page_url"]: p for p in second_data["pages"]}
        assert set(pages) == {origin + "/one", origin + "/two"}
        assert pages[origin + "/two"]["blocked"] == "navigation_or_permission"
        assert pages[origin + "/one"]["forms"][0]["declared_action_url"] == (
            origin + "/api/one"
        )
        assert pages[origin + "/one"]["forms"][0]["transport_verified"] is False
        assert pages[origin + "/one"]["forms"][0]["submit_selectors"] == [
            "html > body:nth-child(2) > form:nth-child(1) > button:nth-child(2)"
        ]
        assert second_data["pending_page_urls"] == [origin + "/two"]
        guard.grant_http_permission(Approval(
            "read-two", "http_request", "GET", origin + "/two",
        ))
        assert guard.check(tool, args, worker_run_id="run").allowed
        third = tool.handler(args, ToolContext("run", "third", timeout_s=20))
        assert not third.is_error, third.content
        third_data = json.loads(third.content)
        assert third_data["pages"][0]["tab_surfaces"][0][
            "activation_selectors"
        ] == ["#tab"]
        assert third_data["pending_count"] == 0
        catalog_result = browser_e2e_catalog_tool(store, catalog).handler(
            {}, ToolContext("run", "catalog"),
        )
        catalog_data = json.loads(catalog_result.content)
        assert catalog_data["pending_count"] == 4
        assert {item["page_url"] for item in catalog_data["candidates"]} == (
            set(pages) | {origin + "/dashboard"}
        )
        no_field = next(
            item for item in catalog_data["candidates"]
            if item["page_url"].endswith("/dashboard")
        )
        assert no_field["fields"] == []
        tab_candidates = [
            item for item in catalog_data["candidates"] if item["page_url"].endswith("/two")
        ]
        assert len(tab_candidates) == 2
        assert {item["submit_selectors"][0] for item in tab_candidates} == {
            "#send", "#preview",
        }
        assert all(item["activation_selectors"] == ["#tab"] for item in tab_candidates)
        assert not action_posts
    finally:
        server.shutdown()
        thread.join(timeout=2)
        server.server_close()
