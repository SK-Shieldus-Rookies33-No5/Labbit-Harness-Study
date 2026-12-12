"""Authenticated browser inventory resumes traversal and never sends action POSTs."""

from __future__ import annotations

import http.server
import json
import threading
import time
from urllib.parse import urlsplit

import pytest
from test_browser_e2e_flow import _LOGIN_PAGE, _ok_json, _posts, _redirect, _serve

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


# --- PR #22 review regressions -------------------------------------------------------


def _discover(origin, reads, *, extra_hosts=(), max_pages=10, password="secret"):
    policy = PolicyConfig(allowed_hosts=(urlsplit(origin).netloc, *extra_hosts))
    guard = DefaultPolicyGuard(policy, require_http_permissions=True)
    login = origin + "/api/login"
    guard.grant_approval(Approval("discover", "browser_e2e_discover", "POST", login,
                                  max_calls=3))
    for path in reads:
        guard.grant_http_permission(Approval(
            "read" + path, "http_request", "GET", origin + path, max_calls=5,
        ))
    catalog = BrowserE2ECatalog()
    tool = browser_e2e_discover_tool(
        policy, guard, TransactionStore(),
        {"account": CredentialReference("account", "alice", password, origin)}, catalog,
    )
    args = {
        "method": "POST", "url": login, "login_url": login,
        "login_page_url": origin + "/login", "seed_urls": [origin + "/dashboard"],
        "credential_id": "account", "user_selector": "#user",
        "password_selector": "#password", "login_submit_selector": "#login",
        "max_pages": max_pages,
    }
    return tool, args, guard, catalog


def _session_site():
    """Pages need the session cookie; /logout and /account/delete end or change state."""
    state = {"alive": True}

    def page(body):
        def handler(request, _body):
            if not state["alive"] or "sid=opaque" not in request.headers.get("cookie", ""):
                return 302, {"location": "/login"}, b""
            return 200, {"content-type": "text/html"}, body
        return handler

    def logout(_request, _body):
        state["alive"] = False
        return 200, {"content-type": "text/html"}, b"bye"

    routes = {
        ("GET", "/login"): _LOGIN_PAGE, ("POST", "/api/login"): _ok_json,
        ("GET", "/dashboard"): page(
            b'<a href="/logout">Log out</a><a href="/account/delete">Close</a>'
            b'<a href="/x" data-method="delete">X</a>'
            b'<a href="/signout">Bye</a><a href="/one">One</a>'
        ),
        ("GET", "/logout"): logout, ("GET", "/signout"): logout,
        ("GET", "/account/delete"): logout, ("GET", "/x"): logout,
        ("GET", "/one"): page(b'<form action="/api/one" method="post">'
                              b'<input name=amount><button>Send</button></form>'),
    }
    return routes, state


def test_discovery_skips_logout_and_side_effect_links():
    # Regression (Mythos H2): a same-origin /logout link was crawled, ending the session;
    # later pages bounced to login and were wrongly marked visited.
    routes, state = _session_site()
    with _serve(routes) as (origin, hits):
        reads = ("/login", "/dashboard", "/one", "/logout", "/signout", "/account/delete",
                 "/x")
        tool, args, _guard, catalog = _discover(origin, reads)
        result = tool.handler(args, ToolContext("run", "call", timeout_s=40))
        assert not result.is_error, result.content
        data = json.loads(result.content)
        paths = [path for method, path, _ in hits if method == "GET"]
        assert not {"/logout", "/signout", "/account/delete", "/x"} & set(paths)
        assert state["alive"]
        pages = {urlsplit(page["page_url"]).path: page for page in data["pages"]}
        assert pages["/one"]["forms"][0]["declared_action_url"] == origin + "/api/one"
        assert data["skipped_side_effect_link_count"] >= 4
        assert data["session_lost"] is False
        assert _posts(hits) == ["/api/login"]


def test_discovery_stops_and_keeps_pending_when_session_is_lost():
    routes, state = _session_site()
    with _serve(routes) as (origin, _hits):
        tool, args, _guard, _catalog = _discover(origin, ("/login", "/dashboard", "/one"))
        state["alive"] = False  # e.g. revoked server-side after login
        routes[("POST", "/api/login")] = _ok_json
        result = tool.handler(args, ToolContext("run", "call", timeout_s=40))
        assert not result.is_error, result.content
        data = json.loads(result.content)
        assert data["session_lost"] is True
        assert data["visited_page_count"] == 0
        assert origin + "/dashboard" in data["pending_page_urls"]


def test_discovery_survives_form_with_input_named_method():
    # Regression (Mythos M1): <input name="method"> shadows form.method and made the
    # inspection script throw, losing every page gathered in the call.
    routes = {
        ("GET", "/login"): _LOGIN_PAGE, ("POST", "/api/login"): _ok_json,
        ("GET", "/dashboard"): b'<a href="/one">One</a>',
        ("GET", "/one"): b'<form action="/api/pay" method="post">'
                         b'<input name="method" value="card"><input name="action">'
                         b'<input name=amount><button>Pay</button></form>',
    }
    with _serve(routes) as (origin, _hits):
        tool, args, _guard, _catalog = _discover(origin, ("/login", "/dashboard", "/one"))
        result = tool.handler(args, ToolContext("run", "call", timeout_s=40))
        assert not result.is_error, result.content
        pages = {urlsplit(p["page_url"]).path: p for p in json.loads(result.content)["pages"]}
        assert set(pages) == {"/dashboard", "/one"}
        form = pages["/one"]["forms"][0]
        assert form["method"] == "POST"
        assert form["declared_action_url"] == origin + "/api/pay"
        assert {field["name"] for field in form["fields"]} >= {"method", "action", "amount"}


def test_discovery_redirect_hops_are_rechecked():
    # Regression (Astra CRITICAL): navigation redirects were followed by the browser
    # without passing the route handler.
    routes = {
        ("GET", "/login"): _LOGIN_PAGE, ("POST", "/api/login"): _ok_json,
        ("GET", "/one"): b'<form action="/api/one" method="post"><input name=a>'
                         b'<button>Go</button></form>',
        ("GET", "/secret"): b"<form><input name=s><button>S</button></form>",
        ("GET", "/old"): _redirect(302, "/one"),
        ("GET", "/hidden"): _redirect(307, "/secret"),
    }
    with _serve({("GET", "/steal"): b"x"}) as (evil, evil_hits), _serve(routes) as (
        origin, hits,
    ):
        routes[("GET", "/dashboard")] = (
            b'<a href="/old">Old</a><a href="/hidden">Hidden</a>'
            b'<a href="/away">Away</a>'
        )
        routes[("GET", "/away")] = _redirect(302, evil + "/steal")
        tool, args, _guard, _catalog = _discover(
            origin, ("/login", "/dashboard", "/old", "/hidden", "/away", "/one"),
            extra_hosts=(urlsplit(evil).netloc,),
        )
        result = tool.handler(args, ToolContext("run", "call", timeout_s=40))
        assert not result.is_error, result.content
        data = json.loads(result.content)
        paths = [path for method, path, _ in hits if method == "GET"]
        assert "/one" in paths  # an approved hop is followed (re-checked by the guard)
        assert "/secret" not in paths  # unapproved hop
        assert evil_hits == []  # out-of-scope-origin hop
        assert data["redirects_blocked"] >= 2


def test_discovery_output_bounds_and_redacts_page_metadata():
    # Regression (Astra HIGH): raw DOM metadata (names, ids, action URLs) was returned.
    password = "pw-Sup3rSecret"
    long_id = "x" * 400
    routes = {
        ("GET", "/login"): _LOGIN_PAGE,
        ("POST", "/api/login"): _ok_json,
        ("GET", "/dashboard"): (
            '<form action="/api/a"><input name="leak-PW"><input id="LONG">'
            '<input name="NAME"><button>Go</button></form>'
        ).replace("PW", password).replace("LONG", long_id).replace("NAME", "n" * 300).encode(),
    }
    with _serve(routes) as (origin, _hits):
        tool, args, _guard, catalog = _discover(
            origin, ("/login", "/dashboard"), password=password,
        )
        result = tool.handler(args, ToolContext("run", "call", timeout_s=40))
        assert not result.is_error, result.content
        assert password not in result.content
        assert long_id not in result.content
        fields = json.loads(result.content)["pages"][0]["forms"][0]["fields"]
        assert {"selector": fields[0]["selector"], "name": "[REDACTED]"} == {
            "selector": fields[0]["selector"], "name": fields[0]["name"],
        }
        assert all(len(field["name"]) <= 83 for field in fields)
        catalog_text = json.dumps(catalog.list("run", pending_only=False, offset=0, limit=20))
        assert password not in catalog_text and long_id not in catalog_text


def test_discovery_companion_requests_count_against_request_cap():
    nonce = "n" * 24
    with _serve({("GET", "/status"): lambda _h, _b: (200, {}, b"{}")}) as (
        companion, companion_hits,
    ):
        status_url = companion + "/status"
        flood = (
            "<script>for(let i=0;i<650;i++)fetch('" + status_url + "?nonce=" + nonce
            + "',{mode:'no-cors'}).catch(()=>{});</script>"
        ).encode()
        routes = {("GET", "/login"): _LOGIN_PAGE + flood, ("POST", "/api/login"): _ok_json}
        with _serve(routes) as (origin, hits):
            tool, args, guard, _catalog = _discover(
                origin, ("/login",), extra_hosts=(urlsplit(companion).netloc,),
            )
            guard.grant_http_permission(Approval(
                "companion", "http_request", "GET", status_url, max_calls=2000,
            ))
            args["companion_status_url"] = status_url
            tool.handler(args, ToolContext("run", "call", timeout_s=40))
            time.sleep(1)
            assert 0 < len(companion_hits) < 500
            assert len(hits) + len(companion_hits) <= 500


@pytest.mark.parametrize("bad", ["", "x"])
def test_discovery_inventory_cleaner_rejects_non_object(bad):
    from base_harness.tools.builtin.common.browser_e2e_discover import _clean_inventory

    with pytest.raises(TypeError):
        _clean_inventory(bad, ())


def test_discovery_output_sanitizes_nested_tab_form_action_urls():
    # Regression (Astra round 3): only top-level form actions were sanitized in the
    # public page projection; tab-surface forms published raw action URLs.
    from base_harness.tools.builtin.common.browser_e2e_discover import _public_page

    page = {
        "page_url": "https://bank.test/pay",
        "forms": [],
        "tab_surfaces": [{
            "activation_selectors": ["#tab"],
            "forms": [{
                "form_selector": "#f", "fields": [], "submit_selectors": ["#go"],
                "declared_action_url": "https://bank.test/api/pay?otp=leaky-otp#x",
            }],
            "unbound_fields": [], "unbound_submit_selectors": [],
        }, {
            "activation_selectors": ["#tab2"],
            "forms": [{
                "form_selector": "#g", "fields": [], "submit_selectors": ["#go2"],
                "declared_action_url": "https://bank.test/api/s3cret-pw/pay",
            }],
            "unbound_fields": [], "unbound_submit_selectors": [],
        }],
    }
    public = _public_page(page, ("s3cret-pw",))
    text = json.dumps(public)
    assert "leaky-otp" not in text and "s3cret-pw" not in text
    actions = [surface["forms"][0]["declared_action_url"] for surface in public["tab_surfaces"]]
    assert actions == ["https://bank.test/api/pay", "[REDACTED]"]
    # The stored page (used for the catalog) is not mutated.
    assert page["tab_surfaces"][0]["forms"][0]["declared_action_url"].endswith("#x")


def test_discovery_to_catalog_redacts_secret_in_page_and_action_paths():
    # Regression (Astra round 4): _public_candidate sanitized without secrets, so a page
    # or action URL whose path contained the credential password leaked through catalog.list().
    password = "pw-PathSecret99"
    secret_page_path = f"/users/{password}/profile"
    secret_action_path = f"/api/{password}/save"
    routes = {
        ("GET", "/login"): _LOGIN_PAGE,
        ("POST", "/api/login"): _ok_json,
        ("GET", "/dashboard"): f'<a href="{secret_page_path}">Profile</a>'.encode(),
        ("GET", secret_page_path): (
            f'<form action="{secret_action_path}" method="post">'
            '<input name="bio"><button>Save</button></form>'
        ).encode(),
    }
    with _serve(routes) as (origin, _hits):
        tool, args, _guard, catalog = _discover(
            origin, ("/login", "/dashboard", secret_page_path), password=password,
        )
        result = tool.handler(args, ToolContext("run", "call", timeout_s=40))
        assert not result.is_error, result.content
        assert password not in result.content
        listing = catalog.list("run", pending_only=False, offset=0, limit=20)
        assert password not in json.dumps(listing)
        assert len(listing["candidates"]) == 1
        candidate = listing["candidates"][0]
        assert candidate["page_url"] == "[REDACTED]"
        assert candidate["declared_action_url"] == ""
        assert "_public_urls" not in candidate
        # Internal matching and probe recording still use the real URL and redact observed targets.
        raw = catalog.get("run", candidate["candidate_id"])
        assert raw is not None and raw["page_url"] == origin + secret_page_path
        assert "_public_urls" not in raw
        catalog.record_probe(
            "run", candidate["candidate_id"], origin + secret_action_path, secrets=(password,),
        )
        updated = catalog.list("run", pending_only=False, offset=0, limit=20)
        assert password not in json.dumps(updated)
        assert updated["candidates"][0]["observed_target_url"] == "[REDACTED]"


def test_catalog_status_transitions_preserve_probe_redaction():
    # Regression (Astra round 5): mark_attempted / mark_executed called with only the
    # credential password must not un-redact an observed_target_url that record_probe
    # already redacted using a sensitive field value.
    from base_harness.tools.builtin.common.browser_e2e_discover import BrowserE2ECatalog

    sensitive_token = "tok-SensitiveField77"
    target_url = f"https://bank.test/api/{sensitive_token}/transfer"
    page = {
        "page_url": "https://bank.test/transfer",
        "forms": [{
            "form_selector": "#f",
            "fields": [],
            "submit_selectors": ["#go"],
            "declared_action_url": "",
        }],
        "unbound_fields": [],
        "unbound_submit_selectors": [],
    }
    for transition in ("mark_attempted", "mark_executed"):
        catalog = BrowserE2ECatalog()
        catalog.add_page("run", "cred", page, secrets=("pw-login-only",))
        candidate_id = catalog.list("run", pending_only=False, offset=0, limit=5)["candidates"][0][
            "candidate_id"
        ]
        catalog.record_probe(
            "run", candidate_id, target_url, secrets=("pw-login-only", sensitive_token),
        )
        assert catalog.list("run", pending_only=False, offset=0, limit=5)["candidates"][0][
            "observed_target_url"
        ] == "[REDACTED]"
        getattr(catalog, transition)(
            "run", candidate_id, target_url, secrets=("pw-login-only",),
        )
        listing = catalog.list("run", pending_only=False, offset=0, limit=5)
        assert sensitive_token not in json.dumps(listing)
        assert listing["candidates"][0]["observed_target_url"] == "[REDACTED]"




# --- BUG-23: live runs 73611f85 (Opus 2/2) and 660f5810 (Qwen 3/3) all failed -------------
# Root causes: (1) every SPA script/style GET needed its own http_request grant, so the login
# form never rendered ("failed: TimeoutError" after 10 s, or "failed: Error" when the login
# page itself was refused); (2) `url` set to a page instead of the login POST reached the
# guard as an unapproved POST ("PERMISSION_NOT_GRANTED, do not retry").

_SPA_LOGIN_JS = b"""const app = document.getElementById('app');
app.innerHTML = '<button id=start>Start</button>';
document.getElementById('start').onclick = () => {
  app.innerHTML = '<form id=f><input id=user><input id=password type=password>'
    + '<button id=login type=button>Log in</button></form>';
  document.getElementById('login').onclick = () => fetch('/api/login', {method: 'POST',
    headers: {'content-type': 'application/json'},
    body: JSON.stringify({user: document.getElementById('user').value})});
};"""
_SPA_DASH_JS = b"""document.getElementById('app').innerHTML =
  '<form action="/api/transfer" method="post"><input name=amount><button>Send</button></form>'
  + '<a href="/unapproved">More</a>';"""
_SPA_SHELL = (
    b'<link rel=stylesheet href="/static/app.css"><div id=app></div>'
    b'<script src="/static/SRC"></script>'
)


def _asset(content_type, body):
    return lambda _handler, _body: (200, {"content-type": content_type}, body)


def _spa_routes(dash_extra=b""):
    return {
        ("GET", "/login"): _SPA_SHELL.replace(b"SRC", b"login.js"),
        ("GET", "/dashboard"): _SPA_SHELL.replace(b"SRC", b"dash.js?v=3"),
        ("GET", "/static/login.js"): _asset("application/javascript", _SPA_LOGIN_JS),
        ("GET", "/static/dash.js"): _asset("application/javascript", _SPA_DASH_JS + dash_extra),
        ("GET", "/static/app.css"): _asset("text/css", b"body{margin:0}"),
        ("POST", "/api/login"): _ok_json,
    }


def _spa_args(args):
    """A model call as Opus and Qwen made it, minus the `url`/`method` friction."""
    args = {key: value for key, value in args.items() if key not in {"url", "method"}}
    args["login_activations"] = ["#start"]
    return args


def _execute(tool, guard, args, *, timeout_s=40):
    from base_harness.config import ToolLimits
    from base_harness.tools import DefaultToolExecutor, ToolRegistry
    from base_harness.types import ToolCall

    registry = ToolRegistry()
    registry.register_all([tool])
    executor = DefaultToolExecutor(registry, guard, ToolLimits())
    return executor.execute(
        ToolCall("c1", tool.name, args), ToolContext("run", "c1", timeout_s=timeout_s),
    )


def test_bug23_spa_login_renders_from_unapproved_static_bundles_and_is_inventoried():
    from base_harness.types import ToolStatus

    with _serve(_spa_routes()) as (origin, hits):
        # Grants as the planner gave them live: the login POST and the page documents only.
        tool, args, guard, catalog = _discover(origin, ("/login", "/dashboard"), max_pages=1)
        result = _execute(tool, guard, _spa_args(args))
        assert result.status is ToolStatus.OK, result.content
        data = json.loads(result.content)
        gets = {path for method, path, _ in hits if method == "GET"}
        assert {"/static/login.js", "/static/dash.js?v=3", "/static/app.css"} <= gets
        assert data["static_subresource_count"] >= 4  # login.js, dash.js, app.css twice
        assert data["blocked_get_count"] == 0 and data["blocked_get_urls"] == []
        assert data["login_status"] == 200
        form = data["pages"][0]["forms"][0]
        assert data["pages"][0]["page_url"] == origin + "/dashboard"
        assert form["declared_action_url"] == origin + "/api/transfer"
        assert catalog.list("run", pending_only=True, offset=0, limit=5)["pending_count"] == 1
        assert _posts(hits) == ["/api/login"]  # the action POST is never sent


def test_bug23_documents_xhr_cross_origin_and_side_effect_subresources_still_need_grants():
    # Paired refusal: only same-origin rendering subresources skip the grant. An XHR read,
    # an unapproved page, a side-effect-looking image and a cross-origin script stay blocked.
    with _serve({("GET", "/x.js"): b"1"}) as (other, other_hits):
        extra = (
            b"\nfetch('/api/private-read').catch(() => {});"
            b"\nnew Image().src = '/static/logout.png';"
            b"\nconst s = document.createElement('script'); s.src = 'OTHER/x.js';"
            b"\ndocument.head.appendChild(s);"
        ).replace(b"OTHER", other.encode())
        routes = _spa_routes(extra)
        routes[("GET", "/api/private-read")] = _ok_json
        routes[("GET", "/static/logout.png")] = _asset("image/png", b"")
        routes[("GET", "/unapproved")] = b"<form><input name=z><button>Z</button></form>"
        with _serve(routes) as (origin, hits):
            tool, args, guard, _catalog = _discover(
                origin, ("/login", "/dashboard"), extra_hosts=(urlsplit(other).netloc,),
                max_pages=3,
            )
            result = _execute(tool, guard, _spa_args(args))
            assert not result.content.startswith("Browser E2E discovery failed"), result.content
            data = json.loads(result.content)
            gets = {path.split("?")[0] for method, path, _ in hits if method == "GET"}
            assert not {"/api/private-read", "/static/logout.png", "/unapproved"} & gets
            assert other_hits == []
            assert data["blocked_get_count"] >= 3
            assert origin + "/api/private-read" in data["blocked_get_urls"]
            assert origin + "/unapproved" in data["blocked_get_urls"]
            assert "[outside-origin]" in data["blocked_get_urls"]
            assert data["pages"][0]["forms"][0]["declared_action_url"] == origin + "/api/transfer"


def test_bug23_refused_login_page_fails_at_login_page_with_its_url():
    password = "pw-NeverEcho-23"
    with _serve(_spa_routes()) as (origin, hits):
        tool, args, guard, _catalog = _discover(origin, ("/dashboard",), password=password)
        result = _execute(tool, guard, _spa_args(args))
        assert result.content.startswith("Browser E2E discovery failed at login_page: Error;")
        diagnostic = json.loads(result.content.split("; diagnostic: ", 1)[1])
        assert diagnostic["blocked_get_urls"] == [origin + "/login"]
        assert diagnostic["login_post_sent"] is False
        assert "http_request GET approval" in diagnostic["hint"]
        assert password not in result.content
        assert hits == []  # nothing reached the server


def test_bug23_missing_activation_control_names_the_stage_without_echoing_secrets():
    password = "pw-NeverEcho-23"
    with _serve(_spa_routes()) as (origin, hits):
        tool, args, guard, _catalog = _discover(origin, ("/login",), password=password)
        call = _spa_args(args) | {"login_activations": ["#start", "#no-such-tab"]}
        started = time.monotonic()
        result = _execute(tool, guard, call, timeout_s=6)
        assert time.monotonic() - started < 15
        assert result.content.startswith(
            "Browser E2E discovery failed at login_activation: TimeoutError;"
        ), result.content
        diagnostic = json.loads(result.content.split("; diagnostic: ", 1)[1])
        assert diagnostic["stage"] == "login_activation"
        assert diagnostic["login_post_sent"] is False
        assert diagnostic["static_subresource_count"] >= 2  # the form did render
        assert "#no-such-tab" not in result.content and password not in result.content
        assert _posts(hits) == []


def test_bug23_url_defaults_to_login_url_and_a_page_url_is_refused_before_any_spend():
    from base_harness.tools.builtin.common.browser_e2e_discover import (
        resolve_login_mode_arguments,
    )
    from base_harness.types import ToolStatus

    origin = "http://127.0.0.1:9"
    login = origin + "/api/login"
    resolved = resolve_login_mode_arguments({"login_url": login}, ToolContext("run", "c"))
    assert resolved == {"login_url": login, "url": login, "method": "POST"}
    tool, args, guard, _catalog = _discover(origin, ())
    # The live Opus/Qwen mistake: url names the login page. Refused as invalid arguments,
    # so no grant is spent and the fixed reason says how to fix the call.
    wrong = _execute(tool, guard, args | {"url": origin + "/"})
    assert wrong.status is ToolStatus.INVALID_ARGS
    assert "must equal login_url" in wrong.content
    assert wrong.approval_ref == ""
    for _ in range(3):  # all three grants of the discover approval remain
        assert guard.check(tool, args, worker_run_id="run").allowed
    assert not guard.check(tool, args, worker_run_id="run").allowed
