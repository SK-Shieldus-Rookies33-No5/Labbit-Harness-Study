"""Session reuse store, gate and seal (design v5 §3-§4; Astra 6.2 guardrails 1-3).

Real AuthContextStore, TransactionStore and DefaultPolicyGuard; only Playwright is faked.
"""

from __future__ import annotations

import base64
import html
import json
import re
import threading
import time
from dataclasses import replace
from typing import Any
from urllib.parse import quote
from uuid import NAMESPACE_DNS, uuid5

import httpx
import pytest

from base_harness.config import Approval, PolicyConfig, ToolLimits
from base_harness.policy.guard import DefaultPolicyGuard
from base_harness.tools.auth import AuthContextStore, SessionCookie
from base_harness.tools.browser_session import (
    OUTPUT_WITHHELD,
    PROFILE_UNAVAILABLE,
    SESSION_FAILED,
    SESSION_UNAVAILABLE,
    BrowserSessions,
    Seal,
    SessionUnavailable,
    cookie_header,
    cookie_in_scope,
    mint_sentinel,
)
from base_harness.tools.builtin.common.auth_handoff import auth_context_handoff_tool
from base_harness.tools.builtin.common.browser_e2e_discover import BrowserE2ECatalog
from base_harness.tools.builtin.common.browser_permissions import (
    guard_check,
    read_request_spec,
)
from base_harness.tools.builtin.common.http import http_tools
from base_harness.tools.transactions import TransactionStore
from base_harness.types import ToolContext, ToolOutput

ORIGIN = "http://127.0.0.1:8765"
USER_ID = str(uuid5(NAMESPACE_DNS, "session-reuse-user"))
TOKEN = "eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiJ1In0.c2lnbmF0dXJlLXJlYWwtdG9rZW4tdmFsdWU"
COOKIE = "CookieValue-0123456789"
RUN = "root-run"
WORKER = "worker-1"
ELIGIBLE = {
    "browser_e2e_session_discover": frozenset({"general", "bola_idor"}),
    "browser_e2e_session_probe": frozenset({"general", "bola_idor"}),
    "browser_e2e_flow": frozenset({"general", "bola_idor"}),
}


def published_context(
    origin: str = ORIGIN, *, token: str = TOKEN, cookie: str | None = COOKIE,
    context_id: str = "ctx-1", account: str = "customer", user_id: str = USER_ID,
    auth: AuthContextStore | None = None, traffic: TransactionStore | None = None,
    extra_headers: dict[str, str] | None = None, spa: bool = True, publish: bool = True,
    credential_reference_login: bool = False,
) -> tuple[AuthContextStore, TransactionStore]:
    """A browser-login account context published through the real handoff tool."""
    traffic = traffic if traffic is not None else TransactionStore()
    auth = auth if auth is not None else AuthContextStore(transaction_store=traffic)
    for worker in ("login-worker", WORKER, "worker-2", "custom-worker", "unbound-later"):
        traffic.bind_worker(worker, RUN)
    auth.begin_account_login(RUN, origin, account)
    headers = {"Authorization": "Bearer " + token, **(extra_headers or {})}
    if cookie:
        headers["Cookie"] = f"sid={cookie}"
    auth.register(
        context_id, origin=origin, headers=headers,
        **({"spa_storage_key": "app.session", "spa_token_field": "accessToken",
            "spa_user_id": user_id} if spa else {}),
    )
    auth.finish_account_login(
        RUN, origin, account, context_id, worker_run_id="login-worker",
        credential_reference_login=credential_reference_login,
    )
    if not publish:
        return auth, traffic
    identity = http_tools(
        traffic, ToolLimits(), auth_store=auth,
        transport=httpx.MockTransport(lambda _r: httpx.Response(200, json={"id": user_id})),
    )[0]
    assert not identity.handler(
        {"url": origin + "/api/users/me", "auth_context_id": context_id},
        ToolContext("login-worker", "identity-" + context_id),
    ).is_error
    published = auth_context_handoff_tool(auth, traffic).handler(
        {"action": "publish", "origin": origin, "account_id": account,
         "auth_context_id": context_id, "transaction_id": "identity-" + context_id,
         "identity_field": "id"},
        ToolContext("login-worker", "publish-" + context_id),
    )
    assert not published.is_error, published.content
    return auth, traffic


def _context_state(auth: AuthContextStore, context_id: str) -> tuple[Any, ...]:
    context = auth._contexts[context_id]
    return (
        context.invalidated, context.verified_until, context.identity_attempts,
        context.revalidation_pending, dict(context.headers),
        [(c.name, c.value, c.domain, c.path) for c in context.cookies.jar],
        dict(auth._account_contexts), dict(auth._login_counts),
    )


def _sessions(auth: AuthContextStore, traffic: TransactionStore, **policy: Any) -> BrowserSessions:
    return BrowserSessions(
        auth, traffic, PolicyConfig(allowed_hosts=("127.0.0.1:8765",), **policy),
        eligible_profiles=ELIGIBLE,
    )


# ------------------------------------------------------------------------------ T-B1, T-B2


def test_b1_snapshot_of_a_published_lease_fresh_context_and_every_inactive_case():
    auth, traffic = published_context()
    before = _context_state(auth, "ctx-1")
    snap = auth.session_snapshot("ctx-1", run_id=RUN)
    assert snap.active and snap.origin == ORIGIN and snap.bearer == "Bearer " + TOKEN
    assert snap.account_id == "customer" and snap.principal_id == USER_ID
    assert [(c.name, c.value, c.path) for c in snap.cookies] == [("sid", COOKIE, "/")]
    assert TOKEN not in repr(snap) and COOKIE not in repr(snap)
    for context_id, run in (("unknown", RUN), ("ctx-1", "other-run"), (12345, RUN),
                            ("x" * 129, RUN)):
        assert auth.session_snapshot(context_id, run_id=run) == type(snap)(active=False)
    assert _context_state(auth, "ctx-1") == before  # read-only

    unpublished, _ = published_context(publish=False)
    assert not unpublished.session_snapshot("ctx-1", run_id=RUN).active
    no_spa, _ = published_context(spa=False)
    assert not no_spa.session_snapshot("ctx-1", run_id=RUN).active
    extra, _ = published_context(extra_headers={"X-Api-Key": "k" * 12})
    assert not extra.session_snapshot("ctx-1", run_id=RUN).active

    expired, _ = published_context()
    expired._contexts["ctx-1"].verified_until = time.monotonic() - 1
    assert not expired.session_snapshot("ctx-1", run_id=RUN).active
    revoked, _ = published_context()
    revoked.invalidate("ctx-1")
    assert not revoked.session_snapshot("ctx-1", run_id=RUN).active
    static, _ = published_context()
    static._contexts["ctx-1"].operator_static = True
    assert not static.session_snapshot("ctx-1", run_id=RUN).active
    xss, _ = published_context()
    xss._contexts["ctx-1"].xss_cookie_session = True
    assert not xss.session_snapshot("ctx-1", run_id=RUN).active

    # Alias re-login: the old ID is retired even though it is otherwise intact.
    relogin, relogin_traffic = published_context()
    relogin.invalidate("ctx-1")
    published_context(auth=relogin, traffic=relogin_traffic, context_id="ctx-2")
    relogin._contexts["ctx-1"].invalidated = False
    assert not relogin.session_snapshot("ctx-1", run_id=RUN).active
    assert relogin.session_snapshot("ctx-2", run_id=RUN).active


def test_b2_snapshot_is_one_whole_bearer_cookie_pair_under_concurrent_writes():
    auth, _ = published_context()
    context = auth._contexts["ctx-1"]
    pairs = {("Bearer " + TOKEN, COOKIE), ("Bearer " + TOKEN[::-1], COOKIE[::-1])}
    stop = threading.Event()

    def writer() -> None:
        flip = False
        while not stop.is_set():
            bearer, cookie = sorted(pairs)[flip]
            with auth._lock:  # the lock update_cookies / register take
                context.headers = {"Authorization": bearer}
                time.sleep(0)  # a window inside the writer's critical section
                context.cookies = httpx.Cookies()
                context.cookies.set("sid", cookie, domain="127.0.0.1", path="/")
            flip = not flip

    thread = threading.Thread(target=writer)
    thread.start()
    try:
        seen = set()
        for _ in range(3000):
            snap = auth.session_snapshot("ctx-1", run_id=RUN)
            if snap.active:
                seen.add((snap.bearer, snap.cookies[0].value))
    finally:
        stop.set()
        thread.join()
    assert seen and seen <= pairs


# ------------------------------------------------------------------------------ T-B3


def test_b3_cookie_identity_is_the_name_domain_path_triple():
    root = SessionCookie("sid", "127.0.0.1", False, "/", False, "root-value-1")
    api = SessionCookie("sid", "127.0.0.1", False, "/api", False, "api-value-22")
    cookies = (root, api)
    assert cookie_header(cookies, ORIGIN + "/api/x", ORIGIN) == "sid=api-value-22; sid=root-value-1"
    assert cookie_header(cookies, ORIGIN + "/static/a.js", ORIGIN) == "sid=root-value-1"
    assert cookie_header(cookies, ORIGIN + "/apiary", ORIGIN) == "sid=root-value-1"
    # A parent-domain cookie is valid for sibling hosts: refused even beside an exact one.
    app = "https://app.example.test"
    exact = SessionCookie("sid", "app.example.test", False, "/", True, "exact-value-1")
    parent = SessionCookie("sid", ".example.test", True, "/", True, "parent-value-1")
    assert cookie_in_scope(exact, app) and not cookie_in_scope(parent, app)
    # Secure on plain HTTP off loopback: refused; on loopback: allowed.
    secure = SessionCookie("sid", "plain.example.test", False, "/", True, "secure-value-1")
    assert not cookie_in_scope(secure, "http://plain.example.test")
    assert cookie_in_scope(replace(secure, domain="127.0.0.1"), ORIGIN)
    assert not cookie_in_scope(replace(root, path="relative"), ORIGIN)


# ------------------------------------------------------------------------------ fakes


class FakeFrame:
    def __init__(self, page: FakePage | None, url: str) -> None:
        self.page = page
        self.url = url


class FakePage:
    def __init__(self, url: str = "") -> None:
        self.url = url
        self.main_frame = FakeFrame(self, url)
        self.handlers: dict[str, list[Any]] = {}

    def on(self, event: str, handler: Any) -> None:
        self.handlers.setdefault(event, []).append(handler)

    def emit(self, event: str, *args: Any) -> None:
        for handler in self.handlers.get(event, []):
            handler(*args)

    closed = False

    def is_closed(self) -> bool:
        return self.closed

    def close(self) -> None:
        self.closed = True
        self.emit("close", self)


class FakeContext:
    def __init__(self) -> None:
        self.cleared = 0
        self.scripts: list[str] = []
        self.jar: list[dict[str, Any]] = []

    def cookies(self) -> list[dict[str, Any]]:
        return self.jar

    def clear_cookies(self) -> None:
        self.cleared += 1

    def add_init_script(self, script: str) -> None:
        self.scripts.append(script)

    def on(self, _event: str, _handler: Any) -> None:
        pass


class FakeRequest:
    def __init__(
        self, url: str, *, method: str = "GET", headers: dict[str, str] | None = None,
        body: bytes | None = None, frame: FakeFrame | None = None,
        resource_type: str = "fetch", navigation: bool = False, frame_error: bool = False,
    ) -> None:
        self.url = url
        self.method = method
        self.headers = headers or {}
        self.post_data_buffer = body
        self.resource_type = resource_type
        self._frame = frame
        self._navigation = navigation
        self._frame_error = frame_error

    @property
    def frame(self) -> FakeFrame:
        if self._frame_error or self._frame is None:
            raise RuntimeError("no frame")
        return self._frame

    def is_navigation_request(self) -> bool:
        return self._navigation


class FakeResponse:
    def __init__(self, status: int = 200, headers: dict[str, str] | None = None,
                 body: bytes = b"{}", url: str = "") -> None:
        self.status = status
        self.headers = headers or {}
        self.headers_array = [{"name": k, "value": v} for k, v in self.headers.items()]
        self._body = body
        self.url = url

    def body(self) -> bytes:
        return self._body


class FakeRoute:
    def __init__(self, request: FakeRequest, responses: list[FakeResponse] | None = None,
                 on_fetch: Any = None) -> None:
        self.request = request
        self.responses = list(responses or [FakeResponse(url=request.url)])
        self.fetches: list[dict[str, Any]] = []
        self.fulfilled: list[dict[str, Any]] = []
        self.aborted = False
        self.on_fetch = on_fetch

    def fetch(self, **options: Any) -> FakeResponse:
        self.fetches.append(options)
        if self.on_fetch is not None:
            self.on_fetch(options)
        return self.responses.pop(0)

    def fulfill(self, **options: Any) -> None:
        self.fulfilled.append(options)

    def abort(self) -> None:
        self.aborted = True


def _open_gate(sessions: BrowserSessions, traffic: TransactionStore, *, worker: str = WORKER,
               profile: str = "general", handle: str = "ctx-1",
               tool: str = "browser_e2e_session_discover"):
    """Open a real gate through run_sealed and hand it to the test body."""
    holder: dict[str, Any] = {}

    def body(gate: Any) -> ToolOutput:
        holder["gate"] = gate
        result = holder["fn"](gate)
        return result if isinstance(result, ToolOutput) else ToolOutput(json.dumps(result))

    def run(fn: Any) -> ToolOutput:
        holder["fn"] = fn
        with sessions.bind_worker(worker, profile):
            return sessions.run_sealed(
                tool, ToolContext(worker, "call"),
                {"auth_context_id": handle, "url": ORIGIN + "/app"}, body,
            )

    return run


def _installed(gate: Any, page_url: str = ORIGIN + "/app") -> tuple[FakeContext, FakePage]:
    context, page = FakeContext(), FakePage(page_url)
    gate.install(context, page)
    gate.begin_page(page, page_url)
    return context, page


# ------------------------------------------------------------------------------ T-B4 lease


def test_b4_single_flight_lease_per_context_and_release():
    auth, traffic = published_context()
    published_context(auth=auth, traffic=traffic, context_id="ctx-other", account="other",
                      user_id=str(uuid5(NAMESPACE_DNS, "other")))
    sessions = _sessions(auth, traffic)
    run = _open_gate(sessions, traffic)
    inner: dict[str, Any] = {}

    def outer(_gate: Any) -> dict[str, Any]:
        inner["same"] = _open_gate(sessions, traffic)(lambda _g: {"ran": True}).content
        inner["other"] = _open_gate(sessions, traffic, handle="ctx-other")(
            lambda _g: {"ran": True}).content
        return {"ok": True}

    assert json.loads(run(outer).content) == {"ok": True}
    assert inner["same"] == SESSION_UNAVAILABLE  # contended: refused at once, body never ran
    assert json.loads(inner["other"]) == {"ran": True}
    assert json.loads(run(lambda _g: {"ran": True}).content) == {"ran": True}  # released


# ------------------------------------------------------------------------------ T-B5 / T-S4


@pytest.mark.parametrize("revoke", [
    "expire", "invalidate", "relogin", "bearer_replaced", "parent_cookie",
])
def test_b5_a_context_that_stops_being_live_never_spends_again(revoke: str):
    auth, traffic = published_context()
    sessions = _sessions(auth, traffic)
    guard = DefaultPolicyGuard(PolicyConfig(allowed_hosts=("127.0.0.1:8765",)),
                               require_http_permissions=True)
    guard.grant_http_permission(Approval("g", "http_request", "GET", ORIGIN + "/app",
                                         max_calls=5))
    log: list[str] = []
    outcome: dict[str, Any] = {}

    def spend() -> bool:
        log.append("spend")
        return guard_check(guard, read_request_spec(),
                           {"method": "GET", "url": ORIGIN + "/app"}, WORKER).allowed

    def body(gate: Any) -> dict[str, Any]:
        assert gate.authorize(ORIGIN + "/app", spend)  # allow pair: live -> spent once
        context = auth._contexts["ctx-1"]
        if revoke == "expire":
            context.verified_until = time.monotonic() - 1
        elif revoke == "invalidate":
            auth.invalidate("ctx-1")
        elif revoke == "relogin":
            auth._account_contexts[(RUN, ORIGIN, "customer")] = "ctx-new"
        elif revoke == "bearer_replaced":
            context.headers = {"Authorization": "Bearer replaced-bearer-value-123"}
        else:
            context.cookies.set("sso", "parent-cookie-1", domain=".0.0.1", path="/")
        route = FakeRoute(FakeRequest(ORIGIN + "/app", frame=gate._page.main_frame
                                      if gate._page else None))
        outcome["second"] = gate.authorize(ORIGIN + "/app", spend)
        outcome["third"] = gate.authorize(ORIGIN + "/app", spend)
        outcome["lost"] = gate.lost_reason
        outcome["forward"] = gate.forward(route, lambda _u: True)
        outcome["fetches"] = route.fetches
        return {"done": True}

    _open_gate(sessions, traffic)(body)
    assert log == ["spend"]
    assert outcome["second"] is False and outcome["third"] is False
    assert outcome["lost"] == {
        "expire": "revoked_or_expired", "invalidate": "revoked_or_expired",
        "relogin": "revoked_or_expired", "bearer_replaced": "credential_changed",
        "parent_cookie": "cookie_scope",
    }[revoke]
    assert outcome["forward"] == "session_lost" and outcome["fetches"] == []


def test_b5_revocation_after_the_spend_stops_the_fetch():
    auth, traffic = published_context()
    sessions = _sessions(auth, traffic)
    seen: dict[str, Any] = {}

    def body(gate: Any) -> dict[str, Any]:
        _context, page = _installed(gate)
        spent: list[str] = []

        def hop_and_revoke(url: str) -> bool:
            spent.append(url)
            ok = gate.authorize(url, lambda: True)
            auth.invalidate("ctx-1")  # lands between the hop's spend and its fetch
            return ok

        route = FakeRoute(
            FakeRequest(ORIGIN + "/go", frame=page.main_frame, resource_type="document"),
            [FakeResponse(302, {"location": "/app"}, url=ORIGIN + "/go"), FakeResponse()],
        )
        seen["outcome"] = gate.forward(route, hop_and_revoke)
        seen["fetch_urls"] = [f["url"] for f in route.fetches]
        seen["spent"] = spent
        return {}

    _open_gate(sessions, traffic)(body)
    assert seen["spent"] == [ORIGIN + "/app"]  # exactly the one grant
    assert seen["fetch_urls"] == [ORIGIN + "/go"]  # the hop was never fetched
    assert seen["outcome"] == "session_lost"


def test_s4_spend_runs_inside_the_store_lock_and_invalidate_waits_for_it():
    auth, traffic = published_context()
    sessions = _sessions(auth, traffic)
    latch, released = threading.Event(), threading.Event()
    order: list[str] = []

    def spend() -> bool:
        latch.set()
        released.wait(5)
        order.append("spend-returned")
        return True

    def revoker() -> None:
        latch.wait(5)
        auth.invalidate("ctx-1")
        order.append("invalidate-returned")

    def authorize_in_thread(gate: Any) -> dict[str, Any]:
        result: dict[str, Any] = {}
        worker = threading.Thread(
            target=lambda: result.setdefault("ok", gate.authorize(ORIGIN + "/app", spend)))
        thread = threading.Thread(target=revoker)
        worker.start()
        thread.start()
        latch.wait(5)
        time.sleep(0.1)
        assert order == []
        released.set()
        worker.join(5)
        thread.join(5)
        result["after"] = gate.authorize(ORIGIN + "/app", lambda: True)
        return result

    out = json.loads(_open_gate(sessions, traffic)(authorize_in_thread).content)
    assert out == {"ok": True, "after": False}
    assert order == ["spend-returned", "invalidate-returned"]


def test_s4_policy_never_references_the_auth_store():
    from pathlib import Path

    root = Path(__file__).resolve().parents[1] / "src" / "base_harness" / "policy"
    for path in root.rglob("*.py"):
        text = path.read_text(encoding="utf-8")
        assert "tools.auth" not in text and "AuthContextStore" not in text, path


# ------------------------------------------------------------------------------ T-B6..B9


def test_b6_b7_sentinel_swap_and_refusals():
    auth, traffic = published_context()
    sessions = _sessions(auth, traffic)
    results: dict[str, Any] = {}

    def body(gate: Any) -> dict[str, Any]:
        context, page = _installed(gate)
        sentinel = gate.binding.sentinel

        def send(**kw: Any) -> FakeRoute:
            kw.setdefault("frame", page.main_frame)
            route = FakeRoute(FakeRequest(kw.pop("url", ORIGIN + "/api/me"), **kw),
                              [FakeResponse(200, {"set-cookie": "x=1", "x-ok": "1"})])
            results.setdefault("outcomes", []).append(gate.forward(route, lambda _u: True,
                                                                   post_body_ok=True))
            return route

        swapped = send(headers={"authorization": "Bearer " + sentinel, "accept": "*/*"})
        plain = send(headers={"accept": "*/*"})
        foreign = send(headers={"authorization": "Bearer something-else-123"})
        in_query = send(url=ORIGIN + "/api/me?t=" + sentinel)
        in_header = send(headers={"x-token": sentinel})
        in_body = send(method="POST", body=json.dumps({"t": sentinel}).encode())
        results["swapped"] = swapped.fetches
        results["plain"] = plain.fetches
        results["refused_fetches"] = [r.fetches for r in (foreign, in_query, in_header, in_body)]
        results["aborted"] = [r.aborted for r in (foreign, in_query, in_header, in_body)]
        results["delivered_headers"] = swapped.fulfilled[0]["headers"]
        results["cleared"] = context.cleared
        results["counters"] = gate.counters()
        return {}

    _open_gate(sessions, traffic)(body)
    wire = results["swapped"][0]
    assert wire["headers"]["authorization"] == "Bearer " + TOKEN
    assert wire["headers"]["cookie"] == "sid=" + COOKIE and wire["max_redirects"] == 0
    assert "authorization" not in results["plain"][0]["headers"]  # never volunteered
    assert results["refused_fetches"] == [[], [], [], []] and all(results["aborted"])
    assert results["outcomes"][2:] == ["refused"] * 4
    assert "set-cookie" not in {k.lower() for k in results["delivered_headers"]}
    assert results["cleared"] >= 4  # before and after each of the two fetches
    assert results["counters"]["swapped_request_count"] == 1
    assert results["counters"]["refused_request_count"] == 4


def test_b8_redirect_hops_are_checked_before_any_spend():
    auth, traffic = published_context()
    sessions = _sessions(auth, traffic)
    results: dict[str, Any] = {}

    def body(gate: Any) -> dict[str, Any]:
        _context, page = _installed(gate)
        spent: list[str] = []

        def allow(url: str) -> bool:
            spent.append(url)
            return True

        cases = {
            "cross": "http://127.0.0.1:9999/x",
            "token_in_query": "/landing?t=" + TOKEN,
            "same_origin": "/app/next",
        }
        for name, location in cases.items():
            route = FakeRoute(
                FakeRequest(ORIGIN + "/go", frame=page.main_frame),
                [FakeResponse(302, {"location": location}, url=ORIGIN + "/go"),
                 FakeResponse(200, url=ORIGIN + "/app/next")],
            )
            results[name] = (gate.forward(route, allow), [f["url"] for f in route.fetches],
                             list(spent))
        post = FakeRoute(FakeRequest(ORIGIN + "/api/act", method="POST", body=b"a=1",
                                     frame=page.main_frame),
                         [FakeResponse(307, {"location": "/api/other"})])
        results["post"] = (gate.forward(post, allow, post_body_ok=True),
                           [f["url"] for f in post.fetches])
        return {}

    _open_gate(sessions, traffic)(body)
    assert results["cross"] == ("redirect_blocked", [ORIGIN + "/go"], [])
    assert results["token_in_query"] == ("redirect_blocked", [ORIGIN + "/go"], [])
    assert results["same_origin"] == (
        "delivered", [ORIGIN + "/go", ORIGIN + "/app/next"], [ORIGIN + "/app/next"])
    assert results["post"] == ("redirect_blocked", [ORIGIN + "/api/act"])


def test_b9_reflection_screen_and_its_documented_limit():
    auth, traffic = published_context()
    sessions = _sessions(auth, traffic)
    results: dict[str, Any] = {}
    b64 = base64.b64encode(TOKEN.encode()).decode()

    def body(gate: Any) -> dict[str, Any]:
        _context, page = _installed(gate)
        bodies = {
            "body": b'{"echo": "Bearer ' + TOKEN.encode() + b'"}',
            "base64": json.dumps({"x": b64}).encode(),
            "cookie": b"<p>" + COOKIE.encode() + b"</p>",
            "reversed": TOKEN[::-1].encode(),
        }
        for name, payload in bodies.items():
            route = FakeRoute(FakeRequest(ORIGIN + "/api/echo", frame=page.main_frame),
                              [FakeResponse(200, {}, payload)])
            results[name] = (gate.forward(route, lambda _u: True), route.fulfilled[0])
        header = FakeRoute(FakeRequest(ORIGIN + "/api/echo", frame=page.main_frame),
                           [FakeResponse(200, {"x-echo": TOKEN}, b"{}")])
        results["header"] = (gate.forward(header, lambda _u: True), header.fulfilled[0])
        results["counters"] = gate.counters()
        return {}

    _open_gate(sessions, traffic)(body)
    for name in ("body", "base64", "cookie", "header"):
        outcome, fulfilled = results[name]
        assert outcome == "withheld" and fulfilled["status"] == 502 and fulfilled["body"] == b""
    outcome, fulfilled = results["reversed"]
    assert outcome == "delivered" and fulfilled["body"] == TOKEN[::-1].encode()  # stated limit
    assert results["counters"]["withheld_response_count"] == 4


# ------------------------------------------------------------------------------ T-B10


def test_b10_sentinel_is_opaque_and_the_init_script_holds_no_secret():
    three = mint_sentinel(TOKEN)
    head, payload, signature = three.split(".")
    real_signature = TOKEN.split(".")[2]
    assert (head, payload) == tuple(TOKEN.split(".")[:2])
    assert len(signature) == len(real_signature) and signature != real_signature
    assert not any(real_signature[i:i + 8] in signature for i in range(len(real_signature) - 7))
    opaque_token = "opaque-token-value-ABCDEFGHIJKLMNOP"
    opaque = mint_sentinel(opaque_token)
    assert len(opaque) == len(opaque_token) and opaque != mint_sentinel(opaque_token)
    assert not any(opaque_token[i:i + 8] in opaque for i in range(len(opaque_token) - 7))

    auth, traffic = published_context()
    sessions = _sessions(auth, traffic)
    seen: dict[str, Any] = {}

    def body(gate: Any) -> dict[str, Any]:
        context, _page = _installed(gate)
        seen["script"] = context.scripts[0]
        seen["sentinel"] = gate.binding.sentinel
        return {}

    _open_gate(sessions, traffic)(body)
    assert seen["sentinel"] in seen["script"] and "localStorage" not in seen["script"]
    assert not Seal_with(TOKEN, COOKIE).verify(TOKEN)  # sanity of the helper
    assert Seal_with(TOKEN, COOKIE).verify(seen["script"].replace(seen["sentinel"], ""))


def Seal_with(*values: str) -> Seal:  # noqa: N802 - test helper
    seal = Seal()
    seal.add(*values)
    return seal


# ------------------------------------------------------------------------------ T-B11


def test_b11_credit_is_keyed_to_the_navigation_generation():
    auth, traffic = published_context()
    sessions = _sessions(auth, traffic)
    out: dict[str, Any] = {}
    url = ORIGIN + "/app"

    def body(gate: Any) -> dict[str, Any]:
        _context, page = _installed(gate, url)
        sentinel_header = {"authorization": "Bearer " + gate.binding.sentinel}

        def xhr(*, frame: FakeFrame | None = None, status: int = 200, swap: bool = True,
                resource_type: str = "xhr", navigation: bool = False,
                frame_error: bool = False) -> None:
            route = FakeRoute(FakeRequest(
                url + "/data" if not navigation else url,
                headers=sentinel_header if swap else {}, frame=frame or page.main_frame,
                resource_type=resource_type, navigation=navigation, frame_error=frame_error,
            ), [FakeResponse(status)])
            gate.forward(route, lambda _u: True)

        doc = gate.document(page)
        xhr()
        out["credited"] = gate.credited(doc)
        # Same-URL replacement through a routed main-frame navigation request.
        xhr(resource_type="document", navigation=True, swap=False)
        out["after_navigation_request"] = gate.credited(doc)
        out["new_document"] = gate.credited(gate.document(page))
        # Same URL, only a commit event (no routed request).
        doc2 = gate.document(page)
        xhr()
        page.emit("framenavigated", page.main_frame)
        out["after_commit_only"] = gate.credited(doc2)
        doc3 = gate.document(page)
        iframe = FakeFrame(page, url)
        xhr(frame=iframe)
        xhr(frame=FakeFrame(page, ORIGIN + "/other"))
        xhr(frame_error=True)
        xhr(status=403)
        xhr(swap=False)
        xhr(resource_type="script")
        out["noncreditable"] = gate.credited(doc3)
        page.url = ORIGIN + "/elsewhere"
        out["left_url"] = gate.document(page)
        generations = []
        for i in range(1000):
            if i % 3 == 0:
                gate.bump()
            elif i % 3 == 1:
                page.emit("framenavigated", page.main_frame)
            else:
                gate.begin_page(page, url)
            generations.append(gate._generation)
        out["monotonic"] = all(b > a for a, b in zip(generations, generations[1:], strict=False))
        return {}

    _open_gate(sessions, traffic)(body)
    assert out["credited"] == 1
    assert out["after_navigation_request"] == 0 and out["new_document"] == 0
    assert out["after_commit_only"] == 0
    assert out["noncreditable"] == 0
    assert out["left_url"] is None and out["monotonic"]


# ------------------------------------------------------------------------------ T-M1 seal


def _forms(value: str) -> list[str]:
    raw = value.encode()
    return [
        value, "Bearer " + value, base64.b64encode(raw).decode(),
        base64.urlsafe_b64encode(raw).decode().rstrip("="), raw.hex(),
        quote(value, safe=""), json.dumps(value)[1:-1],
        html.escape(value, quote=True), html.escape(value, quote=False),
    ]


SPECIAL_TOKEN = "tok/en+val=ue&<x>'\"-0123456789"
SPECIAL_COOKIE = "c00kie<&>'\"value/+="


def test_m1_every_form_is_masked_in_values_and_structure_is_kept():
    seal = Seal_with(SPECIAL_TOKEN, "Bearer " + SPECIAL_TOKEN, SPECIAL_COOKIE)
    every = _forms(SPECIAL_TOKEN) + _forms(SPECIAL_COOKIE)
    mapping = {"values": every, "nested": {"a": [{"b": form} for form in every]}}
    out = seal.apply(mapping)
    assert not out.is_error
    parsed = json.loads(out.content)
    assert set(parsed) == {"values", "nested"} and len(parsed["values"]) == len(every)
    assert [set(item) for item in parsed["nested"]["a"]] == [{"b"}] * len(every)
    for form in every:
        assert form not in out.content, form
    # R4-3: keys are schema and never rewritten; a key carrying a credential form is not
    # masked into another key but withholds the whole output.
    for form in every:
        keyed = seal.apply({f"k-{form}": 1})
        assert keyed == ToolOutput(OUTPUT_WITHHELD, is_error=True), form
    error = seal.apply(ToolOutput("failed near " + " | ".join(every), is_error=True))
    assert error.is_error and all(form not in error.content for form in every)
    # Guardrail 2: an HTML-escaped form that the masker misses is caught by verify.
    assert not seal.verify(html.escape(SPECIAL_TOKEN, quote=True))
    assert not seal.verify(html.escape(SPECIAL_COOKIE, quote=False))


def test_m1_a_form_the_masker_misses_withholds_the_whole_result(monkeypatch):
    seal = Seal_with(SPECIAL_TOKEN)
    escaped = html.escape(SPECIAL_TOKEN, quote=True)
    monkeypatch.setattr(seal, "_forms", lambda: (SPECIAL_TOKEN,))  # injected gap
    out = seal.apply({"page": escaped})
    assert out == ToolOutput(OUTPUT_WITHHELD, is_error=True)
    assert seal.withheld_output_count == 1


# ------------------------------------------------------------------------------ guardrail 1


def test_g1_any_exception_in_masking_or_verification_fails_closed(monkeypatch):
    auth, traffic = published_context()
    sessions = _sessions(auth, traffic)
    # `verify` checks text output, `verify_tree` structured output.
    for broken in ("mask", "verify", "verify_tree", "apply"):
        with monkeypatch.context() as patch:
            def boom(*_a: Any, **_k: Any) -> Any:
                raise RuntimeError("leak " + TOKEN)

            patch.setattr(Seal, broken, boom)
            result: Any = (ToolOutput("page Bearer " + TOKEN) if broken == "verify"
                           else {"page": "Bearer " + TOKEN})
            out = _open_gate(sessions, traffic)(lambda _g, result=result: result)
            assert out == ToolOutput(SESSION_FAILED, is_error=True), broken
    out = _open_gate(sessions, traffic)(lambda _g: (_ for _ in ()).throw(RuntimeError(TOKEN)))
    assert out == ToolOutput(SESSION_FAILED, is_error=True)
    ok = _open_gate(sessions, traffic)(lambda _g: {"page": "Bearer " + TOKEN, "n": 1})
    assert not ok.is_error and TOKEN not in ok.content and json.loads(ok.content)["n"] == 1


def test_g1_unavailable_and_profile_failures_are_fixed_strings():
    auth, traffic = published_context()
    sessions = _sessions(auth, traffic)
    assert _open_gate(sessions, traffic, handle="Bearer " + TOKEN)(lambda _g: {}).content \
        == SESSION_UNAVAILABLE
    assert _open_gate(sessions, traffic, profile="sqli_proof")(lambda _g: {}).content \
        == PROFILE_UNAVAILABLE
    assert str(SessionUnavailable("arbitrary " + TOKEN)) == SESSION_UNAVAILABLE


# ------------------------------------------------------------------------------ guardrail 3


def _page(url: str, action: str) -> dict[str, Any]:
    return {"page_url": url, "forms": [{
        "form_selector": "#f", "method": "POST", "declared_action_url": action,
        "fields": [{"selector": "#amount", "type": "text", "name": "amount"}],
        "submit_selectors": ["#send"], "transport_verified": False,
    }], "unbound_fields": [], "unbound_submit_selectors": [], "tab_surfaces": []}


OWNER = ("session", ORIGIN, "customer", USER_ID)
SESSION_ROW = {"auth_mode": "session", "account_id": "customer", "session_ref": "r" * 16,
               "authenticated_request_count": 1,
               "discovered_by": "browser_e2e_session_discover"}


def test_g3_catalog_rows_are_masked_and_verified_before_insertion(monkeypatch):
    catalog = BrowserE2ECatalog()
    seal = Seal_with(TOKEN, COOKIE)
    leaky = _page(ORIGIN + "/app", ORIGIN + "/api/send")
    leaky["forms"][0]["fields"][0]["name"] = "x" + html.escape(TOKEN, quote=False)
    assert catalog.add_page(RUN, OWNER, leaky, session=SESSION_ROW, seal=seal) == 0
    rows = catalog.list(RUN, pending_only=False, offset=0, limit=20)
    assert rows["total_count"] == 1 and TOKEN not in json.dumps(rows)

    gap = BrowserE2ECatalog()
    blind = Seal_with(TOKEN)
    monkeypatch.setattr(blind, "_forms", lambda: ())  # masking misses every form
    assert gap.add_page(RUN, OWNER, leaky, session=SESSION_ROW, seal=blind) == 1
    assert gap.list(RUN, pending_only=False, offset=0, limit=20)["total_count"] == 0
    assert blind.refused_catalog_count == 1


def test_catalog_rows_name_the_display_alias_not_the_private_username():
    # A credential-reference login: the row's provenance holds the operator username, which
    # the seal and owner checks compare; the catalog listing shows only the alias.
    username = "private-operator-user-20261211"
    auth, _traffic = published_context(account=username, credential_reference_login=True)
    alias = auth.account_label(RUN, ORIGIN, username)
    assert alias.startswith("account-") and username not in alias
    owner = ("session", ORIGIN, username, USER_ID)
    row = {**SESSION_ROW, "account_id": username}
    page = _page(ORIGIN + "/app", ORIGIN + "/api/send")
    catalog = BrowserE2ECatalog(account_label=auth.account_label)
    seal = Seal()
    seal.bind_provenance(auth_mode="session", account_id=username, session_ref="r" * 16)
    assert catalog.add_page(RUN, owner, page, session=row, seal=seal) == 0
    listed = catalog.list(RUN, pending_only=False, offset=0, limit=20)
    (candidate,) = listed["candidates"]
    assert candidate["account_id"] == alias
    assert username not in json.dumps(listed)
    # The stored row keeps the private ID: lookups by the real owner still succeed.
    assert catalog.get(RUN, candidate["candidate_id"], owner)["account_id"] == username
    # Paired case: a non-reference account has no alias and is listed unchanged.
    plain = BrowserE2ECatalog(account_label=auth.account_label)
    plain.add_page(RUN, OWNER, page, session=SESSION_ROW, seal=Seal())
    (other,) = plain.list(RUN, pending_only=False, offset=0, limit=20)["candidates"]
    assert other["account_id"] == "customer"


# ------------------------------------------------------------------------------ T-T6 owners


def test_t6_owner_keying_never_conflates_accounts_or_modes():
    catalog = BrowserE2ECatalog()
    owner_b = ("session", ORIGIN, "other", "principal-b")
    page = _page(ORIGIN + "/app", ORIGIN + "/api/send")
    catalog.add_page(RUN, OWNER, page, session=SESSION_ROW, seal=Seal())
    # Provenance names the owner's own account (R5-3: a mismatched row is refused).
    catalog.add_page(RUN, owner_b, page, session={**SESSION_ROW, "account_id": "other"},
                     seal=Seal())
    catalog.add_page(RUN, "account", page)
    listed = catalog.list(RUN, pending_only=False, offset=0, limit=20)["candidates"]
    assert len(listed) == 3 and all("_owner" not in row for row in listed)
    a_id = next(r["candidate_id"] for r in listed if r.get("auth_mode") == "session"
                and catalog.get(RUN, r["candidate_id"], OWNER))
    assert catalog.get(RUN, a_id, owner_b) is None
    assert catalog.get(RUN, a_id, ("credential", "account")) is None
    assert not catalog.matches(RUN, a_id, owner_b, ORIGIN + "/app", "#send",
                               ORIGIN + "/api/send", [])
    assert catalog.matches(RUN, a_id, OWNER, ORIGIN + "/app", "#send", ORIGIN + "/api/send", [])
    with pytest.raises(KeyError):
        catalog.mark_executed(RUN, a_id, ORIGIN + "/api/send", owner=owner_b)
    catalog.mark_executed(RUN, a_id, ORIGIN + "/api/send", owner=OWNER)
    assert catalog.get(RUN, a_id, OWNER)["status"] == "executed"
    b_rows = [r for r in catalog.list(RUN, pending_only=True, offset=0, limit=20)["candidates"]]
    assert len(b_rows) == 2  # B's and the login-mode row stay pending


# ------------------------------------------------------------------ companion status (loopback)

COMPANION = "http://127.0.0.1:18443/status"
NONCE = "n0nce-ABCDEFGHIJKLMNOP"


def _companion_policy_guard() -> tuple[Any, Any]:
    from base_harness.config import PolicyConfig
    from base_harness.policy.guard import DefaultPolicyGuard

    policy = PolicyConfig(allowed_hosts=("127.0.0.1:8765", "127.0.0.1:18443"))
    return policy, DefaultPolicyGuard(policy)


class FakeCompanion:
    """Host-side companion fetcher: records what would leave the host."""

    def __init__(self, response: Any = None) -> None:
        from base_harness.tools.browser_session import HostResponse

        self.sent: list[dict[str, Any]] = []
        self.response = response or HostResponse(
            200, {"set-cookie": "companion=1", "content-type": "application/json"},
            COMPANION, b'{"ready": true}')

    def __call__(self, **options: Any) -> Any:
        self.sent.append(options)
        return self.response


def _companion_sessions(auth: AuthContextStore, traffic: TransactionStore,
                        fetcher: FakeCompanion) -> BrowserSessions:
    return BrowserSessions(
        auth, traffic, PolicyConfig(allowed_hosts=("127.0.0.1:8765", "127.0.0.1:18443")),
        eligible_profiles=ELIGIBLE, companion_fetcher=fetcher,
    )


def test_companion_status_request_leaves_without_session_credentials():
    auth, traffic = published_context()
    fetcher = FakeCompanion()
    sessions = _companion_sessions(auth, traffic, fetcher)
    policy, guard = _companion_policy_guard()
    seen: dict[str, Any] = {}

    def body(gate: Any) -> dict[str, Any]:
        context, page = _installed(gate)
        context.jar.append({"name": "sid", "value": COOKIE})
        request = FakeRequest(
            f"{COMPANION}?nonce={NONCE}", frame=page.main_frame,
            headers={"authorization": "Bearer " + gate.binding.sentinel,
                     "cookie": "sid=" + COOKIE, "accept": "application/json"},
        )
        route = FakeRoute(request)
        handled = gate.companion(route, COMPANION, policy, guard, WORKER)
        seen.update(handled=handled, route=route, counters=gate.counters(),
                    cleared=context.cleared, jar=list(context.jar))
        return {"ok": True}

    _open_gate(sessions, traffic)(body)
    route = seen["route"]
    assert seen["handled"] is True and route.aborted is False
    # R2-2: never the browser context's request API (and so never its cookie jar).
    assert route.fetches == [] and len(fetcher.sent) == 1
    sent = fetcher.sent[0]
    assert {k.lower() for k in sent["headers"]} == {"accept"}
    assert sent["url"] == f"{COMPANION}?nonce={NONCE}" and sent["method"] == "GET"
    assert TOKEN not in json.dumps(sent) and COOKIE not in json.dumps(sent)
    assert seen["cleared"] == 0 and seen["jar"] == [{"name": "sid", "value": COOKIE}]
    assert route.fulfilled[0]["status"] == 200 and route.fulfilled[0]["body"] == b'{"ready": true}'
    assert "set-cookie" not in {k.lower() for k in route.fulfilled[0]["headers"]}
    assert seen["counters"]["companion_request_count"] == 1
    assert seen["counters"]["swapped_request_count"] == 0  # never the session bearer


@pytest.mark.parametrize("where", ["nonce", "header"])
def test_companion_status_carrying_the_sentinel_is_refused_before_fetch(where: str):
    auth, traffic = published_context()
    fetcher = FakeCompanion()
    sessions = _companion_sessions(auth, traffic, fetcher)
    policy, guard = _companion_policy_guard()
    seen: dict[str, Any] = {}

    def body(gate: Any) -> dict[str, Any]:
        _context, page = _installed(gate)
        sentinel = gate.binding.sentinel
        nonce = sentinel[-40:].replace(".", "_") if where == "nonce" else NONCE
        headers = {"x-session": sentinel} if where == "header" else {}
        # A nonce of exactly the sentinel's signature segment: still a credential form.
        request = FakeRequest(f"{COMPANION}?nonce={nonce}", frame=page.main_frame,
                              headers=headers)
        route = FakeRoute(request)
        seen["handled"] = gate.companion(route, COMPANION, policy, guard, WORKER)
        seen["route"] = route
        seen["sentinel_in_url"] = gate._carries_secret(request.url)
        return {"ok": True}

    _open_gate(sessions, traffic)(body)
    route = seen["route"]
    assert seen["handled"] is True
    if where == "header" or seen["sentinel_in_url"]:
        assert fetcher.sent == [] and route.fetches == [] and route.aborted is True


def test_companion_other_urls_fall_through_to_the_gate():
    auth, traffic = published_context()
    fetcher = FakeCompanion()
    sessions = _companion_sessions(auth, traffic, fetcher)
    policy, guard = _companion_policy_guard()
    seen: dict[str, Any] = {}

    def body(gate: Any) -> dict[str, Any]:
        _context, page = _installed(gate)
        route = FakeRoute(FakeRequest(ORIGIN + "/api/me", frame=page.main_frame))
        seen["handled"] = gate.companion(route, COMPANION, policy, guard, WORKER)
        seen["empty"] = gate.companion(route, "", policy, guard, WORKER)
        seen["route"] = route
        return {"ok": True}

    _open_gate(sessions, traffic)(body)
    assert seen["handled"] is False and seen["empty"] is False
    assert seen["route"].fetches == [] and seen["route"].aborted is False and fetcher.sent == []


# ------------------------------------------------------------------ R2 (Astra 6.2 review)


def test_r2_1_response_bodies_are_screened_whole_or_withheld():
    from base_harness.tools import browser_session

    auth, traffic = published_context()
    sessions = _sessions(auth, traffic)
    results: dict[str, Any] = {}
    window = 300 * 1024  # past the former 256 KiB screening window

    def body(gate: Any) -> dict[str, Any]:
        _context, page = _installed(gate)
        cases = {
            "token_tail": b"x" * window + b"Bearer " + TOKEN.encode(),
            "cookie_tail": b"y" * window + COOKIE.encode(),
            "oversized": b"z" * (browser_session._MAX_SCREEN_BODY + 1),
            "clean_large": b"w" * window,
        }
        for name, payload in cases.items():
            route = FakeRoute(FakeRequest(ORIGIN + "/static/app.js", frame=page.main_frame),
                              [FakeResponse(200, {}, payload)])
            outcome = gate.forward(route, lambda _u: True)
            results[name] = (outcome, route.fulfilled[0]["status"],
                             len(route.fulfilled[0]["body"]))
        results["counters"] = gate.counters()
        return {}

    _open_gate(sessions, traffic)(body)
    for name in ("token_tail", "cookie_tail", "oversized"):
        assert results[name] == ("withheld", 502, 0), name
    assert results["clean_large"] == ("delivered", 200, window)  # allow pair
    assert results["counters"]["withheld_response_count"] == 3


@pytest.mark.parametrize("revoke_on_clear", [False, True])
def test_r2_3_liveness_is_read_immediately_before_the_credentialed_dispatch(
    revoke_on_clear: bool,
):
    auth, traffic = published_context()
    sessions = _sessions(auth, traffic)
    seen: dict[str, Any] = {}

    def body(gate: Any) -> dict[str, Any]:
        context, page = _installed(gate)
        log: list[str] = []
        clear = context.clear_cookies

        def clear_cookies() -> None:
            log.append("browser_io")
            clear()
            if revoke_on_clear:
                auth.invalidate("ctx-1")  # lands during the browser call

        context.clear_cookies = clear_cookies
        check = gate.check

        def traced_check(url: str) -> tuple[bool, str]:
            log.append("liveness")
            return check(url)

        gate.check = traced_check
        route = FakeRoute(
            FakeRequest(ORIGIN + "/api/me", frame=page.main_frame,
                        headers={"authorization": "Bearer " + gate.binding.sentinel}),
            on_fetch=lambda _options: log.append("dispatch"))
        seen.update(outcome=gate.forward(route, lambda _u: True), log=log,
                    fetches=route.fetches)
        return {}

    _open_gate(sessions, traffic)(body)
    if revoke_on_clear:
        # Revoked during the browser call: the read after it sees it, nothing is sent.
        assert seen["outcome"] == "session_lost" and seen["fetches"] == []
        assert seen["log"] == ["browser_io", "liveness"]
    else:
        assert seen["outcome"] == "delivered"
        assert seen["log"] == ["browser_io", "liveness", "dispatch", "browser_io"]


def test_r2_4_companion_grants_are_spent_only_through_session_authorize():
    auth, traffic = published_context()
    fetcher = FakeCompanion()
    sessions = _companion_sessions(auth, traffic, fetcher)
    policy = PolicyConfig(allowed_hosts=("127.0.0.1:8765", "127.0.0.1:18443"))
    guard = DefaultPolicyGuard(policy, require_http_permissions=True)
    url = f"{COMPANION}?nonce={NONCE}"
    guard.grant_http_permission(Approval("c", "http_request", "GET", url, max_calls=2))
    seen: dict[str, Any] = {}

    def body(gate: Any) -> dict[str, Any]:
        _context, page = _installed(gate)
        calls: list[tuple[str, dict[str, Any]]] = []
        authorize = gate.authorize

        def traced(target: str, spend: Any, **kwargs: Any) -> bool:
            calls.append((target, kwargs))
            return authorize(target, spend, **kwargs)

        gate.authorize = traced
        live = FakeRoute(FakeRequest(url, frame=page.main_frame))
        seen["live"] = (gate.companion(live, COMPANION, policy, guard, WORKER),
                        live.aborted, len(live.fulfilled))
        auth.invalidate("ctx-1")
        dead = FakeRoute(FakeRequest(url, frame=page.main_frame))
        seen["dead"] = (gate.companion(dead, COMPANION, policy, guard, WORKER),
                        dead.aborted, len(dead.fulfilled))
        seen.update(calls=calls, lost=gate.lost_reason, counters=gate.counters())
        return {}

    _open_gate(sessions, traffic)(body)
    assert seen["live"] == (True, False, 1)
    assert seen["dead"] == (True, True, 0)  # lost session: aborted, nothing fetched
    assert seen["calls"] == [(url, {"companion": True})] * 2
    assert seen["lost"] == "revoked_or_expired" and len(fetcher.sent) == 1
    assert seen["counters"]["session_lost_spend_count"] == 1
    # Exactly one of the two grants was spent: one more check passes, the next is denied.
    check = {"method": "GET", "url": url}
    assert guard_check(guard, read_request_spec(), check, WORKER).allowed
    assert not guard_check(guard, read_request_spec(), check, WORKER).allowed


def test_r2_2_host_companion_fetch_uses_no_cookie_jar_and_follows_no_redirect():
    from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

    from base_harness.tools.browser_session import host_companion_fetch

    log: list[dict[str, str]] = []

    class Handler(BaseHTTPRequestHandler):
        def log_message(self, *_args: Any) -> None:
            pass

        def do_GET(self) -> None:  # noqa: N802
            log.append({k.lower(): v for k, v in self.headers.items()})
            redirect = self.path.startswith("/redirect")
            self.send_response(302 if redirect else 200)
            self.send_header("set-cookie", "companion=planted; Path=/")
            if redirect:
                self.send_header("location", "/status")
            body = b'{"ready": true}'
            self.send_header("content-length", str(len(body)))
            self.end_headers()
            self.wfile.write(body)

    server = ThreadingHTTPServer(("127.0.0.1", 0), Handler)
    threading.Thread(target=server.serve_forever, daemon=True).start()
    base = f"http://127.0.0.1:{server.server_port}"
    try:
        first = host_companion_fetch(url=base + "/status", method="GET",
                                     headers={"accept": "application/json"})
        second = host_companion_fetch(url=base + "/status", method="GET", headers={})
        hop = host_companion_fetch(url=base + "/redirect", method="GET", headers={})
    finally:
        server.shutdown()
        server.server_close()
    assert first.status == 200 and first.body() == b'{"ready": true}'
    assert "set-cookie" in first.headers  # stripped later by the route, never stored
    assert all("cookie" not in entry and "authorization" not in entry for entry in log)
    assert second.status == 200 and len(log) == 3  # the planted cookie was never replayed
    assert hop.status == 302 and hop.headers["location"] == "/status"


def test_r2_5_a_tab_document_never_inherits_an_earlier_documents_credit():
    from base_harness.tools.builtin.common.browser_e2e_discover import _tab_document_credited

    auth, traffic = published_context()
    sessions = _sessions(auth, traffic)
    out: dict[str, Any] = {}
    url = ORIGIN + "/app"

    def body(gate: Any) -> dict[str, Any]:
        _context, page = _installed(gate, url)

        def xhr() -> None:
            gate.forward(FakeRoute(FakeRequest(
                url + "/data", headers={"authorization": "Bearer " + gate.binding.sentinel},
                frame=page.main_frame, resource_type="xhr")), lambda _u: True)

        before = gate.document(page)
        xhr()
        out["same_document"] = _tab_document_credited(gate, before, gate.document(page))
        # A tab click that replaces the document at the same URL (commit event).
        before = gate.document(page)
        page.emit("framenavigated", page.main_frame)
        replaced = gate.document(page)
        out["replaced"] = _tab_document_credited(gate, before, replaced)
        out["replaced_no_credit"] = _tab_document_credited(gate, replaced, gate.document(page))
        xhr()
        out["replaced_own_credit"] = _tab_document_credited(
            gate, replaced, gate.document(page))
        out["no_token"] = _tab_document_credited(gate, None, gate.document(page))
        return {}

    _open_gate(sessions, traffic)(body)
    assert out == {"same_document": True, "replaced": False, "replaced_no_credit": False,
                   "replaced_own_credit": True, "no_token": False}


def test_r2_6_observed_target_urls_are_sealed_with_the_whole_row(monkeypatch):
    from base_harness.tools.builtin.common.browser_permissions import contains_secret_form

    page = _page(ORIGIN + "/app", ORIGIN + "/api/send")
    leaky = ORIGIN + "/api/send?t=" + quote(TOKEN, safe="")
    clean = ORIGIN + "/api/send"

    def fresh() -> tuple[BrowserE2ECatalog, str]:
        catalog = BrowserE2ECatalog()
        assert catalog.add_page(RUN, OWNER, page, session=SESSION_ROW,
                                seal=Seal_with(TOKEN, COOKIE)) == 0
        rows = catalog.list(RUN, pending_only=False, offset=0, limit=20)["candidates"]
        return catalog, rows[0]["candidate_id"]

    def stored(catalog: BrowserE2ECatalog) -> str:
        return repr(catalog._entries)

    seal = Seal_with(TOKEN, COOKIE)
    catalog, cid = fresh()
    catalog.record_probe(RUN, cid, leaky, owner=OWNER, seal=seal)
    assert not contains_secret_form(stored(catalog), [TOKEN])
    assert not catalog.matches(RUN, cid, OWNER, ORIGIN + "/app", "#send", leaky, [])
    # Allow pair: a clean target is stored sealed and still matches.
    catalog, cid = fresh()
    catalog.record_probe(RUN, cid, clean, owner=OWNER, seal=seal)
    row = catalog.get(RUN, cid, OWNER)
    assert row["observed_target_url"] == clean and row["transport_verified"] is True
    assert catalog.matches(RUN, cid, OWNER, ORIGIN + "/app", "#send", clean, [])
    # A seal that misses every form (and no seal at all): never stored raw, never replayed.
    for name in ("blind", "none"):
        catalog, cid = fresh()
        blind = Seal_with(TOKEN)
        monkeypatch.setattr(blind, "_forms", lambda: ())
        catalog.mark_executed(RUN, cid, leaky, owner=OWNER,
                              seal=blind if name == "blind" else None)
        row = catalog.get(RUN, cid, OWNER)
        assert row["status"] == "executed" and row["observed_target_url"] == "[REDACTED]"
        assert row["transport_verified"] is False, name
        assert not contains_secret_form(stored(catalog), [TOKEN]), name
        if name == "blind":
            assert blind.refused_catalog_count == 1
    # Login-mode rows keep today's behaviour (no seal involved).
    login = BrowserE2ECatalog()
    login.add_page(RUN, "account", page)
    login_id = login.list(RUN, pending_only=False, offset=0, limit=1)["candidates"][0]
    login.record_probe(RUN, login_id["candidate_id"], clean)
    assert login.get(RUN, login_id["candidate_id"])["observed_target_url"] == clean


def test_r2_7_typed_sensitive_values_are_screened_on_every_egress():
    auth, traffic = published_context()
    fetcher = FakeCompanion()
    sessions = _companion_sessions(auth, traffic, fetcher)
    policy, guard = _companion_policy_guard()
    pin = "pin-value-778899"
    short = "k4q9z1"  # below the credentials' 8-character floor: typed values have none
    seen: dict[str, Any] = {}

    def body(gate: Any) -> dict[str, Any]:
        _context, page = _installed(gate)
        gate.add_sensitive(pin, short)

        def send(url: str = ORIGIN + "/api/search", *, method: str = "GET",
                 headers: dict[str, str] | None = None, payload: bytes | None = None,
                 response: bytes = b"{}", allow: tuple[str, ...] = ()) -> tuple[str, int]:
            route = FakeRoute(FakeRequest(url, method=method, headers=headers, body=payload,
                                          frame=page.main_frame),
                              [FakeResponse(200, {}, response)])
            outcome = gate.forward(route, lambda _u: True, post_body_ok=True,
                                   body_values=allow)
            return outcome, len(route.fetches)

        b64 = base64.b64encode(pin.encode()).decode()
        submit = json.dumps({"pin": pin}).encode()
        seen.update(
            query=send(ORIGIN + "/api/search?q=" + pin),
            encoded=send(ORIGIN + "/api/search?q=" + quote(b64, safe="")),
            header=send(headers={"x-pin": pin}),
            other_post=send(method="POST", payload=submit),
            submit_post=send(method="POST", payload=submit, allow=(pin,)),
            echo=send(response=json.dumps({"you_typed": pin}).encode()),
            control=send(ORIGIN + "/api/search?q=other"),
            short_query=send(ORIGIN + "/api/search?q=" + short),
            short_submit=send(method="POST", payload=short.encode(), allow=(short,)),
        )
        companion = FakeRoute(FakeRequest(f"{COMPANION}?nonce={pin}", frame=page.main_frame))
        seen["companion"] = (gate.companion(companion, COMPANION, policy, guard, WORKER),
                             companion.aborted)
        return {"typed": "value " + pin}

    out = _open_gate(sessions, traffic)(body)
    for name in ("query", "encoded", "header", "other_post", "short_query"):
        assert seen[name] == ("refused", 0), name
    assert seen["submit_post"] == ("delivered", 1)  # only the body that submits it
    assert seen["echo"] == ("delivered", 1)  # the renderer typed it; not a credential echo
    assert seen["control"] == ("delivered", 1)
    assert seen["short_submit"] == ("delivered", 1)
    assert seen["companion"] == (True, True) and fetcher.sent == []
    assert not out.is_error and pin not in out.content  # masked in the sealed output


# ------------------------------------------------------------------------------ R3 regressions


def test_r3_1_dispatch_flag_is_per_call_under_a_reentrant_route():
    """Finding R3-1: a route handled while another waits in `route.fetch` (Playwright
    re-enters handlers) must not erase the evidence that the outer request was sent."""
    auth, traffic = published_context()
    sessions = _sessions(auth, traffic)
    seen: dict[str, Any] = {}

    def body(gate: Any) -> dict[str, Any]:
        _context, page = _installed(gate)
        assert not hasattr(gate, "last_forward_sent")  # no shared dispatch state remains
        inner = FakeRoute(FakeRequest(ORIGIN + "/api/x", method="PUT",
                                      frame=page.main_frame))

        def reenter(_options: dict[str, Any]) -> None:
            seen["inner"] = gate.forward_dispatch(inner, lambda _u: True)

        outer = FakeRoute(FakeRequest(ORIGIN + "/api/send", method="POST", body=b"{}",
                                      frame=page.main_frame),
                          [FakeResponse(200, {}, b"{}")], on_fetch=reenter)
        seen["outer"] = gate.forward_dispatch(outer, lambda _u: True, post_body_ok=True)
        seen["outer_fetches"] = len(outer.fetches)
        seen["inner_fetches"] = len(inner.fetches)
        # `forward` keeps its string contract for every other caller.
        plain = FakeRoute(FakeRequest(ORIGIN + "/api/me", frame=page.main_frame))
        seen["plain"] = gate.forward(plain, lambda _u: True)
        return {}

    _open_gate(sessions, traffic)(body)
    assert seen["outer"] == ("delivered", True) and seen["outer_fetches"] == 1
    assert seen["inner"] == ("refused", False) and seen["inner_fetches"] == 0
    assert seen["plain"] == "delivered"


def test_r3_2_typed_values_never_exempt_session_credentials_from_screening():
    """Finding R3-2: a typed value equal to a session credential must not subtract that
    credential from the response screen or from a submitting body's screen."""
    auth, traffic = published_context()
    sessions = _sessions(auth, traffic)
    pin = "pin-value-551177"
    seen: dict[str, Any] = {}

    def body(gate: Any) -> dict[str, Any]:
        _context, page = _installed(gate)
        gate.add_sensitive(COOKIE, TOKEN, pin)

        def send(*, method: str = "GET", payload: bytes | None = None,
                 response: bytes = b"{}", allow: tuple[str, ...] = ()) -> tuple[str, int]:
            route = FakeRoute(FakeRequest(ORIGIN + "/api/search", method=method, body=payload,
                                          frame=page.main_frame),
                              [FakeResponse(200, {}, response)])
            outcome = gate.forward(route, lambda _u: True, post_body_ok=True,
                                   body_values=allow)
            return outcome, len(route.fetches)

        seen.update(
            echo_cookie=send(response=json.dumps({"c": COOKIE}).encode()),
            echo_token=send(response=json.dumps({"t": TOKEN}).encode()),
            echo_pin=send(response=json.dumps({"p": pin}).encode()),
            submit_cookie=send(method="POST", payload=COOKIE.encode(), allow=(COOKIE,)),
            submit_token=send(method="POST", payload=TOKEN.encode(), allow=(TOKEN,)),
            submit_pin=send(method="POST", payload=pin.encode(), allow=(pin,)),
            withheld=gate.counters()["withheld_response_count"],
        )
        return {}

    _open_gate(sessions, traffic)(body)
    # Credentials: withheld from the renderer / refused in the body, though also typed.
    assert seen["echo_cookie"] == ("withheld", 1)
    assert seen["echo_token"] == ("withheld", 1)
    assert seen["submit_cookie"] == ("refused", 0)
    assert seen["submit_token"] == ("refused", 0)
    # Allow pair: a typed non-credential value keeps its exemptions.
    assert seen["echo_pin"] == ("delivered", 1)
    assert seen["submit_pin"] == ("delivered", 1)
    assert seen["withheld"] == 2


def test_r3_3_a_seal_that_raises_never_leaves_an_attempted_row():
    """Finding R3-3: sealing that raises fails closed: `unsealed`, never `attempted`."""
    page = _page(ORIGIN + "/app", ORIGIN + "/api/send")
    target = ORIGIN + "/api/send"

    def fresh() -> tuple[BrowserE2ECatalog, str]:
        catalog = BrowserE2ECatalog()
        assert catalog.add_page(RUN, OWNER, page, session=SESSION_ROW,
                                seal=Seal_with(TOKEN, COOKIE)) == 0
        rows = catalog.list(RUN, pending_only=False, offset=0, limit=20)["candidates"]
        return catalog, rows[0]["candidate_id"]

    class Broken:
        def mask(self, value: Any) -> Any:
            return value

        def seal_row(self, row: Any) -> Any:
            raise RuntimeError("seal failed")

    for mark in ("mark_attempted", "mark_executed"):
        catalog, cid = fresh()
        getattr(catalog, mark)(RUN, cid, target, owner=OWNER, seal=Broken())  # no raise
        row = catalog.get(RUN, cid, OWNER)
        assert row["status"] == "unsealed", mark
        assert row["status"] not in {"attempted_indeterminate", "executed", "pending"}
        assert row["observed_target_url"] == "[REDACTED]" and row["transport_verified"] is False
        assert row["observation_refused"] is True
        assert not catalog.matches(RUN, cid, OWNER, ORIGIN + "/app", "#send", target, [])
        assert catalog.list(RUN, pending_only=True, offset=0, limit=20)["pending_count"] == 0
    # Allow pair: a working seal records the attempt as before.
    catalog, cid = fresh()
    catalog.mark_attempted(RUN, cid, target, owner=OWNER, seal=Seal_with(TOKEN, COOKIE))
    assert catalog.get(RUN, cid, OWNER)["status"] == "attempted_indeterminate"


def test_r3_4_a_dispatched_request_whose_fetch_fails_is_response_lost():
    """Finding R3-4 (gate side): a send whose response never arrives is "response_lost"
    with `sent=True`, never a pre-send refusal."""
    auth, traffic = published_context()
    sessions = _sessions(auth, traffic)
    seen: dict[str, Any] = {}

    def body(gate: Any) -> dict[str, Any]:
        _context, page = _installed(gate)

        def timeout(_options: dict[str, Any]) -> None:
            raise TimeoutError("route.fetch timed out")

        lost = FakeRoute(FakeRequest(ORIGIN + "/api/send", method="POST", body=b"{}",
                                     frame=page.main_frame), on_fetch=timeout)
        seen["lost"] = (gate.forward_dispatch(lost, lambda _u: True, post_body_ok=True),
                        len(lost.fetches), lost.aborted, lost.fulfilled)
        ok = FakeRoute(FakeRequest(ORIGIN + "/api/send", method="POST", body=b"{}",
                                   frame=page.main_frame))
        seen["ok"] = gate.forward_dispatch(ok, lambda _u: True, post_body_ok=True)
        seen["lost_reason"] = gate.lost_reason
        return {}

    _open_gate(sessions, traffic)(body)
    assert seen["lost"] == (("response_lost", True), 1, True, [])
    assert seen["ok"] == ("delivered", True)  # allow pair; the session stays usable
    assert seen["lost_reason"] == ""


def test_r3_5_short_sensitive_values_are_screened_and_sealed():
    """Finding R3-5: explicitly sensitive values shorter than every floor (a 4-digit PIN,
    a 3-character value_env) are refused on egress and masked in output and sealed rows."""
    auth, traffic = published_context()
    sessions = _sessions(auth, traffic)
    pin, tiny = "4821", "Qzx"
    seen: dict[str, Any] = {}

    def body(gate: Any) -> dict[str, Any]:
        _context, page = _installed(gate)
        gate.add_sensitive(pin, tiny)

        def send(url: str, *, method: str = "GET", payload: bytes | None = None,
                 allow: tuple[str, ...] = ()) -> tuple[str, int]:
            route = FakeRoute(FakeRequest(url, method=method, body=payload,
                                          frame=page.main_frame))
            return (gate.forward(route, lambda _u: True, post_body_ok=True, body_values=allow),
                    len(route.fetches))

        seen.update(
            pin_query=send(ORIGIN + "/api/search?q=" + pin),
            tiny_query=send(ORIGIN + "/api/search?q=" + tiny),
            tiny_b64=send(ORIGIN + "/api/search?q=" + base64.b64encode(tiny.encode()).decode()),
            pin_submit=send(ORIGIN + "/api/send", method="POST", payload=pin.encode(),
                            allow=(pin,)),
            control=send(ORIGIN + "/api/search?q=other"),
        )
        seen["row"] = gate.seal.seal_row({
            "auth_mode": "session", "account_id": gate.binding.account_id,
            "session_ref": gate.binding.session_ref,  # bound provenance is required (R6-2)
            "label": f"pin {pin} code {tiny}", "n": 1,
        })
        return {"typed": f"pin {pin} and {tiny}"}

    out = _open_gate(sessions, traffic)(body)
    assert seen["pin_query"] == ("refused", 0)
    assert seen["tiny_query"] == ("refused", 0)
    assert seen["tiny_b64"] == ("refused", 0)
    assert seen["pin_submit"] == ("delivered", 1)  # allow pair: only its submitting body
    assert seen["control"] == ("delivered", 1)
    row = seen["row"]
    assert row is not None and pin not in json.dumps(row) and tiny not in json.dumps(row)
    assert not out.is_error
    assert pin not in out.content and tiny not in out.content
    # Session credentials keep their stated 8-character floor; only typed values bypass it.
    seal = Seal()
    seal.add("short7x")
    assert seal.values() == ()
    seal.add_sensitive("short7x")
    assert seal.values() == ("short7x",)



# ------------------------------------------------------------------------------ R4 regressions


def test_r4_1_a_session_with_a_short_cookie_is_refused_not_opened_unsealed():
    """R4-1: a cookie value below the seal's 8-character floor would be neither masked nor
    screened, so the session is refused at preflight and at open (fail closed)."""
    from base_harness.tools.browser_session import short_credential

    short = "abc123"
    auth, traffic = published_context(cookie=short)
    sessions = _sessions(auth, traffic)
    reached: list[str] = []
    out = _open_gate(sessions, traffic)(lambda _g: reached.append("body") or {})
    assert out == ToolOutput(SESSION_UNAVAILABLE, is_error=True) and reached == []
    snapshot = auth.session_snapshot("ctx-1", run_id=traffic.cookie_run_id(WORKER))
    assert short_credential(snapshot)
    with sessions.bind_worker(WORKER, "general"), pytest.raises(SessionUnavailable):
        sessions.preflight_for("browser_e2e_session_discover")(
            {"auth_context_id": "ctx-1", "url": ORIGIN + "/app"}, ToolContext(WORKER, "c"),
        )
    # Allow pairs: a full-length cookie and no cookie at all open normally.
    for cookie in (COOKIE, None):
        auth_ok, traffic_ok = published_context(cookie=cookie)
        ok = _open_gate(_sessions(auth_ok, traffic_ok), traffic_ok)(lambda _g: {"n": 1})
        assert ok.content == json.dumps({"n": 1}), cookie


def test_r4_2_screens_agree_with_the_output_masker_on_percent_encoded_unicode():
    """R4-2: every form the run's output masker knows (`expand_literal_secrets`), e.g.
    lowercase-hex percent encoding next to upper-case text, is also an egress form."""
    from base_harness.redaction import expand_literal_secrets

    auth, traffic = published_context()
    sessions = _sessions(auth, traffic)
    value = "Pässwörd-Ünï-42"
    lower_hex = re.sub(r"%[0-9A-F]{2}", lambda m: m.group(0).lower(), quote(value, safe=""))
    assert lower_hex != quote(value, safe="").lower()  # the form the old screen lacked
    seen: dict[str, Any] = {}

    def body(gate: Any) -> dict[str, Any]:
        _context, page = _installed(gate)
        gate.add_sensitive(value)
        seen["missed"] = [form for form in expand_literal_secrets((value,), min_length=1)
                          if not gate._carries_secret(form)]
        route = FakeRoute(FakeRequest(ORIGIN + "/api/search?q=" + lower_hex,
                                      frame=page.main_frame))
        seen["query"] = (gate.forward(route, lambda _u: True), len(route.fetches))
        control = FakeRoute(FakeRequest(ORIGIN + "/api/search?q=other", frame=page.main_frame))
        seen["control"] = (gate.forward(control, lambda _u: True), len(control.fetches))
        seen["verify"] = gate.seal.verify("x=" + lower_hex)
        return {"echo": "q=" + lower_hex}

    out = _open_gate(sessions, traffic)(body)
    assert seen["missed"] == []
    assert seen["query"] == ("refused", 0)
    assert seen["control"] == ("delivered", 1)  # allow pair
    assert seen["verify"] is False
    assert not out.is_error and lower_hex not in out.content


def test_r4_3_a_short_typed_value_never_rewrites_catalog_or_output_keys():
    """R4-3: a sensitive value "did" used to turn the key `candidate_id` into another key,
    so the next catalog listing raised KeyError('candidate_id')."""
    seal = Seal_with(TOKEN, COOKIE)
    seal.add_sensitive("did")
    page = _page(ORIGIN + "/app", ORIGIN + "/api/send")
    page["forms"][0]["fields"][0]["name"] = "did-field"
    catalog = BrowserE2ECatalog()
    assert catalog.add_page(RUN, OWNER, page, session=SESSION_ROW, seal=seal) == 0
    listed = catalog.list(RUN, pending_only=True, offset=0, limit=20)  # no KeyError
    assert listed["pending_count"] == 1
    row = listed["candidates"][0]
    assert {"candidate_id", "status", "kind", "fields"} <= set(row)
    assert row["fields"][0]["name"] != "did-field" and "did" not in row["fields"][0]["name"]
    # A seal that would change a structural value is refused, never stored altered.
    altering = Seal_with(TOKEN)
    altering.add_sensitive("pend")  # would rewrite status "pending"
    other = BrowserE2ECatalog()
    assert other.add_page(RUN, OWNER, page, session=SESSION_ROW, seal=altering) == 1
    assert other.list(RUN, pending_only=False, offset=0, limit=20)["total_count"] == 0
    # Tool output: keys stay, values are masked, nothing is withheld for a schema word.
    out = seal.apply({"candidate_id": "abc", "note": "user did it"})
    assert not out.is_error and set(json.loads(out.content)) == {"candidate_id", "note"}
    assert "did" not in json.loads(out.content)["note"]


def test_r4_4_a_failure_before_dispatch_records_no_send():
    """R4-4: `on_dispatch` runs only at the request's own handoff to `route.fetch`."""
    auth, traffic = published_context()
    sessions = _sessions(auth, traffic)
    seen: dict[str, Any] = {}

    def body(gate: Any) -> dict[str, Any]:
        _context, page = _installed(gate)
        calls: list[str] = []

        def post(on_fetch: Any = None) -> FakeRoute:
            return FakeRoute(FakeRequest(ORIGIN + "/api/send", method="POST", body=b"{}",
                                         frame=page.main_frame), on_fetch=on_fetch)

        original = gate.check

        def broken_check(_url: str) -> Any:
            raise RuntimeError("auth store unavailable")

        gate.check = broken_check
        early = post()
        try:
            gate.forward_dispatch(early, lambda _u: True, post_body_ok=True,
                                  on_dispatch=lambda: calls.append("early"))
        except RuntimeError:
            seen["early_raised"] = True
        gate.check = original
        seen["early"] = (list(calls), len(early.fetches))

        def timeout(_options: dict[str, Any]) -> None:
            raise TimeoutError("route.fetch timed out")

        late = post(timeout)
        seen["late"] = (gate.forward_dispatch(late, lambda _u: True, post_body_ok=True,
                                              on_dispatch=lambda: calls.append("late")),
                        list(calls))
        ok = post()
        seen["ok"] = (gate.forward_dispatch(ok, lambda _u: True, post_body_ok=True,
                                            on_dispatch=lambda: calls.append("ok")),
                      list(calls))
        return {}

    _open_gate(sessions, traffic)(body)
    assert seen["early_raised"] is True and seen["early"] == ([], 0)
    assert seen["late"] == (("response_lost", True), ["late"])
    assert seen["ok"] == (("delivered", True), ["late", "ok"])


def test_r4_5_a_renderer_that_fails_to_take_the_response_is_response_lost():
    """R4-5: `finished` is set only after the renderer accepted the fulfilment, so a
    fulfil that raises (renderer closed) after one fetch is "response_lost"."""
    auth, traffic = published_context()
    sessions = _sessions(auth, traffic)
    seen: dict[str, Any] = {}

    class ClosedRenderer(FakeRoute):
        def fulfill(self, **options: Any) -> None:
            raise RuntimeError("Target page, context or browser has been closed")

    def body(gate: Any) -> dict[str, Any]:
        _context, page = _installed(gate)
        closed = ClosedRenderer(FakeRequest(ORIGIN + "/api/send", method="POST", body=b"{}",
                                            frame=page.main_frame))
        seen["closed"] = (gate.forward_dispatch(closed, lambda _u: True, post_body_ok=True),
                          len(closed.fetches), closed.aborted)
        withheld = ClosedRenderer(FakeRequest(ORIGIN + "/api/me", frame=page.main_frame),
                                  [FakeResponse(200, {}, TOKEN.encode())])
        seen["withheld"] = (gate.forward_dispatch(withheld, lambda _u: True),
                            len(withheld.fetches))
        ok = FakeRoute(FakeRequest(ORIGIN + "/api/send", method="POST", body=b"{}",
                                   frame=page.main_frame))
        seen["ok"] = gate.forward_dispatch(ok, lambda _u: True, post_body_ok=True)
        return {}

    _open_gate(sessions, traffic)(body)
    assert seen["closed"] == (("response_lost", True), 1, True)
    assert seen["withheld"] == (("response_lost", True), 1)
    assert seen["ok"] == ("delivered", True)  # allow pair


def test_r4_6_a_seal_that_raises_on_one_row_refuses_only_that_row():
    """R4-6: an insertion seal exception drops the affected row; the page's other rows are
    inserted and `add_page` returns normally, so discovery continues."""
    page = _page(ORIGIN + "/app", ORIGIN + "/api/send")
    page["forms"].append({**page["forms"][0], "form_selector": "#g",
                          "submit_selectors": ["#go"]})

    class Flaky(Seal):
        def seal_row(self, row: Any) -> Any:
            if row["form_selector"] == "#g":
                raise RuntimeError("seal failed")
            return super().seal_row(row)

    flaky = Flaky()
    flaky.add(TOKEN, COOKIE)
    catalog = BrowserE2ECatalog()
    assert catalog.add_page(RUN, OWNER, page, session=SESSION_ROW, seal=flaky) == 1
    rows = catalog.list(RUN, pending_only=False, offset=0, limit=20)["candidates"]
    assert [row["form_selector"] for row in rows] == ["#f"]
    # Allow pair: a working seal stores both rows.
    both = BrowserE2ECatalog()
    assert both.add_page(RUN, OWNER, page, session=SESSION_ROW,
                         seal=Seal_with(TOKEN, COOKIE)) == 0
    assert both.list(RUN, pending_only=False, offset=0, limit=20)["total_count"] == 2



# ------------------------------------------------------------------------------ R5 regressions


def test_r5_1_close_page_aborts_a_paused_route_before_the_page_closes():
    """R5-1: a route paused in the browser while its page closes is released by Chromium
    unrouted; `close_page` (the teardown path) aborts every in-flight route first."""
    auth, traffic = published_context()
    sessions = _sessions(auth, traffic)
    seen: dict[str, Any] = {}

    def body(gate: Any) -> dict[str, Any]:
        _context, page = _installed(gate)
        order: list[str] = []
        page.close = lambda: (order.append("page_closed"), setattr(page, "closed", True))

        class Recorded(FakeRoute):
            def abort(self) -> None:
                order.append("route_aborted")
                super().abort()

        route = Recorded(FakeRequest(ORIGIN + "/api/send", method="POST", body=b"{}",
                                     frame=page.main_frame),
                         on_fetch=lambda _options: gate.close_page())
        seen["outcome"] = gate.forward_dispatch(route, lambda _u: True, post_body_ok=True)
        seen["order"] = order
        seen["open_after"] = list(gate._open_routes)
        idle = FakeRoute(FakeRequest(ORIGIN + "/api/me", frame=page.main_frame))
        seen["idle_aborts"] = gate.abort_inflight()  # nothing left in flight
        seen["idle_route"] = idle.aborted
        return {}

    _open_gate(sessions, traffic)(body)
    assert seen["order"][:2] == ["route_aborted", "page_closed"]
    assert seen["outcome"] == ("response_lost", True)
    assert seen["open_after"] == [] and seen["idle_aborts"] == 0 and seen["idle_route"] is False


@pytest.mark.parametrize("event", ["close", "crash"])
def test_r5_2_a_fulfil_that_returns_after_close_or_crash_is_response_lost(event: str):
    """R5-2: Playwright's `route.fulfill` returns normally when the page already closed or
    crashed; the gate counts it delivered only while the page is still live."""
    auth, traffic = published_context()
    sessions = _sessions(auth, traffic)
    seen: dict[str, Any] = {}

    def body(gate: Any) -> dict[str, Any]:
        _context, page = _installed(gate)

        class Gone(FakeRoute):
            def fulfill(self, **options: Any) -> None:
                super().fulfill(**options)  # returns normally, as Playwright does
                if event == "close":
                    page.closed = True
                else:
                    page.emit("crash", page)

        route = Gone(FakeRequest(ORIGIN + "/api/send", method="POST", body=b"{}",
                                 frame=page.main_frame))
        seen["gone"] = (gate.forward_dispatch(route, lambda _u: True, post_body_ok=True),
                        len(route.fulfilled), gate.counters()["swapped_request_count"])
        return {}

    def live(gate: Any) -> dict[str, Any]:
        _context, page = _installed(gate)
        route = FakeRoute(FakeRequest(ORIGIN + "/api/send", method="POST", body=b"{}",
                                      frame=page.main_frame))
        seen["live"] = gate.forward_dispatch(route, lambda _u: True, post_body_ok=True)
        return {}

    _open_gate(sessions, traffic)(body)
    _open_gate(sessions, traffic)(live)
    assert seen["gone"][0] == ("response_lost", True) and seen["gone"][1] == 1
    assert seen["live"] == ("delivered", True)  # allow pair


def test_r5_3_altered_account_provenance_is_refused():
    """R5-3: a sealed row must carry the bound session's account; any other account, or a
    session row stored under another owner's account, is refused."""
    page = _page(ORIGIN + "/app", ORIGIN + "/api/send")
    seal = Seal_with(TOKEN, COOKIE)
    seal.bind_provenance(auth_mode="session", account_id="customer", session_ref="r" * 16)
    row = {"candidate_id": "c1", "status": "pending", "kind": "form", **SESSION_ROW}
    assert seal.seal_row(row) is not None  # allow pair
    assert seal.seal_row({**row, "account_id": "other"}) is None
    assert seal.seal_row({**row, "session_ref": "s" * 16}) is None
    # The catalog refuses provenance naming another account than its owner.
    catalog = BrowserE2ECatalog()
    assert catalog.add_page(RUN, OWNER, page, session={**SESSION_ROW, "account_id": "other"},
                            seal=seal) == 1
    assert catalog.list(RUN, pending_only=False, offset=0, limit=20)["total_count"] == 0
    assert catalog.add_page(RUN, OWNER, page, session=SESSION_ROW, seal=seal) == 0
    # A real gate binds its own session's provenance.
    auth, traffic = published_context()
    seen: dict[str, Any] = {}

    def body(gate: Any) -> dict[str, Any]:
        seen["own"] = gate.seal.seal_row({**row, "session_ref": gate.binding.session_ref})
        seen["other"] = gate.seal.seal_row({**row, "session_ref": gate.binding.session_ref,
                                            "account_id": "attacker"})
        return {}

    _open_gate(_sessions(auth, traffic), traffic)(body)
    assert seen["own"] is not None and seen["other"] is None


def test_r5_3_short_sensitive_values_are_screened_in_mapping_keys():
    """R5-3: a short typed value is screened in keys as a delimited token (never bypassed),
    while schema words that merely contain its letters survive."""
    seal = Seal_with(TOKEN)
    seal.add_sensitive("4821", "did")
    for key in ("4821", "pin_4821", "pin-4821", "did", "x.did", base64.b64encode(b"4821").decode()):
        assert seal.verify_tree({key: 1}) is False, key
        assert seal.seal_row({"candidate_id": "c1", "status": "pending", key: 1}) is None, key
    for key in ("candidate_id", "x48219", "didactic", "amount"):
        assert seal.verify_tree({key: 1}) is True, key  # allow pairs
    out = seal.apply({"pin_4821": "v"})
    assert out == ToolOutput(OUTPUT_WITHHELD, is_error=True)
    assert not seal.apply({"candidate_id": "c1"}).is_error


def test_r5_1_no_route_is_left_paused_by_a_pre_dispatch_failure():
    """R5-1: a route left paused is released unrouted when its page closes, so a failure
    before dispatch aborts it, and `guard_route` aborts on any handler exception."""
    auth, traffic = published_context()
    sessions = _sessions(auth, traffic)
    seen: dict[str, Any] = {}

    def body(gate: Any) -> dict[str, Any]:
        _context, page = _installed(gate)

        def broken_check(_url: str) -> Any:
            raise RuntimeError("auth store unavailable")

        original, gate.check = gate.check, broken_check
        early = FakeRoute(FakeRequest(ORIGIN + "/api/send", method="POST", body=b"{}",
                                      frame=page.main_frame))
        with pytest.raises(RuntimeError):
            gate.forward_dispatch(early, lambda _u: True, post_body_ok=True)
        gate.check = original
        seen["early"] = (early.aborted, len(early.fetches))

        def handler(_route: Any) -> None:
            raise ValueError("handler bug")

        guarded = FakeRoute(FakeRequest(ORIGIN + "/api/me", frame=page.main_frame))
        with pytest.raises(ValueError):
            gate.guard_route(handler)(guarded)
        seen["guarded"] = guarded.aborted
        fine = FakeRoute(FakeRequest(ORIGIN + "/api/me", frame=page.main_frame))
        gate.guard_route(lambda route: gate.forward(route, lambda _u: True))(fine)
        seen["fine"] = (fine.aborted, len(fine.fetches))
        return {}

    _open_gate(sessions, traffic)(body)
    assert seen["early"] == (True, 0)
    assert seen["guarded"] is True
    assert seen["fine"] == (False, 1)  # allow pair: a resolved route is left alone



# ------------------------------------------------------------------------------ R6 regressions


def test_r6_1_close_page_never_closes_over_a_route_whose_abort_failed():
    """R6-1: an abort that fails leaves its route paused; `close_page` must raise instead
    of closing the page over it (Chromium would release the request unrouted)."""
    from base_harness.tools.browser_session import RouteUnresolved

    auth, traffic = published_context()
    sessions = _sessions(auth, traffic)
    seen: dict[str, Any] = {}

    def body(gate: Any) -> dict[str, Any]:
        _context, page = _installed(gate)
        closes: list[str] = []
        page.close = lambda: closes.append("page_closed")

        class Stuck(FakeRoute):
            def abort(self) -> None:
                raise RuntimeError("abort failed")

        def try_close(_options: dict[str, Any]) -> None:
            try:
                gate.close_page()
            except RouteUnresolved:
                seen["raised"] = True
            seen["closes_during"] = list(closes)
            seen["lenient"] = gate.abort_inflight(strict=False)  # teardown: no raise

        stuck = Stuck(FakeRequest(ORIGIN + "/api/send", method="POST", body=b"{}",
                                  frame=page.main_frame), on_fetch=try_close)
        seen["outcome"] = gate.forward_dispatch(stuck, lambda _u: True, post_body_ok=True)
        # Allow pair: once nothing is unresolved in flight, close_page closes the page.
        gate.close_page()
        seen["closes_after"] = list(closes)
        return {}

    _open_gate(sessions, traffic)(body)
    assert seen["raised"] is True and seen["closes_during"] == []
    assert seen["lenient"] == 0
    assert seen["outcome"] == ("delivered", True)  # the route was resolved by its own fulfil
    assert seen["closes_after"] == ["page_closed"]

    # R7: the handler returns with its route unresolved (fulfil and abort both failed);
    # the route stays registered, so a later close_page still refuses to close the page.
    after: dict[str, Any] = {}

    def unresolved(gate: Any) -> dict[str, Any]:
        _context, page = _installed(gate)
        closes: list[str] = []
        page.close = lambda: closes.append("page_closed")

        class Dead(FakeRoute):
            def fulfill(self, **_options: Any) -> None:
                raise RuntimeError("fulfil failed")

            def abort(self) -> None:
                raise RuntimeError("abort failed")

        dead = Dead(FakeRequest(ORIGIN + "/api/send", method="POST", body=b"{}",
                                frame=page.main_frame))
        after["outcome"] = gate.forward_dispatch(dead, lambda _u: True, post_body_ok=True)
        after["registered"] = [route for route, _wrapped in gate._open_routes]
        try:
            gate.close_page()
        except RouteUnresolved:
            after["raised"] = True
        after["closes"] = list(closes)
        after["lenient"] = gate.abort_inflight(strict=False)  # teardown never raises
        return {}

    _open_gate(sessions, traffic)(unresolved)
    assert after["outcome"] == ("response_lost", True)
    assert len(after["registered"]) == 1
    assert after["raised"] is True and after["closes"] == [] and after["lenient"] == 0

    # Allow pair: a route whose fulfil failed but whose abort succeeded is resolved,
    # unregistered, and close_page then closes the page.
    pair: dict[str, Any] = {}

    def aborted(gate: Any) -> dict[str, Any]:
        _context, page = _installed(gate)
        closes: list[str] = []
        page.close = lambda: closes.append("page_closed")

        class FulfilFails(FakeRoute):
            def fulfill(self, **_options: Any) -> None:
                raise RuntimeError("fulfil failed")

        route = FulfilFails(FakeRequest(ORIGIN + "/api/send", method="POST", body=b"{}",
                                        frame=page.main_frame))
        pair["outcome"] = gate.forward_dispatch(route, lambda _u: True, post_body_ok=True)
        pair["registered"] = list(gate._open_routes)
        gate.close_page()
        pair["closes"] = list(closes)
        pair["aborted"] = route.aborted
        return {}

    _open_gate(sessions, traffic)(aborted)
    assert pair["outcome"] == ("response_lost", True) and pair["aborted"] is True
    assert pair["registered"] == [] and pair["closes"] == ["page_closed"]


def test_r6_2_rows_omitting_bound_provenance_are_refused():
    """R6-2: once provenance is bound, a row must state every bound field: a row without
    `session_ref` (or `account_id`) is refused, and `add_page` never stores one."""
    seal = Seal_with(TOKEN, COOKIE)
    seal.bind_provenance(auth_mode="session", account_id="customer", session_ref="r" * 16)
    row = {"candidate_id": "c1", "status": "pending", "kind": "form", **SESSION_ROW}
    assert seal.seal_row(row) is not None  # allow pair
    for omitted in ("session_ref", "account_id", "auth_mode"):
        partial = {key: value for key, value in row.items() if key != omitted}
        assert seal.seal_row(partial) is None, omitted
    page = _page(ORIGIN + "/app", ORIGIN + "/api/send")
    for session in ({k: v for k, v in SESSION_ROW.items() if k != "session_ref"},
                    {**SESSION_ROW, "session_ref": ""}):
        for row_seal in (seal, Seal_with(TOKEN)):  # bound and unbound seals alike
            catalog = BrowserE2ECatalog()
            assert catalog.add_page(RUN, OWNER, page, session=session, seal=row_seal) == 1
            assert catalog.list(RUN, pending_only=False, offset=0, limit=20)["total_count"] == 0
    stored = BrowserE2ECatalog()
    assert stored.add_page(RUN, OWNER, page, session=SESSION_ROW, seal=seal) == 0
    rows = stored.list(RUN, pending_only=False, offset=0, limit=20)["candidates"]
    assert rows and all(r["session_ref"] == "r" * 16 for r in rows)
