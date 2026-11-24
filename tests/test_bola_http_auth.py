"""Registered authentication contexts bind the credentials sent by common HTTP."""

import json

import httpx

from base_harness.config import ToolLimits
from base_harness.tools.auth import AuthContextStore
from base_harness.tools.builtin import http_tools
from base_harness.tools.transactions import TransactionStore
from base_harness.types import ToolContext


def test_auth_context_injects_credential_and_binds_capture() -> None:
    seen = []

    def respond(request: httpx.Request) -> httpx.Response:
        seen.append(request)
        return httpx.Response(200, text=request.headers.get("authorization", ""))

    store = TransactionStore()
    auth = AuthContextStore()
    auth.register(
        "owner",
        origin="https://site.test",
        headers={"Authorization": "Bearer owner-secret"},
        principal_id="owner",
    )
    request_tool = http_tools(
        store, ToolLimits(), auth_store=auth, transport=httpx.MockTransport(respond)
    )[0]
    result = request_tool.handler(
        {"url": "https://site.test/accounts/41", "auth_context_id": "owner"},
        ToolContext("run", "call"),
    )
    assert not result.is_error
    assert seen[0].headers["authorization"] == "Bearer owner-secret"
    assert store.get("run", "call")["request"]["auth_context_id"] == "owner"
    assert "owner-secret" not in result.content


def test_auth_context_rejects_cross_origin_and_conflicting_session() -> None:
    sent = []

    def respond(request: httpx.Request) -> httpx.Response:
        sent.append(request)
        return httpx.Response(200)

    store = TransactionStore()
    auth = AuthContextStore()
    auth.register("owner", origin="https://site.test", headers={"Authorization": "Bearer owner"})
    request_tool = http_tools(
        store, ToolLimits(), auth_store=auth, transport=httpx.MockTransport(respond)
    )[0]
    conflict = request_tool.handler(
        {"url": "https://site.test/", "auth_context_id": "owner", "session_id": "other"},
        ToolContext("run", "conflict"),
    )
    wrong_origin = request_tool.handler(
        {"url": "https://other.test/", "auth_context_id": "owner"},
        ToolContext("run", "wrong_origin"),
    )
    assert conflict.is_error and wrong_origin.is_error
    assert sent == []
    assert store.get("run", "wrong_origin")["request"].get("auth_context_id") is None


def test_auth_context_cookie_is_reused_on_same_origin() -> None:
    cookies = []

    def respond(request: httpx.Request) -> httpx.Response:
        cookies.append(request.headers.get("cookie"))
        if request.url.path == "/login":
            return httpx.Response(200, headers={"Set-Cookie": "sid=owner-cookie; Path=/"})
        return httpx.Response(200)

    store = TransactionStore()
    auth = AuthContextStore()
    auth.register("owner", origin="https://site.test")
    request_tool = http_tools(
        store, ToolLimits(), auth_store=auth, transport=httpx.MockTransport(respond)
    )[0]
    first = request_tool.handler(
        {"url": "https://site.test/login", "auth_context_id": "owner"},
        ToolContext("run", "login"),
    )
    second = request_tool.handler(
        {"url": "https://site.test/next", "auth_context_id": "owner"},
        ToolContext("run", "next"),
    )
    assert not first.is_error and not second.is_error
    assert cookies == [None, "sid=owner-cookie"]
    assert "owner-cookie" not in first.content
    assert "owner-cookie" not in second.content


def test_same_origin_credentials_remain_bound_to_selected_context() -> None:
    seen: list[tuple[str | None, str | None]] = []

    def respond(request: httpx.Request) -> httpx.Response:
        seen.append((request.headers.get("authorization"), request.headers.get("cookie")))
        return httpx.Response(200, text="ordinary response")

    store = TransactionStore()
    auth = AuthContextStore()
    for identity in ("owner", "delegate"):
        auth.register(
            identity,
            origin="https://site.test",
            headers={"Authorization": f"Bearer {identity}-secret"},
            principal_id=identity,
        )
    request_tool = http_tools(
        store, ToolLimits(), auth_store=auth, transport=httpx.MockTransport(respond)
    )[0]

    for identity in ("owner", "delegate"):
        output = request_tool.handler(
            {"url": "https://site.test/accounts", "auth_context_id": identity},
            ToolContext("run", identity),
        )
        assert not output.is_error
        assert "secret" not in output.content

    rejected = request_tool.handler(
        {
            "url": "https://site.test/accounts",
            "auth_context_id": "owner",
            "headers": {"authorization": "Bearer delegate-secret"},
        },
        ToolContext("run", "override"),
    )
    assert rejected.is_error
    assert "request failed: AuthContextError" in rejected.content
    assert "delegate-secret" not in rejected.content
    assert seen == [("Bearer owner-secret", None), ("Bearer delegate-secret", None)]
    rejected_record = store.get("run", "override")
    assert rejected_record["request"].get("auth_context_id") is None
    assert "delegate-secret" not in json.dumps(store.records("run")["override"])
    bound = [
        store.get("run", identity)["request"]["auth_context_id"]
        for identity in ("owner", "delegate")
    ]
    assert bound == ["owner", "delegate"]


def test_concurrent_http_calls_cannot_reuse_id_or_race_context_cookie_updates():
    from concurrent.futures import ThreadPoolExecutor
    from threading import Event

    from base_harness.tools.builtin import default_tools

    entered, release = Event(), Event()
    seen = []

    def respond(request):
        seen.append(request.headers.get("cookie"))
        entered.set()
        assert release.wait(3)
        return httpx.Response(200, headers={"Set-Cookie": "sid=new; Path=/"})

    store, auth = TransactionStore(), AuthContextStore()
    auth.register("a", origin="https://site.test")
    registry = default_tools(
        store, ToolLimits(), auth_store=auth, transport=httpx.MockTransport(respond)
    )
    request, send = registry[:2]
    args = {"url": "https://site.test/", "auth_context_id": "a"}
    with ThreadPoolExecutor(1) as pool:
        first = pool.submit(request.handler, args, ToolContext("r", "first"))
        try:
            assert entered.wait(3)
            duplicate = send.handler(
                {"url": args["url"], "method": "POST"}, ToolContext("r", "first")
            )
            collision = request.handler(args, ToolContext("r", "second"))
            assert duplicate.is_error and collision.is_error
            assert seen == [None]
        finally:
            release.set()
        assert not first.result().is_error
    assert not request.handler(args, ToolContext("r", "second")).is_error
    assert seen == [None, "sid=new"]
