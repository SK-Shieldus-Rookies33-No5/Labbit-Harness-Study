"""인증정보가 메모리 컨텍스트에서만 주입·갱신되고 내보내기에서 가려지는지 검사."""

import json

import httpx
import pytest

from base_harness.config import ToolLimits
from base_harness.tools import AuthContextError, AuthContextStore
from base_harness.tools.builtin.http import http_tools
from base_harness.tools.transactions import MASK, TransactionStore
from base_harness.types import ToolContext


def test_auth_context_injects_token_reuses_cookie_and_exports_masked(tmp_path) -> None:
    seen: list[httpx.Request] = []

    def respond(request: httpx.Request) -> httpx.Response:
        seen.append(request)
        headers = {"Cache-Control": "no-store"}
        if len(seen) == 1:
            headers["Set-Cookie"] = "sid=session-value; HttpOnly; Path=/"
        return httpx.Response(200, json={"ok": True}, headers=headers)

    auth = AuthContextStore()
    auth.register("USER_A", origin="https://bank.example", headers={"Authorization": "Bearer a"})
    store = TransactionStore()
    tools = {
        spec.name: spec
        for spec in http_tools(
            store, ToolLimits(), auth_store=auth, transport=httpx.MockTransport(respond)
        )
    }
    first = tools["http_request"].handler(
        {"url": "https://bank.example/accounts", "auth_context_id": "USER_A"},
        ToolContext("run", "first"),
    )
    second = tools["http_request"].handler(
        {"url": "https://bank.example/accounts/1", "auth_context_id": "USER_A"},
        ToolContext("run", "second"),
    )

    assert not first.is_error and not second.is_error
    assert seen[0].headers["Authorization"] == "Bearer a"
    assert "sid=session-value" in seen[1].headers["Cookie"]
    assert "Bearer a" not in first.content and "session-value" not in second.content
    assert auth.metadata("USER_A")["cookie_names"] == ["sid"]

    path = tmp_path / "transactions.jsonl"
    store.export("run", path)
    exported = [json.loads(line) for line in path.read_text(encoding="utf-8").splitlines()]
    request_headers = exported[1]["request"]["headers"]
    assert next(h["value"] for h in request_headers if h["name"].lower() == "authorization") == MASK
    assert next(h["value"] for h in request_headers if h["name"].lower() == "cookie") == MASK
    assert "session-value" not in path.read_text(encoding="utf-8")


def test_auth_context_is_origin_scoped_and_cannot_be_overridden() -> None:
    auth = AuthContextStore()
    auth.register("A", origin="https://bank.example", headers={"Authorization": "Bearer a"})
    with pytest.raises(AuthContextError, match="origin"):
        auth.inject("A", "https://evil.example/accounts", {})
    with pytest.raises(AuthContextError, match="override"):
        auth.inject("A", "https://bank.example/accounts", {"Authorization": "Bearer b"})
    with pytest.raises(AuthContextError, match="unknown"):
        auth.metadata("missing")


def test_auth_contexts_must_contain_distinct_credentials() -> None:
    auth = AuthContextStore()
    auth.register("A", origin="https://bank.example", headers={"Authorization": "Bearer same"})
    auth.register("B", origin="https://bank.example", headers={"Authorization": "Bearer same"})
    assert not auth.distinct("A", "B")
