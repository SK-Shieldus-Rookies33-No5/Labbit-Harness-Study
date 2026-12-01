"""A captured form can supply private helper fields to one approved marker POST."""

from __future__ import annotations

import json
from urllib.parse import parse_qs

import httpx
import pytest

from base_harness.config import Approval, PolicyConfig, ToolLimits
from base_harness.policy.guard import DefaultPolicyGuard
from base_harness.tools import DefaultToolExecutor, ToolRegistry
from base_harness.tools.auth import AuthContextStore
from base_harness.tools.builtin.common.http import http_tools
from base_harness.tools.builtin.xss.marker_post import xss_send_marker_post_tool
from base_harness.tools.transactions import TransactionStore
from base_harness.types import ToolCall, ToolContext, ToolStatus

GET_URL = "https://site.test/form"
POST_URL = "https://site.test/search?view=list"
MARKER = "MARKER_XSS_2468"
TOKEN = "private-csrf-form-value"


def _case(
    html: str, *, approval: bool = True, authenticated: bool = True,
    get_status: int = 200,
):
    seen: list[httpx.Request] = []

    def respond(request: httpx.Request) -> httpx.Response:
        seen.append(request)
        if request.method == "GET":
            return httpx.Response(
                get_status, text=html, headers={"Content-Type": "text/html"},
            )
        assert request.method == "POST"
        return httpx.Response(
            200, text=f"<html>{MARKER}</html>", headers={"Content-Type": "text/html"},
        )

    transport = httpx.MockTransport(respond)
    store = TransactionStore()
    auth_store = AuthContextStore() if authenticated else None
    if auth_store is not None:
        auth_store.register(
            "viewer", origin="https://site.test",
            headers={"Cookie": "PHPSESSID=private-session"},
        )
    get_tool = http_tools(store, ToolLimits(), auth_store=auth_store, transport=transport)[0]
    get_args = {"url": GET_URL}
    if authenticated:
        get_args["auth_context_id"] = "viewer"
    get_result = get_tool.handler(get_args, ToolContext("run", "form", timeout_s=1.0))
    assert not get_result.is_error

    tool = xss_send_marker_post_tool(
        store, ToolLimits(), auth_store=auth_store, transport=transport,
    )
    registry = ToolRegistry()
    registry.register(tool)
    approvals = (
        Approval("POST-1", tool.name, "POST", POST_URL, max_calls=1),
    ) if approval else ()
    guard = DefaultPolicyGuard(PolicyConfig(allowed_hosts=("site.test",), approvals=approvals))
    executor = DefaultToolExecutor(registry, guard, ToolLimits())
    args = {
        "url": POST_URL, "method": "POST", "source_call_id": "form",
        "parameter": "q", "marker": MARKER,
    }
    return store, seen, executor, args


FORM = f'''<!doctype html><html><form method="post" action="/search?view=list">
<input type="hidden" name="csrf_token" value="{TOKEN}">
<input name="q" value="old"><input name="sort" value="recent">
</form></html>'''


def test_marker_post_copies_hidden_helper_only_inside_approved_private_request() -> None:
    store, seen, executor, args = _case(FORM)
    outcome = executor.execute(
        ToolCall("marker", "xss_send_marker_post", args),
        ToolContext("run", "marker", frozenset({"form"}), timeout_s=1.0),
    )
    assert outcome.status is ToolStatus.OK and outcome.approval_ref == "POST-1"
    assert len(seen) == 2
    assert seen[1].method == "POST" and str(seen[1].url) == POST_URL
    assert seen[1].headers["cookie"] == "PHPSESSID=private-session"
    assert parse_qs(seen[1].content.decode()) == {
        "csrf_token": [TOKEN], "q": [MARKER], "sort": ["recent"],
    }
    assert TOKEN not in json.dumps(args)
    assert TOKEN not in outcome.content
    assert TOKEN not in json.dumps(store.records("run"))


def test_marker_post_denied_without_separate_permission() -> None:
    store, seen, executor, args = _case(FORM, approval=False)
    outcome = executor.execute(
        ToolCall("marker", "xss_send_marker_post", args),
        ToolContext("run", "marker", frozenset({"form"})),
    )
    assert outcome.status is ToolStatus.BLOCKED
    assert len(seen) == 1 and store.get("run", "marker") is None


@pytest.mark.parametrize("html", [
    FORM.replace('name="q" value="old"', 'name="q" value="old"><input name="q" value="x"'),
    FORM.replace('<form method="post"', '<form enctype="multipart/form-data" method="post"'),
    FORM.replace('action="/search?view=list"', 'action="https://evil.test/search?view=list"'),
    FORM.replace('action="/search?view=list"', 'action="javascript:sendForm()"'),
    FORM.replace('<form method="post"', '<form onsubmit="sendForm()" method="post"'),
    FORM.replace('<input name="q"', '<script>sendForm()</script><input name="q"'),
    FORM.replace('name="q" value="old"', 'name="other" value="old"'),
])
def test_marker_post_rejects_ambiguous_or_unsupported_form(html: str) -> None:
    store, seen, executor, args = _case(html)
    outcome = executor.execute(
        ToolCall("marker", "xss_send_marker_post", args),
        ToolContext("run", "marker", frozenset({"form"})),
    )
    assert outcome.status is ToolStatus.ERROR
    assert len(seen) == 1 and store.get("run", "marker") is None


def test_marker_post_rejects_redirected_source_page() -> None:
    store, seen, executor, args = _case(FORM, get_status=302)
    outcome = executor.execute(
        ToolCall("marker", "xss_send_marker_post", args),
        ToolContext("run", "marker", frozenset({"form"})),
    )
    assert outcome.status is ToolStatus.ERROR
    assert len(seen) == 1 and store.get("run", "marker") is None


def test_marker_post_requires_same_worker_source_and_exact_action() -> None:
    store, seen, executor, args = _case(FORM)
    wrong = executor.execute(
        ToolCall("marker", "xss_send_marker_post", args),
        ToolContext("other", "marker", frozenset({"form"})),
    )
    assert wrong.status is ToolStatus.ERROR and len(seen) == 1
    path = executor.execute(
        ToolCall("marker-2", "xss_send_marker_post", {**args, "url": GET_URL}),
        ToolContext("run", "marker-2", frozenset({"form"})),
    )
    assert path.status is ToolStatus.BLOCKED
    assert store.get("run", "marker-2") is None
