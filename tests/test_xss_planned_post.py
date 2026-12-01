"""A compact POST plan preserves auxiliary fields without publishing them."""

from __future__ import annotations

import json
from urllib.parse import parse_qs

import httpx

from base_harness.config import Approval, PolicyConfig, ToolLimits
from base_harness.policy.guard import DefaultPolicyGuard
from base_harness.tools import DefaultToolExecutor, ToolRegistry
from base_harness.tools.auth import AuthContextStore
from base_harness.tools.builtin.common.http import http_tools
from base_harness.tools.builtin.xss.planned_post import xss_send_planned_post_tool
from base_harness.tools.transactions import TransactionStore
from base_harness.types import ToolCall, ToolContext, ToolStatus

TARGET = "https://site.test/search?view=list"
MARKER = "MARKER_XSS_2468"
PROBE_ID = "__xss_probe_123456789abc"
VALUE = f'"><img src=x onerror="window.{PROBE_ID}=1">'
CSRF = "private-csrf-helper-value"


def _kit(*, approval: bool = True, authenticated: bool = False):
    seen: list[httpx.Request] = []

    def respond(request: httpx.Request) -> httpx.Response:
        seen.append(request)
        value = parse_qs(request.content.decode())["q"][0]
        return httpx.Response(200, text=f"<html>{value}</html>", headers={
            "Content-Type": "text/html",
        })

    transport = httpx.MockTransport(respond)
    store = TransactionStore()
    auth_store = AuthContextStore() if authenticated else None
    if auth_store is not None:
        auth_store.register(
            "viewer", origin="https://site.test",
            headers={"Cookie": "PHPSESSID=private-session", "X-CSRF-Token": CSRF},
        )
    marker = http_tools(
        store, ToolLimits(), transport=transport, auth_store=auth_store,
    )[1]
    headers = {"Content-Type": "application/x-www-form-urlencoded"}
    if not authenticated:
        headers["X-CSRF-Token"] = CSRF
    source_args = {
        "url": TARGET, "method": "POST", "headers": headers,
        "body": f"q={MARKER}&csrf_token={CSRF}&scope=local",
    }
    if authenticated:
        source_args["auth_context_id"] = "viewer"
    baseline = marker.handler(source_args, ToolContext("run", "marker", timeout_s=1.0))
    assert not baseline.is_error
    spec = xss_send_planned_post_tool(
        store, ToolLimits(), transport=transport, auth_store=auth_store,
    )
    registry = ToolRegistry()
    registry.register(spec)
    guard = DefaultPolicyGuard(PolicyConfig(
        allowed_hosts=("site.test",),
        approvals=(Approval(
            approval_ref="approved-probe", tool=spec.name, method="POST", url=TARGET,
            max_calls=1,
        ),) if approval else (),
    ))
    executor = DefaultToolExecutor(registry, guard, ToolLimits())
    args = {
        "method": "POST", "url": TARGET,
        "source_call_id": "marker", "replacement_marker": MARKER,
        "marker_prefix": "", "input_location": "form_body", "parameter": "q",
        "probe_id": PROBE_ID, "value": VALUE,
    }
    return store, seen, executor, args


def test_planned_post_requires_individual_approval_without_sending() -> None:
    store, seen, executor, args = _kit(approval=False)
    outcome = executor.execute(
        ToolCall("probe", "xss_send_planned_post", args),
        ToolContext("run", "probe", frozenset({"marker"})),
    )
    assert outcome.status is ToolStatus.BLOCKED
    assert len(seen) == 1
    assert store.get("run", "probe") is None


def test_planned_post_keeps_csrf_private_and_sends_one_exact_probe() -> None:
    store, seen, executor, args = _kit()
    outcome = executor.execute(
        ToolCall("probe", "xss_send_planned_post", args),
        ToolContext("run", "probe", frozenset({"marker"}), timeout_s=1.0),
    )
    assert outcome.status is ToolStatus.OK
    assert outcome.approval_ref == "approved-probe"
    assert len(seen) == 2
    assert seen[1].method == "POST" and str(seen[1].url) == TARGET
    assert seen[1].headers["x-csrf-token"] == CSRF
    assert seen[1].headers["content-type"] == "application/x-www-form-urlencoded"
    body = seen[1].content.decode()
    assert parse_qs(body) == {"q": [VALUE], "csrf_token": [CSRF], "scope": ["local"]}
    assert store.get("run", "probe")["request"]["body"]["text"] == body
    assert CSRF not in json.dumps(args)
    assert CSRF not in outcome.content
    assert CSRF not in json.dumps(store.records("run"))
    repeat = executor.execute(
        ToolCall("another", "xss_send_planned_post", args),
        ToolContext("run", "another", frozenset({"marker", "probe"})),
    )
    assert repeat.status is ToolStatus.BLOCKED
    assert len(seen) == 2


def test_planned_post_reuses_registered_auth_context_without_exposing_cookie() -> None:
    store, seen, executor, args = _kit(authenticated=True)
    outcome = executor.execute(
        ToolCall("probe", "xss_send_planned_post", args),
        ToolContext("run", "probe", frozenset({"marker"}), timeout_s=1.0),
    )
    assert outcome.status is ToolStatus.OK
    assert len(seen) == 2
    assert seen[0].headers["cookie"] == seen[1].headers["cookie"] == (
        "PHPSESSID=private-session"
    )
    assert seen[0].headers["x-csrf-token"] == seen[1].headers["x-csrf-token"] == CSRF
    assert "private-session" not in outcome.content
    assert "private-session" not in json.dumps(store.records("run"))
    assert CSRF not in json.dumps(store.records("run"))


def test_planned_json_post_preserves_private_helper_without_browser_claim() -> None:
    seen: list[httpx.Request] = []

    def respond(request: httpx.Request) -> httpx.Response:
        seen.append(request)
        value = json.loads(request.content)["q"]
        return httpx.Response(200, text=f"<html>{value}</html>", headers={
            "Content-Type": "text/html",
        })

    store = TransactionStore()
    transport = httpx.MockTransport(respond)
    source_tool = http_tools(store, ToolLimits(), transport=transport)[1]
    source = source_tool.handler({
        "url": TARGET, "method": "POST",
        "headers": {"Content-Type": "application/json"},
        "body": json.dumps({"q": MARKER, "csrf_token": CSRF}),
    }, ToolContext("run", "marker", timeout_s=1.0))
    assert not source.is_error
    spec = xss_send_planned_post_tool(store, ToolLimits(), transport=transport)
    result = spec.handler({
        "url": TARGET, "method": "POST", "source_call_id": "marker",
        "input_location": "json_body", "parameter": "q",
        "replacement_marker": MARKER, "marker_prefix": "",
        "probe_id": PROBE_ID, "value": VALUE,
    }, ToolContext("run", "probe", frozenset({"marker"}), approval_ref="approved-json"))
    assert not result.is_error
    assert len(seen) == 2
    assert json.loads(seen[1].content) == {"q": VALUE, "csrf_token": CSRF}
    assert CSRF not in result.content
    assert CSRF not in json.dumps(store.records("run"))


def test_planned_post_rejects_mismatched_source_before_dispatch() -> None:
    store, seen, executor, args = _kit()
    wrong = {**args, "replacement_marker": "OTHER_MARKER_2345"}
    outcome = executor.execute(
        ToolCall("probe", "xss_send_planned_post", wrong),
        ToolContext("run", "probe", frozenset({"marker"})),
    )
    assert outcome.status is ToolStatus.ERROR
    assert store.get("run", "probe") is None
    assert len(seen) == 1


def test_planned_post_rejects_cross_worker_source() -> None:
    _, seen, executor, args = _kit()
    outcome = executor.execute(
        ToolCall("probe", "xss_send_planned_post", args),
        ToolContext("other-worker", "probe", frozenset({"marker"})),
    )
    assert outcome.status is ToolStatus.ERROR
    assert len(seen) == 1
