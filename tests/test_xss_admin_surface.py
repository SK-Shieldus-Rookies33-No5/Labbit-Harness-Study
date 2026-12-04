"""Authenticated admin surface leads stay source-bound and value-free."""

from __future__ import annotations

import hashlib
import json
from dataclasses import replace
from datetime import UTC, datetime

import httpx

from base_harness.config import PolicyConfig
from base_harness.tools.auth import AuthContextStore
from base_harness.tools.builtin.xss.admin_surface import xss_admin_surface_inspect_tool
from base_harness.tools.builtin.xss.browser_runtime import (
    BrowserObservationResult, FormFieldSnapshot, _browser_block_reason,
)
from base_harness.tools.builtin.xss.document_links import DocumentLink
from base_harness.tools.transactions import TransactionStore
from base_harness.types import ToolContext


ORIGIN = "https://bank.example:8443"
VERIFY = ORIGIN + "/api/admin/auth/me"
SOURCE = ORIGIN + "/console/assets/app.js"
DASH = ORIGIN + "/console/inquiries"
LINK = ORIGIN + "/console/inquiries/list"
POLICY = PolicyConfig(
    allowed_hosts=("bank.example:8443",),
    allowed_url_paths=("/console/inquiries", "/console/assets/app.js"),
    repeat_safe_get_targets=(DASH,),
)


def _stores(*, landing: str = "") -> tuple[TransactionStore, AuthContextStore]:
    traffic = TransactionStore()
    traffic.bind_worker("worker", "parent-run")
    auth = AuthContextStore()
    cookies = httpx.Cookies()
    cookies.set("ADMIN_SESSION", "private-cookie", domain="bank.example", path="/")
    auth.begin_xss_cookie_login("parent-run", ORIGIN, "admin")
    try:
        auth.register_xss_cookie_session(
            "session", run_id="parent-run", origin=ORIGIN,
            credential_id="admin", verification_url=VERIFY,
            cookies=cookies, landing_url=landing,
        )
    finally:
        auth.finish_xss_cookie_login("parent-run", ORIGIN, "admin")
    return traffic, auth


def _source(text: str = 'const route="/console/inquiries";') -> dict:
    return {
        "run_id": "worker", "transaction_id": "source",
        "request": {"method": "GET", "url": SOURCE, "auth_context_id": ""},
        "response": {
            "status": 200,
            "headers": [{"name": "Content-Type", "value": "application/javascript"}],
            "body": {"state": "captured", "truncated": False, "text": text},
        },
        "execution": {
            "error": None, "timeout": False, "redirects": [],
            "sent_at": datetime.now(UTC).isoformat(),
        },
    }


def _result() -> BrowserObservationResult:
    return BrowserObservationResult(
        observation_complete=True, render_mode="undetermined",
        literal_value_visible=False, dom_element_created=False,
        probe_executed=False, reproduced_after_reload=True,
        probe_before_render=None, probe_after_render=None, probe_after_reload=None,
        requests_seen=3, observation_window_ms=1500,
        visible_inputs=(("a" * 64, "text", "private-input-value"),),
        visible_buttons=(("b" * 64, "button", "private-customer-title"),),
        visible_form_fields=(FormFieldSnapshot(
            0, "input", "text", "subject", "subject", "private-customer-name", True,
        ),),
        visible_document_links=(DocumentLink(
            1, LINK, (), hashlib.sha256(LINK.encode()).hexdigest(), LINK,
        ),),
    )


def test_public_source_backed_admin_surface_is_passive_and_value_free() -> None:
    traffic, auth = _stores()
    traffic.add("worker", _source())
    requests = []

    def observe(request):
        requests.append(request)
        return _result()

    tool = xss_admin_surface_inspect_tool(traffic, auth, observe, policy=POLICY)
    assert not tool.mutating
    output = tool.handler(
        {"display_url": DASH, "auth_context_id": "session", "source_call_id": "source"},
        ToolContext("worker", "surface", frozenset({"source"})),
    )
    assert not output.is_error
    document = json.loads(output.content)
    assert document["status"] == "OBSERVED"
    assert document["source_provenance"] == "public_source"
    assert document["links"] == [{
        "document_url": LINK, "query_keys": [],
        "requires_repeat_safe_approval": True,
    }]
    assert document["form_fields"] == [{
        "form_index": 0, "tag": "input", "kind": "text",
        "id": "subject", "name": "subject", "visible": True,
    }]
    assert len(requests) == 2
    assert all(request.request_method == "GET" for request in requests)
    assert all(request.post_replay_approval_ref == "" for request in requests)
    assert all(request.inspect_visible_controls for request in requests)
    assert all(request.auth_cookies for request in requests)
    assert all(request.exact_display_or_queryless_get for request in requests)
    assert all(request.require_queryless_subrequests for request in requests)
    origin = ("https", "bank.example", 8443)
    assert _browser_block_reason(
        requests[0], DASH + "?page=1", "GET", origin,
    ) == "query_not_allowed"
    assert _browser_block_reason(
        requests[0], ORIGIN + "/console/undeclared", "GET", origin,
    ) == "path_not_allowed"
    assert _browser_block_reason(
        requests[0], DASH, "HEAD", origin,
    ) == "query_not_allowed"
    assert "private-customer" not in output.content
    assert "private-cookie" not in output.content


def test_verified_login_landing_is_authoritative_without_source() -> None:
    traffic, auth = _stores(landing=DASH)
    tool = xss_admin_surface_inspect_tool(traffic, auth, lambda _: _result(), policy=POLICY)
    output = tool.handler(
        {"display_url": DASH, "auth_context_id": "session"},
        ToolContext("worker", "surface"),
    )
    assert json.loads(output.content)["source_provenance"] == "verified_login_navigation"


def test_unbacked_or_unapproved_route_never_opens_browser() -> None:
    traffic, auth = _stores(landing=DASH)
    traffic.add("worker", _source('const route="/console/inquiries-extra";'))
    tool = xss_admin_surface_inspect_tool(
        traffic, auth, lambda _: (_ for _ in ()).throw(AssertionError("browser opened")),
        policy=POLICY,
    )
    assert tool.handler(
        {"display_url": DASH, "auth_context_id": "session", "source_call_id": "source"},
        ToolContext("worker", "surface", frozenset({"source"})),
    ).is_error
    assert tool.handler(
        {"display_url": ORIGIN + "/console/other", "auth_context_id": "session"},
        ToolContext("worker", "surface"),
    ).is_error
    assert tool.handler(
        {"display_url": ORIGIN + "/console/login", "auth_context_id": "session"},
        ToolContext("worker", "surface"),
    ).is_error
    host_wide = replace(POLICY, allowed_url_paths=())
    assert xss_admin_surface_inspect_tool(
        traffic, auth, lambda _: (_ for _ in ()).throw(AssertionError("browser opened")),
        policy=host_wide,
    ).handler(
        {"display_url": DASH, "auth_context_id": "session"},
        ToolContext("worker", "surface"),
    ).is_error


def test_cookie_session_is_bound_to_run_and_blocked_observation_is_review() -> None:
    traffic, auth = _stores(landing=DASH)
    blocked = replace(_result(), blocked_requests=1)
    tool = xss_admin_surface_inspect_tool(traffic, auth, lambda _: blocked, policy=POLICY)
    output = tool.handler(
        {"display_url": DASH, "auth_context_id": "session"},
        ToolContext("worker", "surface"),
    )
    assert json.loads(output.content)["reason_code"] == "XSS_ADMIN_SURFACE_INCOMPLETE"
    foreign = tool.handler(
        {"display_url": DASH, "auth_context_id": "session"},
        ToolContext("other-worker", "surface"),
    )
    assert json.loads(foreign.content)["reason_code"] == "XSS_ADMIN_AUTH_CONTEXT_UNAVAILABLE"
    auth.invalidate("session")
    expired = tool.handler(
        {"display_url": DASH, "auth_context_id": "session"},
        ToolContext("worker", "surface"),
    )
    assert json.loads(expired.content)["reason_code"] == "XSS_ADMIN_AUTH_CONTEXT_UNAVAILABLE"


def test_unusual_control_type_does_not_become_model_visible_text() -> None:
    traffic, auth = _stores(landing=DASH)
    odd = replace(
        _result(),
        visible_buttons=(("b" * 64, "private-kind", "private-customer-title"),),
        visible_form_fields=(FormFieldSnapshot(
            0, "input", "private-kind", "subject", "subject", "private-label", True,
        ),),
    )
    output = xss_admin_surface_inspect_tool(
        traffic, auth, lambda _: odd, policy=POLICY,
    ).handler(
        {"display_url": DASH, "auth_context_id": "session"},
        ToolContext("worker", "surface"),
    )
    assert json.loads(output.content)["buttons"] == ["other"]
    assert json.loads(output.content)["form_fields"][0]["kind"] == "other"
    assert "private" not in output.content
