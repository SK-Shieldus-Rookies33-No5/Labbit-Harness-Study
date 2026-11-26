"""Generic stored XSS tools link arbitrary service paths to real browser evidence."""

from __future__ import annotations

import json
import re
from html import escape
from urllib.parse import urlencode

import pytest

from base_harness.config import PolicyConfig
from base_harness.tools.builtin.common.request_budget import NetworkRequestBudget
from base_harness.tools.builtin.xss.browser_runtime import (
    BrowserObservationRequest,
    BrowserObservationResult,
    NetworkRequestBudgetExceeded,
)
from base_harness.tools.builtin.xss.stored_generic import (
    xss_browser_observe_stored_generic_tool,
    xss_verify_stored_generic_tool,
)
from base_harness.tools.builtin.xss.verdict import XssObservationStore
from base_harness.tools.transactions import TransactionStore
from base_harness.types import ToolContext, Verdict

ORIGIN = "http://localhost:8080"
PROBE_ID = "__xss_probe"
PAYLOAD = f"<img src=x onerror=window.{PROBE_ID}=1>"
BASELINE_URL = ORIGIN + "/api/comments/42"
WRITE_URL = ORIGIN + "/api/comments"
DISPLAY_URL = ORIGIN + "/posts/42"
POLICY = PolicyConfig(
    allowed_hosts=("localhost:8080",),
    repeat_safe_get_targets=(DISPLAY_URL,),
)


def _record(
    call_id: str,
    method: str,
    url: str,
    body: str,
    response: str,
    second: int,
    *,
    content_type: str = "application/json",
    auth: str = "",
) -> dict:
    return {
        "run_id": "run",
        "transaction_id": call_id,
        "request": {
            "method": method,
            "url": url,
            "headers": [{"name": "Content-Type", "value": content_type}],
            "auth_context_id": auth,
            "body": {"text": body},
        },
        "response": {
            "status": 200,
            "headers": [{"name": "Content-Type", "value": "application/json"}],
            "body": {"state": "captured", "text": response, "truncated": False},
        },
        "execution": {
            "sent_at": f"2026-01-01T10:00:{second:02d}+00:00",
            "error": None,
            "timeout": False,
        },
    }


def _setup(
    *, form: bool = False, missing_read: bool = False
) -> tuple[TransactionStore, XssObservationStore]:
    store, observations = TransactionStore(), XssObservationStore()
    before = _record("baseline", "GET", BASELINE_URL, "", '{"comment":"old"}', 0)
    write = _record(
        "write",
        "POST",
        WRITE_URL,
        urlencode({"comment": PAYLOAD}) if form else json.dumps({"comment": PAYLOAD}),
        '{"ok":true}',
        1,
        content_type="application/x-www-form-urlencoded" if form else "application/json",
    )
    after = _record(
        "read",
        "GET",
        BASELINE_URL,
        "",
        '{"comment":"old"}' if missing_read else json.dumps({"comment": PAYLOAD}),
        2,
    )
    for record in (before, write, after):
        store.add("run", record)
    return store, observations


def _args(*, browser: bool) -> dict:
    arguments = {
        "baseline_call_id": "baseline",
        "write_call_id": "write",
        "read_call_id": "read",
        "probe_id": PROBE_ID,
    }
    if browser:
        arguments["display_url"] = DISPLAY_URL
    else:
        arguments["observation_call_id"] = "browser"
    return arguments


def _result(*, executed: bool) -> BrowserObservationResult:
    return BrowserObservationResult(
        observation_complete=True,
        render_mode="html" if executed else "text",
        literal_value_visible=not executed,
        dom_element_created=executed,
        probe_executed=executed,
        reproduced_after_reload=True,
        probe_before_render=None,
        probe_after_render=1 if executed else None,
        probe_after_reload=1 if executed else None,
        requests_seen=2,
        observation_window_ms=1500,
    )


@pytest.mark.parametrize("form", [False, True])
@pytest.mark.parametrize("executed", [False, True])
def test_generic_path_verdict_and_trusted_write_value(form: bool, executed: bool) -> None:
    store, observations = _setup(form=form)
    seen: list[BrowserObservationRequest] = []

    def observe(request: BrowserObservationRequest) -> BrowserObservationResult:
        seen.append(request)
        return _result(executed=executed)

    browser = xss_browser_observe_stored_generic_tool(
        store,
        observations,
        observer=observe,
        policy=POLICY,
    )
    output = browser.handler(
        _args(browser=True), ToolContext("run", "browser", frozenset({"baseline", "write", "read"}))
    )
    assert not output.is_error
    assert len(seen) == 1
    assert seen[0].observed_value == PAYLOAD
    assert re.fullmatch(r"[0-9a-f]{64}", seen[0].budget_group_id)
    assert DISPLAY_URL not in seen[0].budget_group_id
    assert PAYLOAD not in output.content
    result = xss_verify_stored_generic_tool(store, observations).handler(
        _args(browser=False),
        ToolContext(
            "run",
            "verify",
            frozenset({"baseline", "write", "read", "browser"}),
            scan_check="stored_xss",
            scan_target=DISPLAY_URL,
        ),
    )
    finding = result.findings[0]
    assert finding.verdict is (Verdict.FAIL if executed else Verdict.PASS)
    assert finding.target == DISPLAY_URL
    assert finding.check == "stored_xss"
    assert [item.call_id for item in finding.evidence] == ["baseline", "write", "read", "browser"]


def test_http_only_and_missing_followup_are_review() -> None:
    store, observations = _setup()
    args = _args(browser=False)
    del args["observation_call_id"]
    result = xss_verify_stored_generic_tool(store, observations).handler(
        args, ToolContext("run", "verify", frozenset({"baseline", "write", "read"}))
    )
    assert result.findings[0].verdict is Verdict.REVIEW
    assert result.findings[0].missing_evidence

    missing_store, missing_observations = _setup(missing_read=True)
    rejected = xss_browser_observe_stored_generic_tool(
        missing_store,
        missing_observations,
        observer=lambda _: _result(executed=True),
        policy=POLICY,
    ).handler(
        _args(browser=True), ToolContext("run", "browser", frozenset({"baseline", "write", "read"}))
    )
    assert rejected.is_error
    assert missing_observations.get("run", "browser") is None


def test_different_read_path_and_probe_in_display_url_are_rejected() -> None:
    store, observations = _setup()
    store.get("run", "read")["request"]["url"] = ORIGIN + "/other/42"
    browser = xss_browser_observe_stored_generic_tool(
        store,
        observations,
        observer=lambda _: _result(executed=True),
        policy=POLICY,
    )
    assert browser.handler(
        _args(browser=True), ToolContext("run", "browser", frozenset({"baseline", "write", "read"}))
    ).is_error

    store, observations = _setup()
    browser = xss_browser_observe_stored_generic_tool(
        store,
        observations,
        observer=lambda _: _result(executed=True),
        policy=POLICY,
    )
    args = _args(browser=True)
    args["display_url"] += "?q=" + PROBE_ID
    assert browser.handler(
        args, ToolContext("run", "browser", frozenset({"baseline", "write", "read"}))
    ).is_error


def test_plain_text_read_and_form_response_are_not_nickname_specific() -> None:
    store, observations = _setup(form=True)
    store.get("run", "baseline")["response"]["body"]["text"] = "old"
    store.get("run", "read")["response"]["body"]["text"] = escape(PAYLOAD)
    store.get("run", "read")["response"]["headers"][0]["value"] = "text/html"
    browser = xss_browser_observe_stored_generic_tool(
        store,
        observations,
        observer=lambda _: _result(executed=False),
        policy=POLICY,
    )
    output = browser.handler(
        _args(browser=True), ToolContext("run", "browser", frozenset({"baseline", "write", "read"}))
    )
    assert not output.is_error


def test_browser_requires_exact_repeat_safe_display_url() -> None:
    store, observations = _setup()
    browser = xss_browser_observe_stored_generic_tool(
        store,
        observations,
        observer=lambda _: _result(executed=True),
        policy=PolicyConfig(allowed_hosts=("localhost:8080",)),
    )
    output = browser.handler(
        _args(browser=True),
        ToolContext("run", "browser", frozenset({"baseline", "write", "read"})),
    )
    assert output.is_error
    assert observations.get("run", "browser") is None

    browser = xss_browser_observe_stored_generic_tool(
        store,
        observations,
        observer=lambda _: _result(executed=True),
        policy=POLICY,
    )
    arguments = _args(browser=True)
    arguments["display_url"] += "?view=full"
    output = browser.handler(
        arguments,
        ToolContext("run", "browser", frozenset({"baseline", "write", "read"})),
    )
    assert output.is_error


def test_stored_browser_budget_error_is_structured_without_observation() -> None:
    store, observations = _setup()
    budget = NetworkRequestBudget(0)

    def exhausted(_request: BrowserObservationRequest) -> BrowserObservationResult:
        assert not budget.reserve("browser")
        raise NetworkRequestBudgetExceeded(budget)

    browser = xss_browser_observe_stored_generic_tool(
        store, observations, observer=exhausted, policy=POLICY,
    )
    output = browser.handler(
        _args(browser=True),
        ToolContext("run", "browser", frozenset({"baseline", "write", "read"})),
    )
    assert output.is_error
    detail = json.loads(output.content)
    assert detail == {
        "reason_code": "XSS_NETWORK_REQUEST_BUDGET_EXHAUSTED",
        "limit": 0,
        "used": 0,
        "denied": 1,
    }
    assert observations.get("run", "browser") is None
