"""A reflected POST verdict needs two approved, body-bound browser observations."""

from __future__ import annotations

import hashlib
import json
from urllib.parse import urlencode

import pytest

from base_harness.config import PolicyConfig
from base_harness.tools.builtin.xss.browser_runtime import BrowserObservationResult
from base_harness.tools.builtin.xss.reflected_dom import (
    xss_browser_probe_post_tool,
    xss_verify_reflected_tool,
)
from base_harness.tools.builtin.xss.verdict import XssObservationStore
from base_harness.tools.transactions import TransactionStore
from base_harness.types import ToolContext, Verdict

TARGET = "https://site.test/form"
PROBE_ID = "__xss_probe_abcdef012345"
VALUE = f"<img src=x onerror=window.{PROBE_ID}=1>"
BASE_BODY = urlencode({"q": "old", "page": "1"})
PROBE_BODY = urlencode({"q": VALUE, "page": "1"})


def _record(call_id: str, body: str, html: str, second: int) -> dict:
    return {
        "run_id": "run",
        "transaction_id": call_id,
        "request": {
            "method": "POST",
            "url": TARGET,
            "auth_context_id": "",
            "headers": [{"name": "Content-Type", "value": "application/x-www-form-urlencoded"}],
            "body": {"state": "captured", "text": body, "truncated": False},
        },
        "response": {
            "status": 200,
            "headers": [{"name": "Content-Type", "value": "text/html"}],
            "body": {"state": "captured", "text": html, "truncated": False},
        },
        "execution": {
            "error": None,
            "timeout": False,
            "redirects": [],
            "sent_at": f"2026-11-21T00:00:{second:02d}+00:00",
        },
    }


def _observation(role: str, *, body: str, active: bool, second: int) -> dict:
    return {
        "observation_kind": "reflected",
        "request_method": "POST",
        "input_location": "form_body",
        "observation_role": role,
        "source_transaction_id": "baseline" if role == "baseline" else "probe",
        "baseline_transaction_id": "baseline",
        "probe_transaction_id": "probe",
        "baseline_url": TARGET,
        "display_url": TARGET,
        "observed_value": VALUE,
        "probe_id": PROBE_ID,
        "observed_at": f"2026-11-21T00:00:{second:02d}+00:00",
        "render_mode": "html" if active else "text",
        "literal_value_visible": False,
        "dom_element_created": active,
        "probe_executed": active,
        "reproduced_after_reload": False,
        "probe_before_render": None,
        "probe_after_render": 1 if active else None,
        "probe_after_reload": None,
        "observation_complete": True,
        "observation_window_ms": 1500,
        "requests_seen": 1,
        "blocked_requests": 0,
        "matched_passive_font_blocks": 0,
        "navigation_method": "POST",
        "navigation_post_count": 1,
        "navigation_post_body_sha256": hashlib.sha256(body.encode()).hexdigest(),
        "navigation_response_body_sha256": hashlib.sha256(b"<html>response</html>").hexdigest(),
        "response_modified": False,
        "devtools_injected": False,
    }


def _case(*, control_edit=None, probe_edit=None, baseline_body=BASE_BODY, probe_body=PROBE_BODY):
    store, observations = TransactionStore(), XssObservationStore()
    store.add("run", _record("baseline", baseline_body, "<html>old</html>", 0))
    store.add("run", _record("probe", probe_body, f"<html>{VALUE}</html>", 1))
    control = _observation("baseline", body=baseline_body, active=False, second=2)
    probe = _observation("probe", body=probe_body, active=True, second=3)
    if control_edit:
        control_edit(control)
    if probe_edit:
        probe_edit(probe)
    observations._record_runtime("run", "control", control)
    observations._record_runtime("run", "browser", probe)
    result = xss_verify_reflected_tool(store, observations).handler(
        {
            "baseline_call_id": "baseline",
            "probe_call_id": "probe",
            "baseline_observation_call_id": "control",
            "observation_call_id": "browser",
            "probe_id": PROBE_ID,
            "parameter": "q",
            "input_location": "form_body",
        },
        ToolContext(
            "run",
            "verify",
            frozenset(
                {
                    "baseline",
                    "probe",
                    "control",
                    "browser",
                }
            ),
        ),
    )
    assert not result.is_error, result.content
    return result.findings[0]


def test_post_reflected_execution_requires_two_body_bound_observations() -> None:
    finding = _case()
    assert finding.verdict is Verdict.FAIL
    assert finding.reason_code == "XSS_BROWSER_EXECUTION"
    assert [item.call_id for item in finding.evidence] == [
        "baseline",
        "probe",
        "control",
        "browser",
    ]


@pytest.mark.parametrize(
    "field,value",
    [
        ("navigation_post_body_sha256", "0" * 64),
        ("navigation_post_count", 2),
        ("navigation_method", "GET"),
        ("request_method", "GET"),
        ("observation_role", "baseline"),
        ("source_transaction_id", "baseline"),
        ("response_modified", True),
        ("blocked_requests", 1),
    ],
)
def test_post_browser_source_or_navigation_mismatch_stays_review(field, value) -> None:
    finding = _case(probe_edit=lambda item: item.__setitem__(field, value))
    assert finding.verdict is Verdict.REVIEW
    assert finding.reason_code == "XSS_EVIDENCE_INCOMPLETE"


def test_contaminated_post_baseline_stays_review() -> None:
    finding = _case(control_edit=lambda item: item.__setitem__("probe_executed", True))
    assert finding.verdict is Verdict.REVIEW


def test_post_body_must_change_only_the_chosen_parameter() -> None:
    finding = _case(probe_body=urlencode({"q": VALUE, "page": "2"}))
    assert finding.verdict is Verdict.REVIEW


def test_post_body_keeps_unchanged_csrf_helper_without_exporting_value() -> None:
    token = "private-csrf-token-for-form"
    baseline = urlencode({"q": "old", "csrf_token": token})
    probe = urlencode({"q": VALUE, "csrf_token": token})
    finding = _case(baseline_body=baseline, probe_body=probe)
    assert finding.verdict is Verdict.FAIL
    assert token not in json.dumps(finding.rationale)


def test_post_browser_tool_rejects_unapproved_replay_before_observer() -> None:
    store, observations = TransactionStore(), XssObservationStore()
    store.add("run", _record("baseline", BASE_BODY, "<html>old</html>", 0))
    store.add("run", _record("probe", PROBE_BODY, f"<html>{VALUE}</html>", 1))
    observed: list[object] = []
    tool = xss_browser_probe_post_tool(
        store,
        observations,
        observer=lambda request: observed.append(request),
        policy=PolicyConfig(allowed_hosts=("site.test",)),
    )
    assert tool.mutating and tool.url_params == ("url",)
    output = tool.handler(
        {
            "baseline_call_id": "baseline",
            "probe_call_id": "probe",
            "probe_id": PROBE_ID,
            "parameter": "q",
            "input_location": "form_body",
            "observation_role": "baseline",
            "method": "POST",
            "url": TARGET,
        },
        ToolContext("run", "control", frozenset({"baseline", "probe"})),
    )
    assert output.is_error
    assert observed == []
    assert observations.get("run", "control") is None


def test_approved_post_browser_calls_each_bind_exact_http_body_and_url() -> None:
    store, observations = TransactionStore(), XssObservationStore()
    store.add("run", _record("baseline", BASE_BODY, "<html>old</html>", 0))
    store.add("run", _record("probe", PROBE_BODY, f"<html>{VALUE}</html>", 1))
    for call_id in ("baseline", "probe"):
        store.get("run", call_id)["request"]["headers"].append(
            {
                "name": "X-CSRF-Token",
                "value": "opaque-private-header",
            }
        )
    seen = []

    def observe(request):
        seen.append(request)
        active = not request.baseline_control
        return BrowserObservationResult(
            observation_complete=True,
            render_mode="html" if active else "text",
            literal_value_visible=False,
            dom_element_created=active,
            probe_executed=active,
            reproduced_after_reload=False,
            probe_before_render=None,
            probe_after_render=1 if active else None,
            probe_after_reload=None,
            requests_seen=1,
            observation_window_ms=1500,
            navigation_method="POST",
            navigation_post_body_sha256=hashlib.sha256(request.request_body.encode()).hexdigest(),
            navigation_response_body_sha256=hashlib.sha256(b"<html>response</html>").hexdigest(),
            navigation_post_count=1,
        )

    tool = xss_browser_probe_post_tool(
        store,
        observations,
        observer=observe,
        policy=PolicyConfig(allowed_hosts=("site.test",), allowed_url_paths=("/seed",)),
    )
    common = {
        "baseline_call_id": "baseline",
        "probe_call_id": "probe",
        "probe_id": PROBE_ID,
        "parameter": "q",
        "input_location": "form_body",
        "method": "POST",
        "url": TARGET,
    }
    for role, call_id in (("baseline", "control"), ("probe", "browser")):
        output = tool.handler(
            {**common, "observation_role": role},
            ToolContext(
                "run",
                call_id,
                frozenset({"baseline", "probe"}),
                approval_ref=f"APPROVED-{role}",
            ),
        )
        assert not output.is_error, output.content
    assert [request.request_body for request in seen] == [BASE_BODY, PROBE_BODY]
    assert [request.post_replay_approval_ref for request in seen] == [
        "APPROVED-baseline",
        "APPROVED-probe",
    ]
    assert all(
        request.navigation_headers
        == {
            "x-csrf-token": "opaque-private-header",
        }
        for request in seen
    )
    assert all(request.policy.allowed_url_paths == ("/seed", "/form") for request in seen)
    assert observations.get("run", "browser")["navigation_post_body_sha256"] == (
        hashlib.sha256(PROBE_BODY.encode()).hexdigest()
    )
    verified = xss_verify_reflected_tool(store, observations).handler(
        {
            **{
                key: common[key]
                for key in (
                    "baseline_call_id",
                    "probe_call_id",
                    "probe_id",
                    "parameter",
                    "input_location",
                )
            },
            "baseline_observation_call_id": "control",
            "observation_call_id": "browser",
        },
        ToolContext(
            "run",
            "verify",
            frozenset(
                {
                    "baseline",
                    "probe",
                    "control",
                    "browser",
                }
            ),
        ),
    )
    assert not verified.is_error
    assert verified.findings[0].verdict is Verdict.FAIL


def test_json_post_never_inherits_get_or_form_browser_proof() -> None:
    store, observations = TransactionStore(), XssObservationStore()
    baseline = _record("baseline", json.dumps({"q": "old"}), "<html>old</html>", 0)
    probe = _record("probe", json.dumps({"q": VALUE}), f"<html>{VALUE}</html>", 1)
    for item in (baseline, probe):
        item["request"]["headers"][0]["value"] = "application/json"
        store.add("run", item)
    output = xss_verify_reflected_tool(store, observations).handler(
        {
            "baseline_call_id": "baseline",
            "probe_call_id": "probe",
            "probe_id": PROBE_ID,
            "parameter": "q",
            "input_location": "json_body",
        },
        ToolContext("run", "verify", frozenset({"baseline", "probe"})),
    )
    assert not output.is_error
    assert output.findings[0].verdict is Verdict.REVIEW
    assert "JSON POST" in json.loads(output.content)["missing_evidence"][-1]
