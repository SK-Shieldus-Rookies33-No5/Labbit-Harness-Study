"""Reflected/DOM browser probes require linked HTTP evidence and trusted observation."""

import json

import httpx
import pytest

from base_harness.auth_contract import CapturedCookie
from base_harness.config import PolicyConfig, ToolLimits
from base_harness.tools.auth import AuthContextStore
from base_harness.tools.builtin import XssObservationStore, default_tools
from base_harness.tools.builtin.common.request_budget import NetworkRequestBudget
from base_harness.tools.builtin.xss.browser_runtime import (
    BrowserObservationRequest,
    BrowserObservationResult,
    NetworkRequestBudgetExceeded,
    _opaque_browser_budget_group_id,
)
from base_harness.tools.transactions import TransactionStore
from base_harness.types import ToolContext

PROBE_ID = "__xss_probe"
VALUE = f"offline-marker-{PROBE_ID}"
BASE = "https://site.test/page"


def _case(
    mode: str,
    *,
    rotated: bool = False,
    edit=None,
    clear_on_control=False,
    contaminated=False,
    blocked=False,
    passive_font_blocks=False,
    passive_block_kind="font",
    mismatched_font=False,
    no_probe_execution=False,
    probe_value=VALUE,
    observer_error=False,
    requests_seen=2,
    captured_session=False,
    browser_policy=None,
    linked_target_check=None,
):
    requests = []
    observed = []

    def respond(request: httpx.Request) -> httpx.Response:
        requests.append(request)
        body = "<html>old</html>" if len(requests) == 1 else f"<html>{probe_value}</html>"
        if mode == "dom":
            body = "<html>static</html>"
        return httpx.Response(200, text=body, headers={"Content-Type": "text/html"})

    def observe(request: BrowserObservationRequest) -> BrowserObservationResult:
        observed.append(request)
        if observer_error == "budget":
            budget = NetworkRequestBudget(0)
            assert budget.reserve("browser") is False
            raise NetworkRequestBudgetExceeded(budget)
        if observer_error:
            raise RuntimeError("private browser diagnostic value")
        active = len(observed) == 2 and not no_probe_execution
        if not active and clear_on_control:
            auth.clear()
        return BrowserObservationResult(
            observation_complete=True,
            render_mode="html" if active else "text",
            literal_value_visible=False,
            dom_element_created=active,
            probe_executed=active,
            reproduced_after_reload=True,
            probe_before_render=None,
            probe_after_render=1 if active or contaminated else None,
            probe_after_reload=1 if active else None,
            requests_seen=requests_seen,
            observation_window_ms=1000,
            blocked_requests=1 if blocked or passive_font_blocks else 0,
            blocked_request_paths=("[redacted-path]",) if blocked else (
                ("[other-origin]",) if passive_font_blocks else ()
            ),
            blocked_reason_counts=(("request_limit", 1),) if blocked else (
                (("other_origin", 1),) if passive_font_blocks else ()
            ),
            blocked_resource_types=((
                passive_block_kind if passive_font_blocks else "font", 1
            ),) if blocked or passive_font_blocks else (),
            blocked_other_origins=("https://fonts.example.invalid",) if blocked else (),
            blocked_font_url_hashes=(
                ("b" if mismatched_font and active else "a") * 64,
            ) if passive_font_blocks else (),
        )

    store = TransactionStore()
    observations = XssObservationStore()
    auth = AuthContextStore()
    if captured_session:
        auth.register(
            "owner",
            origin="https://site.test",
            browser_cookies=(CapturedCookie(
                name="APPSESSID", value="captured_private_session",
                domain="site.test", path="/page", secure=True, expires=None,
                http_only=True, same_site="Lax",
            ),),
        )
    else:
        auth.register("owner", origin="https://site.test", headers={"Authorization": "Bearer one"})
    tools = {
        tool.name: tool
        for tool in default_tools(
            store,
            ToolLimits(),
            auth_store=auth,
            transport=httpx.MockTransport(respond),
            xss_observations=observations,
            xss_live_browser=True,
            xss_browser_policy=browser_policy or PolicyConfig(allowed_hosts=("site.test",)),
            xss_browser_observer=observe,
            xss_repeat_safe_target_check=linked_target_check,
        )
    }
    if mode == "reflected":
        baseline_url = BASE + "?q=old"
        probe_url = str(httpx.URL(BASE, params={"q": probe_value}))
    else:
        baseline_url = BASE + "#/?q=old"
        probe_url = BASE + "#/?" + str(httpx.QueryParams({"q": probe_value}))
    for call_id, url in (("baseline", baseline_url), ("probe", probe_url)):
        output = tools["http_request"].handler(
            {"url": url, "auth_context_id": "owner"}, ToolContext("run", call_id)
        )
        assert not output.is_error, output.content
    if rotated:
        headers = store.get("run", "probe")["request"]["headers"]
        next(header for header in headers if header["name"].lower() == "authorization")["value"] = (
            "Bearer two"
        )
    if edit:
        edit(store.get("run", "baseline"), store.get("run", "probe"))
    arguments = {
        "baseline_call_id": "baseline",
        "probe_call_id": "probe",
        "mode": mode,
        "probe_id": PROBE_ID,
        "parameter": "q",
    }
    return tools, observations, observed, arguments


@pytest.mark.parametrize("mode", ["reflected", "dom"])
def test_probe_records_only_operator_browser_observation(mode):
    tools, observations, observed, arguments = _case(mode)
    output = tools["xss_browser_probe"].handler(
        arguments, ToolContext("run", "browser", frozenset({"baseline", "probe"}))
    )
    assert not output.is_error, output.content
    assert len(observed) == 2
    assert observed[0].budget_group_id == observed[1].budget_group_id == (
        _opaque_browser_budget_group_id("run")
    )
    record = observations.get("run", "browser")
    assert record["source_kind"] == "browser_runtime"
    assert record["observation_kind"] == mode
    assert VALUE not in output.content and "Bearer one" not in output.content
    assert "#" not in output.content and "?q=" not in output.content
    assert not output.findings
    assert record["baseline_transaction_id"] == "baseline"
    assert record["source_transaction_id"] == "probe"


def test_browser_probe_requires_exact_linked_target_grant_outside_seed_path() -> None:
    policy = PolicyConfig(allowed_hosts=("site.test",), allowed_url_paths=("/seed",))
    tools, observations, observed, arguments = _case(
        "reflected", browser_policy=policy
    )
    context = ToolContext("run", "browser", frozenset({"baseline", "probe"}))
    denied = tools["xss_browser_probe"].handler(arguments, context)
    assert denied.is_error
    assert observed == []
    assert observations.get("run", "browser") is None

    tools, observations, observed, arguments = _case(
        "reflected",
        browser_policy=policy,
        linked_target_check=lambda target: target == BASE,
    )
    allowed = tools["xss_browser_probe"].handler(arguments, context)
    assert not allowed.is_error, allowed.content
    assert len(observed) == 2
    assert observations.get("run", "browser") is not None


def test_probe_passes_captured_session_without_raw_cookie_header() -> None:
    tools, observations, observed, arguments = _case("reflected", captured_session=True)
    output = tools["xss_browser_probe"].handler(
        arguments, ToolContext("run", "browser", frozenset({"baseline", "probe"}))
    )
    assert not output.is_error, output.content
    assert len(observed) == 2
    assert all(request.auth_headers == {} for request in observed)
    assert all(len(request.browser_cookies) == 1 for request in observed)
    assert all(request.browser_cookies[0].path == "/page" for request in observed)
    assert "captured_private_session" not in output.content
    assert observations.get("run", "browser") is not None


def test_browser_probe_rejects_credential_drift():
    tools, observations, observed, arguments = _case("reflected", rotated=True)
    output = tools["xss_browser_probe"].handler(
        arguments, ToolContext("run", "browser", frozenset({"baseline", "probe"}))
    )
    assert output.is_error and not observed
    assert observations.get("run", "browser") is None


def test_browser_probe_reports_network_budget_exhaustion_without_url() -> None:
    tools, observations, _, arguments = _case("reflected", observer_error="budget")
    output = tools["xss_browser_probe"].handler(
        arguments, ToolContext("run", "browser", frozenset({"baseline", "probe"}))
    )
    assert output.is_error
    assert json.loads(output.content)["reason_code"] == (
        "XSS_NETWORK_REQUEST_BUDGET_EXHAUSTED"
    )
    assert BASE not in output.content
    assert observations.get("run", "browser") is None


def test_browser_probe_reports_blocked_requests_without_a_verdict() -> None:
    tools, observations, observed, arguments = _case("reflected", blocked=True)
    output = tools["xss_browser_probe"].handler(
        arguments, ToolContext("run", "browser", frozenset({"baseline", "probe"}))
    )
    detail = json.loads(output.content)
    assert output.is_error
    assert detail["reason_code"] == "XSS_BROWSER_BLOCKED_REQUESTS"
    assert detail["blocked_requests"] == 1
    assert detail["blocked_request_paths"] == ["[redacted-path]"]
    assert detail["blocked_reason_counts"] == {"request_limit": 1}
    assert detail["blocked_resource_types"] == {"font": 1}
    assert detail["blocked_other_origins"] == ["https://fonts.example.invalid"]
    assert observed[0].record_blocked_requests is True
    assert observations.get("run", "browser") is None


def test_browser_probe_keeps_matching_passive_font_blocks_with_positive_execution() -> None:
    tools, observations, observed, arguments = _case(
        "reflected", passive_font_blocks=True, requests_seen=4
    )
    output = tools["xss_browser_probe"].handler(
        arguments, ToolContext("run", "browser", frozenset({"baseline", "probe"}))
    )
    assert not output.is_error, output.content
    assert observed[0].baseline_control is True
    assert observed[1].baseline_control is False
    public = json.loads(output.content)
    assert public["blocked_requests"] == 2
    assert public["matched_passive_font_blocks"] == 2
    stored = observations.get("run", "browser")
    assert stored["matched_passive_font_blocks"] == 2
    assert "blocked_font_url_hashes" not in stored
    verified = tools["xss_verify_reflected"].handler(
        {
            "baseline_call_id": "baseline",
            "probe_call_id": "probe",
            "observation_call_id": "browser",
            "probe_id": PROBE_ID,
            "parameter": "q",
        },
        ToolContext("run", "verify", frozenset({"baseline", "probe", "browser"})),
    )
    assert not verified.is_error
    assert verified.findings[0].verdict.value == "FAIL"


@pytest.mark.parametrize("change", ["mismatched_font", "no_probe_execution"])
def test_browser_probe_rejects_unmatched_or_nonexecuting_font_blocks(change: str) -> None:
    tools, observations, _, arguments = _case(
        "reflected", passive_font_blocks=True, requests_seen=4,
        **{change: True},
    )
    output = tools["xss_browser_probe"].handler(
        arguments, ToolContext("run", "browser", frozenset({"baseline", "probe"}))
    )
    assert output.is_error
    assert json.loads(output.content)["reason_code"] == "XSS_BROWSER_BLOCKED_REQUESTS"
    assert observations.get("run", "browser") is None


def test_browser_probe_rejects_font_error_dependent_custom_probe() -> None:
    value = (
        '<link rel="preload" as="font" href="/missing.woff2" '
        f'onerror="window.{PROBE_ID}=1">'
    )
    tools, observations, _, arguments = _case(
        "reflected", passive_font_blocks=True, probe_value=value, requests_seen=4
    )
    output = tools["xss_browser_probe"].handler(
        arguments, ToolContext("run", "browser", frozenset({"baseline", "probe"}))
    )
    assert output.is_error
    assert json.loads(output.content)["reason_code"] == "XSS_BROWSER_BLOCKED_REQUESTS"
    assert observations.get("run", "browser") is None


def test_browser_probe_does_not_accept_image_abort_as_execution() -> None:
    tools, observations, _, arguments = _case(
        "reflected", passive_font_blocks=True, passive_block_kind="image",
        requests_seen=4,
    )
    output = tools["xss_browser_probe"].handler(
        arguments, ToolContext("run", "browser", frozenset({"baseline", "probe"}))
    )
    assert output.is_error
    assert json.loads(output.content)["reason_code"] == "XSS_BROWSER_BLOCKED_REQUESTS"
    assert observations.get("run", "browser") is None


def test_browser_probe_accepts_bounded_heavy_page_observation() -> None:
    tools, observations, observed, arguments = _case("reflected", requests_seen=85)
    output = tools["xss_browser_probe"].handler(
        arguments, ToolContext("run", "browser", frozenset({"baseline", "probe"}))
    )
    assert not output.is_error
    assert len(observed) == 2
    assert all(request.max_requests >= 85 for request in observed)
    assert observations.get("run", "browser") is not None


def test_browser_probe_does_not_log_raw_observer_exception() -> None:
    tools, observations, _, arguments = _case("reflected", observer_error=True)
    output = tools["xss_browser_probe"].handler(
        arguments, ToolContext("run", "browser", frozenset({"baseline", "probe"}))
    )
    detail = json.loads(output.content)
    assert output.is_error
    assert detail["reason_code"] == "XSS_BROWSER_RUNTIME_ERROR"
    assert detail["exception_type"] == "RuntimeError"
    assert "private browser diagnostic value" not in output.content
    assert observations.get("run", "browser") is None


def test_browser_probe_rejects_incomplete_http_references():
    tools, observations, observed, arguments = _case("reflected")
    output = tools["xss_browser_probe"].handler(
        arguments, ToolContext("run", "browser", frozenset({"probe"}))
    )
    assert output.is_error and not observed
    assert observations.get("run", "browser") is None


@pytest.mark.parametrize(
    "change",
    [
        "partial",
        "range",
        "duplicate_content_type",
        "missing_execution",
        "request_body",
        "query_order",
        "fragment_authority",
        "different_body",
        "secret",
        "invalid_escape",
    ],
)
def test_invalid_dom_evidence_stops_before_observer(change):
    def edit(base, probe):
        if change == "partial":
            probe["response"]["status"] = 206
        elif change == "range":
            probe["response"]["headers"].append({"name": "Content-Range", "value": "bytes 0-1/2"})
        elif change == "duplicate_content_type":
            probe["response"]["headers"].append({"name": "Content-Type", "value": "text/plain"})
        elif change == "request_body":
            base["request"]["body"] = {"state": "captured", "text": "extra", "truncated": False}
        elif change == "missing_execution":
            probe["execution"].pop("timeout")
        elif change == "different_body":
            probe["response"]["body"]["text"] = "other document"
        elif change == "fragment_authority":
            probe["request"]["url"] = probe["request"]["url"].replace("#/", "#//other.test/")
        elif change == "query_order":
            base["request"]["url"] = base["request"]["url"].replace("?q=", "?view=all&q=")
            probe["request"]["url"] += "&view=all"
        else:
            suffix = "&token=test-private-value" if change == "secret" else "&view=%FF"
            for r in (base, probe):
                r["request"]["url"] += suffix

    tools, store, seen, args = _case("dom", edit=edit)
    result = tools["xss_browser_probe"].handler(
        args, ToolContext("run", "browser", frozenset({"baseline", "probe"}))
    )
    assert result.is_error and not seen and store.get("run", "browser") is None
    assert "test-private-value" not in result.content


@pytest.mark.parametrize("option", ["clear_on_control", "contaminated"])
def test_probe_is_not_visited_after_invalid_control(option):
    tools, store, seen, args = _case("dom", **{option: True})
    result = tools["xss_browser_probe"].handler(
        args, ToolContext("run", "browser", frozenset({"baseline", "probe"}))
    )
    assert result.is_error and len(seen) == 1 and store.get("run", "browser") is None


def test_scan_scope_mismatch_prevents_even_the_control_visit():
    tools, store, seen, args = _case("dom")
    result = tools["xss_browser_probe"].handler(
        args,
        ToolContext(
            "run", "browser", frozenset({"baseline", "probe"}), scan_target=BASE + "/other"
        ),
    )
    assert result.is_error and not seen and store.get("run", "browser") is None
