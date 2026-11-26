"""Offline evidence and proxy-boundary tests for the opt-in goal observer."""

from __future__ import annotations

import json
from urllib.parse import parse_qs, quote, urlsplit

import pytest

from base_harness.auth_contract import CapturedCookie
from base_harness.config import PolicyConfig
from base_harness.tools.auth import AuthContextStore
from base_harness.tools.builtin.common.request_budget import NetworkRequestBudget
from base_harness.tools.builtin.xss.browser_runtime import _external_request_headers
from base_harness.tools.builtin.xss.goal_navigation import (
    GoalNavigationRequest,
    GoalNavigationResult,
    GoalNavigationRuntimeError,
    _ExactGoalGuard,
    _validate_request,
    goal_navigation_script,
    observe_goal_navigation,
    valid_goal_path,
    xss_goal_navigation_tool,
)
from base_harness.tools.builtin.xss.verdict import XssObservationStore
from base_harness.tools.transactions import TransactionStore
from base_harness.traffic.proxy import HttpForwardProxy, ProxyConfig
from base_harness.traffic.store import TrafficStore
from base_harness.types import ToolContext

TARGET = "https://example.invalid/noticeview.php"
GOAL = "https://example.invalid/location.php"
PROBE_ID = "__xss_probe_abcdef012345"
ORIGINAL = "17';}window." + PROBE_ID + "=1;function __harness_resume_" + PROBE_ID + "(){var _='"
BASELINE_URL = TARGET + "?board_id=17"
PROBE_URL = TARGET + "?board_id=" + quote(ORIGINAL, safe="")
POLICY = PolicyConfig(
    allowed_hosts=("example.invalid:443",),
    allowed_url_paths=(
        "/noticeview.php",
        "/location.php",
        "/static/app.js",
        "/fonts/font.woff2",
        "/js/jquery/jquery-3.7.1.min.js",
    ),
    repeat_safe_get_targets=(TARGET,),
)


def _record(call_id: str, url: str, body: str, second: int, auth_id: str = "") -> dict:
    return {
        "run_id": "run",
        "transaction_id": call_id,
        "request": {
            "method": "GET",
            "url": url,
            "auth_context_id": auth_id,
            "body": {"state": "not_applicable", "text": "", "truncated": False},
        },
        "response": {
            "status": 200,
            "headers": [{"name": "Content-Type", "value": "text/html"}],
            "body": {"state": "captured", "text": body, "truncated": False},
        },
        "execution": {
            "error": None,
            "timeout": False,
            "redirects": [],
            "sent_at": f"2020-01-01T00:00:{second:02d}+00:00",
        },
    }


def _setup(*, executed: bool = True, auth_id: str = ""):
    store, observations = TransactionStore(), XssObservationStore()
    left = "<html><script>function fnEdit(id){document.location.href='edit.php?board_id='+'"
    right = "';}</script></html>"
    store.add("run", _record("baseline", BASELINE_URL, left + "17" + right, 0, auth_id))
    store.add("run", _record("probe", PROBE_URL, left + ORIGINAL + right, 1, auth_id))
    observations._record_runtime(
        "run",
        "browser",
        {
            "source_kind": "browser_runtime",
            "observation_kind": "reflected",
            "input_location": "query",
            "source_transaction_id": "probe",
            "baseline_transaction_id": "baseline",
            "baseline_url": BASELINE_URL,
            "display_url": PROBE_URL,
            "observed_value": ORIGINAL,
            "probe_id": PROBE_ID,
            "observed_at": "2020-01-01T00:00:30+00:00",
            "baseline_probe_executed": False,
            "baseline_dom_element_created": False,
            "baseline_literal_value_visible": False,
            "baseline_reproduced_after_reload": True,
            "baseline_observation_complete": True,
            "baseline_observation_window_ms": 1000,
            "render_mode": "undetermined",
            "literal_value_visible": False,
            "dom_element_created": False,
            "probe_executed": executed,
            "reproduced_after_reload": True,
            "probe_before_render": None,
            "probe_after_render": 1 if executed else None,
            "probe_after_reload": 1 if executed else None,
            "observation_complete": True,
            "observation_window_ms": 1000,
            "blocked_requests": 0,
            "response_modified": False,
            "devtools_injected": False,
        },
    )
    args = {
        "method": "GET",
        "goal_url": GOAL,
        "baseline_call_id": "baseline",
        "probe_call_id": "probe",
        "browser_call_id": "browser",
        "mode": "reflected",
        "parameter": "board_id",
        "template_id": "script_single_quote_function_breakout_variable_v1",
        "probe_id": PROBE_ID,
    }
    context = ToolContext(
        "run",
        "goal_navigation",
        frozenset({"baseline", "probe", "browser"}),
        scan_target=TARGET,
    )
    return store, observations, args, context


def test_goal_path_is_strict_and_script_contains_no_exfiltration() -> None:
    assert valid_goal_path("/exam18/location.php")
    assert valid_goal_path("/static/app.js")
    for path in ("//evil.test/", "/a/../b", "/a?x=1", "/a#b", "/a%2fb", "/a//b", "/"):
        assert not valid_goal_path(path)
    script = goal_navigation_script("/exam18/location.php")
    assert script.startswith("location.assign(String.fromCharCode(47,")
    assert all(value not in script for value in ("cookie", "fetch", "http", "flag", "window.open"))


def test_runtime_without_operator_proxy_context_fails_closed() -> None:
    request = GoalNavigationRequest(
        baseline_url=BASELINE_URL,
        probe_url=PROBE_URL,
        goal_url=GOAL,
        policy=POLICY,
    )
    with pytest.raises(GoalNavigationRuntimeError) as error:
        observe_goal_navigation(request)
    assert error.value.phase == "proxy_setup"
    assert error.value.error_type == "RuntimeError"


def test_verified_fail_reuses_script_shell_and_links_own_goal_evidence() -> None:
    store, observations, args, context = _setup(auth_id="operator-session")
    auth_store = AuthContextStore()
    auth_store.register(
        "operator-session",
        origin="https://example.invalid",
        headers={"Cookie": "PHPSESSID=private_session_value"},
    )
    observed = []

    def observer(request: GoalNavigationRequest) -> GoalNavigationResult:
        observed.append(request)
        _validate_request(request)
        assert request.goal_url == GOAL
        assert request.max_requests == 128
        assert request.auth_headers["Cookie"] == "PHPSESSID=private_session_value"
        payload = parse_qs(urlsplit(request.probe_url).query)["board_id"][0]
        assert payload.startswith("17';}location.assign(String.fromCharCode(")
        assert payload.endswith(";function __harness_resume_" + PROBE_ID + "(){var _='")
        assert request.static_asset_paths == (
            "/static/app.js",
            "/fonts/font.woff2",
            "/js/jquery/jquery-3.7.1.min.js",
        )
        return GoalNavigationResult("OBSERVED", True, True, True, 200, 6, 0)

    tool = xss_goal_navigation_tool(
        store,
        observations,
        policy=POLICY,
        goal_url=GOAL,
        auth_store=auth_store,
        static_asset_paths=(
            "/static/app.js",
            "/fonts/font.woff2",
            "/js/jquery/jquery-3.7.1.min.js",
        ),
        versioned_font_paths=("/fonts/font.woff2?v=4.7.0",),
        observer=observer,
    )
    result = json.loads(tool.handler(args, context).content)
    assert len(observed) == 1
    assert result["status"] == "OBSERVED"
    assert result["goal_observation_call_id"] == "goal_navigation"
    assert result["evidence_call_ids"] == ["baseline", "probe", "browser", "goal_navigation"]
    assert tool.mutating and tool.url_params == ("goal_url",)
    assert tool.parameters["properties"]["goal_url"]["const"] == GOAL
    assert "private_session_value" not in json.dumps(result)
    assert "17%27" not in json.dumps(result)


def test_captured_cookie_is_passed_to_goal_observer_with_its_scope() -> None:
    store, observations, args, context = _setup(auth_id="captured-session")
    auth_store = AuthContextStore()
    auth_store.register(
        "captured-session",
        origin="https://example.invalid",
        browser_cookies=(CapturedCookie(
            name="APPSESSID", value="captured_private_session",
            domain="example.invalid", path="/noticeview.php",
            secure=True, expires=None, http_only=True, same_site="Lax",
        ),),
    )
    observed = []

    def observer(request: GoalNavigationRequest) -> GoalNavigationResult:
        observed.append(request)
        assert request.auth_headers == {}
        assert len(request.browser_cookies) == 1
        assert request.browser_cookies[0].path == "/noticeview.php"
        return GoalNavigationResult("OBSERVED", True, True, True, 200, 6, 0)

    tool = xss_goal_navigation_tool(
        store, observations, policy=POLICY, goal_url=GOAL,
        auth_store=auth_store, observer=observer,
    )
    result = json.loads(tool.handler(args, context).content)
    assert len(observed) == 1
    assert result["status"] == "OBSERVED"
    assert "captured_private_session" not in json.dumps(result)


def test_browser_failure_returns_only_safe_phase_and_type() -> None:
    store, observations, args, context = _setup()

    def observer(_request: GoalNavigationRequest) -> GoalNavigationResult:
        raise GoalNavigationRuntimeError("baseline_navigation", "TimeoutError")

    tool = xss_goal_navigation_tool(
        store, observations, policy=POLICY, goal_url=GOAL, observer=observer
    )
    output = json.loads(tool.handler(args, context).content)
    assert output["status"] == "REVIEW"
    assert output["browser_error_phase"] == "baseline_navigation"
    assert output["browser_error_type"] == "TimeoutError"
    assert "https://" not in json.dumps(output)


def test_goal_observed_with_only_blocked_static_assets() -> None:
    store, observations, args, context = _setup()
    result = GoalNavigationResult(
        status="OBSERVED",
        observation_complete=True,
        baseline_stayed_source=True,
        probe_reached_goal=True,
        goal_response_status=200,
        requests_seen=37,
        blocked_requests=4,
        source_probe_html_observed=True,
        source_script_preserved=True,
        blocked_request_details=(("path_or_query_not_allowed", "font", "/fonts/extra.woff2"),),
        blocked_before_goal=4,
    )
    tool = xss_goal_navigation_tool(
        store,
        observations,
        policy=POLICY,
        goal_url=GOAL,
        observer=lambda _request: result,
    )
    output = json.loads(tool.handler(args, context).content)
    assert output["status"] == "OBSERVED"
    assert output["blocked_requests"] == 4
    assert output["blocked_request_details"] == [
        {
            "reason": "path_or_query_not_allowed",
            "resource_type": "font",
            "path": "/fonts/extra.woff2",
        }
    ]


def test_post_goal_xhr_block_does_not_erase_confirmed_navigation() -> None:
    store, observations, args, context = _setup()
    result = GoalNavigationResult(
        status="OBSERVED",
        observation_complete=True,
        baseline_stayed_source=True,
        probe_reached_goal=True,
        goal_response_status=200,
        requests_seen=7,
        blocked_requests=1,
        source_probe_html_observed=True,
        source_script_preserved=True,
        blocked_nonstatic_request=True,
        blocked_request_details=(("path_or_query_not_allowed", "xhr", "/other.php"),),
        blocked_after_goal=1,
        blocked_post_goal_xhr=1,
    )
    tool = xss_goal_navigation_tool(
        store, observations, policy=POLICY, goal_url=GOAL, observer=lambda _request: result
    )
    output = json.loads(tool.handler(args, context).content)
    assert output["status"] == "OBSERVED"
    assert output["probe_reached_goal"] is True
    assert output["blocked_after_goal"] == output["blocked_post_goal_xhr"] == 1
    assert output["blocked_nonstatic_request"] is True
    assert output["blocked_disqualifying_request"] is False


def test_pre_goal_xhr_block_retains_review_and_timing_diagnostics() -> None:
    store, observations, args, context = _setup()
    result = GoalNavigationResult(
        status="INCONCLUSIVE",
        observation_complete=False,
        baseline_stayed_source=True,
        probe_reached_goal=True,
        goal_response_status=200,
        requests_seen=7,
        blocked_requests=1,
        source_probe_html_observed=True,
        blocked_nonstatic_request=True,
        blocked_request_details=(("path_or_query_not_allowed", "xhr", "/other.php"),),
        blocked_before_goal=1,
        blocked_disqualifying_request=True,
    )
    tool = xss_goal_navigation_tool(
        store, observations, policy=POLICY, goal_url=GOAL, observer=lambda _request: result
    )
    output = json.loads(tool.handler(args, context).content)
    assert output["status"] == "REVIEW"
    assert output["baseline_stayed_source"] is True
    assert output["probe_reached_goal"] is True
    assert output["blocked_before_goal"] == 1
    assert output["blocked_after_goal"] == 0
    assert output["blocked_disqualifying_request"] is True


def test_verified_numeric_script_fail_reuses_numeric_shell() -> None:
    _old_store, old_observations, args, context = _setup()
    original = "21;}window." + PROBE_ID + "=1;{"
    baseline_url = TARGET + "?board_id=21"
    probe_url = TARGET + "?board_id=" + quote(original, safe="")

    def html(value: str) -> str:
        return (
            "<html><script>function fnEdit(id){"
            "document.location.href='edit.php?board_id='+" + value + ";}"
            "</script></html>"
        )

    store, observations = TransactionStore(), XssObservationStore()
    store.add("run", _record("baseline", baseline_url, html("21"), 0))
    store.add("run", _record("probe", probe_url, html(original), 1))
    browser_evidence = old_observations.get("run", "browser")
    assert browser_evidence is not None
    browser_evidence["baseline_url"] = baseline_url
    browser_evidence["display_url"] = probe_url
    browser_evidence["observed_value"] = original
    observations._record_runtime("run", "browser", browser_evidence)
    args["template_id"] = "script_numeric_function_breakout_variable_v1"
    inspected = []

    def observer(request: GoalNavigationRequest) -> GoalNavigationResult:
        inspected.append(request)
        payload = parse_qs(urlsplit(request.probe_url).query)["board_id"][0]
        assert payload.startswith("21;}location.assign(String.fromCharCode(")
        assert payload.endswith(");{")
        return GoalNavigationResult("OBSERVED", True, True, True, 200, 4, 0)

    tool = xss_goal_navigation_tool(
        store, observations, policy=POLICY, goal_url=GOAL, observer=observer
    )
    result = json.loads(tool.handler(args, context).content)
    assert result["status"] == "OBSERVED"
    assert len(inspected) == 1


def test_missing_fail_or_wrong_goal_stops_before_browser() -> None:
    store, observations, args, context = _setup(executed=False)
    seen = []
    tool = xss_goal_navigation_tool(
        store,
        observations,
        policy=POLICY,
        goal_url=GOAL,
        observer=lambda request: seen.append(request),
    )
    assert json.loads(tool.handler(args, context).content)["status"] == "REVIEW"
    assert not seen
    args["goal_url"] = "https://example.invalid/other.php"
    assert (
        json.loads(tool.handler(args, context).content)["reason_code"]
        == "XSS_GOAL_ARGUMENT_MISMATCH"
    )
    assert not seen


def test_guard_allows_exact_font_version_and_denies_redirect_hops() -> None:
    request = GoalNavigationRequest(
        baseline_url=BASELINE_URL,
        probe_url=PROBE_URL,
        goal_url=GOAL,
        policy=POLICY,
        static_asset_paths=(
            "/static/app.js",
            "/fonts/font.woff2",
            "/js/jquery/jquery-3.7.1.min.js",
        ),
        versioned_font_paths=("/fonts/font.woff2?v=4.7.0",),
    )
    _validate_request(request)
    guard = _ExactGoalGuard(request)
    assert guard.check(None, {"url": GOAL, "method": "GET"}).allowed
    assert guard.check(
        None, {"url": "https://example.invalid:443/location.php", "method": "GET"}
    ).allowed
    assert guard.check(
        None, {"url": "https://example.invalid/fonts/font.woff2?v=4.7.0", "method": "GET"}
    ).allowed
    assert guard.check(
        None, {"url": "https://example.invalid/js/jquery/jquery-3.7.1.min.js", "method": "GET"}
    ).allowed
    for url, method in (
        (GOAL + "?next=1", "GET"),
        ("https://other.invalid/location.php", "GET"),
        ("https://example.invalid/escape", "GET"),
        (GOAL, "POST"),
    ):
        assert not guard.check(None, {"url": url, "method": method}).allowed


def test_fragment_query_navigation_is_scoped_to_same_network_url() -> None:
    policy = PolicyConfig(
        allowed_hosts=("example.invalid:443",),
        allowed_url_paths=("/", "/location.php"),
        repeat_safe_get_targets=("https://example.invalid/",),
    )
    request = GoalNavigationRequest(
        baseline_url="https://example.invalid/#/support/faq?keyword=1",
        probe_url="https://example.invalid/#/support/faq?keyword=probe",
        goal_url=GOAL,
        policy=policy,
        input_location="fragment_query",
    )
    _validate_request(request)
    guard = _ExactGoalGuard(request)
    assert guard.check(None, {"url": "https://example.invalid/", "method": "GET"}).allowed
    assert guard.check(None, {"url": GOAL, "method": "GET"}).allowed
    assert not guard.check(
        None, {"url": "https://example.invalid/?keyword=probe", "method": "GET"}
    ).allowed


def test_external_fonts_are_static_only_and_strip_auth_headers() -> None:
    request = GoalNavigationRequest(
        baseline_url=BASELINE_URL,
        probe_url=PROBE_URL,
        goal_url=GOAL,
        policy=POLICY,
        auth_headers={"Cookie": "PHPSESSID=private"},
        external_static_origins=(
            "https://fonts.googleapis.com",
            "https://fonts.gstatic.com",
        ),
    )
    _validate_request(request)
    guard = _ExactGoalGuard(request)
    assert guard.check(
        None,
        {
            "url": "https://fonts.googleapis.com/css2?family=Noto+Sans+KR:wght@400&display=swap",
            "method": "GET",
        },
    ).allowed
    assert guard.check(
        None, {"url": "https://fonts.gstatic.com/s/font.woff2", "method": "GET"}
    ).allowed
    assert not guard.check(
        None, {"url": "https://fonts.googleapis.com/collect?value=secret", "method": "GET"}
    ).allowed
    assert not guard.check(
        None, {"url": "https://fonts.gstatic.com/s/script.js", "method": "GET"}
    ).allowed
    assert (
        _external_request_headers(
            {"Authorization": "Bearer secret", "Cookie": "sid=private", "Referer": PROBE_URL}
        )
        == {}
    )
    with pytest.raises(ValueError):
        _validate_request(
            GoalNavigationRequest(
                baseline_url=BASELINE_URL,
                probe_url=PROBE_URL,
                goal_url=GOAL,
                policy=POLICY,
                auth_headers={"Authorization": "Bearer secret"},
                external_static_origins=("https://fonts.googleapis.com",),
            )
        )


def test_proxy_checks_each_redirect_hop_and_reserves_shared_budget_without_network() -> None:
    request = GoalNavigationRequest(
        baseline_url=BASELINE_URL,
        probe_url=PROBE_URL,
        goal_url=GOAL,
        policy=POLICY,
    )
    budget = NetworkRequestBudget(1)
    with TrafficStore(":memory:") as traffic:
        proxy = HttpForwardProxy(
            traffic,
            allowed_hosts=("example.invalid:443",),
            guard=_ExactGoalGuard(request),
            run_id="offline-test",
            config=ProxyConfig(max_total_requests=4),
            network_budget=budget,
        )
        try:
            state = proxy._state
            assert state.check_target_allowed("GET", BASELINE_URL, "example.invalid", 443) is None
            assert state.consume_request_budget()
            # Simulate a 302 Location hop. Policy must deny before a second send.
            assert (
                state.check_target_allowed(
                    "GET", "https://example.invalid/escape", "example.invalid", 443
                )
                is not None
            )
            assert not state.consume_request_budget()
            assert budget.snapshot()["by_source"] == {"browser_proxy": 1}
        finally:
            proxy.close()


@pytest.mark.parametrize("status", ["NOT_OBSERVED", "INCONCLUSIVE"])
def test_goal_result_never_turns_into_xss_fail(status: str) -> None:
    store, observations, args, context = _setup()
    tool = xss_goal_navigation_tool(
        store,
        observations,
        policy=POLICY,
        goal_url=GOAL,
        observer=lambda _request: GoalNavigationResult(
            status,
            status != "INCONCLUSIVE",
            True,
            False,
            None,
            4,
            0 if status != "INCONCLUSIVE" else 1,
            True,
            False,
            blocked_before_goal=0 if status != "INCONCLUSIVE" else 1,
        ),
    )
    output = json.loads(tool.handler(args, context).content)
    assert output["assessment"] == "goal_navigation"
    assert output["status"] in {"NOT_OBSERVED", "REVIEW"}
    assert output["source_probe_html_observed"] is True
    assert output["source_script_preserved"] is False
