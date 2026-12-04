"""The generic XSS URL runner must stay scoped and fail closed before network use."""

from __future__ import annotations

import argparse
import io
import json
import subprocess
from functools import partial
from html import escape
from pathlib import Path
from types import SimpleNamespace
from urllib.parse import parse_qs, urlsplit

import httpx
import pytest

import examples.check_xss_url as cli_module
from base_harness.app import Harness
from base_harness.config import HarnessConfig, LoopLimits, PolicyConfig, ToolLimits
from base_harness.tools.builtin import XssObservationStore, default_tools
from base_harness.tools.builtin.xss.browser_runtime import (
    BrowserObservationRequest,
    BrowserObservationResult,
    _browser_block_reason,
    _diagnostic_path,
)
from base_harness.tools.builtin.xss.canary_tool import xss_canary_transfer_tool
from base_harness.tools.builtin.xss.canary_transfer import (
    CanaryTransferResult,
    canary_transfer_script,
)
from base_harness.tools.builtin.xss.payload_portfolio import candidate_templates
from base_harness.tools.transactions import TransactionStore
from base_harness.types import Message, Verdict
from examples.check_xss_url import (
    XssFlow,
    _browser_asset_manifest,
    _browser_asset_paths,
    _browser_external_static_origins,
    _browser_policy,
    _browser_repeat_safe_read_paths,
    _browser_versioned_font_paths,
    _planned_request_matches,
    _prompt_cookie_value,
    _raw_get_url_and_cookie,
    _recoverable_browser_assets,
    _replace_query,
    _target,
    main,
)


@pytest.fixture
def in_process_model_config(monkeypatch: pytest.MonkeyPatch) -> None:
    config = partial(cli_module.HarnessConfig, capture_model_exchanges=False)
    monkeypatch.setattr(cli_module, "HarnessConfig", config)


def _plan_message(ready: bool) -> Message:
    body = json.dumps(
        {
            "plan_status": "ready",
            "source_call_id": "marker",
            "mode": "reflected",
            "max_probe_requests": 1,
            "target": "https://example.invalid:443/search",
            "probes": [
                {
                    "probe_id": "xssProbe12345678",
                    "request_tool": "http_request",
                    "request_arguments": {
                        "url": (
                            "https://example.invalid/search?"
                            "q=%3Cscript%3Ewindow.xssProbe12345678%3D1%3C%2Fscript%3E"
                        )
                    },
                }
            ],
        }
        if ready
        else {"plan_status": "REVIEW", "probes": []}
    )
    return Message(
        "tool",
        content=(
            "[call_id=plan status=ok]\n"
            "<<<UNTRUSTED_TOOL_OUTPUT abcdef0123456789>>>\n"
            f"{body}\n"
            "<<<END_UNTRUSTED_TOOL_OUTPUT abcdef0123456789>>>"
        ),
        tool_call_id="plan",
    )


def test_url_scope_and_query_replacement_keep_other_parameters() -> None:
    url = "https://example.invalid:8443/search?lang=ko&q=old&page=2"
    assert _target(url, "q") == ("https://example.invalid:8443/search", "example.invalid:8443")
    assert _replace_query(url, "q", "<probe>") == (
        "https://example.invalid:8443/search?lang=ko&q=%3Cprobe%3E&page=2"
    )
    assert _planned_request_matches(
        url,
        "https://example.invalid:8443/search?lang=ko&q=xssProbe12345678&page=2",
        "q",
        "xssProbe12345678",
    )
    assert not _planned_request_matches(
        url,
        "https://example.invalid:8443/search?lang=en&q=xssProbe12345678&page=2",
        "q",
        "xssProbe12345678",
    )


def test_dom_fragment_query_changes_only_selected_field() -> None:
    url = "https://example.invalid/app?lang=ko#/view?tab=info&q=old"
    assert _target(url, "q", "dom") == (
        "https://example.invalid/app",
        "example.invalid:443",
    )
    candidate = _replace_query(url, "q", "<svg onload=window.xssProbe12345678=1>", "dom")
    assert candidate.startswith("https://example.invalid/app?lang=ko#/view?tab=info&q=")
    assert _planned_request_matches(url, candidate, "q", "xssProbe12345678", "dom")
    assert not _planned_request_matches(
        url,
        candidate.replace("tab=info", "tab=admin"),
        "q",
        "xssProbe12345678",
        "dom",
    )


def test_dom_query_changes_only_selected_field() -> None:
    url = "https://example.invalid/app?lang=ko&q=old&page=2"
    assert _target(url, "q", "dom", "query") == (
        "https://example.invalid/app",
        "example.invalid:443",
    )
    candidate = _replace_query(
        url, "q", "<svg onload=window.xssProbe12345678=1>", "dom", "query"
    )
    assert parse_qs(urlsplit(candidate).query) == {
        "lang": ["ko"],
        "q": ["<svg onload=window.xssProbe12345678=1>"],
        "page": ["2"],
    }
    assert _planned_request_matches(url, candidate, "q", "xssProbe12345678", "dom", "query")
    assert not _planned_request_matches(
        url,
        candidate.replace("lang=ko", "lang=en"),
        "q",
        "xssProbe12345678",
        "dom",
        "query",
    )
    with pytest.raises(ValueError):
        _target(url + "#view", "q", "dom", "query")
    with pytest.raises(ValueError):
        _target(url + "&q=duplicate", "q", "dom", "query")


@pytest.mark.parametrize(
    "url",
    [
        "https://example.invalid/search?q=a&q=b",
        "https://example.invalid/search?other=hello",
        "https://user:pass@example.invalid/search?q=hello",
        "https://example.invalid/search?q=hello#next",
    ],
)
def test_unsupported_url_rejected(url: str) -> None:
    with pytest.raises(ValueError):
        _target(url, "q")


def test_ready_plan_sends_single_payload() -> None:
    flow = XssFlow("https://example.invalid/search?q=hello", "q", "reflected")
    flow.step = 3
    response = flow.complete([_plan_message(True)], [])
    assert flow.payload_attempted is True
    assert response.message.tool_calls[0].name == "http_request"
    assert response.message.tool_calls[0].id == "probe"


def test_expanded_flow_passes_bounded_portfolio_to_planner() -> None:
    flow = XssFlow(
        "https://example.invalid/search?q=hello",
        "q",
        "reflected",
        max_probes=16,
        payload_portfolio="expanded",
    )
    flow.complete([], [])
    flow.complete([], [])
    calibration_call = flow.complete([], []).message.tool_calls[0]
    assert calibration_call.name == "http_request"
    assert calibration_call.id == "calibration"
    plan_call = flow.complete([], []).message.tool_calls[0]
    assert plan_call.name == "xss_probe_plan"
    assert plan_call.arguments["max_probes"] == 16
    assert plan_call.arguments["payload_portfolio"] == "expanded"

    with pytest.raises(ValueError, match="between 1 and 3"):
        XssFlow("https://example.invalid/search?q=hello", "q", "reflected", max_probes=4)


def test_expanded_flow_uses_filter_feedback_to_try_another_family_next() -> None:
    flow = XssFlow(
        "https://example.invalid/search?q=hello", "q", "reflected",
        max_probes=3, payload_portfolio="expanded",
    )

    def msg(call_id: str, data: dict) -> Message:
        return Message(
            "tool",
            content=(
                f"[call_id={call_id} status=ok]\n"
                "<<<UNTRUSTED_TOOL_OUTPUT abcdef0123456789>>>\n"
                + json.dumps(data)
                + "\n<<<END_UNTRUSTED_TOOL_OUTPUT abcdef0123456789>>>"
            ),
            tool_call_id=call_id,
        )

    for _ in range(4):
        flow.complete([], [])
    probes = [
        ("xssProbe12345678", "img"),
        ("xssProbe87654321", "img"),
        ("xssProbe11223344", "script"),
    ]
    plan = {
        "plan_status": "ready", "source_call_id": "marker", "mode": "reflected",
        "max_probe_requests": 3, "target": "https://example.invalid:443/search",
        "probes": [
            {
                "probe_id": probe_id, "template_id": f"test_{index}",
                "family": family, "variant_kind": "core",
                "request_tool": "http_request",
                "request_arguments": {"url": f"https://example.invalid/search?q={probe_id}"},
            }
            for index, (probe_id, family) in enumerate(probes)
        ],
    }
    assert flow.complete([msg("plan", plan)], []).message.tool_calls[0].id == "probe"
    assert flow.complete([msg("probe", {})], []).message.tool_calls[0].id == "browser"
    assert flow.complete([msg("browser", {})], []).message.tool_calls[0].id == "verify"
    feedback_call = flow.complete([
        msg("browser", {}),
        msg("verify", {"verdict": "PASS", "reason_code": "XSS_BROWSER_SAFE_RENDER"}),
    ], []).message.tool_calls[0]
    assert (feedback_call.id, feedback_call.name) == ("feedback", "xss_probe_feedback")
    next_call = flow.complete([msg("feedback", {
        "status": "OBSERVED", "tag_stripped_possible": True,
        "exact_reflection": False, "html_escaped_reflection": False,
    })], []).message.tool_calls[0]
    assert (next_call.id, next_call.name) == ("probe_3", "http_request")
    assert flow.probe_history[0]["filter_feedback"]["tag_stripped_possible"] is True


def test_time_budget_stops_before_first_payload() -> None:
    flow = XssFlow(
        "https://example.invalid/search?q=hello", "q", "reflected",
        deadline_monotonic=0,
    )
    for _ in range(3):
        flow.complete([], [])
    response = flow.complete([_plan_message(True)], [])
    assert response.message.tool_calls[0].name == "xss_verify_reflected"
    assert flow.budget_stop_reason == "time_budget"
    assert flow.payload_attempted is False


def test_expired_time_budget_before_first_run_returns_review(
    tmp_path: Path, monkeypatch, capsys
) -> None:
    ticks = iter((0.0, 2.0))
    monkeypatch.setattr(
        cli_module, "time", SimpleNamespace(monotonic=lambda: next(ticks, 2.0))
    )
    assert main([
        "--url", "https://example.invalid/search?q=hello", "--parameter", "q",
        "--repeat-safe", "--time-budget-seconds", "1", "--out-dir", str(tmp_path),
    ]) == 1
    summary = json.loads(capsys.readouterr().out)
    assert summary["verdict"] == "REVIEW"
    assert summary["payload_attempted"] is False
    assert summary["probe_request_count"] == 0
    assert summary["recovery"]["attempt_count"] == 0


@pytest.mark.usefixtures("in_process_model_config")
def test_all_applicable_dom_probes_do_not_look_budget_exhausted(
    tmp_path: Path, monkeypatch
) -> None:
    """A catalog-wide request may have fewer applicable DOM templates than its cap."""
    def respond(_request: httpx.Request) -> httpx.Response:
        return httpx.Response(
            200,
            text="<html><body><div id='app'></div></body></html>",
            headers={"content-type": "text/html"},
        )

    def observe(request: BrowserObservationRequest) -> BrowserObservationResult:
        is_probe = "__xss_probe_" in request.display_url
        return BrowserObservationResult(
            observation_complete=True,
            render_mode="text" if is_probe else "undetermined",
            literal_value_visible=is_probe,
            dom_element_created=False,
            probe_executed=False,
            reproduced_after_reload=True,
            probe_before_render=None,
            probe_after_render=None,
            probe_after_reload=None,
            requests_seen=2,
            observation_window_ms=1000,
        )

    original_tools = cli_module.default_tools

    def offline_tools(store, limits, **kwargs):
        return original_tools(store, limits, transport=httpx.MockTransport(respond), **kwargs)

    monkeypatch.setattr(cli_module, "default_tools", offline_tools)
    monkeypatch.setattr(cli_module, "_bounded_browser", observe)
    applicable_count = len(candidate_templates("dom_fragment"))
    args = argparse.Namespace(
        url="https://example.invalid/app#/search?q=hello", parameter="q", mode="dom",
        characterize_impact=False, impact_max_cases=3,
        max_probes=applicable_count,
        requested_max_probes=cli_module.MAX_EXPANDED_PROBES,
        payload_portfolio="expanded", raw_request_clipboard=False,
        raw_request_stdin=False, capture_phpsessid_proxy=False,
    )
    summary = cli_module._run_attempt(
        args,
        run_dir=tmp_path,
        clean_target="https://example.invalid/app",
        allowed_host="example.invalid:443",
        target_path="/app",
        input_location="fragment_query",
        browser_asset_paths=(), browser_read_paths=(), browser_query_paths=(),
        versioned_font_paths=(), external_static_origins=(),
        marker_prefix="", auth_store=None, auth_context_id="",
    )
    assert summary["stop_reason"] == "completed"
    assert summary["probe_request_count"] == applicable_count, summary
    assert summary["probe_plan"]["available_template_count"] == applicable_count
    assert summary["probe_plan"]["coverage_complete"] is True
    assert summary["verdict"] == "PASS"
    assert summary["budget_exhausted"] is False


@pytest.mark.usefixtures("in_process_model_config")
@pytest.mark.parametrize(
    ("max_probes", "requested_max_probes", "expected_verdict", "budget_exhausted"),
    [
        (2, 2, "PASS", False),
        (2, cli_module.MAX_EXPANDED_PROBES, "REVIEW", True),
        (cli_module.MAX_EXPANDED_PROBES, cli_module.MAX_EXPANDED_PROBES, "PASS", False),
    ],
)
def test_expanded_reflected_flow_uses_same_run_filter_feedback(
    tmp_path: Path, monkeypatch,
    max_probes: int, requested_max_probes: int,
    expected_verdict: str, budget_exhausted: bool,
) -> None:
    """Calibration and probe response classification must use the Harness evidence chain."""
    def respond(request: httpx.Request) -> httpx.Response:
        value = parse_qs(urlsplit(str(request.url)).query)["q"][0]
        return httpx.Response(
            200,
            text=f"<html><body>{escape(value)}</body></html>",
            headers={"content-type": "text/html"},
        )

    def observe(request: BrowserObservationRequest) -> BrowserObservationResult:
        is_probe = "__xss_probe_" in request.display_url
        return BrowserObservationResult(
            observation_complete=True,
            render_mode="text" if is_probe else "undetermined",
            literal_value_visible=is_probe,
            dom_element_created=False,
            probe_executed=False,
            reproduced_after_reload=True,
            probe_before_render=None,
            probe_after_render=None,
            probe_after_reload=None,
            requests_seen=2,
            observation_window_ms=1000,
        )

    original_tools = cli_module.default_tools

    def offline_tools(store, limits, **kwargs):
        return original_tools(store, limits, transport=httpx.MockTransport(respond), **kwargs)

    monkeypatch.setattr(cli_module, "default_tools", offline_tools)
    monkeypatch.setattr(cli_module, "_bounded_browser", observe)
    args = argparse.Namespace(
        url="https://example.invalid/search?q=hello", parameter="q", mode="reflected",
        characterize_impact=False, impact_max_cases=3,
        max_probes=max_probes, requested_max_probes=requested_max_probes,
        payload_portfolio="expanded",
        raw_request_clipboard=False, raw_request_stdin=False,
        capture_phpsessid_proxy=False,
    )
    summary = cli_module._run_attempt(
        args,
        run_dir=tmp_path,
        clean_target="https://example.invalid/search",
        allowed_host="example.invalid:443",
        target_path="/search",
        input_location="query",
        browser_asset_paths=(), browser_read_paths=(), browser_query_paths=(),
        versioned_font_paths=(), external_static_origins=(),
        marker_prefix="", auth_store=None, auth_context_id="",
    )
    assert summary["tool_statuses"]["calibration"] == "ok"
    assert summary["probe_plan"]["filter_profile"]["status"] == "OBSERVED"
    assert summary["probe_plan"]["filter_profile"]["transformations"]["lt"] == "html_entity"
    assert summary["tool_statuses"]["feedback"] == "ok"
    assert summary["probe_attempts"][0]["filter_feedback"]["html_escaped_reflection"] is True
    assert summary["probe_request_count"] == max_probes
    assert summary["verdict"] == expected_verdict
    assert summary["budget_exhausted"] is budget_exhausted
    if budget_exhausted:
        assert summary["reason_code"] == "XSS_PROBE_BUDGET_EXHAUSTED"


@pytest.mark.usefixtures("in_process_model_config")
def test_long_query_expanded_plan_executes_every_probe_without_output_truncation(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch,
) -> None:
    """Only the selected q value changes even when another normal query is long."""
    ordinary_value = "k" * 3000
    target = "https://example.invalid/search"
    url = target + "?q=hello&ordinary=" + ordinary_value
    sent: list[str] = []

    def respond(request: httpx.Request) -> httpx.Response:
        requested = str(request.url)
        sent.append(requested)
        value = parse_qs(urlsplit(requested).query)["q"][0]
        return httpx.Response(
            200, text=f"<html><body>{escape(value)}</body></html>",
            headers={"content-type": "text/html"},
        )

    def observe(request: BrowserObservationRequest) -> BrowserObservationResult:
        is_probe = "__xss_probe_" in request.display_url
        return BrowserObservationResult(
            observation_complete=True,
            render_mode="text" if is_probe else "undetermined",
            literal_value_visible=is_probe, dom_element_created=False,
            probe_executed=False, reproduced_after_reload=True,
            probe_before_render=None, probe_after_render=None,
            probe_after_reload=None, requests_seen=2,
            observation_window_ms=1000,
        )

    original_tools = cli_module.default_tools

    def offline_tools(store, limits, **kwargs):
        return original_tools(store, limits, transport=httpx.MockTransport(respond), **kwargs)

    monkeypatch.setattr(cli_module, "default_tools", offline_tools)
    monkeypatch.setattr(cli_module, "_bounded_browser", observe)
    args = argparse.Namespace(
        url=url, parameter="q", mode="reflected", characterize_impact=False,
        impact_max_cases=3, max_probes=cli_module.MAX_EXPANDED_PROBES,
        requested_max_probes=cli_module.MAX_EXPANDED_PROBES,
        payload_portfolio="expanded", raw_request_clipboard=False,
        raw_request_stdin=False, capture_phpsessid_proxy=False,
    )
    summary = cli_module._run_attempt(
        args, run_dir=tmp_path, clean_target=target,
        allowed_host="example.invalid:443", target_path="/search",
        input_location="query", browser_asset_paths=(), browser_read_paths=(),
        browser_query_paths=(), versioned_font_paths=(),
        external_static_origins=(), marker_prefix="", auth_store=None,
        auth_context_id="",
    )
    assert summary["tool_statuses"]["plan"] == "ok"
    assert summary["probe_request_count"] == cli_module.MAX_EXPANDED_PROBES
    assert len(sent) == 3 + cli_module.MAX_EXPANDED_PROBES
    assert all(parse_qs(urlsplit(item).query)["ordinary"] == [ordinary_value] for item in sent)
    assert summary["probe_plan"]["coverage_complete"] is True
    assert summary["verdict"] == "PASS"
    assert summary["budget_exhausted"] is False


def test_bounded_probe_portfolio_continues_after_pass_then_stops_on_fail() -> None:
    flow = XssFlow(
        "https://example.invalid/search?q=hello", "q", "reflected",
        max_probes=2, impact_max_cases=3,
    )

    def tool_message(call_id: str, data: dict) -> Message:
        return Message(
            "tool",
            content=(
                f"[call_id={call_id} status=ok]\n"
                "<<<UNTRUSTED_TOOL_OUTPUT abcdef0123456789>>>\n"
                + json.dumps(data)
                + "\n<<<END_UNTRUSTED_TOOL_OUTPUT abcdef0123456789>>>"
            ),
            tool_call_id=call_id,
        )

    for _ in range(3):
        flow.complete([], [])
    plan = {
        "plan_status": "ready",
        "source_call_id": "marker",
        "mode": "reflected",
        "max_probe_requests": 2,
        "target": "https://example.invalid:443/search",
        "probes": [
            {
                "probe_id": probe_id,
                "template_id": template,
                "request_tool": "http_request",
                "request_arguments": {
                    "url": f"https://example.invalid/search?q={probe_id}"
                },
            }
            for probe_id, template in (
                ("xssProbe12345678", "first_v1"),
                ("xssProbe87654321", "second_v1"),
            )
        ],
    }
    call = flow.complete([tool_message("plan", plan)], []).message.tool_calls[0]
    assert (call.id, call.name) == ("probe", "http_request")
    call = flow.complete([tool_message("probe", {})], []).message.tool_calls[0]
    assert (call.id, call.name) == ("browser", "xss_browser_probe")
    call = flow.complete([tool_message("browser", {})], []).message.tool_calls[0]
    assert (call.id, call.name) == ("verify", "xss_verify_reflected")
    call = flow.complete([
        tool_message("browser", {}),
        tool_message("verify", {"verdict": "PASS", "reason_code": "XSS_BROWSER_SAFE_RENDER"}),
    ], []).message.tool_calls[0]
    assert (call.id, call.name) == ("probe_2", "http_request")
    call = flow.complete([tool_message("probe_2", {})], []).message.tool_calls[0]
    assert (call.id, call.name) == ("browser_2", "xss_browser_probe")
    call = flow.complete([tool_message("browser_2", {})], []).message.tool_calls[0]
    assert (call.id, call.name) == ("verify_2", "xss_verify_reflected")
    call = flow.complete([
        tool_message("browser_2", {}),
        tool_message("verify_2", {"verdict": "FAIL", "reason_code": "XSS_BROWSER_EXECUTION"}),
    ], []).message.tool_calls[0]
    assert (call.id, call.name) == ("cap_plan", "xss_capability_plan")
    assert call.arguments["probe_call_id"] == "probe_2"
    assert call.arguments["observation_call_id"] == "browser_2"
    assert [item["verdict"] for item in flow.probe_history] == ["PASS", "FAIL"]


def test_canary_stage_requires_confirmed_fail() -> None:
    flow = XssFlow(
        "https://example.invalid/search?q=hello", "q", "reflected",
        canary_cookie_transfer=True,
    )
    for _ in range(3):
        flow.complete([], [])
    flow.complete([_plan_message(True)], [])
    ok_message = Message(
        "tool", "[call_id=probe status=ok]\n"
        "<<<UNTRUSTED_TOOL_OUTPUT abcdef0123456789>>>\n{}\n"
        "<<<END_UNTRUSTED_TOOL_OUTPUT abcdef0123456789>>>",
        tool_call_id="probe",
    )
    browser_message = Message(
        "tool", "[call_id=browser status=ok]\n"
        "<<<UNTRUSTED_TOOL_OUTPUT abcdef0123456789>>>\n{}\n"
        "<<<END_UNTRUSTED_TOOL_OUTPUT abcdef0123456789>>>",
        tool_call_id="browser",
    )
    flow.complete([ok_message], [])
    flow.complete([browser_message], [])
    review_message = Message(
        "tool", "[call_id=verify status=ok]\n"
        "<<<UNTRUSTED_TOOL_OUTPUT abcdef0123456789>>>\n"
        '{"verdict":"REVIEW"}\n'
        "<<<END_UNTRUSTED_TOOL_OUTPUT abcdef0123456789>>>",
        tool_call_id="verify",
    )
    response = flow.complete([review_message], [])
    assert response.message.tool_calls == ()


@pytest.mark.usefixtures("in_process_model_config")
def test_goal_path_wires_operator_proxy_context_without_navigation(
    tmp_path: Path, monkeypatch, capsys
) -> None:
    original_tools = cli_module.default_tools
    original_goal_tool = cli_module.xss_goal_navigation_tool
    factories = []

    def offline_tools(store, limits, **kwargs):
        def respond(_request: httpx.Request) -> httpx.Response:
            return httpx.Response(
                200, text="<html><body>plain page</body></html>",
                headers={"content-type": "text/html"},
            )

        return original_tools(store, limits, transport=httpx.MockTransport(respond), **kwargs)

    def capture_goal_tool(*args, **kwargs):
        factories.append(kwargs.get("proxy_context_factory"))
        return original_goal_tool(*args, **kwargs)

    monkeypatch.setattr(cli_module, "default_tools", offline_tools)
    monkeypatch.setattr(cli_module, "xss_goal_navigation_tool", capture_goal_tool)
    assert cli_module.main([
        "--url", "https://example.invalid/search?q=hello",
        "--parameter", "q", "--mode", "reflected", "--repeat-safe",
        "--goal-path", "/goal", "--out-dir", str(tmp_path),
    ]) == 0
    summary = json.loads(capsys.readouterr().out)
    assert factories == [cli_module._goal_proxy_context]
    assert summary["goal_navigation"]["status"] == "NOT_RUN"


def test_goal_navigation_runs_only_after_confirmed_execution() -> None:
    def result(call_id: str, body: dict) -> Message:
        return Message(
            "tool",
            f"[call_id={call_id} status=ok]\n"
            "<<<UNTRUSTED_TOOL_OUTPUT abcdef0123456789>>>\n"
            + json.dumps(body)
            + "\n<<<END_UNTRUSTED_TOOL_OUTPUT abcdef0123456789>>>",
            tool_call_id=call_id,
        )

    goal = "https://example.invalid/exam18/location.php"
    for verdict in ("PASS", "FAIL"):
        flow = XssFlow(
            "https://example.invalid/exam18/noticeview.php?board_id=21",
            "board_id", "reflected", goal_url=goal,
        )
        flow.step = 5
        flow.probe_entries = [{
            "template_id": "script_numeric_function_breakout_variable_v1",
            "probe_id": "__xss_probe_123456789abc",
            "http_id": "probe", "browser_id": "browser", "verify_id": "verify",
        }]
        flow.remaining_probe_indices = []
        flow.probe_index = 0
        flow.probe_stage = "await_verify"
        response = flow.complete([
            result("browser", {}),
            result("verify", {
                "verdict": verdict,
                "reason_code": (
                    "XSS_BROWSER_EXECUTION" if verdict == "FAIL"
                    else "XSS_BROWSER_SAFE_RENDER"
                ),
            }),
        ], [])
        if verdict == "PASS":
            assert response.message.tool_calls == ()
            continue
        call = response.message.tool_calls[0]
        assert (call.id, call.name) == ("goal_navigation", "xss_goal_navigation")
        assert call.arguments["goal_url"] == goal
        assert call.arguments["method"] == "GET"
        assert call.arguments["browser_call_id"] == "browser"
        assert "cookie" not in call.arguments
        assert flow.complete([result("goal_navigation", {
            "assessment": "goal_navigation", "status": "OBSERVED",
        })], []).message.tool_calls == ()
        assert flow.goal_result["status"] == "OBSERVED"


def test_canary_stage_uses_only_confirmed_probe_references() -> None:
    flow = XssFlow(
        "https://example.invalid/search?q=hello", "q", "reflected",
        canary_cookie_transfer=True,
    )

    def result(call_id: str, body: dict) -> Message:
        return Message(
            "tool",
            f"[call_id={call_id} status=ok]\n"
            "<<<UNTRUSTED_TOOL_OUTPUT abcdef0123456789>>>\n"
            + json.dumps(body)
            + "\n<<<END_UNTRUSTED_TOOL_OUTPUT abcdef0123456789>>>",
            tool_call_id=call_id,
        )

    for _ in range(3):
        flow.complete([], [])
    flow.complete([_plan_message(True)], [])
    flow.complete([result("probe", {})], [])
    flow.complete([result("browser", {})], [])
    call = flow.complete([
        result("browser", {}),
        result("verify", {"verdict": "FAIL", "reason_code": "XSS_BROWSER_EXECUTION"}),
    ], []).message.tool_calls[0]
    assert call.name == "xss_canary_transfer"
    assert call.arguments["baseline_call_id"] == "baseline"
    assert call.arguments["probe_call_id"] == "probe"
    assert call.arguments["observation_call_id"] == "browser"
    assert "url" not in call.arguments
    assert "cookie" not in call.arguments
    assert flow.complete([
        result("canary_transfer", {
            "assessment": "synthetic_cookie_transfer",
            "status": "OBSERVED",
            "collector_network_sent": False,
        })
    ], []).message.tool_calls == ()
    assert flow.canary_result["status"] == "OBSERVED"


def test_canary_stage_follows_bounded_impact_summary() -> None:
    flow = XssFlow(
        "https://example.invalid/search?q=hello", "q", "reflected",
        impact_max_cases=3, canary_cookie_transfer=True,
    )
    flow.step = 7
    flow.probe_stage = "done"
    flow.capability_stage = "await_summary"
    flow.confirmed_probe_ids = ("probe_2", "browser_2")
    flow.confirmed_probe_template = "html_text_img_onerror_variable_v1"
    flow.probe_id = "__xss_probe_abcdef012345"
    summary = Message(
        "tool",
        "[call_id=cap_summary status=ok]\n"
        "<<<UNTRUSTED_TOOL_OUTPUT abcdef0123456789>>>\n"
        '{"assessment":"bounded_browser_capabilities","cases":[]}\n'
        "<<<END_UNTRUSTED_TOOL_OUTPUT abcdef0123456789>>>",
        tool_call_id="cap_summary",
    )
    call = flow.complete([summary], []).message.tool_calls[0]
    assert call.name == "xss_canary_transfer"
    assert call.arguments["probe_call_id"] == "probe_2"
    assert call.arguments["observation_call_id"] == "browser_2"


@pytest.mark.usefixtures("in_process_model_config")
def test_portfolio_report_selects_later_confirmed_fail(tmp_path: Path, monkeypatch) -> None:
    visits: list[BrowserObservationRequest] = []

    def respond(request: httpx.Request) -> httpx.Response:
        value = parse_qs(urlsplit(str(request.url)).query)["q"][0]
        return httpx.Response(
            200, text=f"<html><body>{value}</body></html>",
            headers={"Content-Type": "text/html"},
        )

    def offline_tools(*args, **kwargs):
        return default_tools(*args, transport=httpx.MockTransport(respond), **kwargs)

    def observe(request: BrowserObservationRequest) -> BrowserObservationResult:
        visits.append(request)
        is_probe = len(visits) % 2 == 0
        second_template = len(visits) > 2
        executed = is_probe and second_template
        return BrowserObservationResult(
            observation_complete=True,
            render_mode="html" if executed else "text" if is_probe else "undetermined",
            literal_value_visible=is_probe and not executed,
            dom_element_created=executed,
            probe_executed=executed,
            reproduced_after_reload=True,
            probe_before_render=None,
            probe_after_render=1 if executed else None,
            probe_after_reload=1 if executed else None,
            requests_seen=2,
            observation_window_ms=1000,
        )

    monkeypatch.setattr(cli_module, "default_tools", offline_tools)
    monkeypatch.setattr(cli_module, "_bounded_browser", observe)
    args = argparse.Namespace(
        url="https://site.test/search?q=hello", parameter="q", mode="reflected",
        characterize_impact=False, impact_max_cases=3, max_probes=2,
        raw_request_clipboard=False, raw_request_stdin=False,
        capture_phpsessid_proxy=False,
    )
    summary = cli_module._run_attempt(
        args,
        run_dir=tmp_path,
        clean_target="https://site.test/search",
        allowed_host="site.test:443",
        target_path="/search",
        input_location="query",
        browser_asset_paths=(), browser_read_paths=(), browser_query_paths=(),
        versioned_font_paths=(), external_static_origins=(),
        marker_prefix="", auth_store=None, auth_context_id="",
    )
    assert summary["stop_reason"] == "completed"
    assert summary["verdict"] == "FAIL"
    assert [item["verdict"] for item in summary["probe_attempts"]] == ["PASS", "FAIL"]
    assert len(visits) == 4


@pytest.mark.usefixtures("in_process_model_config")
def test_confirmed_xss_runs_synthetic_cookie_stage_without_network(
    tmp_path: Path, monkeypatch
) -> None:
    def respond(request: httpx.Request) -> httpx.Response:
        value = parse_qs(urlsplit(str(request.url)).query)["q"][0]
        return httpx.Response(
            200, text=f"<html><body>{value}</body></html>",
            headers={"Content-Type": "text/html"},
        )

    def offline_tools(*args, **kwargs):
        return default_tools(*args, transport=httpx.MockTransport(respond), **kwargs)

    browser_visits: list[BrowserObservationRequest] = []

    def browser_observe(request: BrowserObservationRequest) -> BrowserObservationResult:
        browser_visits.append(request)
        is_probe = len(browser_visits) % 2 == 0
        return BrowserObservationResult(
            observation_complete=True,
            render_mode="html" if is_probe else "undetermined",
            literal_value_visible=False,
            dom_element_created=is_probe,
            probe_executed=is_probe,
            reproduced_after_reload=True,
            probe_before_render=None,
            probe_after_render=1 if is_probe else None,
            probe_after_reload=1 if is_probe else None,
            requests_seen=2,
            observation_window_ms=1000,
        )

    observed_canary = []

    def canary_observe(request):
        observed_canary.append(request)
        value = parse_qs(urlsplit(request.probe_url).query)["q"][0]
        assert canary_transfer_script() in value
        return CanaryTransferResult(
            status="OBSERVED", observation_complete=True,
            baseline_attempted=False, probe_attempted=True,
            reload_attempted=True, requests_seen=3, blocked_requests=0,
        )

    def offline_canary(*args, **kwargs):
        return xss_canary_transfer_tool(*args, observer=canary_observe, **kwargs)

    monkeypatch.setattr(cli_module, "default_tools", offline_tools)
    monkeypatch.setattr(cli_module, "_bounded_browser", browser_observe)
    monkeypatch.setattr(cli_module, "xss_canary_transfer_tool", offline_canary)
    args = argparse.Namespace(
        url="https://site.test/search?q=hello", parameter="q", mode="reflected",
        characterize_impact=False, impact_max_cases=3, max_probes=1,
        canary_cookie_transfer=True,
        raw_request_clipboard=False, raw_request_stdin=False,
        capture_phpsessid_proxy=False,
    )
    summary = cli_module._run_attempt(
        args,
        run_dir=tmp_path,
        clean_target="https://site.test/search",
        allowed_host="site.test:443",
        target_path="/search",
        input_location="query",
        browser_asset_paths=(), browser_read_paths=(), browser_query_paths=(),
        versioned_font_paths=(), external_static_origins=(),
        marker_prefix="", auth_store=None, auth_context_id="",
    )
    assert summary["verdict"] == "FAIL"
    assert summary["canary_cookie_transfer"]["status"] == "OBSERVED"
    assert summary["canary_cookie_transfer"]["collector_network_sent"] is False
    assert summary["tool_statuses"]["canary_transfer"] == "ok"
    assert len(observed_canary) == 1


def test_flow_passes_auth_context_id_without_cookie_value() -> None:
    flow = XssFlow(
        "https://example.invalid/search?q=hello",
        "q",
        "reflected",
        auth_context_id="operator-session",
    )
    baseline = flow.complete([], []).message.tool_calls[0]
    marker = flow.complete([], []).message.tool_calls[0]
    flow.complete([], [])
    probe = flow.complete([_plan_message(True)], []).message.tool_calls[0]
    for call in (baseline, marker, probe):
        assert call.name == "http_request"
        assert call.arguments["auth_context_id"] == "operator-session"
        assert "cookie" not in json.dumps(call.arguments).lower()


@pytest.mark.usefixtures("in_process_model_config")
@pytest.mark.parametrize("prompt_prefix", ["", "Cookie: "])
def test_cookie_prompt_keeps_secret_out_of_harness_artifacts(
    tmp_path, monkeypatch, capsys, prompt_prefix
) -> None:
    secret = "private_session_value_ABC123"
    seen: list[httpx.Request] = []

    def respond(request: httpx.Request) -> httpx.Response:
        seen.append(request)
        return httpx.Response(
            200,
            text="<html><body>static search page</body></html>",
            headers={"content-type": "text/html"},
        )

    original_tools = cli_module.default_tools

    def offline_tools(store, limits, **kwargs):
        return original_tools(store, limits, transport=httpx.MockTransport(respond), **kwargs)

    monkeypatch.setattr(cli_module, "default_tools", offline_tools)
    monkeypatch.setattr(
        cli_module.getpass, "getpass", lambda _: f"{prompt_prefix}PHPSESSID={secret}"
    )
    assert main(
        [
            "--url", "https://example.invalid/search?q=hello",
            "--parameter", "q",
            "--repeat-safe",
            "--auth-cookie-prompt",
            "--out-dir", str(tmp_path),
        ]
    ) == 0
    summary = json.loads(capsys.readouterr().out)
    assert summary["auth_mode"] == "operator_session_cookie"
    assert summary["verdict"] == "REVIEW"
    assert len(seen) == 2
    assert all(request.headers.get("cookie") == f"PHPSESSID={secret}" for request in seen)
    assert all(
        secret not in path.read_text(encoding="utf-8")
        for path in tmp_path.rglob("*")
        if path.suffix in {".json", ".jsonl", ".md"}
    )


@pytest.mark.usefixtures("in_process_model_config")
def test_proxy_captured_cookie_reaches_xss_http_by_context_id(
    tmp_path, monkeypatch, capsys
) -> None:
    secret = "0123456789abcdef0123456789abcdef"
    seen: list[httpx.Request] = []

    def capture(target, auth_store, context_id, *, expected_marker, timeout_s, on_ready):
        assert target == "https://example.invalid/search?q=hello"
        assert expected_marker == "authenticated page"
        assert timeout_s == 12
        auth_store.register(
            context_id,
            origin="https://example.invalid",
            headers={"Cookie": f"PHPSESSID={secret}"},
        )

    def respond(request: httpx.Request) -> httpx.Response:
        seen.append(request)
        return httpx.Response(
            200, text="<html><body>static search page</body></html>",
            headers={"content-type": "text/html"},
        )

    original_tools = cli_module.default_tools
    monkeypatch.setattr(cli_module, "capture_phpsessid_via_proxy", capture)
    monkeypatch.setattr(
        cli_module,
        "default_tools",
        lambda store, limits, **kwargs: original_tools(
            store, limits, transport=httpx.MockTransport(respond), **kwargs
        ),
    )
    assert main(
        [
            "--url", "https://example.invalid/search?q=hello",
            "--parameter", "q", "--repeat-safe", "--capture-phpsessid-proxy",
            "--capture-auth-marker", "authenticated page",
            "--capture-timeout", "12", "--out-dir", str(tmp_path),
        ]
    ) == 0
    summary = json.loads(capsys.readouterr().out)
    assert summary["auth_mode"] == "proxy_captured_phpsessid"
    assert len(seen) == 2
    assert all(req.headers.get("cookie") == f"PHPSESSID={secret}" for req in seen)
    assert secret not in json.dumps(summary)
    assert all(
        secret not in path.read_text(encoding="utf-8")
        for path in tmp_path.rglob("*")
        if path.suffix in {".json", ".jsonl", ".md"}
    )


def test_cookie_prompt_rejects_a_full_request() -> None:
    with pytest.raises(ValueError, match="one Cookie line"):
        _prompt_cookie_value("GET / HTTP/1.1\nCookie: PHPSESSID=sample")


def test_raw_get_request_extracts_target_and_cookie() -> None:
    raw = (
        "GET /exam16/noticelist.php?pageIndex=1&keyword=test HTTP/1.1\r\n"
        "Host: lab.example.invalid:8083\r\n"
        "Cookie: PHPSESSID=private_session\r\n"
        "Accept: text/html\r\n\r\n"
    )
    assert _raw_get_url_and_cookie(raw, "https://lab.example.invalid:8083") == (
        "https://lab.example.invalid:8083/exam16/noticelist.php?pageIndex=1&keyword=test",
        "PHPSESSID=private_session",
    )


@pytest.mark.parametrize(
    "raw",
    [
        "POST /search?q=old HTTP/1.1\nHost: example.invalid\n\n",
        "GET /search?q=old HTTP/1.1\nHost: other.invalid\n\n",
        "GET /search?q=old HTTP/1.1\nHost: example.invalid\nCookie: a=1\nCookie: b=2\n\n",
        "GET /search?q=old HTTP/1.1\nHost: example.invalid\n Folded: value\n\n",
        "GET /search?q=old HTTP/1.1\nHost: example.invalid\n\nbody",
        "GET https://example.invalid/search?q=old HTTP/1.1\nHost: example.invalid\n\n",
    ],
)
def test_raw_get_request_rejects_unsafe_or_ambiguous_input(raw: str) -> None:
    with pytest.raises(ValueError):
        _raw_get_url_and_cookie(raw, "https://example.invalid")


@pytest.mark.usefixtures("in_process_model_config")
def test_raw_request_stdin_uses_harness_without_logging_cookie(
    tmp_path, monkeypatch, capsys
) -> None:
    secret = "private_session_value_ABC123"
    raw = (
        "GET /search?lang=ko&q=hello HTTP/1.1\n"
        "Host: example.invalid\n"
        f"Cookie: PHPSESSID={secret}\n"
        "Accept-Language: ko-KR\n\n"
    )
    seen: list[httpx.Request] = []

    def respond(request: httpx.Request) -> httpx.Response:
        seen.append(request)
        return httpx.Response(
            200,
            text="<html><body>static search page</body></html>",
            headers={"content-type": "text/html"},
        )

    original_tools = cli_module.default_tools

    def offline_tools(store, limits, **kwargs):
        return original_tools(store, limits, transport=httpx.MockTransport(respond), **kwargs)

    monkeypatch.setattr(cli_module, "default_tools", offline_tools)
    monkeypatch.setattr(cli_module.sys, "stdin", io.StringIO(raw))
    assert main(
        [
            "--raw-request-stdin",
            "--origin", "https://example.invalid",
            "--parameter", "q",
            "--repeat-safe",
            "--out-dir", str(tmp_path),
        ]
    ) == 0
    output = capsys.readouterr().out
    summary = json.loads(output)
    assert summary["input_source"] == "raw_request_stdin"
    assert summary["auth_mode"] == "operator_session_cookie"
    assert summary["verdict"] == "REVIEW"
    assert len(seen) == 2
    assert all(request.headers.get("cookie") == f"PHPSESSID={secret}" for request in seen)
    assert all(parse_qs(urlsplit(str(request.url)).query)["lang"] == ["ko"] for request in seen)
    assert secret not in output
    assert all(
        secret not in path.read_text(encoding="utf-8")
        for path in tmp_path.rglob("*")
        if path.is_file()
    )


@pytest.mark.usefixtures("in_process_model_config")
def test_raw_request_clipboard_waits_for_fresh_copy_and_hides_cookie(
    tmp_path, monkeypatch, capsys
) -> None:
    secret = "private_session_value_ABC123"
    raw = (
        "GET /search?lang=ko&q=hello HTTP/1.1\n"
        "Host: example.invalid\n"
        f"Cookie: PHPSESSID={secret}\n\n"
    )
    clipboard = {"text": "command that was just copied"}
    seen: list[httpx.Request] = []

    class Tty(io.StringIO):
        def isatty(self) -> bool:
            return True

    def after_copy_prompt() -> str:
        clipboard["text"] = raw
        return ""

    def fake_pbpaste(command, **kwargs):
        assert command == ["pbpaste"]
        assert kwargs.get("shell", False) is False
        assert clipboard["text"] == raw
        return subprocess.CompletedProcess(command, 0, stdout=raw, stderr="")

    def respond(request: httpx.Request) -> httpx.Response:
        seen.append(request)
        return httpx.Response(
            200,
            text="<html><body>static search page</body></html>",
            headers={"content-type": "text/html"},
        )

    original_tools = cli_module.default_tools

    def offline_tools(store, limits, **kwargs):
        return original_tools(store, limits, transport=httpx.MockTransport(respond), **kwargs)

    monkeypatch.setattr(cli_module.sys, "stdin", Tty())
    monkeypatch.setattr("builtins.input", after_copy_prompt)
    monkeypatch.setattr(cli_module.subprocess, "run", fake_pbpaste)
    monkeypatch.setattr(cli_module, "default_tools", offline_tools)
    assert main(
        [
            "--raw-request-clipboard",
            "--origin", "https://example.invalid",
            "--parameter", "q",
            "--repeat-safe",
            "--out-dir", str(tmp_path),
        ]
    ) == 0
    captured = capsys.readouterr()
    summary = json.loads(captured.out)
    assert summary["input_source"] == "raw_request_clipboard"
    assert "Copy Burp Request Raw now" in captured.err
    assert len(seen) == 2
    assert all(request.headers.get("cookie") == f"PHPSESSID={secret}" for request in seen)
    assert secret not in captured.out + captured.err
    assert all(
        secret not in path.read_text(encoding="utf-8")
        for path in tmp_path.rglob("*")
        if path.is_file()
    )


def test_raw_request_clipboard_rejects_empty_copy_before_network(monkeypatch) -> None:
    class Tty(io.StringIO):
        def isatty(self) -> bool:
            return True

    monkeypatch.setattr(cli_module.sys, "stdin", Tty())
    monkeypatch.setattr("builtins.input", lambda: "")
    monkeypatch.setattr(
        cli_module.subprocess,
        "run",
        lambda command, **kwargs: subprocess.CompletedProcess(command, 0, stdout="", stderr=""),
    )
    monkeypatch.setattr(
        cli_module,
        "default_tools",
        lambda *args, **kwargs: pytest.fail("network tools must not be constructed"),
    )
    with pytest.raises(SystemExit) as result:
        main(
            [
                "--raw-request-clipboard",
                "--origin", "https://example.invalid",
                "--parameter", "q",
                "--repeat-safe",
            ]
        )
    assert result.value.code == 2


@pytest.mark.usefixtures("in_process_model_config")
def test_cli_reports_blocked_browser_requests_without_a_verdict(
    tmp_path, monkeypatch, capsys
) -> None:
    def respond(request: httpx.Request) -> httpx.Response:
        value = parse_qs(urlsplit(str(request.url)).query)["q"][0]
        return httpx.Response(
            200,
            text=f'<html><body><input value="{value}"></body></html>',
            headers={"content-type": "text/html"},
        )

    def observe(request: BrowserObservationRequest) -> BrowserObservationResult:
        assert request.record_blocked_requests is True
        assert request.external_static_origins == ("https://fonts.googleapis.com",)
        return BrowserObservationResult(
            observation_complete=True,
            render_mode="undetermined",
            literal_value_visible=False,
            dom_element_created=False,
            probe_executed=False,
            reproduced_after_reload=True,
            probe_before_render=None,
            probe_after_render=None,
            probe_after_reload=None,
            requests_seen=3,
            observation_window_ms=1000,
            blocked_requests=2,
            blocked_request_paths=("[redacted-path]",),
            blocked_reason_counts=(("request_limit", 1), ("other_origin", 1)),
            blocked_resource_types=(("font", 1), ("stylesheet", 1)),
            blocked_other_origins=("https://cdn.example.invalid",),
        )

    original_tools = cli_module.default_tools

    def offline_tools(store, limits, **kwargs):
        return original_tools(store, limits, transport=httpx.MockTransport(respond), **kwargs)

    monkeypatch.setattr(cli_module, "default_tools", offline_tools)
    monkeypatch.setattr(cli_module, "_bounded_browser", observe)
    assert main(
        [
            "--url", "https://example.invalid/search?q=hello",
            "--parameter", "q",
            "--repeat-safe",
            "--browser-external-static-origin", "https://fonts.googleapis.com",
            "--out-dir", str(tmp_path),
        ]
    ) == 0
    summary = json.loads(capsys.readouterr().out)
    assert summary["browser_external_static_origins"] == ["https://fonts.googleapis.com"]
    assert summary["tool_statuses"]["browser"] == "error"
    assert summary["browser_error"] == {
        "reason_code": "XSS_BROWSER_BLOCKED_REQUESTS",
        "blocked_requests": 2,
        "blocked_request_paths": ["[redacted-path]"],
        "blocked_reason_counts": {"request_limit": 1, "other_origin": 1},
        "blocked_resource_types": {"font": 1, "stylesheet": 1},
        "blocked_other_origins": ["https://cdn.example.invalid"],
        "requests_seen": 3,
    }
    assert summary["verdict"] == "REVIEW"


@pytest.mark.usefixtures("in_process_model_config")
def test_skipped_first_template_keeps_later_browser_error(
    tmp_path: Path, monkeypatch
) -> None:
    def respond(request: httpx.Request) -> httpx.Response:
        value = parse_qs(urlsplit(str(request.url)).query)["q"][0]
        return httpx.Response(
            200, text=f"<html><body>{escape(value)}</body></html>",
            headers={"content-type": "text/html"},
        )

    original_tools = cli_module.default_tools

    def offline_tools(store, limits, **kwargs):
        return original_tools(store, limits, transport=httpx.MockTransport(respond), **kwargs)

    fail_probe = False

    def observe(request: BrowserObservationRequest) -> BrowserObservationResult:
        is_probe = "__xss_probe_" in request.display_url
        if fail_probe and is_probe:
            raise RuntimeError("simulated browser failure")
        return BrowserObservationResult(
            observation_complete=True,
            render_mode="text" if is_probe else "undetermined",
            literal_value_visible=is_probe,
            dom_element_created=False,
            probe_executed=False,
            reproduced_after_reload=True,
            probe_before_render=None,
            probe_after_render=None,
            probe_after_reload=None,
            requests_seen=2,
            observation_window_ms=1000,
        )

    monkeypatch.setattr(cli_module, "default_tools", offline_tools)
    monkeypatch.setattr(cli_module, "_bounded_browser", observe)
    args = argparse.Namespace(
        url="https://site.test/search?q=hello", parameter="q", mode="reflected",
        characterize_impact=False, impact_max_cases=0, max_probes=1,
        payload_portfolio="core", raw_request_clipboard=False,
        raw_request_stdin=False, capture_phpsessid_proxy=False,
    )
    options = {
        "clean_target": "https://site.test/search",
        "allowed_host": "site.test:443",
        "target_path": "/search",
        "input_location": "query",
        "browser_asset_paths": (), "browser_read_paths": (),
        "browser_query_paths": (), "versioned_font_paths": (),
        "external_static_origins": (), "marker_prefix": "",
        "auth_store": None, "auth_context_id": "",
    }
    first = cli_module._run_attempt(args, run_dir=tmp_path / "first", **options)
    assert first["verdict"] == "PASS"
    args.skip_template_ids = tuple(first["probe_plan"]["attempted_template_ids"])
    fail_probe = True
    second = cli_module._run_attempt(args, run_dir=tmp_path / "second", **options)
    assert second["tool_statuses"]["browser_2"] == "error"
    assert second["browser_error"]["reason_code"] == "XSS_BROWSER_RUNTIME_ERROR"
    assert second["verdict"] == "REVIEW"


def test_review_plan_records_review_without_payload() -> None:
    flow = XssFlow("https://example.invalid/search?q=hello", "q", "reflected")
    flow.step = 3
    response = flow.complete([_plan_message(False)], [])
    assert flow.payload_attempted is False
    assert response.message.tool_calls[0].name == "xss_verify_reflected"
    assert response.message.tool_calls[0].arguments["probe_call_id"] == "marker"


def test_repeat_safety_ack_required_before_network() -> None:
    with pytest.raises(SystemExit) as result:
        main(["--url", "https://example.invalid/search?q=hello", "--parameter", "q"])
    assert result.value.code == 2


def test_dom_query_cli_requires_dom_mode() -> None:
    with pytest.raises(SystemExit) as result:
        main(
            [
                "--url",
                "https://example.invalid/search?q=hello",
                "--parameter",
                "q",
                "--dom-input",
                "query",
                "--repeat-safe",
            ]
        )
    assert result.value.code == 2


def test_browser_asset_paths_are_exact_and_separate_from_http_probe_scope() -> None:
    assets = _browser_asset_paths(
        ["/static/css/main.css", "/static/js/app.js", "/static/css/main.css", "/app"],
        "/app",
    )
    assert assets == ("/static/css/main.css", "/static/js/app.js")
    http_policy = PolicyConfig(
        allowed_hosts=("example.invalid:80",), allowed_url_paths=("/app",)
    )
    browser_policy = _browser_policy(http_policy, "/app", assets)
    asset_url = "http://example.invalid/static/js/app.js"
    assert http_policy.url_scope_error("url", asset_url) is not None
    assert browser_policy.url_scope_error("url", asset_url) is None
    assert browser_policy.url_scope_error("url", "http://other.invalid/static/js/app.js")
    assert browser_policy.url_scope_error("url", "http://example.invalid/static/js/other.js")


def test_reflected_browser_recovery_rejects_unapproved_queryful_subrequests() -> None:
    display_url = "https://example.invalid/search?q=probe"
    origin = ("https", "example.invalid", 443)
    recovered_path = _diagnostic_path(
        "https://example.invalid/static/logo.png?op=write", origin
    )
    assert recovered_path == "/static/logo.png"
    assert _recoverable_browser_assets(
        {
            "reason_code": "XSS_BROWSER_BLOCKED_REQUESTS",
            "blocked_requests": 1,
            "blocked_reason_counts": {"path_not_allowed": 1},
            "blocked_resource_types": {"image": 1},
            "blocked_request_paths": [recovered_path],
        },
        (),
        "/search",
    ) == (recovered_path,)
    policy = _browser_policy(
        PolicyConfig(
            allowed_hosts=("example.invalid:443",),
            allowed_url_paths=("/search",),
        ),
        "/search",
        (recovered_path,),
    )
    request = BrowserObservationRequest(
        display_url=display_url,
        probe_id="__xss_probe_12345678",
        observed_value="probe",
        policy=policy,
        exact_display_or_queryless_get=True,
        repeat_safe_query_rules=(("/search", ("q",)),),
    )
    assert _browser_block_reason(request, display_url, "GET", origin, "document") is None
    assert _browser_block_reason(
        request, "https://example.invalid/search?q=other", "GET", origin, "fetch"
    ) is None
    assert _browser_block_reason(
        request, "https://example.invalid/search?action=write", "GET", origin, "fetch"
    ) == "query_not_allowed"
    assert _browser_block_reason(
        request, "https://example.invalid/static/logo.png?op=write", "GET", origin,
        "image",
    ) == "query_not_allowed"
    assert _browser_block_reason(
        request, "https://example.invalid/static/logo.png", "GET", origin, "image"
    ) is None
    fragment_request = BrowserObservationRequest(
        display_url="https://example.invalid/search?page=1#q=probe",
        probe_id="__xss_probe_12345678",
        observed_value="probe",
        policy=policy,
        exact_display_or_queryless_get=True,
        repeat_safe_query_rules=(("/search", ("page",)),),
    )
    assert _browser_block_reason(
        fragment_request, "https://example.invalid/search?page=1", "GET", origin,
        "document",
    ) is None
    assert _browser_block_reason(
        fragment_request, "https://example.invalid/search?page=2", "GET", origin,
        "fetch",
    ) is None


def test_exact_versioned_font_exception_is_limited_to_get_font() -> None:
    font_path = "/fonts/fontawesome-webfont.woff2"
    approved = f"{font_path}?v=4.7.0"
    assert _browser_versioned_font_paths([approved, approved], (font_path,)) == (approved,)
    for invalid in (
        f"{font_path}?v=4.7.0&action=write",
        f"{font_path}?%76=4.7.0",
        f"{font_path}?v=４.7.0",
        f"{font_path}?v=4.7.0#fragment",
        f"https://example.invalid{approved}",
        "/fonts/other.woff2?v=4.7.0",
    ):
        with pytest.raises(ValueError):
            _browser_versioned_font_paths([invalid], (font_path,))
    with pytest.raises(ValueError):
        _browser_versioned_font_paths([approved] * 9, (font_path,))

    display_url = "https://example.invalid/search?q=probe"
    origin = ("https", "example.invalid", 443)
    policy = _browser_policy(
        PolicyConfig(
            allowed_hosts=("example.invalid:443",),
            allowed_url_paths=("/search",),
        ),
        "/search",
        (font_path,),
    )
    request = BrowserObservationRequest(
        display_url=display_url,
        probe_id="__xss_probe_12345678",
        observed_value="probe",
        policy=policy,
        exact_display_or_queryless_get=True,
        versioned_font_paths=(approved,),
    )
    assert _browser_block_reason(
        request, "https://example.invalid" + approved, "GET", origin, "font"
    ) is None
    for target, method, kind in (
        ("https://example.invalid" + font_path + "?v=4.7.1", "GET", "font"),
        ("https://example.invalid" + approved + "&action=write", "GET", "font"),
        ("https://example.invalid" + approved, "GET", "fetch"),
        ("https://example.invalid" + approved, "GET", "script"),
        ("https://example.invalid" + approved, "POST", "font"),
        ("https://other.invalid" + approved, "GET", "font"),
    ):
        assert _browser_block_reason(request, target, method, origin, kind) is not None


@pytest.mark.parametrize(
    "path",
    [
        "relative.js",
        "https://example.invalid/static/app.js",
        "//other.invalid/app.js",
        "/static/*",
        "/static/**",
        "/static/app.js?version=1",
        "/static/app.js#fragment",
        "/static/../admin",
        "/static/./app.js",
        "/static/%2e%2e/admin",
        "/static//app.js",
        "/static\\app.js",
        "/static/\x00app.js",
        "/static/ app.js",
    ],
)
def test_browser_asset_path_rejects_ambiguous_or_broad_values(path: str) -> None:
    with pytest.raises(ValueError):
        _browser_asset_paths([path], "/app")


def test_browser_asset_path_limit() -> None:
    with pytest.raises(ValueError):
        _browser_asset_paths([f"/static/{index}.js" for index in range(65)], "/app")


def test_external_static_origin_cli_requires_exact_https_origin() -> None:
    assert _browser_external_static_origins(
        ["https://fonts.googleapis.com", "https://fonts.gstatic.com"],
        "https://example.invalid/app",
    ) == ("https://fonts.googleapis.com", "https://fonts.gstatic.com")
    for invalid in (
        "http://fonts.googleapis.com",
        "https://fonts.googleapis.com/css2",
        "https://fonts.googleapis.com?x=1",
        "https://user@fonts.googleapis.com",
        "https://localhost",
    ):
        with pytest.raises(ValueError):
            _browser_external_static_origins([invalid], "https://example.invalid/app")
    with pytest.raises(ValueError):
        _browser_external_static_origins(
            [f"https://cdn{index}.example.invalid" for index in range(5)],
            "https://example.invalid/app",
        )
    with pytest.raises(ValueError, match="target origin"):
        _browser_external_static_origins(
            ["https://example.invalid"], "https://example.invalid:443/app"
        )


def test_browser_asset_manifest_stays_under_work_and_uses_exact_paths(
    tmp_path, monkeypatch
) -> None:
    monkeypatch.chdir(tmp_path)
    work = tmp_path / "work"
    work.mkdir()
    manifest = work / "assets.txt"
    manifest.write_text("/static/a.css\n/static/b.js\n", encoding="utf-8")
    assert _browser_asset_manifest(manifest) == ["/static/a.css", "/static/b.js"]
    assert _browser_asset_paths(_browser_asset_manifest(manifest), "/app") == (
        "/static/a.css",
        "/static/b.js",
    )
    outside = tmp_path / "outside.txt"
    outside.write_text("/static/secret.js\n", encoding="utf-8")
    with pytest.raises(ValueError):
        _browser_asset_manifest(outside)
    shortcut = work / "shortcut.txt"
    shortcut.symlink_to(outside)
    with pytest.raises(ValueError):
        _browser_asset_manifest(shortcut)


def test_browser_asset_path_rejects_nonstatic_action() -> None:
    with pytest.raises(ValueError):
        _browser_asset_paths(["/logout"], "/app")


def test_browser_dynamic_read_paths_require_exact_operator_declaration() -> None:
    assert _browser_repeat_safe_read_paths(["/api/status", "/api/status"], "/search") == (
        "/api/status",
    )
    for path in ("/search", "/api/**", "/api/status?token=1", "/static/app.js", "//api/status"):
        with pytest.raises(ValueError):
            _browser_repeat_safe_read_paths([path], "/search")
    with pytest.raises(ValueError):
        _browser_repeat_safe_read_paths([f"/api/{i}" for i in range(9)], "/search")


def test_browser_query_read_path_is_bounded_to_get_same_origin_and_exact_path() -> None:
    origin = ("https", "example.invalid", 443)
    request = BrowserObservationRequest(
        display_url="https://example.invalid/search#q=probe",
        probe_id="__xss_probe_12345678",
        observed_value="probe",
        policy=PolicyConfig(
            allowed_hosts=("example.invalid:443",),
            allowed_url_paths=("/search",),
        ),
        repeat_safe_query_rules=(("/faqs", ("keyword",)),),
        exact_display_or_queryless_get=True,
    )
    url = "https://example.invalid/faqs?keyword=probe"
    assert _browser_block_reason(request, url, "GET", origin, "fetch") is None
    assert _browser_block_reason(
        request, "https://example.invalid/faqs?action=delete", "GET", origin, "fetch"
    ) == "query_not_allowed"
    assert _browser_block_reason(request, url, "POST", origin, "fetch") == "non_read_method"
    assert _browser_block_reason(
        request, "https://elsewhere.invalid/faqs?keyword=probe", "GET", origin, "fetch"
    ) == "other_origin"
    assert _browser_block_reason(
        request, "https://example.invalid/other?keyword=probe", "GET", origin, "fetch"
    ) == "query_not_allowed"
    assert _browser_block_reason(
        request, "https://example.invalid/faqs?keyword=" + "a" * 513,
        "GET", origin, "fetch",
    ) == "query_not_allowed"


def test_review_recovery_only_adds_unambiguous_same_origin_static_assets() -> None:
    eligible = {
        "reason_code": "XSS_BROWSER_BLOCKED_REQUESTS",
        "blocked_requests": 2,
        "blocked_reason_counts": {"path_not_allowed": 2},
        "blocked_resource_types": {"image": 1, "font": 1},
        "blocked_request_paths": ["/static/logo.png", "/static/font.woff2"],
    }
    assert _recoverable_browser_assets(eligible, (), "/search") == (
        "/static/logo.png", "/static/font.woff2"
    )
    assert _recoverable_browser_assets(eligible, ("/static/logo.png",), "/search") == (
        "/static/font.woff2",
    )
    for changed in (
        {**eligible, "blocked_reason_counts": {"path_not_allowed": 1, "other_origin": 1}},
        {**eligible, "blocked_resource_types": {"image": 1, "script": 1}},
        {**eligible, "blocked_request_paths": ["/logout", "/static/font.woff2"]},
        {**eligible, "blocked_request_paths": ["/static/logo.png?x=1"]},
        {**eligible, "blocked_other_origins": ["https://cdn.example.invalid"]},
        {**eligible, "blocked_request_paths": [f"/static/{i}.png" for i in range(12)]},
    ):
        assert _recoverable_browser_assets(changed, (), "/search") == ()


def test_cli_requires_opt_in_before_expanding_browser_paths(tmp_path, monkeypatch, capsys) -> None:
    attempts: list[tuple[str, ...]] = []

    def fake_attempt(args, **kwargs):
        attempts.append(kwargs["browser_asset_paths"])
        return {
            "verdict": "REVIEW",
            "reason_code": "XSS_EVIDENCE_INCOMPLETE",
            "stop_reason": "completed",
            "browser_error": {
                "reason_code": "XSS_BROWSER_BLOCKED_REQUESTS",
                "blocked_requests": 1,
                "blocked_reason_counts": {"path_not_allowed": 1},
                "blocked_resource_types": {"image": 1},
                "blocked_request_paths": ["/static/logo.png"],
            },
            "artifacts": {},
                "probe_request_count": 0,
        }

    monkeypatch.setattr(cli_module, "_run_attempt", fake_attempt)
    assert main(
        [
            "--url", "https://example.invalid/search?q=hello",
            "--parameter", "q",
            "--repeat-safe",
            "--out-dir", str(tmp_path),
        ]
    ) == 0
    summary = json.loads(capsys.readouterr().out)
    assert attempts == [()]
    assert summary["recovery"]["action"] == "review_requires_operator"


def test_browser_asset_cli_rejects_wildcard_before_network() -> None:
    with pytest.raises(SystemExit) as result:
        main(
            [
                "--url",
                "http://example.invalid/app?q=hello",
                "--parameter",
                "q",
                "--repeat-safe",
                "--browser-asset-path",
                "/static/**",
            ]
        )
    assert result.value.code == 2


@pytest.mark.usefixtures("in_process_model_config")
def test_cli_retries_review_for_exact_static_asset_then_verifies(
    tmp_path, monkeypatch, capsys
) -> None:
    sent: list[str] = []

    def respond(request: httpx.Request) -> httpx.Response:
        sent.append(str(request.url))
        value = parse_qs(urlsplit(str(request.url)).query)["q"][0]
        return httpx.Response(
            200,
            text=f'<html><body><input value="{value}"></body></html>',
            headers={"content-type": "text/html"},
        )

    def observe(request: BrowserObservationRequest) -> BrowserObservationResult:
        if "/static/logo.png" not in request.policy.allowed_url_paths:
            return BrowserObservationResult(
                observation_complete=True,
                render_mode="undetermined",
                literal_value_visible=False,
                dom_element_created=False,
                probe_executed=False,
                reproduced_after_reload=True,
                probe_before_render=None,
                probe_after_render=None,
                probe_after_reload=None,
                requests_seen=2,
                observation_window_ms=1000,
                blocked_requests=1,
                blocked_request_paths=("/static/logo.png",),
                blocked_reason_counts=(("path_not_allowed", 1),),
                blocked_resource_types=(("image", 1),),
            )
        executed = request.probe_id in request.display_url
        return BrowserObservationResult(
            observation_complete=True,
            render_mode="html" if executed else "undetermined",
            literal_value_visible=False,
            dom_element_created=executed,
            probe_executed=executed,
            reproduced_after_reload=True,
            probe_before_render=None,
            probe_after_render=1 if executed else None,
            probe_after_reload=1 if executed else None,
            requests_seen=2,
            observation_window_ms=2000,
        )

    original_tools = cli_module.default_tools

    def offline_tools(store, limits, **kwargs):
        return original_tools(store, limits, transport=httpx.MockTransport(respond), **kwargs)

    monkeypatch.setattr(cli_module, "default_tools", offline_tools)
    monkeypatch.setattr(cli_module, "_bounded_browser", observe)
    assert main(
        [
            "--url", "https://example.invalid/search?q=hello",
            "--parameter", "q",
            "--repeat-safe",
            "--auto-static-recovery",
            "--out-dir", str(tmp_path),
        ]
    ) == 0
    summary = json.loads(capsys.readouterr().out)
    assert summary["verdict"] == "FAIL"
    assert summary["recovery"]["attempt_count"] == 2
    assert summary["recovery"]["history"][0]["verdict"] == "REVIEW"
    assert summary["recovery"]["history"][0]["added_asset_paths"] == ["/static/logo.png"]
    assert summary["recovery"]["history"][1]["verdict"] == "FAIL"
    assert summary["browser_asset_paths"] == ["/static/logo.png"]
    assert len(sent) == 6
    assert len({item["summary"] for item in summary["recovery"]["history"]}) == 2
    assert all(Path(item["summary"]).is_file() for item in summary["recovery"]["history"])


@pytest.mark.usefixtures("in_process_model_config")
def test_cli_stops_review_after_bounded_static_asset_retries(
    tmp_path, monkeypatch, capsys
) -> None:
    sent: list[str] = []

    def respond(request: httpx.Request) -> httpx.Response:
        sent.append(str(request.url))
        value = parse_qs(urlsplit(str(request.url)).query)["q"][0]
        return httpx.Response(
            200,
            text=f'<html><body><input value="{value}"></body></html>',
            headers={"content-type": "text/html"},
        )

    def observe(request: BrowserObservationRequest) -> BrowserObservationResult:
        next_path = f"/static/{len(request.policy.allowed_url_paths)}.png"
        return BrowserObservationResult(
            observation_complete=True,
            render_mode="undetermined",
            literal_value_visible=False,
            dom_element_created=False,
            probe_executed=False,
            reproduced_after_reload=True,
            probe_before_render=None,
            probe_after_render=None,
            probe_after_reload=None,
            requests_seen=2,
            observation_window_ms=1000,
            blocked_requests=1,
            blocked_request_paths=(next_path,),
            blocked_reason_counts=(("path_not_allowed", 1),),
            blocked_resource_types=(("image", 1),),
        )

    original_tools = cli_module.default_tools

    def offline_tools(store, limits, **kwargs):
        return original_tools(store, limits, transport=httpx.MockTransport(respond), **kwargs)

    monkeypatch.setattr(cli_module, "default_tools", offline_tools)
    monkeypatch.setattr(cli_module, "_bounded_browser", observe)
    assert main(
        [
            "--url", "https://example.invalid/search?q=hello",
            "--parameter", "q",
            "--repeat-safe",
            "--auto-static-recovery",
            "--out-dir", str(tmp_path),
        ]
    ) == 0
    summary = json.loads(capsys.readouterr().out)
    assert summary["verdict"] == "REVIEW"
    assert summary["recovery"]["attempt_count"] == 3
    assert summary["recovery"]["action"] == "review_retry_limit"
    assert len(sent) == 9


def test_full_reflected_flow_uses_harness_tools_and_links_evidence(tmp_path) -> None:
    origin = "http://example.invalid"
    target = origin + "/search"
    sent: list[str] = []
    observed: list[str] = []

    def respond(request: httpx.Request) -> httpx.Response:
        sent.append(str(request.url))
        value = parse_qs(urlsplit(str(request.url)).query)["q"][0]
        return httpx.Response(200, text=value, headers={"content-type": "text/html"})

    def observe(request: BrowserObservationRequest) -> BrowserObservationResult:
        observed.append(request.display_url)
        executed = "<script>" in request.display_url or "%3Cscript%3E" in request.display_url
        return BrowserObservationResult(
            observation_complete=True,
            render_mode="html" if executed else "text",
            literal_value_visible=False,
            dom_element_created=executed,
            probe_executed=executed,
            reproduced_after_reload=True,
            probe_before_render=None,
            probe_after_render=1 if executed else None,
            probe_after_reload=1 if executed else None,
            requests_seen=2,
            observation_window_ms=2000,
        )

    flow = XssFlow(target + "?q=old", "q", "reflected")
    store = TransactionStore()
    observations = XssObservationStore()
    policy = PolicyConfig(
        allowed_hosts=("example.invalid:80",),
        allowed_url_paths=("/search",),
        repeat_safe_get_targets=(target,),
    )
    config = HarnessConfig(
        capture_model_exchanges=False,
        loop=LoopLimits(max_steps=7, max_tool_calls=6, stop_after_findings=1),
        tools=ToolLimits(timeout_s=30),
        policy=policy,
        log_dir=tmp_path,
    )
    tools = default_tools(
        store,
        config.tools,
        transport=httpx.MockTransport(respond),
        xss_observations=observations,
        xss_live_browser=True,
        xss_browser_policy=policy,
        xss_browser_observer=observe,
    )
    output = Harness(
        config,
        model=flow,
        tools=tools,
        store=store,
        xss_observations=observations,
    ).run(
        "Check one URL with a fixed request budget",
        scan_check="reflected_xss",
        scan_target=target,
    )

    assert len(sent) == 3
    assert all(urlsplit(url).path == "/search" for url in sent)
    assert len(observed) == 2
    assert output.result.findings[0].verdict is Verdict.FAIL
    assert [item.call_id for item in output.result.findings[0].evidence] == [
        "baseline",
        "probe",
        "browser",
    ]


def test_quoted_input_value_reflected_flow_reaches_browser_and_verifier(tmp_path) -> None:
    target = "http://example.invalid/search"
    sent: list[str] = []
    observed: list[str] = []

    def respond(request: httpx.Request) -> httpx.Response:
        sent.append(str(request.url))
        value = parse_qs(urlsplit(str(request.url)).query)["q"][0]
        return httpx.Response(
            200,
            text=f'<html><body><input value="{value}"></body></html>',
            headers={"content-type": "text/html"},
        )

    def observe(request: BrowserObservationRequest) -> BrowserObservationResult:
        observed.append(request.display_url)
        executed = request.probe_id in request.display_url
        return BrowserObservationResult(
            observation_complete=True,
            render_mode="html" if executed else "undetermined",
            literal_value_visible=False,
            dom_element_created=executed,
            probe_executed=executed,
            reproduced_after_reload=True,
            probe_before_render=None,
            probe_after_render=1 if executed else None,
            probe_after_reload=1 if executed else None,
            requests_seen=2,
            observation_window_ms=2000,
        )

    flow = XssFlow(target + "?q=old", "q", "reflected")
    store = TransactionStore()
    observations = XssObservationStore()
    policy = PolicyConfig(
        allowed_hosts=("example.invalid:80",),
        allowed_url_paths=("/search",),
        repeat_safe_get_targets=(target,),
    )
    config = HarnessConfig(
        capture_model_exchanges=False,
        loop=LoopLimits(max_steps=7, max_tool_calls=6, stop_after_findings=1),
        tools=ToolLimits(timeout_s=30),
        policy=policy,
        log_dir=tmp_path,
    )
    tools = default_tools(
        store,
        config.tools,
        transport=httpx.MockTransport(respond),
        xss_observations=observations,
        xss_live_browser=True,
        xss_browser_policy=policy,
        xss_browser_observer=observe,
    )
    output = Harness(
        config,
        model=flow,
        tools=tools,
        store=store,
        xss_observations=observations,
    ).run("Check quoted input reflection", scan_check="reflected_xss", scan_target=target)

    assert flow.plan["plan_status"] == "ready"
    assert flow.plan["probes"][0]["template_id"] == (
        "input_value_double_img_onerror_variable_v1"
    )
    assert len(sent) == 3
    assert len(observed) == 2
    assert output.result.findings[0].verdict is Verdict.FAIL


@pytest.mark.usefixtures("in_process_model_config")
@pytest.mark.parametrize(("max_cases", "expected_trials"), [(3, 3), (5, 4)])
def test_cli_characterizes_only_after_verified_fail_with_linked_trials(
    tmp_path, monkeypatch, capsys, max_cases: int, expected_trials: int
) -> None:
    sent: list[str] = []

    def respond(request: httpx.Request) -> httpx.Response:
        sent.append(str(request.url))
        value = parse_qs(urlsplit(str(request.url)).query)["q"][0]
        return httpx.Response(
            200,
            text=f'<html><body><input value="{value}"></body></html>',
            headers={"content-type": "text/html"},
        )

    def observe(request: BrowserObservationRequest) -> BrowserObservationResult:
        assert request.repeat_safe_read_paths == ("/api/status",)
        assert request.exact_display_or_queryless_get is True
        assert request.versioned_font_paths == (
            "/fonts/fontawesome-webfont.woff2?v=4.7.0",
        )
        active = request.probe_id in request.display_url
        payload = parse_qs(urlsplit(request.display_url).query)["q"][0]
        if not active:
            value = None
        elif "document.cookie" in payload:
            value = False
        elif "document.documentElement" in payload or "fetch(" in payload:
            value = True
        else:
            value = 1
        return BrowserObservationResult(
            observation_complete=True,
            render_mode="html" if active else "undetermined",
            literal_value_visible=False,
            dom_element_created=active,
            probe_executed=active,
            reproduced_after_reload=True,
            probe_before_render=None,
            probe_after_render=value,
            probe_after_reload=value,
            requests_seen=2,
            observation_window_ms=2000,
        )

    original_tools = cli_module.default_tools

    def offline_tools(store, limits, **kwargs):
        return original_tools(store, limits, transport=httpx.MockTransport(respond), **kwargs)

    monkeypatch.setattr(cli_module, "default_tools", offline_tools)
    monkeypatch.setattr(cli_module, "_bounded_browser", observe)
    assert main(
        [
            "--url", "https://example.invalid/search?q=hello",
            "--parameter", "q",
            "--repeat-safe",
            "--characterize-impact",
            "--impact-max-cases", str(max_cases),
            "--browser-repeat-safe-read-path", "/api/status",
            "--browser-asset-path", "/fonts/fontawesome-webfont.woff2",
            "--browser-versioned-font-path",
            "/fonts/fontawesome-webfont.woff2?v=4.7.0",
            "--out-dir", str(tmp_path),
        ]
    ) == 0
    summary = json.loads(capsys.readouterr().out)
    assert summary["verdict"] == "FAIL"
    assert summary["browser_repeat_safe_read_paths"] == ["/api/status"]
    assert summary["browser_versioned_font_paths"] == [
        "/fonts/fontawesome-webfont.woff2?v=4.7.0"
    ]
    impact = summary["impact_characterization"]
    assert impact["assessment"] == "bounded_browser_capabilities"
    assert len(impact["cases"]) == expected_trials
    assert {case["status"] for case in impact["cases"]} == {"OBSERVED", "NOT_OBSERVED"}
    assert all(len(case["evidence_call_ids"]) == 2 for case in impact["cases"])
    assert len(sent) == 3 + expected_trials
    assert summary["tool_statuses"]["cap_plan"] == "ok"
    assert summary["tool_statuses"]["cap_summary"] == "ok"
    assert "Cookie:" not in json.dumps(summary)


@pytest.mark.usefixtures("in_process_model_config")
def test_cli_skips_impact_profile_when_xss_is_review(tmp_path, monkeypatch, capsys) -> None:
    def respond(request: httpx.Request) -> httpx.Response:
        return httpx.Response(
            200,
            text="<html><body>no reflection</body></html>",
            headers={"content-type": "text/html"},
        )

    original_tools = cli_module.default_tools

    def offline_tools(store, limits, **kwargs):
        return original_tools(store, limits, transport=httpx.MockTransport(respond), **kwargs)

    monkeypatch.setattr(cli_module, "default_tools", offline_tools)
    assert main(
        [
            "--url", "https://example.invalid/search?q=hello",
            "--parameter", "q",
            "--repeat-safe",
            "--characterize-impact",
            "--out-dir", str(tmp_path),
        ]
    ) == 0
    summary = json.loads(capsys.readouterr().out)
    assert summary["verdict"] == "REVIEW"
    assert summary["impact_characterization"]["status"] == "NOT_RUN"
    assert summary["impact_characterization"]["reason_code"] == "XSS_NOT_CONFIRMED"
    assert "cap_plan" not in summary["tool_statuses"]


def test_full_dom_fragment_flow_uses_harness_tools_and_links_evidence(tmp_path) -> None:
    target = "http://example.invalid/app"
    sent: list[str] = []
    observed: list[str] = []

    def respond(request: httpx.Request) -> httpx.Response:
        sent.append(str(request.url))
        return httpx.Response(
            200,
            text="<html><body><div id='result'></div></body></html>",
            headers={"content-type": "text/html"},
        )

    def observe(request: BrowserObservationRequest) -> BrowserObservationResult:
        observed.append(request.display_url)
        executed = request.probe_id in request.display_url
        return BrowserObservationResult(
            observation_complete=True,
            render_mode="html" if executed else "undetermined",
            literal_value_visible=False,
            dom_element_created=executed,
            probe_executed=executed,
            reproduced_after_reload=True,
            probe_before_render=None,
            probe_after_render=1 if executed else None,
            probe_after_reload=1 if executed else None,
            requests_seen=2,
            observation_window_ms=2000,
        )

    flow = XssFlow(target + "?lang=ko#/view?input=hello", "input", "dom")
    store = TransactionStore()
    observations = XssObservationStore()
    policy = PolicyConfig(
        allowed_hosts=("example.invalid:80",),
        allowed_url_paths=("/app",),
        repeat_safe_get_targets=(target,),
    )
    config = HarnessConfig(
        capture_model_exchanges=False,
        loop=LoopLimits(max_steps=7, max_tool_calls=6, stop_after_findings=1),
        tools=ToolLimits(timeout_s=30),
        policy=policy,
        log_dir=tmp_path,
    )
    tools = default_tools(
        store,
        config.tools,
        transport=httpx.MockTransport(respond),
        xss_observations=observations,
        xss_live_browser=True,
        xss_browser_policy=policy,
        xss_browser_observer=observe,
    )
    output = Harness(
        config,
        model=flow,
        tools=tools,
        store=store,
        xss_observations=observations,
    ).run(
        "Check one fragment-query input with a fixed request budget",
        scan_check="dom_xss",
        scan_target=target,
    )

    assert len(sent) == 3
    assert all(urlsplit(url).path == "/app" for url in sent)
    assert len(observed) == 2
    assert output.result.findings[0].verdict is Verdict.FAIL
    assert output.result.findings[0].check == "dom_xss"
    assert [item.call_id for item in output.result.findings[0].evidence] == [
        "baseline",
        "probe",
        "browser",
    ]


def test_full_dom_query_flow_uses_harness_tools_and_links_evidence(tmp_path) -> None:
    target = "http://example.invalid/app"
    sent: list[str] = []
    observed: list[str] = []

    def respond(request: httpx.Request) -> httpx.Response:
        sent.append(str(request.url))
        return httpx.Response(
            200,
            text="<html><body><div id='result'></div></body></html>",
            headers={"content-type": "text/html"},
        )

    def observe(request: BrowserObservationRequest) -> BrowserObservationResult:
        observed.append(request.display_url)
        executed = request.probe_id in request.display_url
        return BrowserObservationResult(
            observation_complete=True,
            render_mode="html" if executed else "undetermined",
            literal_value_visible=False,
            dom_element_created=executed,
            probe_executed=executed,
            reproduced_after_reload=True,
            probe_before_render=None,
            probe_after_render=1 if executed else None,
            probe_after_reload=1 if executed else None,
            requests_seen=2,
            observation_window_ms=2000,
        )

    flow = XssFlow(target + "?lang=ko&input=hello", "input", "dom", "query")
    store = TransactionStore()
    observations = XssObservationStore()
    policy = PolicyConfig(
        allowed_hosts=("example.invalid:80",),
        allowed_url_paths=("/app",),
        repeat_safe_get_targets=(target,),
    )
    config = HarnessConfig(
        capture_model_exchanges=False,
        loop=LoopLimits(max_steps=7, max_tool_calls=6, stop_after_findings=1),
        tools=ToolLimits(timeout_s=30),
        policy=policy,
        log_dir=tmp_path,
    )
    tools = default_tools(
        store,
        config.tools,
        transport=httpx.MockTransport(respond),
        xss_observations=observations,
        xss_live_browser=True,
        xss_browser_policy=policy,
        xss_browser_observer=observe,
    )
    output = Harness(
        config,
        model=flow,
        tools=tools,
        store=store,
        xss_observations=observations,
    ).run(
        "Check one DOM query input with a fixed request budget",
        scan_check="dom_xss",
        scan_target=target,
    )

    assert len(sent) == 3
    assert all(urlsplit(url).path == "/app" for url in sent)
    assert len(observed) == 2
    assert output.result.findings[0].verdict is Verdict.FAIL
    assert output.result.findings[0].check == "dom_xss"
    assert [item.call_id for item in output.result.findings[0].evidence] == [
        "baseline",
        "probe",
        "browser",
    ]
