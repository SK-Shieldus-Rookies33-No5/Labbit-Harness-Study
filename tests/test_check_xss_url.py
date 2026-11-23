"""The generic XSS URL runner must stay scoped and fail closed before network use."""

from __future__ import annotations

import json
from urllib.parse import parse_qs, urlsplit

import httpx
import pytest

from base_harness.app import Harness
from base_harness.config import HarnessConfig, LoopLimits, PolicyConfig, ToolLimits
from base_harness.tools.builtin import XssObservationStore, default_tools
from base_harness.tools.builtin.xss.browser_runtime import (
    BrowserObservationRequest,
    BrowserObservationResult,
)
from base_harness.tools.transactions import TransactionStore
from base_harness.types import Message, Verdict
from examples.check_xss_url import (
    XssFlow,
    _browser_asset_paths,
    _browser_policy,
    _planned_request_matches,
    _replace_query,
    _target,
    main,
)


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
        _browser_asset_paths([f"/static/{index}.js" for index in range(13)], "/app")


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
