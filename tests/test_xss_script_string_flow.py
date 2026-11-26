"""A linked JS-string runtime proof survives independent scan report validation."""

from __future__ import annotations

import argparse
import json
from functools import partial
from pathlib import Path
from urllib.parse import parse_qs, urlsplit

import httpx
import pytest

import base_harness.app as app_module
import examples.check_xss_url as url_runner
from base_harness.app import Harness
from base_harness.config import HarnessConfig, LoopLimits, PolicyConfig, ToolLimits
from base_harness.model import ScriptedClient
from base_harness.tools.builtin import XssObservationStore, default_tools
from base_harness.tools.builtin.xss.browser_runtime import BrowserObservationResult
from base_harness.tools.transactions import TransactionStore
from base_harness.types import FinishReason, Message, ModelResponse, ScanRequest, ToolCall

BASE = "https://site.test/noticeview.php"
PROBE_ID = "__xss_probe_123456789abc"
ORIGINAL = "17"
VALUE = (
    f"{ORIGINAL}';}}window.{PROBE_ID}=1;"
    f"function __harness_resume_{PROBE_ID}(){{var _='"
)
BASELINE_URL = f"{BASE}?board_id={ORIGINAL}"


@pytest.fixture
def in_process_model_config(monkeypatch: pytest.MonkeyPatch) -> None:
    config = partial(url_runner.HarnessConfig, capture_model_exchanges=False)
    monkeypatch.setattr(url_runner, "HarnessConfig", config)


def _call(call_id: str, name: str, arguments: dict) -> ModelResponse:
    return ModelResponse(
        Message("assistant", tool_calls=(ToolCall(call_id, name, arguments),)),
        FinishReason.TOOL_CALLS,
    )


def _run(tmp_path: Path, *, execute: bool = True, value: str = VALUE) -> dict:
    visits = []
    probe_url = str(httpx.URL(BASE, params={"board_id": value}))

    def respond(request: httpx.Request) -> httpx.Response:
        value = parse_qs(urlsplit(str(request.url)).query)["board_id"][0]
        html = (
            "<html><script>function fnEdit(_board_id){ "
            "document.location.href = 'noticeedit.php?board_id=' + '"
            f"{value}'; }}"
            "</script></html>"
        )
        return httpx.Response(200, text=html, headers={"Content-Type": "text/html"})

    def observe(request) -> BrowserObservationResult:
        visits.append(request)
        active = len(visits) == 2 and execute
        return BrowserObservationResult(
            observation_complete=True,
            render_mode="undetermined",
            literal_value_visible=False,
            dom_element_created=False,
            probe_executed=active,
            reproduced_after_reload=True,
            probe_before_render=None,
            probe_after_render=1 if active else None,
            probe_after_reload=1 if active else None,
            requests_seen=2,
            observation_window_ms=1000,
        )

    model = ScriptedClient(
        [
            _call("baseline", "http_request", {"url": BASELINE_URL}),
            _call("probe", "http_request", {"url": probe_url}),
            _call(
                "browser",
                "xss_browser_probe",
                {
                    "baseline_call_id": "baseline",
                    "probe_call_id": "probe",
                    "mode": "reflected",
                    "probe_id": PROBE_ID,
                    "parameter": "board_id",
                },
            ),
            _call(
                "verify",
                "xss_verify_reflected",
                {
                    "baseline_call_id": "baseline",
                    "probe_call_id": "probe",
                    "observation_call_id": "browser",
                    "probe_id": PROBE_ID,
                    "parameter": "board_id",
                },
            ),
            ModelResponse(Message("assistant", "done"), FinishReason.STOP),
        ]
    )
    policy = PolicyConfig(
        allowed_hosts=("site.test",),
        allowed_url_paths=("/noticeview.php",),
        repeat_safe_get_targets=(BASE,),
    )
    store, observations = TransactionStore(), XssObservationStore()
    tools = default_tools(
        store,
        ToolLimits(),
        transport=httpx.MockTransport(respond),
        xss_observations=observations,
        xss_live_browser=True,
        xss_browser_policy=policy,
        xss_browser_observer=observe,
    )
    harness = Harness(
        HarnessConfig(policy=policy, log_dir=tmp_path, loop=LoopLimits(max_steps=6)),
        model=model,
        tools=tools,
        store=store,
        xss_observations=observations,
    )
    _, report = harness.run_scan(
        [ScanRequest("script-case", "reflected_xss", BASE, "detail-page script string")]
    )
    assert len(visits) == 2
    return report


@pytest.mark.parametrize(
    "expression",
    [
        f"window.{PROBE_ID}=1",
        f"window['{PROBE_ID}']=1",
        f"globalThis['{PROBE_ID}']=1",
    ],
)
def test_script_string_browser_execution_is_linked_fail(
    tmp_path: Path, expression: str
) -> None:
    value = (
        f"{ORIGINAL}';}}" + expression
        + f";function __harness_resume_{PROBE_ID}(){{var _='"
    )
    report = _run(tmp_path, value=value)
    assert report["summary"]["verdict"] == "FAIL"
    assert report["findings"][0]["reason_code"] == "XSS_BROWSER_EXECUTION"
    assert report["coverage"][0]["complete"] is True
    assert all(link["status"] == "linked" for link in report["runs"][0]["evidence_links"])


def test_script_string_without_execution_stays_review(tmp_path: Path) -> None:
    report = _run(tmp_path, execute=False)
    assert report["summary"]["verdict"] == "REVIEW"


def test_tampered_script_source_downgrades_report(tmp_path: Path, monkeypatch) -> None:
    write_report = app_module.write_scan_report

    def corrupt_then_report(scan_id, entries, directory):
        _, result, transactions = entries[0]
        rows = [json.loads(line) for line in transactions.read_text().splitlines()]
        probe = next(row for row in rows if row["transaction_id"] == "probe")
        probe["response"]["body"]["text"] += "modified"
        transactions.write_text("".join(json.dumps(row) + "\n" for row in rows))
        return write_report(scan_id, entries, directory)

    monkeypatch.setattr(app_module, "write_scan_report", corrupt_then_report)
    report = _run(tmp_path)
    assert report["summary"]["verdict"] == "REVIEW"
    assert report["findings"][0]["reason_code"] == "XSS_BROWSER_REPORT_LINK_UNAVAILABLE"


@pytest.mark.usefixtures("in_process_model_config")
def test_url_runner_plans_and_verifies_preserved_js_string(
    tmp_path: Path, monkeypatch
) -> None:
    visits = []

    def respond(request: httpx.Request) -> httpx.Response:
        value = parse_qs(urlsplit(str(request.url)).query)["board_id"][0]
        html = (
            "<html><script>function fnEdit(_board_id){ "
            "document.location.href = 'noticeedit.php?board_id=' + '"
            f"{value}'; }}"
            "</script></html>"
        )
        return httpx.Response(200, text=html, headers={"Content-Type": "text/html"})

    def offline_tools(*args, **kwargs):
        return default_tools(*args, transport=httpx.MockTransport(respond), **kwargs)

    def observe(request) -> BrowserObservationResult:
        visits.append(request)
        active = len(visits) == 2
        return BrowserObservationResult(
            observation_complete=True,
            render_mode="undetermined",
            literal_value_visible=False,
            dom_element_created=False,
            probe_executed=active,
            reproduced_after_reload=True,
            probe_before_render=None,
            probe_after_render=1 if active else None,
            probe_after_reload=1 if active else None,
            requests_seen=2,
            observation_window_ms=1000,
        )

    monkeypatch.setattr(url_runner, "default_tools", offline_tools)
    monkeypatch.setattr(url_runner, "_bounded_browser", observe)
    args = argparse.Namespace(
        url=BASELINE_URL,
        parameter="board_id",
        mode="reflected",
        characterize_impact=False,
        max_probes=1,
        raw_request_clipboard=False,
        raw_request_stdin=False,
    )
    summary = url_runner._run_attempt(
        args,
        run_dir=tmp_path,
        clean_target=BASE,
        allowed_host="site.test:443",
        target_path="/noticeview.php",
        input_location="query",
        browser_asset_paths=(),
        browser_read_paths=(),
        browser_query_paths=(),
        versioned_font_paths=(),
        external_static_origins=(),
        marker_prefix="17",
        auth_store=None,
        auth_context_id="",
    )
    assert summary["verdict"] == "FAIL"
    assert summary["probe_plan"]["template_ids"] == [
        "script_single_quote_function_breakout_variable_v1"
    ]
    assert summary["tool_statuses"]["browser"] == "ok"
    assert len(visits) == 2
