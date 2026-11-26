"""Offline checks for the bounded, state-changing GET XSS runner."""

from __future__ import annotations

import json
from functools import partial
from pathlib import Path
from urllib.parse import parse_qs, urlsplit

import httpx
import pytest

import examples.check_xss_stored_get as cli_module
from base_harness.app import Harness
from base_harness.audit import read_events
from base_harness.config import Approval, HarnessConfig, PolicyConfig, ToolLimits
from base_harness.model import ScriptedClient
from base_harness.tools.builtin import http_tools
from base_harness.tools.builtin.xss.browser_runtime import (
    BrowserObservationRequest,
    BrowserObservationResult,
)
from base_harness.tools.builtin.xss.stateful_get import xss_stored_get_write_tool
from base_harness.tools.transactions import TransactionStore
from base_harness.types import (
    FinishReason,
    Message,
    ModelResponse,
    ToolCall,
    ToolContext,
    ToolOutput,
)
from examples.check_xss_stored_get import main

READ_URL = "http://example.invalid:8080/memo"
WRITE_URL = READ_URL + "?memo=hello"
ARGUMENTS = [
    "--write-url",
    WRITE_URL,
    "--parameter",
    "memo",
    "--read-url",
    READ_URL,
]


@pytest.fixture
def in_process_model_config(monkeypatch: pytest.MonkeyPatch) -> None:
    config = partial(cli_module.HarnessConfig, capture_model_exchanges=False)
    monkeypatch.setattr(cli_module, "HarnessConfig", config)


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


def test_cli_requires_state_change_and_repeat_safe_flags_before_network(tmp_path: Path) -> None:
    sent: list[str] = []

    def respond(request: httpx.Request) -> httpx.Response:
        sent.append(str(request.url))
        return httpx.Response(200, text="unexpected request")

    transport = httpx.MockTransport(respond)
    for extra in ([], ["--allow-one-write"], ["--repeat-safe-display"]):
        with pytest.raises(SystemExit) as error:
            main(
                [*ARGUMENTS, *extra, "--out-dir", str(tmp_path)],
                transport=transport,
                browser_observer=lambda _: _result(executed=True),
            )
        assert error.value.code == 2
    assert sent == []


def test_cli_rejects_nonstatic_browser_asset_before_network(tmp_path: Path) -> None:
    sent: list[str] = []

    def respond(request: httpx.Request) -> httpx.Response:
        sent.append(str(request.url))
        return httpx.Response(200, text="unexpected request")

    with pytest.raises(SystemExit) as error:
        main(
            [
                *ARGUMENTS,
                "--allow-one-write",
                "--repeat-safe-display",
                "--browser-asset-path",
                "/logout",
                "--out-dir",
                str(tmp_path),
            ],
            transport=httpx.MockTransport(respond),
            browser_observer=lambda _: _result(executed=True),
        )
    assert error.value.code == 2
    assert sent == []


@pytest.mark.usefixtures("in_process_model_config")
def test_one_approved_write_is_verified_by_harness_and_reported(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    sent: list[str] = []
    stored: list[str] = []
    observed: list[BrowserObservationRequest] = []

    def respond(request: httpx.Request) -> httpx.Response:
        url = str(request.url)
        sent.append(url)
        assert request.method == "GET"
        assert request.url.path == "/memo"
        if request.url.query:
            fields = parse_qs(urlsplit(url).query)
            assert set(fields) == {"memo"}
            stored.append(fields["memo"][0])
        return httpx.Response(
            200,
            text="<html><body>" + " ".join(stored) + "</body></html>",
            headers={"content-type": "text/html"},
        )

    def observe(request: BrowserObservationRequest) -> BrowserObservationResult:
        observed.append(request)
        assert request.display_url == READ_URL
        assert request.probe_id in request.observed_value
        assert request.observed_value == stored[0]
        return _result(executed=True)

    assert (
        main(
            [
                *ARGUMENTS,
                "--allow-one-write",
                "--repeat-safe-display",
                "--out-dir",
                str(tmp_path),
            ],
            transport=httpx.MockTransport(respond),
            browser_observer=observe,
        )
        == 0
    )
    summary = json.loads(capsys.readouterr().out)
    assert len(sent) == 3, (sent, summary)
    assert sent[0] == READ_URL and sent[2] == READ_URL
    assert len(sent) == 3 and len(stored) == 1 and len(observed) == 1
    assert summary["payload_attempted"] is True
    assert summary["verdict"] == "FAIL"
    assert summary["reason_code"] == "XSS_BROWSER_EXECUTION"
    assert summary["evidence_call_ids"] == ["baseline", "write", "read", "browser"]
    events = list(read_events(Path(summary["artifacts"]["events"])))
    assert len([event for event in events if event["event"] == "approval_used"]) == 1
    report = json.loads(Path(summary["artifacts"]["report_json"]).read_text(encoding="utf-8"))
    assert report["findings"][0]["verdict"] == "FAIL"


@pytest.mark.usefixtures("in_process_model_config")
def test_proxy_captured_session_reaches_stored_write_read_and_browser(
    tmp_path: Path, monkeypatch, capsys: pytest.CaptureFixture[str]
) -> None:
    secret = "0123456789abcdef0123456789abcdef"
    stored: list[str] = []
    sent: list[str] = []

    def capture(target, auth_store, context_id, *, expected_marker, timeout_s, on_ready):
        assert target == READ_URL
        assert expected_marker == "authenticated page"
        auth_store.register(
            context_id,
            origin="http://example.invalid:8080",
            headers={"Cookie": f"PHPSESSID={secret}"},
        )

    def respond(request: httpx.Request) -> httpx.Response:
        sent.append(request.headers.get("cookie", ""))
        if request.url.query:
            stored.append(parse_qs(urlsplit(str(request.url)).query)["memo"][0])
        return httpx.Response(
            200, text="<html><body>" + " ".join(stored) + "</body></html>",
            headers={"content-type": "text/html"},
        )

    def observe(request: BrowserObservationRequest) -> BrowserObservationResult:
        assert request.auth_headers["Cookie"] == f"PHPSESSID={secret}"
        return _result(executed=True)

    monkeypatch.setattr(cli_module, "capture_phpsessid_via_proxy", capture)
    assert main(
        [
            *ARGUMENTS, "--allow-one-write", "--repeat-safe-display",
            "--capture-phpsessid-proxy", "--capture-auth-marker", "authenticated page",
            "--out-dir", str(tmp_path),
        ],
        transport=httpx.MockTransport(respond), browser_observer=observe,
    ) == 0
    summary = json.loads(capsys.readouterr().out)
    assert summary["auth_mode"] == "proxy_captured_phpsessid"
    assert summary["verdict"] == "FAIL"
    assert sent == [f"PHPSESSID={secret}"] * 3
    assert secret not in json.dumps(summary)
    assert all(
        secret not in path.read_text(encoding="utf-8")
        for path in tmp_path.rglob("*")
        if path.suffix in {".json", ".jsonl", ".md"}
    )


@pytest.mark.usefixtures("in_process_model_config")
def test_failed_baseline_does_not_write_or_open_browser(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    sent: list[str] = []
    observed: list[BrowserObservationRequest] = []

    def respond(request: httpx.Request) -> httpx.Response:
        sent.append(str(request.url))
        return httpx.Response(404, text="not found", headers={"content-type": "text/html"})

    assert (
        main(
            [
                *ARGUMENTS,
                "--allow-one-write",
                "--repeat-safe-display",
                "--out-dir",
                str(tmp_path),
            ],
            transport=httpx.MockTransport(respond),
            browser_observer=lambda request: observed.append(request) or _result(executed=True),
        )
        == 0
    )
    summary = json.loads(capsys.readouterr().out)
    assert sent == [READ_URL]
    assert observed == []
    assert summary["payload_attempted"] is False
    assert summary["verdict"] == "REVIEW"
    assert summary["reason_code"] == "XSS_BASELINE_INCOMPLETE"


def test_stateful_get_tool_requires_exact_url_and_consumes_one_approval(tmp_path: Path) -> None:
    exact_url = READ_URL + "?memo=probe"
    sent: list[str] = []

    def respond(request: httpx.Request) -> httpx.Response:
        sent.append(str(request.url))
        return httpx.Response(200, text="saved")

    store = TransactionStore()
    raw_http = {
        spec.name: spec
        for spec in http_tools(store, ToolLimits(), transport=httpx.MockTransport(respond))
    }["http_request"]
    write_tool = xss_stored_get_write_tool(raw_http, exact_url)
    rejected = write_tool.handler(
        {"url": READ_URL + "?memo=other", "method": "GET"}, ToolContext("direct", "wrong")
    )
    assert isinstance(rejected, ToolOutput) and rejected.is_error
    assert sent == []

    script = ScriptedClient(
        [
            ModelResponse(
                Message(
                    "assistant",
                    tool_calls=(
                        ToolCall("write-1", write_tool.name, {"url": exact_url, "method": "GET"}),
                    ),
                ),
                FinishReason.TOOL_CALLS,
            ),
            ModelResponse(
                Message(
                    "assistant",
                    tool_calls=(
                        ToolCall("write-2", write_tool.name, {"url": exact_url, "method": "GET"}),
                    ),
                ),
                FinishReason.TOOL_CALLS,
            ),
            ModelResponse(Message("assistant", "done"), FinishReason.STOP),
        ]
    )
    config = HarnessConfig(
        policy=PolicyConfig(
            allowed_hosts=("example.invalid:8080",),
            allowed_url_paths=("/memo",),
            approvals=(Approval("one-write", write_tool.name, "GET", exact_url, max_calls=1),),
        ),
        log_dir=tmp_path,
    )
    output = Harness(config, model=script, tools=[write_tool], store=store).run("one write")
    events = list(read_events(output.log_path))
    assert sent == [exact_url]
    assert len([event for event in events if event["event"] == "approval_used"]) == 1
    assert len([event for event in events if event["event"] == "policy_block"]) == 1
