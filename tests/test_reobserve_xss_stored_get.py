"""Offline replay and browser-failure diagnostics for stored GET XSS."""

from __future__ import annotations

import json
from functools import partial
from pathlib import Path
from urllib.parse import parse_qs, urlsplit

import httpx
import pytest

import examples.check_xss_stored_get as initial_cli
from base_harness.tools.builtin.xss.browser_runtime import (
    BrowserObservationRequest,
    BrowserObservationResult,
    _browser_block_reason,
    _browser_request_allowed,
    _diagnostic_path,
    _external_request_headers,
    normalize_external_static_origin,
)
from base_harness.tools.builtin.xss.http_chain import _origin
from examples.check_xss_stored_get import main as initial_check
from examples.reobserve_xss_stored_get import _browser_policy, _execute, _load_source, main

READ_URL = "http://example.invalid:8080/memo"


@pytest.fixture
def in_process_model_config(monkeypatch: pytest.MonkeyPatch) -> None:
    config = partial(initial_cli.HarnessConfig, capture_model_exchanges=False)
    monkeypatch.setattr(initial_cli, "HarnessConfig", config)


def _browser_result(*, blocked: bool) -> BrowserObservationResult:
    return BrowserObservationResult(
        observation_complete=True,
        render_mode="html",
        literal_value_visible=False,
        dom_element_created=True,
        probe_executed=True,
        reproduced_after_reload=True,
        probe_before_render=None,
        probe_after_render=1,
        probe_after_reload=1,
        requests_seen=4,
        observation_window_ms=1500,
        blocked_requests=1 if blocked else 0,
        blocked_request_paths=("/static/app.css",) if blocked else (),
    )


def _saved_run(tmp_path: Path, capsys: pytest.CaptureFixture[str]) -> tuple[Path, list[str]]:
    sent: list[str] = []
    stored: list[str] = []

    def respond(request: httpx.Request) -> httpx.Response:
        url = str(request.url)
        sent.append(url)
        if request.url.query:
            stored.append(parse_qs(urlsplit(url).query)["memo"][0])
        return httpx.Response(
            200,
            text="<html><body>" + " ".join(stored) + "</body></html>",
            headers={"content-type": "text/html"},
        )

    assert (
        initial_check(
            [
                "--write-url",
                READ_URL + "?memo=hello",
                "--parameter",
                "memo",
                "--read-url",
                READ_URL,
                "--allow-one-write",
                "--repeat-safe-display",
                "--out-dir",
                str(tmp_path / "initial"),
            ],
            transport=httpx.MockTransport(respond),
            browser_observer=lambda _: _browser_result(blocked=True),
        )
        == 0
    )
    summary = json.loads(capsys.readouterr().out)
    assert summary["verdict"] == "REVIEW"
    return Path(summary["artifacts"]["summary"]).parent, sent


@pytest.mark.usefixtures("in_process_model_config")
def test_replay_only_calls_browser_and_verifier_from_saved_records(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    source, sent = _saved_run(tmp_path, capsys)
    original_summary = (source / "summary.json").read_bytes()
    observed: list[BrowserObservationRequest] = []

    def observer(request: BrowserObservationRequest) -> BrowserObservationResult:
        observed.append(request)
        assert request.display_url == READ_URL
        assert request.require_queryless_subrequests is True
        assert request.probe_id in request.observed_value
        return _browser_result(blocked=False)

    assert (
        main(
            [
                "--run-dir",
                str(source),
                "--expected-origin",
                "http://example.invalid:8080",
                "--repeat-safe-display",
                "--browser-asset-path",
                "/static/app.css",
                "--out-dir",
                str(tmp_path / "replay"),
            ],
            browser_observer=observer,
        )
        == 0
    )
    result = json.loads(capsys.readouterr().out)
    assert len(sent) == 3 and sum("?" in url for url in sent) == 1
    assert len(observed) == 1
    assert result["write_tool_calls"] == 0
    assert result["get_side_effects_assessed"] is False
    assert result["verdict"] == "FAIL"
    assert result["reason_code"] == "XSS_BROWSER_EXECUTION"
    assert result["evidence_call_ids"] == ["baseline", "write", "read", "browser-replay"]
    assert (source / "summary.json").read_bytes() == original_summary
    assert Path(result["observations"]).is_file()
    replay_events = [
        json.loads(line)
        for line in Path(result["replay_events"]).read_text(encoding="utf-8").splitlines()
    ]
    assert [event["tool_name"] for event in replay_events] == [
        "xss_browser_observe_stored_generic",
        "xss_verify_stored_generic",
    ]
    assert all(event["no_write_tool_registered"] is True for event in replay_events)


@pytest.mark.usefixtures("in_process_model_config")
def test_replay_rejects_tampered_approval_before_browser(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    source, _ = _saved_run(tmp_path, capsys)
    event_path = next(source.glob("*.events.jsonl"))
    events = [json.loads(line) for line in event_path.read_text(encoding="utf-8").splitlines()]
    event_path.write_text(
        "\n".join(json.dumps(event) for event in events if event["event"] != "approval_used")
        + "\n",
        encoding="utf-8",
    )
    observed: list[BrowserObservationRequest] = []
    with pytest.raises(SystemExit) as raised:
        main(
            [
                "--run-dir", str(source),
                "--expected-origin", "http://example.invalid:8080",
                "--repeat-safe-display",
            ],
            browser_observer=lambda request: (
                observed.append(request) or _browser_result(blocked=False)
            ),
        )
    assert raised.value.code == 2
    assert observed == []


@pytest.mark.usefixtures("in_process_model_config")
@pytest.mark.parametrize("fault", ["approval_url", "write_call_url"])
def test_replay_rejects_mismatched_saved_write_before_browser(
    tmp_path: Path, capsys: pytest.CaptureFixture[str], fault: str
) -> None:
    source, _ = _saved_run(tmp_path, capsys)
    event_path = next(source.glob("*.events.jsonl"))
    events = [json.loads(line) for line in event_path.read_text(encoding="utf-8").splitlines()]
    event_kind = "approval_used" if fault == "approval_url" else "tool_call"
    event = next(
        row for row in events
        if row["event"] == event_kind and row["data"].get("call_id") == "write"
    )
    event["data"]["arguments"]["url"] = READ_URL + "?memo=wrong"
    event_path.write_text("".join(json.dumps(row) + "\n" for row in events), encoding="utf-8")
    observed: list[BrowserObservationRequest] = []
    with pytest.raises(SystemExit) as raised:
        main(
            [
                "--run-dir", str(source),
                "--expected-origin", "http://example.invalid:8080",
                "--repeat-safe-display",
            ],
            browser_observer=lambda request: (
                observed.append(request) or _browser_result(blocked=False)
            ),
        )
    assert raised.value.code == 2
    assert observed == []


@pytest.mark.usefixtures("in_process_model_config")
def test_replay_rejects_saved_target_mismatch_before_browser(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    source, _ = _saved_run(tmp_path, capsys)
    observed: list[BrowserObservationRequest] = []
    with pytest.raises(SystemExit) as raised:
        main(
            [
                "--run-dir", str(source),
                "--expected-origin", "http://elsewhere.invalid:8080",
                "--repeat-safe-display",
            ],
            browser_observer=lambda request: (
                observed.append(request) or _browser_result(blocked=False)
            ),
        )
    assert raised.value.code == 2
    assert observed == []


@pytest.mark.usefixtures("in_process_model_config")
def test_blocked_browser_result_preserves_bounded_path_only_diagnostics(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    source, _ = _saved_run(tmp_path, capsys)
    run_id, probe_id, store, _ = _load_source(source)
    policy = _browser_policy(READ_URL, ["/static/app.css"])

    def blocked(_: BrowserObservationRequest) -> BrowserObservationResult:
        result = _browser_result(blocked=True)
        return BrowserObservationResult(
            **{
                **{key: getattr(result, key) for key in result.__dataclass_fields__},
                "blocked_request_paths": (
                    "/static/app.css",
                    "/static/private.css?token=secret",
                ),
            }
        )

    browser, verify, _ = _execute(store, run_id, probe_id, READ_URL, policy, blocked)
    assert browser.status.value == "error"
    detail = json.loads(browser.content)
    assert detail["reason_code"] == "XSS_BROWSER_BLOCKED_REQUESTS"
    assert detail["blocked_request_paths"] == ["/static/app.css"]
    assert "secret" not in browser.content
    assert verify.findings[0].verdict.value == "REVIEW"


def test_diagnostic_paths_strip_queries_and_cross_origin_details() -> None:
    base = "http://example.invalid:8080"
    origin = _origin(base)
    assert origin is not None
    assert (
        _diagnostic_path(base + "/static/app.css?token=secret#fragment", origin)
        == "/static/app.css"
    )
    assert (
        _diagnostic_path(base + "/tpl/theme/app.css?token=secret", origin)
        == "/tpl/theme/app.css"
    )
    assert _diagnostic_path(base + "/js/app.js?token=secret", origin) == "/js/app.js"
    assert (
        _diagnostic_path("https://other.invalid:443/api/key?token=secret", origin)
        == "[other-origin]"
    )
    assert (
        _diagnostic_path(base + "/api/abcdef0123456789abcdef0123456789", origin)
        == "[redacted-path]"
    )
    assert _diagnostic_path(base + "/account/12345?token=secret", origin) == "[redacted-path]"


def test_replay_browser_blocks_query_writes_and_unlisted_paths() -> None:
    policy = _browser_policy(READ_URL, ["/static/app.css"])
    origin = _origin(READ_URL)
    assert origin is not None
    request = BrowserObservationRequest(
        display_url=READ_URL,
        probe_id="__xss_probe_12345678",
        observed_value="probe",
        policy=policy,
        require_queryless_subrequests=True,
    )
    assert _browser_request_allowed(request, READ_URL, "GET", origin)
    assert _browser_request_allowed(
        request, "http://example.invalid:8080/static/app.css", "GET", origin
    )
    assert not _browser_request_allowed(request, READ_URL + "?memo=again", "GET", origin)
    assert not _browser_request_allowed(request, READ_URL, "POST", origin)
    assert not _browser_request_allowed(
        request, "http://example.invalid:8080/static/app.css?token=1", "GET", origin
    )
    assert not _browser_request_allowed(request, "http://example.invalid:8080/flag", "GET", origin)
    assert _browser_block_reason(request, READ_URL, "POST", origin) == "non_read_method"
    assert _browser_block_reason(request, READ_URL + "?memo=again", "GET", origin) == (
        "query_not_allowed"
    )
    assert _browser_block_reason(
        request, "http://example.invalid:8080/flag", "GET", origin
    ) == "path_not_allowed"
    assert _browser_block_reason(
        request, "https://cdn.example.invalid/app.js", "GET", origin
    ) == "other_origin"
    with pytest.raises(ValueError, match="static file extension"):
        _browser_policy(READ_URL, ["/flag"])


def test_explicit_dynamic_browser_read_is_exact_queryless_get_only() -> None:
    policy = _browser_policy(READ_URL, [])
    origin = _origin(READ_URL)
    assert origin is not None
    request = BrowserObservationRequest(
        display_url=READ_URL,
        probe_id="__xss_probe_12345678",
        observed_value="probe",
        policy=policy,
        repeat_safe_read_paths=("/api/status",),
    )
    target = "http://example.invalid:8080/api/status"
    assert _browser_request_allowed(request, target, "GET", origin, "fetch")
    assert _browser_block_reason(request, target + "?verbose=1", "GET", origin, "fetch") == (
        "query_not_allowed"
    )
    assert _browser_block_reason(request, target, "POST", origin, "fetch") == "non_read_method"
    assert _browser_block_reason(
        request, "http://example.invalid:8080/api/other", "GET", origin, "fetch"
    ) == "path_not_allowed"
    assert _browser_block_reason(
        request, "https://elsewhere.invalid/api/status", "GET", origin, "fetch"
    ) == "other_origin"


def test_external_static_browser_scope_is_explicit_and_only_css_or_font() -> None:
    origin = _origin(READ_URL)
    assert origin is not None
    policy = _browser_policy(READ_URL, ["/static/app.css"])
    default = BrowserObservationRequest(
        display_url=READ_URL,
        probe_id="__xss_probe_12345678",
        observed_value="probe",
        policy=policy,
    )
    css = "https://fonts.googleapis.com/css2?family=Example"
    font = "https://fonts.gstatic.com/s/example.woff2"
    assert not _browser_request_allowed(default, css, "GET", origin, "stylesheet")
    allowed = BrowserObservationRequest(
        display_url=READ_URL,
        probe_id="__xss_probe_12345678",
        observed_value="probe",
        policy=policy,
        external_static_origins=("https://fonts.googleapis.com", "https://fonts.gstatic.com"),
    )
    assert _browser_request_allowed(allowed, css, "GET", origin, "stylesheet")
    assert _browser_request_allowed(allowed, font, "GET", origin, "font")
    assert not _browser_request_allowed(allowed, css, "POST", origin, "stylesheet")
    assert not _browser_request_allowed(allowed, css, "GET", origin, "script")
    assert not _browser_request_allowed(allowed, css, "GET", origin, "fetch")
    assert not _browser_request_allowed(
        allowed, "https://other.example.invalid/app.css", "GET", origin, "stylesheet"
    )
    assert not _browser_request_allowed(allowed, READ_URL, "POST", origin, "document")
    assert not _browser_request_allowed(
        allowed, "http://example.invalid:8080/flag", "GET", origin, "fetch"
    )
    stored = BrowserObservationRequest(
        display_url=READ_URL,
        probe_id="__xss_probe_12345678",
        observed_value="probe",
        policy=policy,
        require_queryless_subrequests=True,
        external_static_origins=("https://fonts.googleapis.com",),
    )
    assert not _browser_request_allowed(stored, css, "GET", origin, "stylesheet")
    assert normalize_external_static_origin("https://FONTS.GoogleAPIS.com") == (
        "https://fonts.googleapis.com"
    )


def test_external_static_requests_drop_operator_headers_and_referer() -> None:
    outgoing = _external_request_headers(
        {
            "Accept": "text/css",
            "Cookie": "secret",
            "Authorization": "Bearer secret",
            "Proxy-Authorization": "secret",
            "X-API-Key": "secret",
            "X-Session": "secret",
            "Referer": "https://target.invalid/path?probe=secret",
        },
        frozenset({"x-session"}),
    )
    assert outgoing == {"Accept": "text/css"}
