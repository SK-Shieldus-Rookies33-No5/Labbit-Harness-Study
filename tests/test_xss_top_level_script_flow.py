"""A top-level JS declaration probe needs linked runtime and report evidence."""

from __future__ import annotations

import json
from datetime import UTC, datetime, timedelta
from pathlib import Path
from urllib.parse import parse_qs, urlsplit

import httpx
import pytest

import base_harness.app as app_module
from base_harness.app import Harness
from base_harness.config import HarnessConfig, LoopLimits, PolicyConfig, ToolLimits
from base_harness.model import ScriptedClient
from base_harness.tools.builtin import XssObservationStore, default_tools
from base_harness.tools.builtin.xss.browser_runtime import BrowserObservationResult
from base_harness.tools.transactions import TransactionStore
from base_harness.types import FinishReason, Message, ModelResponse, ScanRequest, ToolCall

TARGET = "https://site.test/print"
PARAMETER = "caption"
MARKER = "PRINT_MARKER_2468"
PROBE_ID = "__xss_probe_abcdef012345"
VALUE = (
    f"';window.{PROBE_ID}=1;//"
    f"\\';window.{PROBE_ID}=1;//"
)
BASELINE_URL = str(httpx.URL(TARGET, params={PARAMETER: MARKER}))
PROBE_URL = str(httpx.URL(TARGET, params={PARAMETER: VALUE}))


class _StableTimeStore(TransactionStore):
    """Make mock HTTP timestamps ordered despite coarse Windows wall clock ticks."""

    def __init__(self) -> None:
        super().__init__()
        self._mock_origin = datetime.now(UTC) - timedelta(seconds=5)
        self._mock_sequence = 0

    def add(self, run_id, record, **kwargs) -> None:
        if record.get("execution", {}).get("sent_at") is not None:
            record["execution"]["sent_at"] = (
                self._mock_origin + timedelta(milliseconds=self._mock_sequence)
            ).isoformat()
            self._mock_sequence += 1
        super().add(run_id, record, **kwargs)


def _html(value: str, *, transform: str = "raw") -> str:
    if transform == "weak":
        value = value.replace("'", "\\'")
    elif transform == "complete":
        value = value.replace("\\", "\\\\").replace("'", "\\'")
    return (
        "<html><p id='print-caption'></p><button id='print-button'>Print</button>"
        "<script>\n"
        f"  const caption = '{value}';\n"
        "  document.getElementById('print-caption').textContent = caption;\n"
        "  document.getElementById('print-button').addEventListener('click', "
        "() => window.print());\n"
        "</script></html>"
    )


def _call(call_id: str, name: str, arguments: dict) -> ModelResponse:
    return ModelResponse(
        Message("assistant", tool_calls=(ToolCall(call_id, name, arguments),)),
        FinishReason.TOOL_CALLS,
    )


def _run(
    tmp_path: Path, *, transform: str = "raw", execute: bool = True,
    reload_executed: bool | None = None, marker: str = MARKER,
) -> dict:
    tmp_path.mkdir(parents=True, exist_ok=True)
    visits = []
    baseline_url = str(httpx.URL(TARGET, params={PARAMETER: marker}))

    def respond(request: httpx.Request) -> httpx.Response:
        value = parse_qs(urlsplit(str(request.url)).query)[PARAMETER][0]
        return httpx.Response(200, text=_html(value, transform=transform),
                              headers={"Content-Type": "text/html"})

    def observe(request) -> BrowserObservationResult:
        visits.append(request)
        active = len(visits) == 2 and execute
        reloaded = active if reload_executed is None else reload_executed
        return BrowserObservationResult(
            observation_complete=True,
            render_mode="undetermined",
            literal_value_visible=False,
            dom_element_created=False,
            probe_executed=active,
            reproduced_after_reload=True,
            probe_before_render=None,
            probe_after_render=1 if active else None,
            probe_after_reload=1 if reloaded else None,
            requests_seen=2,
            observation_window_ms=1000,
        )

    model = ScriptedClient([
        _call("baseline", "http_request", {"url": baseline_url}),
        _call("probe", "http_request", {"url": PROBE_URL}),
        _call("browser", "xss_browser_probe", {
            "baseline_call_id": "baseline", "probe_call_id": "probe",
            "mode": "reflected", "probe_id": PROBE_ID, "parameter": PARAMETER,
        }),
        _call("verify", "xss_verify_reflected", {
            "baseline_call_id": "baseline", "probe_call_id": "probe",
            "observation_call_id": "browser", "probe_id": PROBE_ID,
            "parameter": PARAMETER,
        }),
        ModelResponse(Message("assistant", "done"), FinishReason.STOP),
    ])
    policy = PolicyConfig(
        allowed_hosts=("site.test",), allowed_url_paths=("/print",),
        repeat_safe_get_targets=(TARGET,),
    )
    store, observations = _StableTimeStore(), XssObservationStore()
    tools = default_tools(
        store, ToolLimits(), transport=httpx.MockTransport(respond),
        xss_observations=observations, xss_live_browser=True,
        xss_browser_policy=policy, xss_browser_observer=observe,
    )
    harness = Harness(
        HarnessConfig(policy=policy, log_dir=tmp_path, loop=LoopLimits(max_steps=6)),
        model=model, tools=tools, store=store, xss_observations=observations,
    )
    _, report = harness.run_scan([
        ScanRequest("print-caption", "reflected_xss", TARGET, "public print caption")
    ])
    assert len(visits) == 2, report
    return report


@pytest.mark.parametrize("transform", ["raw", "weak"])
def test_top_level_script_execution_is_linked_in_final_report(
    tmp_path: Path, transform: str,
) -> None:
    report = _run(tmp_path, transform=transform)
    assert report["summary"]["verdict"] == "FAIL"
    assert report["findings"][0]["reason_code"] == "XSS_BROWSER_EXECUTION"
    assert report["coverage"][0]["complete"] is True
    assert all(link["status"] == "linked" for link in report["runs"][0]["evidence_links"])


def test_top_level_script_requires_execution_and_reload(tmp_path: Path) -> None:
    assert _run(tmp_path / "inert", transform="complete", execute=False)["summary"][
        "verdict"
    ] == "REVIEW"
    # A claimed runtime signal does not override a properly escaped HTTP source.
    assert _run(tmp_path / "contradictory", transform="complete", execute=True)["summary"][
        "verdict"
    ] == "REVIEW"
    assert _run(tmp_path / "reload", reload_executed=False)["summary"][
        "verdict"
    ] == "REVIEW"


@pytest.mark.parametrize("length", [33, 80])
def test_long_valid_marker_survives_independent_report_validation(
    tmp_path: Path, length: int,
) -> None:
    report = _run(tmp_path, marker="M" * length)
    assert report["summary"]["verdict"] == "FAIL"
    assert report["coverage"][0]["complete"] is True


def test_report_rejects_tampered_top_level_script(tmp_path: Path, monkeypatch) -> None:
    write_report = app_module.write_scan_report

    def corrupt_then_report(scan_id, entries, directory):
        _, _, transactions = entries[0]
        rows = [json.loads(line) for line in transactions.read_text(encoding="utf-8").splitlines()]
        probe = next(row for row in rows if row["transaction_id"] == "probe")
        probe["response"]["body"]["text"] += "<script>window.tampered=1</script>"
        transactions.write_text(
            "".join(json.dumps(row) + "\n" for row in rows), encoding="utf-8"
        )
        return write_report(scan_id, entries, directory)

    monkeypatch.setattr(app_module, "write_scan_report", corrupt_then_report)
    report = _run(tmp_path)
    assert report["summary"]["verdict"] == "REVIEW"
    assert report["findings"][0]["reason_code"] == "XSS_BROWSER_REPORT_LINK_UNAVAILABLE"


def test_parity_probe_executes_in_local_chromium_without_external_requests() -> None:
    sync_api = pytest.importorskip("playwright.sync_api")
    with sync_api.sync_playwright() as playwright:
        try:
            browser = playwright.chromium.launch(headless=True)
        except Exception as exc:
            pytest.skip(f"local Chromium unavailable: {type(exc).__name__}")
        try:
            context = browser.new_context()
            external_requests: list[str] = []
            context.on("request", lambda request: external_requests.append(request.url)
                       if request.url.startswith(("http://", "https://")) else None)
            context.route("**/*", lambda route: route.abort())
            for transform in ("raw", "weak"):
                baseline = context.new_page()
                baseline.set_content(_html(MARKER))
                assert baseline.evaluate("(id) => window[id] === undefined", PROBE_ID)
                baseline.close()
                page = context.new_page()
                page_errors: list[str] = []
                page.on("pageerror", lambda error, errors=page_errors: errors.append(str(error)))
                page.set_content(_html(VALUE, transform=transform))
                assert page.evaluate("(id) => window[id] === 1", PROBE_ID), (
                    transform, page_errors
                )
                page.close()
            inert = context.new_page()
            inert.set_content(_html(VALUE, transform="complete"))
            assert inert.evaluate("(id) => window[id] === undefined", PROBE_ID)
            assert not external_requests
            context.close()
        finally:
            browser.close()
