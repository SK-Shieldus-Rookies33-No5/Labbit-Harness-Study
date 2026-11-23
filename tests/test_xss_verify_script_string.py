"""A reflected JavaScript string breakout needs source and browser proof."""

from __future__ import annotations

import json
from urllib.parse import quote

import pytest

from base_harness.tools.builtin.xss.reflected_dom import xss_verify_reflected_tool
from base_harness.tools.builtin.xss.verdict import XssObservationStore
from base_harness.tools.transactions import TransactionStore
from base_harness.types import ToolContext, Verdict

TARGET = "https://site.test/noticeview.php"
PROBE_ID = "__xss_probe_abcdef012345"
VALUE = f"17';}}window.{PROBE_ID}=1;function __harness_resume_{PROBE_ID}(){{var _='"
BASELINE_URL = TARGET + "?board_id=17"
PROBE_URL = TARGET + "?board_id=" + quote(VALUE, safe="")
BASELINE_HTML = "<html><script>function f(){location.href='edit?id='+'17';}</script></html>"
PROBE_HTML = f"<html><script>function f(){{location.href='edit?id='+'{VALUE}';}}</script></html>"


def _record(call_id: str, url: str, html: str, second: int) -> dict:
    return {
        "run_id": "run",
        "transaction_id": call_id,
        "request": {
            "method": "GET",
            "url": url,
            "auth_context_id": "",
            "body": {"state": "not_applicable", "text": "", "truncated": False},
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


def _observation() -> dict:
    return {
        "observation_kind": "reflected",
        "input_location": "query",
        "source_transaction_id": "probe",
        "baseline_transaction_id": "baseline",
        "baseline_url": BASELINE_URL,
        "display_url": PROBE_URL,
        "observed_value": VALUE,
        "probe_id": PROBE_ID,
        "observed_at": "2026-11-21T00:00:03+00:00",
        "baseline_probe_executed": False,
        "baseline_dom_element_created": False,
        "baseline_literal_value_visible": False,
        "baseline_reproduced_after_reload": True,
        "baseline_observation_complete": True,
        "baseline_observation_window_ms": 1500,
        "render_mode": "undetermined",
        "literal_value_visible": False,
        "dom_element_created": False,
        "probe_executed": True,
        "reproduced_after_reload": True,
        "probe_before_render": None,
        "probe_after_render": 1,
        "probe_after_reload": 1,
        "observation_complete": True,
        "observation_window_ms": 1500,
        "blocked_requests": 0,
        "response_modified": False,
        "devtools_injected": False,
    }


def _verify(*, html: str = PROBE_HTML, value: str = VALUE, observation_edit=None):
    probe_url = TARGET + "?board_id=" + quote(value, safe="")
    store, observations = TransactionStore(), XssObservationStore()
    store.add("run", _record("baseline", BASELINE_URL, BASELINE_HTML, 0))
    store.add("run", _record("probe", probe_url, html, 1))
    observed = _observation()
    observed["display_url"] = probe_url
    observed["observed_value"] = value
    if observation_edit is not None:
        observation_edit(observed)
    observations._record_runtime("run", "browser", observed)
    output = xss_verify_reflected_tool(store, observations).handler(
        {
            "baseline_call_id": "baseline",
            "probe_call_id": "probe",
            "observation_call_id": "browser",
            "probe_id": PROBE_ID,
            "parameter": "board_id",
        },
        ToolContext("run", "verify", frozenset({"baseline", "probe", "browser"})),
    )
    assert not output.is_error, output.content
    return output.findings[0], json.loads(output.content)


def test_verified_reflected_script_string_execution_is_fail() -> None:
    finding, data = _verify()
    assert finding.verdict is Verdict.FAIL
    assert finding.reason_code == "XSS_BROWSER_EXECUTION"
    assert "JavaScript 문자열" in finding.rationale
    assert "직렬화" in finding.remediation
    assert data["evidence"][2]["call_id"] == "browser"


@pytest.mark.parametrize(
    "expression",
    [f"window['{PROBE_ID}']=1", f"globalThis['{PROBE_ID}']=1"],
)
def test_verified_alternate_script_string_execution_is_fail(expression: str) -> None:
    value = (
        "17';}" + expression
        + f";function __harness_resume_{PROBE_ID}(){{var _='"
    )
    html = f"<html><script>function f(){{location.href='edit?id='+'{value}';}}</script></html>"
    finding, _ = _verify(html=html, value=value)
    assert finding.verdict is Verdict.FAIL
    assert finding.reason_code == "XSS_BROWSER_EXECUTION"


@pytest.mark.parametrize(
    ("html", "value"),
    [
        (f"<html>{VALUE}</html>", VALUE),
        (PROBE_HTML + PROBE_HTML, VALUE),
        (PROBE_HTML.replace("'", "&#39;"), VALUE),
        (PROBE_HTML, VALUE + "alert(1)"),
    ],
)
def test_unvetted_or_non_script_reflection_stays_review(html: str, value: str) -> None:
    finding, _ = _verify(html=html, value=value)
    assert finding.verdict is Verdict.REVIEW
    assert finding.reason_code == "XSS_BROWSER_CONFLICT"


def test_baseline_execution_or_unstable_reload_stays_review() -> None:
    finding, _ = _verify(observation_edit=lambda row: row.update(probe_after_reload=None))
    assert finding.verdict is Verdict.REVIEW
    finding, _ = _verify(observation_edit=lambda row: row.update(baseline_probe_executed=True))
    assert finding.verdict is Verdict.REVIEW
