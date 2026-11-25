"""Numeric inline-JavaScript breakouts require linked HTTP and browser proof."""

from __future__ import annotations

from urllib.parse import quote

import pytest

from base_harness.tools.builtin.xss.reflected_dom import xss_verify_reflected_tool
from base_harness.tools.builtin.xss.verdict import XssObservationStore
from base_harness.tools.transactions import TransactionStore
from base_harness.types import ToolContext, Verdict

TARGET = "https://site.test/noticeview.php"
PROBE_ID = "__xss_probe_abcdef012345"
VALUE = f"21;}}window.{PROBE_ID}=1;{{"
BASELINE_URL = TARGET + "?board_id=21"
PROBE_URL = TARGET + "?board_id=" + quote(VALUE, safe="")
BASELINE_HTML = (
    "<html><script>function fnEdit(_board_id){"
    "document.location.href='noticeedit.php?board_id='+21;}"
    "function fnDelete(){if (true) {return 1;}}</script></html>"
)
PROBE_HTML = BASELINE_HTML.replace("+21;}", "+" + VALUE + ";}")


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


def _observation(probe_url: str, value: str) -> dict:
    return {
        "observation_kind": "reflected",
        "input_location": "query",
        "source_transaction_id": "probe",
        "baseline_transaction_id": "baseline",
        "baseline_url": BASELINE_URL,
        "display_url": probe_url,
        "observed_value": value,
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
    observed = _observation(probe_url, value)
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
    return output.findings[0]


def test_verified_numeric_script_execution_is_fail() -> None:
    finding = _verify()
    assert finding.verdict is Verdict.FAIL
    assert finding.reason_code == "XSS_BROWSER_EXECUTION"
    assert "JavaScript" in finding.rationale
    assert "숫자" in finding.remediation


@pytest.mark.parametrize(
    "expression",
    [f"self['{PROBE_ID}']=1", f'this["{PROBE_ID}"]=1'],
)
def test_expanded_numeric_receiver_needs_linked_source_and_browser_proof(
    expression: str,
) -> None:
    value = "21;}" + expression + ";{"
    probe_html = BASELINE_HTML.replace("+21;}", "+" + value + ";}")
    finding = _verify(html=probe_html, value=value)
    assert (finding.verdict, finding.reason_code) == (
        Verdict.FAIL, "XSS_BROWSER_EXECUTION"
    )


def test_numeric_script_source_mismatch_stays_review() -> None:
    finding = _verify(html=PROBE_HTML.replace(VALUE, VALUE.replace("=1", "=2")))
    assert (finding.verdict, finding.reason_code) == (Verdict.REVIEW, "XSS_BROWSER_CONFLICT")


def test_numeric_script_baseline_execution_stays_review() -> None:
    finding = _verify(observation_edit=lambda row: row.update(baseline_probe_executed=True))
    assert finding.verdict is Verdict.REVIEW
