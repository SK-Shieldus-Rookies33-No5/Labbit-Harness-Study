"""Offline feedback contracts for bounded XSS payload selection."""

from __future__ import annotations

import html
import json
from urllib.parse import quote

import pytest

from base_harness.tools.builtin.xss.filter_profile import (
    classify_probe_response,
    make_calibration,
    profile_filter_response,
    xss_probe_feedback_tool,
)
from base_harness.tools.transactions import TransactionStore
from base_harness.types import ToolContext

MARKER = "xssMarkerA123456789"
PROBE = "__xss_probe_abcdef012345"


def _profile(response: str | None, *, complete: bool = True) -> dict:
    return profile_filter_response(
        marker=MARKER,
        calibration=make_calibration(MARKER),
        response_html=response,
        response_complete=complete,
    )


def test_calibration_classifies_preserved_characters_without_echoing_html() -> None:
    calibration = make_calibration(MARKER)
    result = _profile(f"<p>{calibration}</p>SECRET_TOKEN")
    assert result["status"] == "OBSERVED"
    assert result["reflection_count"] == 1
    assert set(result["transformations"].values()) == {"preserved"}
    assert "SECRET_TOKEN" not in str(result)
    assert calibration not in str(result)


def test_calibration_distinguishes_entities_and_removed_delimiter() -> None:
    calibration = make_calibration(MARKER)
    response = (
        calibration.replace(f"{MARKER}Q00Q<", f"{MARKER}Q00Q&lt;")
        .replace(f'{MARKER}Q02Q"', f"{MARKER}Q02Q&#34;")
        .replace(f"{MARKER}Q03Q'", f"{MARKER}Q03Q")
        .replace(f"{MARKER}Q06Q ", f"{MARKER}Q06Q&#32;")
        .replace(f"{MARKER}Q07Q\t", f"{MARKER}Q07Q ")
        .replace(f"{MARKER}Q10QmIxEd", f"{MARKER}Q10Qmixed")
    )
    result = _profile(response)
    assert result["status"] == "OBSERVED"
    assert result["transformations"] == {
        "lt": "html_entity",
        "gt": "preserved",
        "double_quote": "html_entity",
        "single_quote": "removed",
        "ampersand": "preserved",
        "slash": "preserved",
        "space": "html_entity",
        "tab": "space_normalized",
        "equals": "preserved",
        "backtick": "preserved",
        "case": "lowercased",
    }


def test_mixed_or_incomplete_reflections_are_not_treated_as_a_filter_profile() -> None:
    calibration = make_calibration(MARKER)
    changed = calibration.replace(f"{MARKER}Q00Q<", f"{MARKER}Q00Q&lt;")
    assert _profile(calibration + changed)["status"] == "MIXED"
    assert _profile(calibration, complete=False)["status"] == "INCOMPLETE"
    assert _profile("<p>no marker</p>")["status"] == "NOT_REFLECTED"
    assert _profile(calibration[:100])["status"] == "INCOMPLETE"
    with pytest.raises(ValueError, match="calibration input"):
        profile_filter_response(
            marker=MARKER,
            calibration="different",
            response_html=calibration,
            response_complete=True,
        )


def test_probe_feedback_has_stable_local_fingerprint_without_response_text() -> None:
    payload = (
        '<img src="data:image/png;base64,AA" '
        f'onerror="window.{PROBE}=1">'
    )
    first = classify_probe_response(
        payload=payload,
        response_html="<p>" + payload + "</p>SECRET_TOKEN",
        response_complete=True,
    )
    other_id = "__xss_probe_123456abcdef"
    second = classify_probe_response(
        payload=payload.replace(PROBE, other_id),
        response_html="<p>" + payload.replace(PROBE, other_id) + "</p>SECRET_TOKEN",
        response_complete=True,
    )
    assert first["status"] == "OBSERVED"
    assert first["exact_reflection"] is True
    assert first["html_escaped_reflection"] is False
    assert first["fingerprint"] == second["fingerprint"]
    assert "SECRET_TOKEN" not in str(first)


def test_probe_feedback_separates_escaped_and_possible_stripped_markup() -> None:
    payload = f"<script>window.{PROBE}=1</script>"
    escaped = classify_probe_response(
        payload=payload,
        response_html=html.escape(payload),
        response_complete=True,
    )
    stripped = classify_probe_response(
        payload=payload,
        response_html=f"window.{PROBE}=1",
        response_complete=True,
    )
    unknown = classify_probe_response(
        payload=payload,
        response_html="<html>no reflection</html>",
        response_complete=True,
    )
    assert escaped["status"] == "OBSERVED"
    assert escaped["html_escaped_reflection"] is True
    assert escaped["tag_stripped_possible"] is False
    assert stripped["tag_stripped_possible"] is True
    assert unknown["status"] == "UNKNOWN"
    assert "fingerprint" not in unknown


def _record(payload: str, *, fragment: bool = False, truncated: bool = False) -> dict:
    encoded = quote(payload, safe="")
    url = (
        "https://example.invalid/#/view?q=" + encoded
        if fragment else "https://example.invalid/search?q=" + encoded
    )
    return {
        "run_id": "run",
        "transaction_id": "probe_http",
        "request": {"method": "GET", "url": url},
        "response": {
            "status": 200,
            "headers": [{"name": "Content-Type", "value": "text/html; charset=utf-8"}],
            "body": {
                "state": "captured",
                "text": "<p>" + payload + "</p>SECRET_TOKEN",
                "truncated": truncated,
            },
        },
        "execution": {"error": None, "timeout": False},
    }


@pytest.mark.parametrize("fragment", [False, True])
def test_feedback_tool_requires_same_run_complete_get_and_never_emits_html(
    fragment: bool,
) -> None:
    payload = f"<script>window.{PROBE}=1</script>"
    store = TransactionStore()
    store.add("run", _record(payload, fragment=fragment))
    tool = xss_probe_feedback_tool(store)
    arguments = {"probe_call_id": "probe_http", "probe_id": PROBE, "parameter": "q"}
    output = tool.handler(
        arguments, ToolContext("run", "feedback", frozenset({"probe_http"}))
    )
    result = json.loads(output.content)
    assert result["status"] == "OBSERVED"
    assert result["input_location"] == ("fragment_query" if fragment else "query")
    assert result["exact_reflection"] is True
    assert result["xss_verdict"] == "REVIEW"
    assert "SECRET_TOKEN" not in output.content
    assert payload not in output.content
    assert tool.handler(
        arguments, ToolContext("other", "feedback", frozenset({"probe_http"}))
    ).is_error


def test_feedback_tool_marks_truncated_response_unknown_and_rejects_wrong_parameter() -> None:
    payload = f"<script>window.{PROBE}=1</script>"
    store = TransactionStore()
    store.add("run", _record(payload, truncated=True))
    tool = xss_probe_feedback_tool(store)
    context = ToolContext("run", "feedback", frozenset({"probe_http"}))
    output = tool.handler(
        {"probe_call_id": "probe_http", "probe_id": PROBE, "parameter": "q"}, context
    )
    assert json.loads(output.content)["status"] == "UNKNOWN"
    assert tool.handler(
        {"probe_call_id": "probe_http", "probe_id": PROBE, "parameter": "other"}, context
    ).is_error
