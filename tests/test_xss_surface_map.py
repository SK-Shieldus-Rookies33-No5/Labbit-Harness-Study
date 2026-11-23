"""Input map ranks leads without turning static discovery into an XSS finding."""

from __future__ import annotations

import json

from base_harness.tools.builtin.xss.surface_map import xss_surface_map_tool
from base_harness.tools.transactions import TransactionStore
from base_harness.types import ToolContext


def _record(call_id: str, url: str, body: str) -> dict:
    return {
        "run_id": "run",
        "transaction_id": call_id,
        "request": {
            "method": "GET",
            "url": url,
            "headers": [],
            "body": {"state": "not_applicable", "text": "", "truncated": False},
        },
        "response": {
            "status": 200,
            "headers": [{"name": "Content-Type", "value": "text/html"}],
            "body": {"state": "captured", "text": body, "truncated": False},
        },
        "execution": {"error": None, "timeout": False},
    }


def test_surface_map_merges_deduplicates_and_ranks_without_verdict() -> None:
    store = TransactionStore()
    url = "http://localhost:8080/search?q=hello"
    html = (
        '<form action="/search" method="GET"><input name="q"></form>'
        '<script>const p = new URLSearchParams(location.search); p.get("q")</script>'
        '<form action="/comments" method="POST"><input name="message"></form>'
    )
    store.add("run", _record("page1", url, html))
    store.add("run", _record("page2", url, html))
    output = xss_surface_map_tool(store).handler(
        {"response_call_ids": ["page1", "page2"]},
        ToolContext("run", "map", frozenset({"page1", "page2"})),
    )
    assert not output.is_error and output.findings == ()
    data = json.loads(output.content)
    assert data["xss_verdict"] == "REVIEW"
    assert data["total_merged_candidates"] == 2
    assert len(data["candidates"]) == len(data["edges"]) == 2
    first, second = data["candidates"]
    assert (first["method"], first["parameter"]) == ("GET", "q")
    assert first["discovered_by"] == ["http_html", "static_js"]
    assert first["evidence_call_ids"] == ["page1", "page2"]
    assert first["source_sink_status"] == "not_established"
    assert first["get_side_effects_assessed"] is False
    assert first["probe_authorized"] is False
    assert first["probe_permission_status"] == "repeat_safety_unassessed"
    assert (second["method"], second["parameter"]) == ("POST", "message")
    assert second["requires_approval"] is True
    assert second["probe_permission_status"] == "exact_write_approval_required"
    assert "hello" not in output.content


def test_surface_map_rejects_other_run_evidence() -> None:
    store = TransactionStore()
    store.add("run", _record("page", "http://localhost:8080/?q=one", "<p>ok</p>"))
    output = xss_surface_map_tool(store).handler(
        {"response_call_ids": ["page"]},
        ToolContext("other", "map", frozenset({"page"})),
    )
    assert output.is_error


def test_surface_map_limits_output_without_mislabeling_as_complete() -> None:
    store = TransactionStore()
    store.add("run", _record("page", "http://localhost:8080/?a=1&b=2", "<p>ok</p>"))
    output = xss_surface_map_tool(store).handler(
        {"response_call_ids": ["page"], "limit": 1},
        ToolContext("run", "map", frozenset({"page"})),
    )
    data = json.loads(output.content)
    assert data["total_merged_candidates"] == 2
    assert len(data["candidates"]) == 1
    assert data["output_limited"] is True
    assert data["source_candidate_list_capped"] is False


def test_late_observed_request_outranks_large_html_form_inventory() -> None:
    store = TransactionStore()
    controls = "".join(f'<input name="field_{index}">' for index in range(70))
    store.add(
        "run",
        _record("forms", "http://localhost:8080/form", f"<form>{controls}</form>"),
    )
    store.add(
        "run",
        _record("observed", "http://localhost:8080/search?q=hello", "<p>ok</p>"),
    )
    output = xss_surface_map_tool(store).handler(
        {"response_call_ids": ["forms", "observed"], "limit": 1},
        ToolContext("run", "map", frozenset({"forms", "observed"})),
    )
    data = json.loads(output.content)
    assert data["candidates"][0]["parameter"] == "q"
    assert data["total_merged_candidates"] == 71
    assert data["source_candidate_list_capped"] is False
