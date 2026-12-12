"""Iter43 slice A (RFC 2.3, 9 A-7): the public api_inventory document, version 2.

The handler document and its in-process copy are unchanged; only what the model and the audit
log see is the bounded projection. Every public-shape assertion reads DefaultToolExecutor.execute.
"""

from __future__ import annotations

import json
from dataclasses import replace
from pathlib import Path

import pytest

from base_harness.app import _ForwardingEventSink
from base_harness.audit.jsonl import JsonlEventLog
from base_harness.config import PolicyConfig, ToolLimits
from base_harness.policy import DefaultPolicyGuard
from base_harness.prompts import load_prompt
from base_harness.redaction import mask_known_secrets
from base_harness.tools import DefaultToolExecutor, ToolRegistry
from base_harness.tools.builtin.common.api_inventory import (
    API_INVENTORY_OVERFLOW,
    HANDLER_KEYS,
    LIMITATION_CODES,
    PUBLIC_KEYS,
    api_inventory_tool,
    is_api_inventory_v2,
    project_api_inventory,
)
from base_harness.tools.transactions import TransactionStore
from base_harness.types import ToolCall, ToolContext, ToolStatus
from tests.test_api_inventory import record

ORIGIN = "https://bank.example"
CODES = [
    "current_worker_captures_only",
    "examined_ids_requested_origin_only_others_skipped",
    "earlier_worker_captures_not_reexamined_secret_index_filters_urls",
    "unvisited_or_undisclosed_routes_may_be_missing",
    "js_candidates_unverified_until_requested",
    "unsupported_js_get_templates_unassessed",
]
MARKER = "zqmarker77"


def _utf8(text: str) -> int:
    return len(text.encode("utf-8"))


def _execute(spec, *, secrets=(), origin=ORIGIN, evidence=frozenset({"bundle"}), **args):
    registry = ToolRegistry()
    registry.register(spec)
    host = origin.split("://", 1)[1]
    executor = DefaultToolExecutor(
        registry, DefaultPolicyGuard(PolicyConfig(allowed_hosts=(host,))), ToolLimits(),
        extra_secrets=lambda: secrets,
    )
    call = ToolCall("inventory", "api_inventory", {"origin": origin, **args})
    return call, executor.execute(call, ToolContext("worker", "inventory", evidence))


def _bundle_store(paths: list[str]) -> TransactionStore:
    store = TransactionStore()
    body = "\n".join(f'"GET {path}";' for path in paths)
    store.add("worker", record("bundle", ORIGIN + "/app.js", body, "application/javascript"))
    return store


def _handler_document(**overrides) -> str:
    """A document with exactly the handler's keys, for projection cases the handler cannot reach."""
    document = {
        "origin": ORIGIN, "endpoints": [], "transactions_examined": 0,
        "examined_transaction_ids": [], "skipped_out_of_origin_transaction_ids": [],
        "source_counts": {}, "next_fetches": [], "truncated": False,
        "analysis_status": "completed", "issues": [], "completeness": "not_guaranteed",
        "limitations": list(LIMITATION_CODES),
    }
    document.update(overrides)
    assert set(document) == HANDLER_KEYS
    return json.dumps(document, ensure_ascii=False)


def _stub(text: str):
    return replace(api_inventory_tool(TransactionStore()), handler=lambda *_: text)


def _strings(value) -> list[str]:
    if isinstance(value, str):
        return [value]
    if isinstance(value, dict):
        return [s for item in value.values() for s in _strings(item)]
    if isinstance(value, list):
        return [s for item in value for s in _strings(item)]
    return []


ROUTES = [f"/api/route{index:03d}/{'v' * 20}" for index in range(499)] + [f"/api/{MARKER}/x"]
# Stored expectation of the fitting order for ROUTES: rows in handler order, none skipped,
# the first SHOWN rows fit 16,000 bytes and the next one would not.
SHOWN = 94


def test_a7_500_endpoints_give_a_bounded_v2_document_and_an_unchanged_internal_copy(
    tmp_path: Path,
):
    store = _bundle_store(ROUTES)
    spec = api_inventory_tool(store)
    call, result = _execute(spec, secrets=(MARKER,), max_results=500)
    handler_text = spec.handler(
        {"origin": ORIGIN, "max_results": 500},
        ToolContext("worker", "direct", frozenset({"bundle"})),
    ).content
    # The internal copy is the masked handler document: the same bytes the handler always wrote.
    assert result.internal_content == mask_known_secrets(handler_text, (MARKER,))
    internal = json.loads(result.internal_content)
    assert len(internal["endpoints"]) == 500
    assert MARKER not in result.internal_content and MARKER not in result.content
    assert result.status is ToolStatus.OK and not result.truncated
    assert _utf8(result.content) <= 16_000 and is_api_inventory_v2(result.content)
    public = json.loads(result.content)
    assert list(public) == list(PUBLIC_KEYS) and public["v"] == 2
    assert public["limitation_codes"] == CODES
    assert public["examined_transaction_id_count"] == 1
    assert public["skipped_out_of_origin_transaction_id_count"] == 0
    assert len(public["endpoints"]) == SHOWN and public["endpoints_omitted"] == 500 - SHOWN
    assert public["endpoints"] == internal["endpoints"][:SHOWN]
    grown = {**public, "endpoints": internal["endpoints"][:SHOWN + 1], "endpoints_omitted": 1}
    assert _utf8(json.dumps(grown, ensure_ascii=False, separators=(",", ":"))) > 16_000
    # Adds no string that was not in the masked document, apart from fixed names and codes.
    for text in _strings(public):
        assert text in result.internal_content or text in CODES
    # Worker aggregation reads the internal copy through the same special case.
    with JsonlEventLog(tmp_path / "events.jsonl", "worker") as log:
        sink = _ForwardingEventSink(log, "worker", None)
        sink.capture_tool_result(result, ToolContext("worker", "inventory"), call)
    assert len(sink.api_inventories) == 1
    assert len(sink.api_inventories[0][1]["endpoints"]) == 500


def test_a7_next_fetches_with_long_urls_and_a_long_host_still_fit():
    host = ".".join(["h" * 61] * 4) + ".example"
    assert len(host) >= 250
    origin = "https://" + host
    fetches = [
        {"method": "GET", "url": f"{origin}/assets/{index}-" + "a" * 1000, "reason": "r"}
        for index in range(10)
    ]
    rows = [{"method": "GET", "url": f"{origin}/api/{index}", "sources": [],
             "observed_statuses": []} for index in range(3)]
    text = _handler_document(origin=origin, next_fetches=fetches, endpoints=rows)
    _, result = _execute(_stub(text), origin=origin)
    public = json.loads(result.content)
    assert _utf8(result.content) <= 16_000 and not result.truncated
    assert public["next_fetches"] == [] and public["next_fetches_omitted"] == 10
    assert public["endpoints"] == rows and public["endpoints_omitted"] == 0


def test_a7_next_fetches_keep_the_first_ten_short_urls():
    fetches = [{"method": "GET", "url": f"{ORIGIN}/assets/{index:02d}.js", "reason": "r"}
               for index in range(50)]
    fetches.insert(3, {"method": "GET", "url": ORIGIN + "/" + "b" * 400, "reason": "r"})
    _, result = _execute(_stub(_handler_document(next_fetches=fetches)))
    public = json.loads(result.content)
    assert [f["url"] for f in public["next_fetches"]] == [
        f"{ORIGIN}/assets/{index:02d}.js" for index in range(10)
    ]
    assert public["next_fetches_omitted"] == 41


def test_a7_oversize_rows_are_skipped_and_counted():
    rows = [{"method": "GET", "url": f"{ORIGIN}/api/{index}", "sources": [],
             "observed_statuses": [200]} for index in range(4)]
    rows.insert(1, {**rows[0], "url": ORIGIN + "/api/" + "w" * 1300})
    _, result = _execute(_stub(_handler_document(endpoints=rows)))
    public = json.loads(result.content)
    assert public["endpoints"] == [rows[0], *rows[2:]] and public["endpoints_omitted"] == 1


def test_a7_a_head_that_cannot_fit_gives_the_overflow_document():
    issues = [f"issue {index} " + "i" * 500 for index in range(40)]
    _, result = _execute(_stub(_handler_document(issues=issues)))
    assert result.content == API_INVENTORY_OVERFLOW and not result.truncated
    assert _utf8(API_INVENTORY_OVERFLOW) == 149 and is_api_inventory_v2(API_INVENTORY_OVERFLOW)


def test_a7_a_masked_document_that_no_longer_parses_gives_the_overflow_document():
    store = _bundle_store(["/api/one"])
    store.add("worker", record("seen", ORIGIN + "/api/one", "{}"))
    spec = api_inventory_tool(store)
    raw = spec.handler({"origin": ORIGIN}, ToolContext("worker", "d", frozenset({"seen"}))).content
    assert '"observed_statuses": [200]' in raw
    _, result = _execute(spec, secrets=("200",), evidence=frozenset({"seen"}))
    assert result.content == API_INVENTORY_OVERFLOW and not result.truncated
    assert result.internal_content  # aggregation still receives the masked handler text


@pytest.mark.parametrize("secret", ["endpoints", "source_counts", "next_fetches", "issues"])
def test_a7_a_masked_document_whose_keys_were_rewritten_gives_the_overflow_document(secret):
    _, result = _execute(api_inventory_tool(_bundle_store(["/api/one"])), secrets=(secret,))
    assert result.content == API_INVENTORY_OVERFLOW and not result.truncated


def test_a7_twin_a_secret_inside_a_url_value_only_is_masked_in_a_valid_document():
    _, result = _execute(api_inventory_tool(_bundle_store([f"/api/{MARKER}", "/api/b"])),
                         secrets=(MARKER,))
    public = json.loads(result.content)
    assert [row["url"] for row in public["endpoints"]] == [
        ORIGIN + "/api/b", ORIGIN + "/api/[masked]",
    ]
    assert public["endpoints_omitted"] == 0 and public["limitation_codes"] == CODES


def test_a7_an_internal_document_over_two_million_chars_still_reports_its_overflow(
    tmp_path: Path,
):
    rows = [{"method": "GET", "url": f"{ORIGIN}/api/{index}/" + "p" * 1300, "sources": [],
             "observed_statuses": []} for index in range(1600)]
    text = _handler_document(endpoints=rows)
    assert len(text) > 2_000_000
    call, result = _execute(_stub(text))
    assert result.internal_content_overflow and not result.internal_content
    public = json.loads(result.content)
    assert public["endpoints"] == [] and public["endpoints_omitted"] == 1600
    with JsonlEventLog(tmp_path / "events.jsonl", "worker") as log:
        sink = _ForwardingEventSink(log, "worker", None)
        sink.capture_tool_result(result, ToolContext("worker", "inventory"), call)
    assert sink.api_inventories == []
    assert sink.api_inventory_failures == [(ORIGIN, frozenset())]


def test_a7_projection_refuses_unknown_shapes_and_the_check_is_closed():
    good = _handler_document()
    assert is_api_inventory_v2(project_api_inventory(good))
    for broken in (
        json.dumps({**json.loads(good), "extra": 1}),
        json.dumps({k: v for k, v in json.loads(good).items() if k != "issues"}),
        _handler_document(limitations=["an unknown sentence"]),
        "[]", "{broken",
    ):
        with pytest.raises((ValueError, KeyError)):
            project_api_inventory(broken)
    public = json.loads(project_api_inventory(good))
    assert not is_api_inventory_v2(json.dumps({**public, "x": 1}))
    reordered = {"endpoints": public["endpoints"], **public}
    assert not is_api_inventory_v2(json.dumps(reordered))
    assert not is_api_inventory_v2(json.dumps({**json.loads(API_INVENTORY_OVERFLOW), "x": 1}))


def test_a7_error_results_are_not_projected():
    _, result = _execute(api_inventory_tool(TransactionStore()), origin="https://bank.example/x")
    assert result.status is ToolStatus.ERROR
    assert result.content == "Expected a bare HTTP(S) origin"


def test_a7_the_description_explains_omissions_and_codes():
    text = load_prompt("tools/api_inventory/description.md")
    assert "endpoints_omitted" in text and "limitation_codes" in text
    assert "run_api_inventory" in text and "path_prefix" in text
