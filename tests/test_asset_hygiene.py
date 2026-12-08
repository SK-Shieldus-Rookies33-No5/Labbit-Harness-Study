"""Asset hygiene of planner-facing discovered assets, and non-ASCII input to the HTTP tools.

Contracts (design: Iteration 1 fix design, section 5 row 1 and section 6 S4):

- A transaction a tool generated on the worker's behalf (it carries producer_call_id: a sqlmap
  HAR import `<call>.http.NNNN`, the sqlmap primary and control records, oracle / stored-flow /
  param_discover probes) is not a discovered asset; the worker's own request is.
- The run's asset list holds one URL per endpoint shape (the URL before its query, the
  fragment, and the set of query parameter names): a URL differing only in query values maps
  to the first recorded one, a different set of parameter names stays a separate asset, and a
  run without such variants keeps every asset as before.
- http_request / http_send send a non-ASCII URL percent-encoded (RFC 3986) and never crash with
  UnicodeEncodeError; a non-ASCII header name or value is rejected as invalid_args before the
  policy guard runs, so nothing is checked, spent, sent or stored, and neither the header name
  nor the value is echoed: the error names the field by position only.
"""

from __future__ import annotations

from typing import Any

import httpx
import pytest

from base_harness.app import _summarize_worker
from base_harness.config import PolicyConfig, ToolLimits
from base_harness.engine.run_state import _RunAccumulator
from base_harness.policy import DefaultPolicyGuard
from base_harness.tools import DefaultToolExecutor, ToolRegistry
from base_harness.tools.builtin.common.http import http_tools
from base_harness.tools.transactions import TransactionStore
from base_harness.types import (
    EventType,
    IntentExecutionSummary,
    IntentTask,
    ObjectiveSpec,
    RunResult,
    StopReason,
    ToolCall,
    ToolContext,
    ToolStatus,
)

ORIGIN = "https://bank.example"
SEARCH = ORIGIN + "/api/notices/search"
# The shape seen in run 5ce5989c: sqlmap's boolean/time payloads in the keyword value.
ATTACK_1 = SEARCH + "?keyword=a%20AND%205989%3D(SELECT%205989%20FROM%20DUAL)"
ATTACK_2 = SEARCH + "?keyword=a%27%20AND%20SLEEP(5)--%20-"
CONTROL = SEARCH + "?keyword=a%20AND%201%3D2"


def _intent(intent_id: str = "sqli_scan_notices_r9") -> IntentTask:
    return IntentTask(
        id=intent_id, intent="scan", task="scan", instructions="scan", tools=(),
        max_steps=4, max_tool_calls=4,
    )


def _result() -> RunResult:
    return RunResult(
        run_id="w1", task="scan", stop_reason=StopReason.COMPLETED, final_text="done",
        findings=(), steps=1, tool_calls=2, started_at="", ended_at="",
    )


def _call(call_id: str, name: str, url: str) -> list[dict[str, Any]]:
    return [
        {"event": EventType.TOOL_CALL.value,
         "data": {"call_id": call_id, "name": name, "arguments": {"url": url}}},
        {"event": EventType.TOOL_RESULT.value,
         "data": {"call_id": call_id, "name": name, "status": "ok", "preview": "ok"}},
    ]


def _tx(transaction_id: str, url: str, producer: str | None = None) -> dict[str, Any]:
    record: dict[str, Any] = {"transaction_id": transaction_id, "request": {"url": url}}
    if producer is not None:
        record["producer_call_id"] = producer
    return record


# --------------------------------------------------------------------------- asset collection


def test_scanner_imported_transactions_are_not_discovered_assets():
    notices = ORIGIN + "/api/notices?page=1"
    summary = _summarize_worker(
        intent=_intent(), worker_run_id="w1", round_index=9, result=_result(),
        records=[
            *_call("c1", "sqlmap_sqli_scan", SEARCH + "?keyword=a"),
            *_call("c2", "http_request", notices),
        ],
        masked_transactions={
            # sqlmap primary, synthetic children and control record: producer-attributed.
            "c1": _tx("c1", ATTACK_1, producer="c1"),
            "c1.http.0001": _tx("c1.http.0001", ATTACK_2, producer="c1"),
            "c1.http.0002": _tx("c1.http.0002", SEARCH + "?keyword=a%22", producer="c1"),
            "c1.control": _tx("c1.control", CONTROL, producer="c1"),
            # An oracle / param_discover child of another call.
            "c3.pd.0001": _tx("c3.pd.0001", ORIGIN + "/api/x?debug=1", producer="c3"),
            # The worker's own request: kept.
            "c2": _tx("c2", notices),
            "c4": _tx("c4", ORIGIN + "/api/terms"),
        },
    )
    assert summary.discovered_assets == (
        SEARCH + "?keyword=a", notices, ORIGIN + "/api/terms",
    )


def test_transaction_without_producer_still_adds_its_url():
    # Allow case paired with the exclusion above: an implementation that drops every
    # transaction URL (or every `.http.` looking ID) fails here.
    summary = _summarize_worker(
        intent=_intent("recon_r1"), worker_run_id="w1", round_index=1, result=_result(),
        records=[],
        masked_transactions={
            "call_7": _tx("call_7", ORIGIN + "/board/list?page=2"),
            "call_7.http.0001": _tx("call_7.http.0001", ORIGIN + "/board/view?id=3"),
        },
    )
    assert summary.discovered_assets == (
        ORIGIN + "/board/list?page=2", ORIGIN + "/board/view?id=3",
    )


# --------------------------------------------------------------------------- run-level dedup


def _summary(intent_id: str, assets: tuple[str, ...]) -> IntentExecutionSummary:
    return IntentExecutionSummary(
        intent_id=intent_id, worker_run_id="w-" + intent_id, round_index=1, intent="x",
        target="", stop_reason=StopReason.COMPLETED, final_text="ok", steps=1, tool_calls=1,
        discovered_assets=assets,
    )


def test_query_value_variants_collapse_and_distinct_parameter_sets_survive():
    acc = _RunAccumulator("r1", ObjectiveSpec("check"))
    first = (
        SEARCH + "?keyword=a",
        ATTACK_1,                                   # same names, other value: collapses
        SEARCH + "?keyword=b&page=2",               # {keyword, page}: new asset
        SEARCH + "?page=3&keyword=c",               # same set in another order: collapses
        SEARCH,                                     # no query: its own asset
        SEARCH + "?Keyword=a",                      # names are case-sensitive: new asset
        SEARCH + "?keyword=a#/detail",              # another fragment route: new asset
        ORIGIN + "/api/terms?keyword=a",            # another path: new asset
        "http://bank.example/api/notices/search?keyword=a",  # another scheme: new asset
        "note: not a url",
    )
    acc.record_summary(_intent("i1"), _summary("i1", first), {})
    expected = [
        SEARCH + "?keyword=a",
        SEARCH + "?keyword=b&page=2",
        SEARCH,
        SEARCH + "?Keyword=a",
        SEARCH + "?keyword=a#/detail",
        ORIGIN + "/api/terms?keyword=a",
        "http://bank.example/api/notices/search?keyword=a",
        "note: not a url",
    ]
    assert [asset.value for asset in acc.assets] == expected

    # A later worker's payload variants add no asset; the endpoint keeps its first value and
    # the later intent is still linked to it in the exploration graph.
    acc.record_summary(_intent("i2"), _summary("i2", (ATTACK_2, CONTROL)), {})
    assert [asset.value for asset in acc.assets] == expected
    assert {(e.source_id, e.target_id) for e in acc.edges if e.source_id == "intent:i2"} == {
        ("intent:i2", f"asset:url:{SEARCH}?keyword=a"),
    }
    assert not any(ATTACK_2 in node.node_id or CONTROL in node.node_id for node in acc.nodes)


def test_run_without_query_variants_keeps_every_asset_unchanged():
    acc = _RunAccumulator("r1", ObjectiveSpec("check"))
    values = (
        ORIGIN + "/", ORIGIN + "/login", ORIGIN + "/api/notices?page=1",
        ORIGIN + "/api/terms?id=1&lang=ko", "https://[", "asset-without-scheme",
    )
    acc.record_summary(_intent("i1"), _summary("i1", values), {})
    assert [(a.kind, a.value, a.source_intent_id) for a in acc.assets] == [
        ("url", value, "i1") for value in values[:5]
    ] + [("asset", "asset-without-scheme", "i1")]


# --------------------------------------------------------------------------- http non-ASCII


class _SpyGuard:
    def __init__(self) -> None:
        self.inner = DefaultPolicyGuard(PolicyConfig(allowed_hosts=("bank.example",)))
        self.checked = 0

    def check(self, spec, arguments):
        self.checked += 1
        return self.inner.check(spec, arguments)


def _http(handler=None):
    sent: list[httpx.Request] = []

    def respond(request: httpx.Request) -> httpx.Response:
        sent.append(request)
        return httpx.Response(200, text="ok")

    store = TransactionStore()
    registry = ToolRegistry()
    for spec in http_tools(store, ToolLimits(), transport=httpx.MockTransport(respond)):
        registry.register(spec)
    guard = _SpyGuard()
    return DefaultToolExecutor(registry, guard, ToolLimits(timeout_s=5.0)), guard, store, sent


def test_korean_query_value_is_percent_encoded_on_the_wire():
    executor, guard, store, sent = _http()
    result = executor.execute(
        ToolCall("c1", "http_request", {"url": SEARCH + "?keyword=고객센터&page=1"}),
        ToolContext("w1", "c1"),
    )
    assert result.status is ToolStatus.OK, result.content
    assert "UnicodeEncodeError" not in result.content
    assert guard.checked == 1
    assert [bytes(request.url.raw_path) for request in sent] == [
        b"/api/notices/search?keyword=%EA%B3%A0%EA%B0%9D%EC%84%BC%ED%84%B0&page=1"
    ]
    record = store.records("w1")["c1"]
    assert record["request"]["query"][0] == {
        "name": "keyword", "value": "고객센터", "occurrence": 0,
    }


def test_korean_path_segment_is_percent_encoded_on_the_wire():
    executor, _, _, sent = _http()
    result = executor.execute(
        ToolCall("c1", "http_request", {"url": ORIGIN + "/고객센터/공지"}), ToolContext("w1", "c1"),
    )
    assert result.status is ToolStatus.OK, result.content
    assert bytes(sent[0].url.raw_path) == (
        b"/%EA%B3%A0%EA%B0%9D%EC%84%BC%ED%84%B0/%EA%B3%B5%EC%A7%80"
    )


@pytest.mark.parametrize(
    ("tool", "extra"),
    [("http_request", {}), ("http_send", {"method": "POST", "body": "a=1"})],
)
def test_non_ascii_header_value_is_invalid_args_without_echoing_name_or_value(
    tool: str, extra: dict[str, Any]
):
    # The name is a valid HTTP token, so only the value check rejects; a header name can be
    # as sensitive as its value (e.g. a custom API-key header), so neither may be echoed.
    executor, guard, store, sent = _http()
    name_sentinel = "X-Namesentinel-q7Zt"
    value_sentinel = "값센티널-v9Kw"
    result = executor.execute(
        ToolCall("c1", tool, {
            "url": SEARCH, "headers": {"Accept": "*/*", name_sentinel: value_sentinel}, **extra,
        }),
        ToolContext("w1", "c1"),
    )
    assert result.status is ToolStatus.INVALID_ARGS
    assert "non-ASCII" in result.content and "value #2" in result.content
    assert "UnicodeEncodeError" not in result.content
    assert name_sentinel not in result.content
    assert name_sentinel.lower() not in result.content.lower()
    assert value_sentinel not in result.content
    # Nothing checked by the guard, sent, or stored.
    assert guard.checked == 0 and sent == [] and store.records("w1") == {}


def test_non_ascii_header_name_is_invalid_args_without_echo():
    executor, guard, store, sent = _http()
    result = executor.execute(
        ToolCall("c1", "http_request", {"url": SEARCH, "headers": {"X-고객": "a"}}),
        ToolContext("w1", "c1"),
    )
    assert result.status is ToolStatus.INVALID_ARGS
    assert "X-고객" not in result.content and "name #1" in result.content
    assert guard.checked == 0 and sent == [] and store.records("w1") == {}


def test_http_send_rejects_non_ascii_header_the_same_way():
    executor, guard, _, sent = _http()
    result = executor.execute(
        ToolCall("c1", "http_send", {
            "url": SEARCH, "method": "POST", "headers": {"X-Note": "é"}, "body": "a=1",
        }),
        ToolContext("w1", "c1"),
    )
    assert result.status is ToolStatus.INVALID_ARGS
    assert guard.checked == 0 and sent == []


def test_ascii_header_is_sent_unchanged():
    # Allow case paired with the rejections: an always-reject check fails here.
    executor, guard, _, sent = _http()
    result = executor.execute(
        ToolCall("c1", "http_request", {
            "url": SEARCH + "?keyword=%EA%B3%A0", "headers": {"X-Search": "plain ascii; q=1"},
        }),
        ToolContext("w1", "c1"),
    )
    assert result.status is ToolStatus.OK, result.content
    assert guard.checked == 1
    assert sent[0].headers["X-Search"] == "plain ascii; q=1"
