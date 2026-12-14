"""Iter64b: API routes released by api_inventory / run_api_inventory reach the live frontier.

Contract: an inventory route that a tool released (in scope, unmasked, not a static asset) becomes
an `api_endpoint` frontier node in state `discovered`, moves to `visited` on an HTTP visit and to
`assessed` on an assessment, and reaches a model only through `Frontier.summary(top_k)`. An
inventory that withheld its URLs (incomplete secret coverage) contributes no node at all.
Observed failure this guards (experiment 173cc225): a captured 427 KB bank bundle listed many
API routes, but the frontier held only the visited ones and the gate stopped as `saturated`.
"""

import json
from dataclasses import replace

from base_harness import run_checkpoint
from base_harness.app import _ForwardingEventSink, _summarize_worker
from base_harness.audit.jsonl import JsonlEventLog
from base_harness.config import PolicyConfig
from base_harness.planner.frontier import build_frontier
from base_harness.planner.iterative import _PLANNER_SUMMARY_FIELDS
from base_harness.tools.builtin.common.api_inventory import api_inventory_tool
from base_harness.tools.builtin.common.run_api_inventory import run_api_inventory_tool
from base_harness.tools.transactions import TransactionStore
from base_harness.types import (
    ExplorationState,
    Finding,
    IntentExecutionSummary,
    IntentTask,
    InventoryApiEndpoint,
    RunResult,
    ScopeSpec,
    StopReason,
    ToolActivitySummary,
    ToolCall,
    ToolContext,
    ToolResult,
    ToolStatus,
    Verdict,
    to_jsonable,
)

ORIGIN = "https://bank.example"
SCOPE = ScopeSpec(allowed_hosts=("bank.example",), target_urls=(ORIGIN + "/",))
POLICY = PolicyConfig(allowed_hosts=("bank.example",))
INTENT = IntentTask("inspect", "inspect", "inspect", "inspect", (), 1, 0)
RESULT = RunResult("worker", "inventory", StopReason.COMPLETED, "", (), 1, 1, "", "")
BUNDLE = (
    'const a="GET /api/accounts";const b=\'POST /api/transfer\';'
    'const c="/api/notices";const d="/dashboard";const e="/assets/logo.png";'
)


def _record(tx_id, url, body, media="application/javascript", worker="worker"):
    return {
        "schema_version": "base-harness-tx-1",
        "transaction_id": tx_id,
        "run_id": worker,
        "request": {
            "method": "GET", "url": url, "headers": [], "query": [],
            "body": {"state": "not_applicable", "text": "", "truncated": False},
        },
        "response": {
            "status": 200, "reason": "OK", "http_version": "HTTP/1.1",
            "headers": [{"name": "Content-Type", "value": media}],
            "body": {"state": "captured", "text": body, "truncated": False},
        },
        "timing": {"duration_ms": 1, "definition": "test"},
        "execution": {
            "sent_at": "2026-01-01T00:00:00Z", "redirects": [], "error": None, "timeout": False,
        },
    }


def _inventory_summary(store, *, withheld=False, intent_id="inventory", round_index=1):
    store.add("worker", _record("bundle", ORIGIN + "/assets/index-abc.js", BUNDLE))
    if withheld:
        store.mark_run_secret_coverage_incomplete("worker")
    document = json.loads(api_inventory_tool(store).handler(
        {"origin": ORIGIN}, ToolContext("worker", "inv", frozenset({"bundle"})),
    ).content)
    summary = _summarize_worker(
        intent=replace(INTENT, id=intent_id), worker_run_id="w-" + intent_id,
        round_index=round_index, result=RESULT, records=[], masked_transactions={},
        api_inventories=[("inv", document)], candidate_policy=POLICY,
    )
    return document, summary


def _summary(intent_id, round_index, *activities, **fields):
    return IntentExecutionSummary(
        intent_id=intent_id, worker_run_id="w-" + intent_id, round_index=round_index,
        intent=intent_id, target="", stop_reason=StopReason.COMPLETED, final_text="",
        steps=1, tool_calls=len(activities), tool_activities=activities, **fields,
    )


def _nodes(frontier):
    return {(n.method, n.template): n for n in frontier.nodes if n.kind == "api_endpoint"}


def test_bundle_routes_become_unvisited_api_nodes_and_reach_top_remaining():
    _document, summary = _inventory_summary(TransactionStore())
    assert {(e.method, e.url) for e in summary.discovered_api_endpoints} == {
        ("GET", ORIGIN + "/api/accounts"),
        ("POST", ORIGIN + "/api/transfer"),
        ("GET", ORIGIN + "/api/notices"),  # an unknown-method API mention becomes GET
    }
    frontier = build_frontier(ExplorationState("run", round_index=1, summaries=(summary,)), SCOPE)
    nodes = _nodes(frontier)
    assert set(nodes) == {
        ("GET", "/api/accounts"), ("POST", "/api/transfer"), ("GET", "/api/notices"),
    }
    assert {node.state for node in nodes.values()} == {"discovered"}
    # A non-API SPA route string and a static asset are not inventory API nodes.
    assert all("/dashboard" not in n.template and "logo" not in n.template
               for n in frontier.nodes)
    projected = frontier.summary(20)
    assert projected["unvisited"] == frontier.unvisited >= 3
    top = {(item["method"], item["template"]) for item in projected["top_remaining"]
           if item["kind"] == "api_endpoint"}
    assert top == set(nodes)


def test_visit_and_assessment_transition_inventory_nodes():
    _document, discovered = _inventory_summary(TransactionStore())
    visit = _summary(
        "visit", 2,
        ToolActivitySummary("1", "http_request", ToolStatus.OK, ORIGIN + "/api/accounts"),
        ToolActivitySummary("2", "http_send", ToolStatus.OK, ORIGIN + "/api/transfer"),
    )
    assess = _summary(
        "assess", 3,
        ToolActivitySummary("3", "sqlmap_sqli_scan", ToolStatus.OK, ORIGIN + "/api/accounts"),
        findings=(Finding("sqli", Verdict.PASS, "t", ORIGIN + "/api/transfer", "r"),),
    )
    state = ExplorationState("run", round_index=3, summaries=(discovered, visit, assess))
    after_visit = _nodes(build_frontier(state, SCOPE, through_round=2))
    assert after_visit[("GET", "/api/accounts")].state == "visited"
    assert after_visit[("POST", "/api/transfer")].state == "visited"
    assert after_visit[("GET", "/api/notices")].state == "discovered"
    after_assess = _nodes(build_frontier(state, SCOPE))
    assert after_assess[("GET", "/api/accounts")].state == "assessed"
    assert after_assess[("POST", "/api/transfer")].state == "assessed"
    assert after_assess[("GET", "/api/notices")].state == "discovered"


def test_incomplete_secret_coverage_releases_no_inventory_route():
    document, summary = _inventory_summary(TransactionStore(), withheld=True)
    assert document["endpoints"] == []
    assert summary.discovered_api_endpoints == ()
    # Fail closed even if a withheld document still carried rows.
    forged = {
        **document,
        "endpoints": [{"method": "GET", "url": ORIGIN + "/api/secret-route",
                       "sources": [{"kind": "javascript", "transaction_id": "bundle"}],
                       "observed_statuses": []}],
    }
    leaked = _summarize_worker(
        intent=INTENT, worker_run_id="w", round_index=1, result=RESULT, records=[],
        masked_transactions={}, api_inventories=[("inv", forged)], candidate_policy=POLICY,
    )
    assert leaked.discovered_api_endpoints == ()
    frontier = build_frontier(ExplorationState("run", round_index=1, summaries=(leaked,)), SCOPE)
    assert not _nodes(frontier)


def test_scope_static_and_sensitive_inputs_never_become_nodes():
    endpoints = (
        InventoryApiEndpoint("GET", "https://evil.example/api/steal", "api_inventory"),
        InventoryApiEndpoint("GET", ORIGIN + "/api/app.js", "api_inventory"),
        InventoryApiEndpoint("GET", ORIGIN + "/api/[masked]", "api_inventory"),
        InventoryApiEndpoint(
            "GET", ORIGIN + "/api/search", "run_api_inventory", ("password", "q", "token"),
        ),
    )
    summary = _summary("forged", 1, discovered_api_endpoints=endpoints)
    nodes = _nodes(build_frontier(ExplorationState("run", round_index=1, summaries=(summary,)),
                                  SCOPE))
    assert set(nodes) == {("GET", "/api/search")}
    assert nodes[("GET", "/api/search")].parameters == ("q",)
    # The summary-side filter already drops an off-scope row before it is stored.
    document = {
        "origin": "https://evil.example", "issues": [], "endpoints": [{
            "method": "GET", "url": "https://evil.example/api/steal",
            "sources": [{"kind": "javascript", "transaction_id": "t"}],
        }],
    }
    off_scope = _summarize_worker(
        intent=INTENT, worker_run_id="w", round_index=1, result=RESULT, records=[],
        masked_transactions={}, api_inventories=[("inv", document)], candidate_policy=POLICY,
    )
    assert off_scope.discovered_api_endpoints == ()


def test_run_api_inventory_page_feeds_frontier_and_withheld_page_does_not(tmp_path):
    store = TransactionStore()
    store.bind_worker("worker", "run-1", "recon")
    store.add("worker", _record("bundle", ORIGIN + "/assets/index-abc.js", BUNDLE))
    store.add("worker", _record(
        "search", ORIGIN + "/api/search?q=1&apikey=x", "{}", "application/json",
    ))
    store.add("worker", _record("seen", ORIGIN + "/api/accounts", "{}", "application/json"))
    tool = run_api_inventory_tool(store)
    page = tool.handler({"origin": ORIGIN}, ToolContext("worker", "c1")).content
    with JsonlEventLog(tmp_path / "events.jsonl", "worker") as log:
        sink = _ForwardingEventSink(log, "worker", None)
        sink.capture_tool_result(
            ToolResult("c1", "run_api_inventory", ToolStatus.OK, page),
            ToolContext("worker", "c1"), ToolCall("c1", "run_api_inventory", {"origin": ORIGIN}),
        )
    assert len(sink.run_api_inventory_pages) == 1
    summary = _summarize_worker(
        intent=INTENT, worker_run_id="worker", round_index=1, result=RESULT, records=[],
        masked_transactions={}, run_api_inventory_pages=sink.run_api_inventory_pages,
        candidate_policy=POLICY,
    )
    by_route = {(e.method, e.url): e for e in summary.discovered_api_endpoints}
    assert ("POST", ORIGIN + "/api/transfer") in by_route
    assert by_route[("GET", ORIGIN + "/api/accounts")].visited is True
    nodes = _nodes(build_frontier(
        ExplorationState("run", round_index=1, summaries=(summary,)), SCOPE,
    ))
    assert nodes[("GET", "/api/accounts")].state == "visited"
    assert nodes[("POST", "/api/transfer")].state == "discovered"
    # The tool drops the sensitive name; only the safe one travels to the frontier node.
    assert by_route[("GET", ORIGIN + "/api/search")].parameters == ("q",)
    assert nodes[("GET", "/api/search")].parameters == ("q",)

    store.mark_run_secret_coverage_incomplete("worker")
    withheld = tool.handler({"origin": ORIGIN}, ToolContext("worker", "c2")).content
    assert json.loads(withheld)["withheld_reason"] == "secret_coverage_incomplete"
    with JsonlEventLog(tmp_path / "events2.jsonl", "worker") as log:
        sink = _ForwardingEventSink(log, "worker", None)
        sink.capture_tool_result(
            ToolResult("c2", "run_api_inventory", ToolStatus.OK, withheld),
            ToolContext("worker", "c2"), ToolCall("c2", "run_api_inventory", {"origin": ORIGIN}),
        )
    assert sink.run_api_inventory_pages == []


def test_planner_payload_stays_a_top_k_projection():
    endpoints = tuple(
        InventoryApiEndpoint("GET", f"{ORIGIN}/api/r{index}", "api_inventory")
        for index in range(60)
    )
    summary = _summary("many", 1, discovered_api_endpoints=endpoints)
    frontier = build_frontier(ExplorationState("run", round_index=1, summaries=(summary,)), SCOPE)
    projected = frontier.summary(5)
    assert len(projected["top_remaining"]) == 5
    assert projected["top_remaining_omitted_count"] == frontier.remaining - 5
    assert all(item["kind"] == "api_endpoint" for item in projected["top_remaining"])
    # The raw list never reaches the planner's prior_summaries projection.
    assert "discovered_api_endpoints" not in _PLANNER_SUMMARY_FIELDS


def test_serialization_and_checkpoint_codec_stay_backward_compatible():
    plain = _summary("plain", 1)
    assert "discovered_api_endpoints" not in to_jsonable(plain)
    strings: list[str] = []
    body = run_checkpoint.encode(plain, "A", strings)
    assert "discovered_api_endpoints" not in body["c"][1]
    assert run_checkpoint.decode(body) == plain
    rich = replace(plain, discovered_api_endpoints=(
        InventoryApiEndpoint("POST", ORIGIN + "/api/transfer", "api_inventory", ("memo",), True),
    ))
    strings = []
    decoded = run_checkpoint.decode(run_checkpoint.encode(rich, "A", strings))
    assert decoded == rich
    assert ORIGIN + "/api/transfer" in strings and "memo" in strings
