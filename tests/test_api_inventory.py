"""API inventory combines captured traffic without making network requests."""

import json
import shutil
import sqlite3
from contextlib import closing
from dataclasses import replace
from hashlib import sha256
from pathlib import Path

import httpx
import pytest

from base_harness.app import (
    _bola_post_verifications,
    _bola_read_verifications,
    _captured_js_body_sha256,
    _completed_js_inventories,
    _extract_bola_api_candidates,
    _ForwardingEventSink,
    _summarize_worker,
)
from base_harness.audit.jsonl import JsonlEventLog
from base_harness.bola_coverage import (
    candidate_attempted,
    candidate_attempts,
    effective_inventory_partial_counts,
    inventory_gaps,
    observed_get_source_ready,
    observed_post_candidate_id,
)
from base_harness.config import LoopLimits, PolicyConfig, ToolLimits
from base_harness.engine.runtime import _record_bola_omissions, _RunAccumulator
from base_harness.loop import AgentLoop
from base_harness.model import ScriptedClient
from base_harness.planner.iterative import build_finalize_messages
from base_harness.policy import DefaultPolicyGuard
from base_harness.report.exporter import render_report_json
from base_harness.run_db import SCHEMA, VERSION, RunDB
from base_harness.settlement import Criteria, Rule, SettlementStore
from base_harness.tools import DefaultToolExecutor, ToolRegistry
from base_harness.tools.auth import AuthContextStore
from base_harness.tools.builtin import default_tools, http_tools
from base_harness.tools.builtin.common.api_inventory import api_inventory_tool
from base_harness.tools.transactions import TransactionStore
from base_harness.traffic.store import TrafficStore
from base_harness.types import (
    BolaApiCandidate,
    BolaJsCapture,
    BolaPostVerification,
    BolaReadVerification,
    EngineRunResult,
    EngineStopReason,
    EventType,
    ExplorationState,
    FinishReason,
    IntentExecutionSummary,
    IntentTask,
    Message,
    ModelResponse,
    ObjectiveSpec,
    PlannerAction,
    PlannerDecision,
    RunLifecycleStatus,
    RunResult,
    StopReason,
    ToolCall,
    ToolContext,
    ToolResult,
    ToolSpec,
    ToolStatus,
    Verdict,
    to_jsonable,
)
from base_harness.worker_profiles import select_profile


def record(transaction_id, url, body, media="application/json", status=200):
    return {
        "schema_version": "base-harness-tx-1",
        "transaction_id": transaction_id,
        "run_id": "worker",
        "request": {
            "method": "GET", "url": url, "headers": [], "query": [],
            "body": {"state": "not_applicable", "text": "", "truncated": False},
        },
        "response": {
            "status": status, "reason": "OK", "http_version": "HTTP/1.1",
            "headers": [{"name": "Content-Type", "value": media}],
            "body": {"state": "captured", "text": body, "truncated": False},
        },
        "timing": {"duration_ms": 1, "definition": "test"},
        "execution": {
            "sent_at": "2026-01-01T00:00:00Z", "redirects": [],
            "error": None, "timeout": False,
        },
    }


def test_observed_get_requires_private_eligible_sender_marker():
    source = record("observed", "https://bank.example/api/cards/card-42", '{"id":"card-42"}')
    source["execution"]["prepared_request_sha256"] = "a" * 64
    intent = IntentTask("inspect", "inspect", "inspect", "inspect", (), 1, 0)
    args = ([], {"observed": source}, PolicyConfig(allowed_hosts=("bank.example",)),
            intent, "worker")
    assert _extract_bola_api_candidates(*args) == ((), 0)
    leads, omitted = _extract_bola_api_candidates(
        *args, eligible_normal_get_ids=frozenset({"observed"})
    )
    assert omitted == 0 and len(leads) == 1
    lead = leads[0]
    assert lead.url == "https://bank.example/api/cards/{object}"
    assert lead.source_kind == "observed_get"
    assert lead.source_transaction_id == "observed"
    assert lead.original_id == "card-42"
    assert observed_get_source_ready(lead)


def test_approved_transactions_page_promotes_distinct_account_route_only_with_marker():
    source = record(
        "transactions-tx",
        "https://bank.example/api/accounts/account-a/transactions",
        '{"items":[],"nextCursor":null,"totalCount":0}',
    )
    source["execution"]["prepared_request_sha256"] = "b" * 64
    intent = IntentTask("seed", "seed", "seed", "seed", (), 1, 0)
    args = (
        [], {"transactions-tx": source},
        PolicyConfig(allowed_hosts=("bank.example",)), intent, "worker",
    )
    assert _extract_bola_api_candidates(*args) == ((), 0)
    found, omitted = _extract_bola_api_candidates(
        *args, eligible_discovery_get_ids=frozenset({"transactions-tx"}),
    )
    assert omitted == 0 and len(found) == 1
    assert found[0].source_kind == "approved_discovery_get"
    assert found[0].url == "https://bank.example/api/accounts/{object}/transactions"
    assert found[0].original_id == "account-a"


def test_large_inventory_reaches_candidates_before_public_truncation(tmp_path: Path):
    store = TransactionStore()
    body = "\n".join(
        [f'"GET /api/public/route{index:03d}";' for index in range(220)]
        + ['"GET /api/accounts/{object}";', '"POST /api/accounts/{object}/transfer";']
    )
    bundle = record("bundle", "https://bank.example/app.js", body, "application/javascript")
    store.add("worker", bundle)
    catalog = ToolRegistry()
    catalog.register(api_inventory_tool(store))
    catalog.register(ToolSpec(
        name="seed_capture", description="Use prepared capture", parameters={"type": "object"},
        handler=lambda _args, _context: "captured",
    ))
    executor = DefaultToolExecutor(
        catalog, DefaultPolicyGuard(PolicyConfig(allowed_hosts=("bank.example",))),
        ToolLimits(max_output_chars=20_000),
    )
    call = ToolCall("inventory", "api_inventory", {"origin": "https://bank.example"})
    model = ScriptedClient([
        ModelResponse(Message("assistant", tool_calls=(ToolCall("bundle", "seed_capture", {}),)),
                      FinishReason.TOOL_CALLS),
        ModelResponse(Message("assistant", tool_calls=(call,)), FinishReason.TOOL_CALLS),
        ModelResponse(Message("assistant", "done"), FinishReason.STOP),
    ])
    with JsonlEventLog(tmp_path / "events.jsonl", "worker") as log:
        sink = _ForwardingEventSink(log, "worker", None)
        run_result = AgentLoop(model, catalog, executor, sink, LoopLimits()).run(
            "inventory", run_id="worker"
        )
    public = [
        row["data"] for row in sink.records
        if row["event"] == EventType.TOOL_RESULT.value
        and row["data"].get("name") == "api_inventory"
    ][0]
    # Iter43 A-7: the public result is the bounded version 2 projection, never the legacy cut.
    assert public["truncated"] is False
    audit_text = (tmp_path / "events.jsonl").read_text(encoding="utf-8")
    assert "internal_content" not in audit_text
    assert "internal_content_overflow" not in audit_text
    audit_result = next(
        row["data"] for row in map(json.loads, audit_text.splitlines())
        if row["event"] == EventType.TOOL_RESULT.value
        and row["data"].get("name") == "api_inventory"
    )
    assert audit_result["truncated"] is False
    assert len(audit_result["content"]) < 21_000
    projected = json.loads(audit_result["content"])
    assert projected["v"] == 2 and len(audit_result["content"].encode("utf-8")) <= 16_000
    assert projected["endpoints_omitted"] == 222 - len(projected["endpoints"]) > 0
    assert len(sink.api_inventories) == 1
    document = sink.api_inventories[0][1]
    assert len(json.dumps(document)) > 20_000
    assert document["analysis_status"] == "completed"
    assert _completed_js_inventories(sink.api_inventories, {"bundle": bundle}) == ("bundle",)
    intent = IntentTask("inspect", "inspect", "inspect", "inspect", (), 1, 0)
    leads, omitted = _extract_bola_api_candidates(
        sink.api_inventories, {"bundle": bundle},
        PolicyConfig(allowed_hosts=("bank.example",)), intent, "worker",
    )
    assert {(lead.method, lead.url) for lead in leads} == {
        ("GET", "https://bank.example/api/accounts/{object}"),
        ("POST", "https://bank.example/api/accounts/{object}/transfer"),
    }
    assert omitted == 0
    summary = _summarize_worker(
        intent=intent, worker_run_id="worker", round_index=1,
        result=replace(run_result, stop_reason=StopReason.MAX_TOOL_CALLS),
        records=sink.records, masked_transactions={"bundle": bundle},
        api_inventories=sink.api_inventories,
        candidate_policy=PolicyConfig(allowed_hosts=("bank.example",)),
    )
    assert summary.stop_reason == StopReason.MAX_TOOL_CALLS
    assert {lead.method for lead in summary.discovered_bola_candidates} == {"GET", "POST"}
    assert summary.completed_js_inventories == ("bundle",)
    assert summary.bola_inventory_partial_count == 0
    limited = api_inventory_tool(store).handler(
        {"origin": "https://bank.example", "max_results": 1},
        ToolContext("worker", "limited", frozenset({"bundle"})),
    )
    partial = json.loads(limited.content)
    assert partial["truncated"] and partial["analysis_status"] == "partial"
    assert _completed_js_inventories([("limited", partial)], {"bundle": bundle}) == ()
    partial_summary = _summarize_worker(
        intent=intent, worker_run_id="worker", round_index=1, result=run_result,
        records=sink.records, masked_transactions={"bundle": bundle},
        api_inventories=[("limited", partial)],
        candidate_policy=PolicyConfig(allowed_hosts=("bank.example",)),
    )
    assert partial_summary.completed_js_inventories == ()
    assert partial_summary.bola_inventory_partial_count == 1
    retry_summary = _summarize_worker(
        intent=intent, worker_run_id="worker", round_index=1, result=run_result,
        records=sink.records, masked_transactions={"bundle": bundle},
        api_inventories=[("limited", partial), *sink.api_inventories],
        candidate_policy=PolicyConfig(allowed_hosts=("bank.example",)),
    )
    assert retry_summary.completed_js_inventories == ("bundle",)
    assert retry_summary.bola_inventory_partial_count == 0


def test_inventory_exceeding_internal_bound_is_reported_partial(tmp_path: Path):
    catalog = ToolRegistry()
    catalog.register(ToolSpec(
        name="api_inventory", description="Oversized offline inventory",
        parameters={"type": "object"},
        handler=lambda _args, _context: json.dumps({"padding": "x" * 2_000_000}),
    ))
    result = DefaultToolExecutor(
        catalog, DefaultPolicyGuard(PolicyConfig()), ToolLimits(),
    ).execute(ToolCall("oversized", "api_inventory", {}), ToolContext("worker", "oversized"))
    with JsonlEventLog(tmp_path / "events.jsonl", "worker") as log:
        sink = _ForwardingEventSink(log, "worker", None)
        sink.capture_tool_result(
            result, ToolContext("worker", "oversized"),
            ToolCall("oversized", "api_inventory", {"origin": "https://bank.example"}),
        )
    assert result.truncated and result.internal_content_overflow
    assert not result.internal_content
    assert sink.api_inventories == []
    assert sink.api_inventory_failures == [("https://bank.example", frozenset())]
    assert "internal_content" not in to_jsonable(result)
    assert "internal_content_overflow" not in to_jsonable(result)


def test_inventory_malformed_and_aggregate_omission_are_reported(tmp_path: Path):
    with JsonlEventLog(tmp_path / "events.jsonl", "worker") as log:
        sink = _ForwardingEventSink(log, "worker", None)
        scope = ToolContext("worker", "inventory", frozenset({"bundle", "prior_inventory"}))
        for index, payload in enumerate(("", "{broken", "[]", "{}")):
            sink.capture_tool_result(ToolResult(
                f"bad-{index}", "api_inventory", ToolStatus.OK, payload,
                internal_content=payload,
            ), scope, ToolCall(f"bad-{index}", "api_inventory", {
                "origin": "https://bank.example"
            }))
        assert sink.api_inventory_failures == [
            ("https://bank.example", scope.evidence_ids)
        ] * 4
        bundle = record("bundle", "https://bank.example/app.js", "", "application/javascript")
        intent = IntentTask("inspect", "inspect", "inspect", "inspect", (), 1, 0)
        run_result = RunResult("worker", "inventory", StopReason.MAX_TOOL_CALLS,
                               "", (), 1, 1, "", "")
        failed_summary = _summarize_worker(
            intent=intent, worker_run_id="worker", round_index=1,
            result=run_result, records=[], masked_transactions={"bundle": bundle},
            api_inventory_failures=sink.api_inventory_failures,
            candidate_policy=PolicyConfig(allowed_hosts=("bank.example",)),
        )
        assert failed_summary.bola_inventory_partial_count == 4
        document = json.dumps({
            "origin": "https://bank.example",
            "analysis_status": "completed", "truncated": False, "issues": [],
            "examined_transaction_ids": ["bundle"], "transactions_examined": 1,
            "endpoints": [],
        })
        for index in range(11):
            sink.capture_tool_result(ToolResult(
                f"good-{index}", "api_inventory", ToolStatus.OK, document,
                internal_content=document,
            ), scope, ToolCall(f"good-{index}", "api_inventory", {
                "origin": "https://bank.example"
            }))
    assert len(sink.api_inventories) == 10
    assert sink.api_inventory_omitted_count == 1
    summary = _summarize_worker(
        intent=intent, worker_run_id="worker", round_index=1, result=run_result,
        records=[], masked_transactions={"bundle": bundle},
        api_inventories=sink.api_inventories,
        api_inventory_failures=sink.api_inventory_failures,
        api_inventory_attempts=sink.api_inventory_attempts,
        api_inventory_omitted_count=sink.api_inventory_omitted_count,
        candidate_policy=PolicyConfig(allowed_hosts=("bank.example",)),
    )
    assert summary.bola_inventory_partial_count == 1


def test_inventory_aggregate_character_limit_omits_later_document(tmp_path: Path):
    payload = json.dumps({
        "origin": "https://bank.example", "endpoints": [],
        "analysis_status": "completed", "truncated": False, "issues": [],
        "examined_transaction_ids": [], "transactions_examined": 0,
        "padding": "x" * 1_100_000,
    })
    with JsonlEventLog(tmp_path / "events.jsonl", "worker") as log:
        sink = _ForwardingEventSink(log, "worker", None)
        for index in range(2):
            sink.capture_tool_result(ToolResult(
                str(index), "api_inventory", ToolStatus.OK, "", internal_content=payload,
            ), ToolContext("worker", str(index)), ToolCall(
                str(index), "api_inventory", {"origin": "https://bank.example"}
            ))
    assert len(sink.api_inventories) == 1
    assert sink.api_inventory_omitted_count == 1


def test_inventory_partial_requires_one_later_complete_same_origin_and_scope():
    transactions = {
        name: record(name, f"https://bank.example/{name}.js", "", "application/javascript")
        for name in ("bundle", "other")
    }

    def document(ids, *, complete, origin="https://bank.example"):
        return {
            "origin": origin, "endpoints": [],
            "analysis_status": "completed" if complete else "partial",
            "truncated": not complete, "issues": [] if complete else ["limited"],
            "examined_transaction_ids": ids, "transactions_examined": len(ids),
        }

    complete_full = document(["bundle", "other"], complete=True)
    partial_full = document(["bundle", "other"], complete=False)
    complete_bundle = document(["bundle"], complete=True)
    complete_other = document(["other"], complete=True)
    run_result = RunResult("worker", "inventory", StopReason.MAX_TOOL_CALLS,
                           "", (), 1, 1, "", "")

    def count(inventories):
        return _summarize_worker(
            intent=IntentTask("inspect", "inspect", "inspect", "inspect", (), 1, 0),
            worker_run_id="worker", round_index=1, result=run_result,
            records=[], masked_transactions=transactions,
            api_inventories=[(str(i), doc) for i, doc in enumerate(inventories)],
        ).bola_inventory_partial_count

    assert count([complete_full, partial_full]) == 1
    assert count([partial_full, complete_bundle, complete_other]) == 1
    assert count([partial_full, document(["bundle", "other"], complete=True,
                                         origin="https://other.example")]) == 2
    assert count([partial_full, complete_full]) == 0


def test_pending_html_inventory_resolves_only_after_exact_later_js_inventory():
    html = record(
        "html", "https://bank.example/", '<script src="/assets/app.js?v=1"></script>',
        "text/html",
    )
    script = record(
        "script", "https://bank.example/assets/app.js?v=1", '"GET /api/accounts/{object}";',
        "application/javascript",
    )
    other_script = record(
        "other", "https://bank.example/assets/app.js?v=2", '"GET /api/other/{object}";',
        "application/javascript",
    )
    queryless_script = record(
        "queryless", "https://bank.example/assets/app.js", '"GET /api/other/{object}";',
        "application/javascript",
    )
    foreign_script = record(
        "foreign", "https://other.example/assets/app.js", '"GET /api/other/{object}";',
        "application/javascript",
    )
    store = TransactionStore()
    for worker, capture in (("html-worker", html), ("js-worker", script),
                            ("other-worker", other_script),
                            ("queryless-worker", queryless_script),
                            ("foreign-worker", foreign_script)):
        store.add(worker, capture)
    tool = api_inventory_tool(store)
    intent = IntentTask("inspect", "inspect", "inspect", "inspect", (), 1, 0)
    result = RunResult("worker", "inventory", StopReason.COMPLETED, "", (), 1, 1, "", "")

    def summary(worker, capture, origin, round_index):
        context = ToolContext(worker, "inventory", frozenset({capture["transaction_id"]}))
        document = json.loads(tool.handler(
            {"origin": origin}, context,
        ).content)
        return _summarize_worker(
            intent=intent, worker_run_id=worker, round_index=round_index,
            result=result, records=[],
            masked_transactions={capture["transaction_id"]: capture},
            api_inventories=[("inventory", document)],
        )

    first = summary("html-worker", html, "https://bank.example", 1)
    second = summary("js-worker", script, "https://bank.example", 2)
    unrelated = summary("other-worker", other_script, "https://bank.example", 2)
    queryless = summary("queryless-worker", queryless_script, "https://bank.example", 2)
    foreign = summary("foreign-worker", foreign_script, "https://other.example", 2)
    assert first.bola_inventory_partial_count == 1
    assert first.bola_inventory_pending_fetches == (("https://bank.example/assets/app.js?v=1",),)
    assert second.bola_completed_script_urls == ("https://bank.example/assets/app.js?v=1",)
    assert effective_inventory_partial_counts(ExplorationState(
        "run", summaries=(first, unrelated, queryless, foreign)
    )) == (1, 0, 0, 0)
    assert effective_inventory_partial_counts(ExplorationState(
        "run", summaries=(first, second)
    )) == (0, 0)
    final_payload = json.loads(build_finalize_messages(
        ObjectiveSpec("Check BOLA"), ExplorationState("run", summaries=(first, second)),
        remaining_steps=0,
    )[1].content)
    assert final_payload["prior_summaries"][0]["bola_inventory_partial_count"] == 0
    assert effective_inventory_partial_counts(ExplorationState(
        "run", summaries=(second, first)
    )) == (0, 0)
    assert effective_inventory_partial_counts(ExplorationState(
        "run", summaries=(first, replace(second, round_index=1))
    )) == (1, 0)


@pytest.mark.parametrize("query", [
    "token=private-token-123",
    "v=private-token-123",
    "v=%70rivate-token-123",
])
def test_inventory_withholds_script_query_containing_secret(query):
    store = TransactionStore()
    store.add("worker", record(
        "page", "https://bank.example/",
        f'<script src="/assets/app.js?{query}"></script>', "text/html",
    ))
    credential = record("credential", "https://bank.example/api/me", "{}")
    credential["request"]["headers"] = [
        {"name": "Authorization", "value": "Bearer private-token-123"}
    ]
    store.add("worker", credential)
    data = json.loads(api_inventory_tool(store).handler(
        {"origin": "https://bank.example"},
        ToolContext("worker", "inventory", frozenset({"page"})),
    ).content)
    assert data["next_fetches"] == []
    assert data["analysis_status"] == "partial"
    assert "private-token-123" not in json.dumps(data)


@pytest.mark.parametrize("failure", ["not_found", "truncated"])
def test_failed_script_fetch_does_not_clear_pending_html_reference(failure):
    store = TransactionStore()
    store.add("worker", record(
        "page", "https://bank.example/",
        '<script src="/assets/app.js?v=1"></script>', "text/html",
    ))
    script = record(
        "script", "https://bank.example/assets/app.js?v=1", "",
        "application/javascript", status=404 if failure == "not_found" else 200,
    )
    if failure == "truncated":
        script["response"]["body"]["truncated"] = True
    store.add("worker", script)
    data = json.loads(api_inventory_tool(store).handler(
        {"origin": "https://bank.example"},
        ToolContext("worker", "inventory", frozenset({"page", "script"})),
    ).content)
    assert data["analysis_status"] == "partial"
    assert data["next_fetches"] == [{
        "method": "GET", "url": "https://bank.example/assets/app.js?v=1",
        "reason": "referenced JavaScript not yet captured",
    }]


def test_mixed_origin_inventory_does_not_complete_skipped_js_capture():
    store = TransactionStore()
    first = record("a", "https://a.example/app.js", '"GET /api/accounts/{object}";',
                   "application/javascript")
    second = record("b", "https://b.example/app.js", '"GET /api/accounts/{object}";',
                    "application/javascript")
    store.add("worker", first)
    store.add("worker", second)
    captures = {"a": first, "b": second}
    first_doc = json.loads(api_inventory_tool(store).handler(
        {"origin": "https://a.example"},
        ToolContext("worker", "inventory-a", frozenset({"a", "b"})),
    ).content)
    assert first_doc["analysis_status"] == "completed"
    assert first_doc["examined_transaction_ids"] == ["a"]
    assert first_doc["skipped_out_of_origin_transaction_ids"] == ["b"]
    assert _completed_js_inventories([("a", first_doc)], captures) == ("a",)
    summary = IntentExecutionSummary(
        "inspect", "worker", 1, "BOLA", "", StopReason.COMPLETED, "", 1, 1,
        observed_js_captures=(
            BolaJsCapture("a", "https://a.example/app.js"),
            BolaJsCapture("b", "https://b.example/app.js"),
        ),
        completed_js_inventories=_completed_js_inventories([("a", first_doc)], captures),
    )
    assert inventory_gaps(
        ExplorationState("run", summaries=(summary,)), declared=True
    ) == (("inspect", "worker", "b", "https://b.example/app.js"),)
    forged = {**first_doc, "examined_transaction_ids": ["a", "b"],
              "transactions_examined": 2}
    assert _completed_js_inventories([("forged", forged)], captures) == ()

    partial_b = {**first_doc, "origin": "https://b.example",
                 "examined_transaction_ids": ["b"], "transactions_examined": 1,
                 "analysis_status": "partial", "truncated": True}
    second_doc = json.loads(api_inventory_tool(store).handler(
        {"origin": "https://b.example"},
        ToolContext("worker", "inventory-b", frozenset({"a", "b"})),
    ).content)
    run_result = RunResult("worker", "inventory", StopReason.MAX_TOOL_CALLS,
                           "", (), 1, 1, "", "")

    def partial_count(inventories):
        return _summarize_worker(
            intent=IntentTask("inspect", "inspect", "inspect", "inspect", (), 1, 0),
            worker_run_id="worker", round_index=1, result=run_result,
            records=[], masked_transactions=captures,
            api_inventories=[(str(i), doc) for i, doc in enumerate(inventories)],
        ).bola_inventory_partial_count

    assert partial_count([partial_b, first_doc]) == 1
    assert partial_count([partial_b, forged]) == 2
    assert partial_count([partial_b, first_doc, second_doc]) == 0


def test_inventory_maps_only_q_templates_with_proven_request_helper():
    helper = (
        'function T0(s){const o=s.startsWith("/")?s:`/${s}`;return '
        'o==="/api"||o.startsWith("/api/")?o:`/api${o}`}'
        'function Yy(s,o,f=A0){return`${Gy(f)}${T0(s)}${o}`}'
        'async function To(s,o,{query:f}={}){let x;try{x=await C0(Yy(o,f),T)}catch{}}'
        'async function Q(s,o,f={}){try{return await To(s,o,f)}catch{}}'
    )
    store = TransactionStore()
    store.add("worker", record(
        "bundle", "https://bank.example/app.js",
        helper + 'Q("GET", `/accounts/${accountId}`); '
        'R("GET", `/accounts/${accountId}/other`); '
        '"GET /accounts/{object}/literal";',
        "application/javascript",
    ))
    output = api_inventory_tool(store).handler(
        {"origin": "https://bank.example"},
        ToolContext("worker", "inventory", frozenset({"bundle"})),
    )
    endpoints = json.loads(output.content)["endpoints"]
    by_url = {row["url"]: row for row in endpoints}
    mapped = by_url["https://bank.example/api/accounts/{object}"]
    assert {source["transaction_id"] for source in mapped["sources"]} == {"bundle"}
    assert "https://bank.example/accounts/{object}/other" not in by_url
    assert "https://bank.example/api/accounts/{object}/literal" not in by_url
    assert "https://bank.example/accounts/{object}/literal" in by_url


def test_inventory_does_not_infer_api_prefix_from_unbound_helper():
    store = TransactionStore()
    store.add("worker", record(
        "bundle", "https://bank.example/app.js",
        'function T0(s){const o=s.startsWith("/")?s:`/${s}`;return '
        'o==="/api"||o.startsWith("/api/")?o:`/api${o}`}'
        'Q("GET", `/accounts/${accountId}`);',
        "application/javascript",
    ))
    output = api_inventory_tool(store).handler(
        {"origin": "https://bank.example"},
        ToolContext("worker", "inventory", frozenset({"bundle"})),
    )
    urls = {row["url"] for row in json.loads(output.content)["endpoints"]}
    assert "https://bank.example/accounts/{object}" in urls
    assert "https://bank.example/api/accounts/{object}" not in urls


def test_candidate_attempt_requires_exact_executed_route():
    candidate = BolaApiCandidate(
        "lead", "GET", "https://bank.example/api/accounts/{object}",
        "javascript", "discover", "worker", "inventory", "bundle",
    )
    summary = IntentExecutionSummary(
        "check", "worker", 1, "check", "https://bank.example", StopReason.COMPLETED,
        "", 1, 1, transaction_ids=("owner", "own", "cross"),
        bola_read_verifications=(BolaReadVerification(
            "verify", ("owner", "own", "cross"),
            tuple(f"https://bank.example/api/accounts/{number}" for number in (1, 2, 1)),
            "lead",
        ),),
    )
    assert candidate_attempted(candidate, summary)
    unrelated = BolaApiCandidate(
        "other", "GET", "https://bank.example/proxy/api/accounts/{object}",
        "javascript", "discover", "worker", "inventory", "bundle",
    )
    assert not candidate_attempted(unrelated, summary)


def test_observed_post_candidate_requires_its_source_and_cross_verifier_transactions():
    candidate = BolaApiCandidate(
        "case", "POST", "https://bank.example/update", "observed_post",
        "discover", "worker", "source", "source", location="json",
        selector_json='{"pointer": "/account_id"}', original_id="B",
        source_request_sha256="f" * 64,
    )
    summary = IntentExecutionSummary(
        "check", "worker", 1, "check", "https://bank.example", StopReason.COMPLETED,
        "", 1, 1, transaction_ids=("pre", "own", "cross", "post", "final", "a-me", "b-me"),
        bola_post_verifications=(BolaPostVerification(
            "verify", "case", "source", "cross",
            ("pre", "own", "cross", "post", "final", "a-me", "b-me"),
            Verdict.PASS, "worker", "f" * 64, candidate.url, True,
        ),),
    )
    assert candidate_attempted(candidate, summary)
    assert not candidate_attempted(candidate, replace(
        summary, bola_post_verifications=(replace(
            summary.bola_post_verifications[0], source_url="https://bank.example/other"
        ),),
    ))
    assert not candidate_attempted(
        BolaApiCandidate(
            "other", "POST", candidate.url, "observed_post", "discover", "worker",
            "source", "source",
        ), summary,
    )
    wrong_cross = IntentExecutionSummary(
        "check", "worker", 1, "check", "https://bank.example", StopReason.COMPLETED,
        "", 1, 1, transaction_ids=("pre", "own", "post", "final"),
        bola_post_verifications=summary.bola_post_verifications,
    )
    assert not candidate_attempted(candidate, wrong_cross)


def test_transmitted_review_counts_as_attempt_only_for_exact_post_candidate():
    url = "https://bank.example/update?view=one"
    selector = '{"pointer": "/account_id"}'
    digest = "f" * 64
    case_id = observed_post_candidate_id(url, "source", digest, "json", selector, "B")
    candidate = BolaApiCandidate(
        case_id, "POST", url, "observed_post", "discover", "source-worker",
        "source", "source", location="json", selector_json=selector,
        original_id="B", source_request_sha256=digest,
    )
    ids = ("pre", "own", "cross", "post", "final", "a-me", "b-me")
    review = BolaPostVerification(
        "verify", case_id, "source", "cross", ids, Verdict.REVIEW,
        "source-worker", digest, url, False,
    )
    summary = IntentExecutionSummary(
        "verify", "verifier-worker", 2, "verify", url, StopReason.COMPLETED,
        "", 1, 1, transaction_ids=ids, bola_post_verifications=(review,),
    )
    assert candidate_attempted(candidate, summary)
    assert not candidate_attempted(
        replace(candidate, selector_json='{"pointer": "/other"}'), summary
    )
    assert not candidate_attempted(replace(candidate, source_request_sha256="e" * 64), summary)
    assert not candidate_attempted(replace(candidate, url=url + "&other=1"), summary)
    assert not candidate_attempted(replace(candidate, original_id="A"), summary)
    assert not candidate_attempted(replace(candidate, source_transaction_id="other"), summary)
    assert not candidate_attempted(
        candidate, replace(summary, transaction_ids=("pre", "own", "post", "final"))
    )


@pytest.mark.parametrize("verdict", [Verdict.PASS, Verdict.FAIL])
def test_post_attempt_counts_cross_worker_verifier_without_selected_intent(verdict):
    candidate = BolaApiCandidate(
        "case", "POST", "https://bank.example/update", "observed_post",
        "discover", "source-worker", "source", "source", location="json",
        selector_json='{"pointer": "/account_id"}', original_id="B",
        source_request_sha256="f" * 64,
    )
    verification = BolaPostVerification(
        "verify", "case", "source", "cross",
        ("pre", "own", "cross", "post", "final", "a-me", "b-me")
        if verdict is Verdict.PASS else
        ("pre", "own", "cross", "post", "restore", "final", "a-me", "b-me"),
        verdict, "source-worker", "f" * 64, candidate.url, True,
    )
    verifier = IntentExecutionSummary(
        "verify", "verifier-worker", 2, "verify", candidate.url,
        StopReason.COMPLETED, "", 1, 1,
        transaction_ids=verification.transaction_ids,
        bola_post_verifications=(verification,),
    )
    source = IntentExecutionSummary(
        "discover", "source-worker", 1, "discover", candidate.url,
        StopReason.COMPLETED, "", 1, 1, transaction_ids=("source",),
        discovered_bola_candidates=(candidate,),
    )
    broad_intent = IntentTask("verify", "verify BOLA", "verify", "", (), 3, 2)
    state = ExplorationState(
        run_id="run", round_index=2,
        decisions=(PlannerDecision(2, PlannerAction.CONTINUE, "verify", (broad_intent,)),),
        summaries=(source, verifier),
        bola_candidates=(candidate,),
    )
    assert candidate_attempts(state) == {candidate.candidate_id: verifier}
    assert candidate_attempts(replace(
        state, bola_candidates=(replace(candidate, source_worker_run_id="other"),),
    )) == {}
    assert candidate_attempts(replace(
        state, summaries=(source, replace(verifier, transaction_ids=("pre", "own", "final"))),
    )) == {}


def test_inventory_is_registered_and_available_to_bola_profile():
    registry = ToolRegistry()
    registry.register_all(default_tools(TransactionStore(), ToolLimits()))
    inventory = registry.get("api_inventory")
    assert inventory is not None
    assert inventory.url_params == ("origin",)
    assert inventory.mutating is False
    assert select_profile("bola_idor").tools_for(registry.names()).count("api_inventory") == 1


def test_inventory_combines_observed_and_declared_routes_and_suggests_bundle_fetch():
    store = TransactionStore()
    store.add("worker", record(
        "home", "https://bank.example/",
        '<script src="/assets/app.js"></script><a href="/accounts">Accounts</a>',
        "text/html",
    ))
    store.add("worker", record(
        "accounts", "https://bank.example/api/accounts/7", '{"accountId":7}',
    ))
    tool = api_inventory_tool(store)
    output = tool.handler(
        {"origin": "https://bank.example"},
        ToolContext("worker", "inventory", frozenset({"home", "accounts"})),
    )
    assert not output.is_error
    data = json.loads(output.content)
    assert data["completeness"] == "not_guaranteed"
    assert data["next_fetches"] == [{
        "method": "GET", "url": "https://bank.example/assets/app.js",
        "reason": "referenced JavaScript not yet captured",
    }]
    assert [(e["method"], e["url"]) for e in data["endpoints"]] == [
        ("GET", "https://bank.example/accounts"),
        ("GET", "https://bank.example/api/accounts/7"),
    ]
    assert data["analysis_status"] == "partial"


def test_inventory_preserves_get_template_route_suffixes_as_leads():
    store = TransactionStore()
    store.add("worker", record(
        "bundle", "https://bank.example/app.js",
        'Q("GET", `/api/accounts/${accountId}`); '
        'Q("GET", `/api/accounts/${accountId}/transactions`); '
        'Q("GET", `/api/accounts/${accountId}/limit`);',
        "application/javascript",
    ))
    output = api_inventory_tool(store).handler(
        {"origin": "https://bank.example"},
        ToolContext("worker", "inventory", frozenset({"bundle"})),
    )
    urls = {row["url"] for row in json.loads(output.content)["endpoints"]}
    assert urls >= {
        "https://bank.example/api/accounts/{object}",
        "https://bank.example/api/accounts/{object}/transactions",
        "https://bank.example/api/accounts/{object}/limit",
    }


def test_inventory_recognizes_single_argument_get_template_functions():
    store = TransactionStore()
    bundle = record(
        "bundle", "https://bank.example/app.js",
        'Q("GET", `/api/accounts/${encodeURIComponent(accountId)}`); '
        'Q("GET", `/api/transfers/${Yi(transferId)}/receipt`); '
        'Q("GET", `/api/private-marker-123/${Yi(accountId)}`);',
        "application/javascript",
    )
    bundle["request"]["headers"] = [
        {"name": "Authorization", "value": "Bearer private-marker-123"}
    ]
    store.add("worker", bundle)
    data = json.loads(api_inventory_tool(store).handler(
        {"origin": "https://bank.example"},
        ToolContext("worker", "inventory", frozenset({"bundle"})),
    ).content)
    leads = [row for row in data["endpoints"] if row["method"] == "GET"]
    assert {row["url"] for row in leads} == {
        "https://bank.example/api/accounts/{object}",
        "https://bank.example/api/transfers/{object}/receipt",
    }
    assert all(row["sources"] == [
        {"kind": "javascript", "transaction_id": "bundle"}
    ] for row in leads)
    assert data["analysis_status"] == "completed"
    assert data["issues"] == []
    assert "private-marker-123" not in json.dumps(data)


@pytest.mark.parametrize("source", [
    'const labels = ["GET", `/api/accounts/${Yi(accountId)}`];',
    'const labels = ("GET", `/api/accounts/${encodeURIComponent(accountId)}`);',
    'const labels = Array("GET", `/api/accounts/${Yi(accountId)}`);',
    'if ("GET", `/api/accounts/${Yi(accountId)}`) { labels = true; }',
    'other.Q("GET", `/api/accounts/${Yi(accountId)}`);',
])
def test_inventory_does_not_promote_unrelated_get_literal_pairs(source):
    store = TransactionStore()
    bundle = record(
        "bundle", "https://bank.example/app.js", source, "application/javascript",
    )
    store.add("worker", bundle)
    data = json.loads(api_inventory_tool(store).handler(
        {"origin": "https://bank.example"},
        ToolContext("worker", "inventory", frozenset({"bundle"})),
    ).content)
    assert not any(row["method"] == "GET" for row in data["endpoints"])
    assert data["analysis_status"] == "completed"
    intent = IntentTask("inspect", "inspect", "inspect", "inspect", (), 1, 0)
    assert _extract_bola_api_candidates(
        [("inventory-call", data)], {"bundle": bundle},
        PolicyConfig(allowed_hosts=("bank.example",)), intent, "worker",
    ) == ((), 0)


def test_inventory_marks_unknown_get_call_target_unassessed():
    store = TransactionStore()
    store.add("worker", record(
        "bundle", "https://bank.example/app.js",
        'R("GET", `/api/accounts/${Yi(accountId)}`);',
        "application/javascript",
    ))
    data = json.loads(api_inventory_tool(store).handler(
        {"origin": "https://bank.example"},
        ToolContext("worker", "inventory", frozenset({"bundle"})),
    ).content)
    assert not any(row["method"] == "GET" for row in data["endpoints"])
    assert data["analysis_status"] == "partial"
    assert "unsupported dynamic GET route" in " ".join(data["issues"])


@pytest.mark.parametrize("expression", [
    "encodeURIComponent(accountId, otherId)",
    "encodeURIComponent(accountId + otherId)",
    "object.encodeURIComponent(accountId)",
    "Yi(Yi(accountId))",
])
def test_inventory_rejects_complex_get_template_expressions(expression):
    store = TransactionStore()
    store.add("worker", record(
        "bundle", "https://bank.example/app.js",
        f'Q("GET", `/api/accounts/${{{expression}}}`);',
        "application/javascript",
    ))
    data = json.loads(api_inventory_tool(store).handler(
        {"origin": "https://bank.example"},
        ToolContext("worker", "inventory", frozenset({"bundle"})),
    ).content)
    assert not any(
        row["method"] == "GET" and "{object}" in row["url"]
        for row in data["endpoints"]
    )
    assert data["analysis_status"] == "partial"
    assert "unsupported dynamic GET route" in " ".join(data["issues"])


def test_inventory_marks_unparsed_dynamic_get_route_partial():
    store = TransactionStore()
    store.add("worker", record(
        "bundle", "https://bank.example/app.js",
        'Q("GET", "/api/accounts/" + accountId + "/transactions")',
        "application/javascript",
    ))
    output = api_inventory_tool(store).handler(
        {"origin": "https://bank.example"},
        ToolContext("worker", "inventory", frozenset({"bundle"})),
    )
    data = json.loads(output.content)
    assert data["analysis_status"] == "partial"
    assert "unsupported dynamic GET route" in " ".join(data["issues"])
    assert all("{object}" not in row["url"] for row in data["endpoints"])


def test_planner_bola_leads_require_saved_javascript_and_policy_scope():
    bundle = record(
        "bundle", "https://bank.example/app.js",
        'Q("GET", `/api/accounts/${accountId}/transactions`)',
        "application/javascript",
    )
    inventory = {
        "endpoints": [{
            "method": "GET",
            "url": "https://bank.example/api/accounts/{object}/transactions",
            "sources": [{"kind": "javascript", "transaction_id": "bundle"}],
        }, {
            "method": "GET",
            "url": "https://other.example/api/accounts/{object}/limit",
            "sources": [{"kind": "javascript", "transaction_id": "bundle"}],
        }, {
            "method": "GET",
            "url": "https://bank.example/api/tokens/{object}",
            "sources": [{"kind": "javascript", "transaction_id": "bundle"}],
        }],
    }
    intent = IntentTask("inspect", "inspect", "inspect", "inspect", (), 1, 0)
    source = [("inventory-call", inventory)]
    leads, omitted = _extract_bola_api_candidates(
        source, {"bundle": bundle}, PolicyConfig(allowed_hosts=("bank.example",)), intent, "worker"
    )
    assert len(leads) == 1
    assert omitted == 0
    assert leads[0].source_transaction_id == "bundle"
    assert leads[0].url.endswith("/transactions")
    assert _extract_bola_api_candidates(
        source, {}, PolicyConfig(allowed_hosts=("bank.example",)), intent, "worker"
    ) == ((), 0)


def test_planner_post_lead_requires_actual_saved_post_and_exact_selector():
    source = record("source", "https://bank.example/update?view=full", '{"ok":true}')
    source["request"].update(
        method="POST",
        headers=[{"name": "Content-Type", "value": "application/json"}],
        body={"state": "captured", "text": '{"account_id":"41","note":"unique"}',
              "truncated": False},
    )
    source["execution"]["prepared_request_sha256"] = "a" * 64
    intent = IntentTask("inspect", "inspect", "inspect", "inspect", (), 1, 0)
    leads, omitted = _extract_bola_api_candidates(
        [], {"source": source}, PolicyConfig(allowed_hosts=("bank.example",)),
        intent, "worker",
    )
    assert omitted == 0
    selected = [lead for lead in leads if lead.location == "json" and
                lead.selector_json == '{"pointer": "/account_id"}']
    assert len(selected) == 1
    assert selected[0].source_transaction_id == "source"
    assert selected[0].source_request_sha256 == "a" * 64
    source["request"]["method"] = "GET"
    assert _extract_bola_api_candidates(
        [], {"source": source}, PolicyConfig(allowed_hosts=("bank.example",)),
        intent, "worker",
    ) == ((), 0)


def test_javascript_post_inventory_lead_has_no_executable_source():
    bundle = record("bundle", "https://bank.example/app.js", "", "application/javascript")
    inventory = {"endpoints": [{
        "method": "POST", "url": "https://bank.example/api/transfers",
        "sources": [{"kind": "javascript", "transaction_id": "bundle"}],
    }]}
    intent = IntentTask("inspect", "inspect", "inspect", "inspect", (), 1, 0)
    leads, omitted = _extract_bola_api_candidates(
        [("inventory", inventory)], {"bundle": bundle},
        PolicyConfig(allowed_hosts=("bank.example",)), intent, "worker",
    )
    assert omitted == 0 and len(leads) == 1
    lead = leads[0]
    assert (lead.method, lead.source_kind, lead.source_request_sha256,
            lead.selector_json) == ("POST", "javascript", "", "")


def test_inventory_recognizes_q_post_routes_but_not_as_observed_requests():
    store = TransactionStore()
    bundle = record(
        "bundle", "https://bank.example/app.js",
        'Q("POST", "/api/transfers"); '
        'Q("POST", `/api/accounts/${accountId}/limits`);',
        "application/javascript",
    )
    store.add("worker", bundle)
    inventory = json.loads(api_inventory_tool(store).handler(
        {"origin": "https://bank.example"},
        ToolContext("worker", "inventory", frozenset({"bundle"})),
    ).content)
    post_rows = [row for row in inventory["endpoints"] if row["method"] == "POST"]
    assert {row["url"] for row in post_rows} == {
        "https://bank.example/api/transfers",
        "https://bank.example/api/accounts/{object}/limits",
    }
    assert all(row["sources"] == [{"kind": "javascript", "transaction_id": "bundle"}]
               for row in post_rows)
    intent = IntentTask("inspect", "inspect", "inspect", "inspect", (), 1, 0)
    leads, omitted = _extract_bola_api_candidates(
        [("inventory-call", inventory)], {"bundle": bundle},
        PolicyConfig(allowed_hosts=("bank.example",)), intent, "worker",
    )
    assert omitted == 0
    assert len(leads) == 2
    assert all(lead.method == "POST" and lead.source_kind == "javascript" for lead in leads)


def test_post_inventory_rows_do_not_displace_get_at_global_candidate_cap():
    bundle = record("bundle", "https://bank.example/app.js", "", "application/javascript")
    rows = [
        {"method": "POST", "url": f"https://bank.example/api/transfers/{n}",
         "sources": [{"kind": "javascript", "transaction_id": "bundle"}]}
        for n in range(50)
    ]
    get_url = "https://bank.example/api/accounts/{object}"
    rows.append({"method": "GET", "url": get_url,
                 "sources": [{"kind": "javascript", "transaction_id": "bundle"}]})
    intent = IntentTask("inspect", "inspect", "inspect", "inspect", (), 1, 0)
    leads, omitted = _extract_bola_api_candidates(
        [("inventory", {"endpoints": rows})], {"bundle": bundle},
        PolicyConfig(allowed_hosts=("bank.example",)), intent, "worker",
    )
    assert len(leads) == 50 and omitted == 1
    assert any(lead.method == "GET" and lead.url == get_url for lead in leads)
    assert sum(lead.method == "POST" for lead in leads) == 49


def test_planner_promotes_inventory_function_templates_with_saved_source():
    store = TransactionStore()
    bundle = record(
        "bundle", "https://bank.example/app.js",
        'Q("GET", `/api/accounts/${encodeURIComponent(accountId)}/transactions`); '
        'Q("GET", `/api/inquiries/${Yi(inquiryId)}/attachments/download`);',
        "application/javascript",
    )
    store.add("worker", bundle)
    inventory = json.loads(api_inventory_tool(store).handler(
        {"origin": "https://bank.example"},
        ToolContext("worker", "inventory", frozenset({"bundle"})),
    ).content)
    intent = IntentTask("inspect", "inspect", "inspect", "inspect", (), 1, 0)
    leads, omitted = _extract_bola_api_candidates(
        [("inventory-call", inventory)], {"bundle": bundle},
        PolicyConfig(allowed_hosts=("bank.example",)), intent, "worker",
    )
    assert {lead.url for lead in leads} == {
        "https://bank.example/api/accounts/{object}/transactions",
        "https://bank.example/api/inquiries/{object}/attachments/download",
    }
    assert omitted == 0
    assert all(lead.source_transaction_id == "bundle" for lead in leads)
    assert _extract_bola_api_candidates(
        [("inventory-call", inventory)], {},
        PolicyConfig(allowed_hosts=("bank.example",)), intent, "worker",
    ) == ((), 0)


def test_partial_inventory_does_not_close_saved_javascript_gap():
    bundle = record(
        "bundle", "https://bank.example/app.js", 'Q("GET", "/api/accounts")',
        "application/javascript",
    )
    incomplete = {
        "origin": "https://bank.example",
        "analysis_status": "partial", "truncated": False,
        "issues": ["endpoint candidates withheld because earlier raw secrets are unavailable"],
        "examined_transaction_ids": ["bundle"], "transactions_examined": 1,
    }
    assert _completed_js_inventories([("inventory", incomplete)], {"bundle": bundle}) == ()
    complete = {
        **incomplete, "analysis_status": "completed", "issues": [],
    }
    assert _completed_js_inventories(
        [("inventory", complete)], {"bundle": bundle}
    ) == ("bundle",)
    assert _completed_js_inventories([("inventory", complete)], {}) == ()
    summary = IntentExecutionSummary(
        "fetch", "worker", 1, "BOLA", "https://bank.example/app.js",
        StopReason.COMPLETED, "", 1, 1,
        observed_js_captures=(BolaJsCapture("bundle", "https://bank.example/app.js"),),
        completed_js_inventories=_completed_js_inventories(
            [("inventory", incomplete)], {"bundle": bundle}
        ),
    )
    assert inventory_gaps(
        ExplorationState("run", summaries=(summary,)), declared=True
    ) == (("fetch", "worker", "bundle", "https://bank.example/app.js"),)


def test_js_inventory_closure_is_bound_to_worker_and_transaction_not_url():
    first = record("v1", "https://bank.example/app.js?v=1", 'const route="/api/first"',
                   "application/javascript")
    second = record("v2", "https://bank.example/app.js?v=2", 'const route="/api/second"',
                    "application/javascript")
    complete = {
        "origin": "https://bank.example",
        "analysis_status": "completed", "truncated": False, "issues": [],
        "examined_transaction_ids": ["v1"], "transactions_examined": 1,
    }
    assert _completed_js_inventories(
        [("inventory", complete)], {"v1": first, "v2": second}
    ) == ("v1",)
    one = IntentExecutionSummary(
        "one", "worker-1", 1, "BOLA", "", StopReason.COMPLETED, "", 1, 1,
        observed_js_captures=(
            BolaJsCapture("v1", "https://bank.example/app.js"),
            BolaJsCapture("v2", "https://bank.example/app.js"),
        ),
        completed_js_inventories=("v1",),
    )
    two = IntentExecutionSummary(
        "two", "worker-2", 2, "BOLA", "", StopReason.COMPLETED, "", 1, 1,
        observed_js_captures=(BolaJsCapture("v1", "https://bank.example/app.js"),),
        completed_js_inventories=("v1",),
    )
    assert inventory_gaps(ExplorationState("run", summaries=(one, two)), declared=True) == (
        ("one", "worker-1", "v2", "https://bank.example/app.js"),
    )
    without_first = IntentExecutionSummary(
        "one", "worker-1", 1, "BOLA", "", StopReason.COMPLETED, "", 1, 1,
        observed_js_captures=(BolaJsCapture("v1", "https://bank.example/app.js"),),
    )
    assert inventory_gaps(
        ExplorationState("run", summaries=(without_first, two)), declared=True
    ) == (("one", "worker-1", "v1", "https://bank.example/app.js"),)


def test_bola_candidate_cap_reports_51st_distinct_route():
    bundle = record("bundle", "https://bank.example/app.js", "", "application/javascript")
    inventory = {"endpoints": [
        {
            "method": "GET",
            "url": f"https://bank.example/api/accounts/{{object}}/field{index}",
            "sources": [{"kind": "javascript", "transaction_id": "bundle"}],
        }
        for index in range(51)
    ]}
    intent = IntentTask("inspect", "inspect", "inspect", "inspect", (), 1, 0)
    leads, omitted = _extract_bola_api_candidates(
        [("inventory", inventory)], {"bundle": bundle},
        PolicyConfig(allowed_hosts=("bank.example",)), intent, "worker",
    )
    assert len(leads) == 50
    assert len({lead.candidate_id for lead in leads}) == 50
    assert omitted == 1


def test_bola_verification_summary_binds_exact_transactions_and_result():
    transactions = {
        key: record(key, f"https://bank.example/api/accounts/{account}", "{}")
        for key, account in (("owner", 1), ("own", 2), ("cross", 1))
    }
    events = [
        {"event": "tool_call", "data": {
            "name": "bola_verify_case", "call_id": "verify",
            "arguments": {"operation": "read", "case_id": "case",
                          "transaction_ids": ["owner", "own", "cross"]},
        }},
        {"event": "tool_result", "data": {
            "name": "bola_verify_case", "call_id": "verify", "status": "ok",
            "synthetic": False, "truncated": False,
        }},
        {"event": "finding", "data": {
            "call_id": "verify", "finding": {"check": "bola", "verdict": "REVIEW"},
        }},
    ]
    verified = _bola_read_verifications(events, transactions)
    assert len(verified) == 1
    assert verified[0].case_id == "case"
    assert verified[0].transaction_ids == ("owner", "own", "cross")
    events[1]["data"]["status"] = "error"
    assert _bola_read_verifications(events, transactions) == ()
    events[1]["data"]["status"] = "ok"
    events[0]["data"]["arguments"]["transaction_ids"][2] = "other"
    assert _bola_read_verifications(events, transactions) == ()


def test_observed_post_summary_requires_actual_proxy_attested_cross_and_finding():
    transactions = {
        tx_id: record(tx_id, "https://bank.example/update", "{}")
        for tx_id in ("source", "pre", "own", "cross", "post", "final", "a-me", "b-me")
    }
    transactions["source"]["request"]["method"] = "POST"
    transactions["source"]["execution"]["prepared_request_sha256"] = "f" * 64
    transactions["cross"]["request"]["method"] = "POST"
    transactions["cross"]["execution"]["proxy_attested"] = True
    ids = ["pre", "own", "cross", "post", "final", "a-me", "b-me"]
    events = [
        {"event": "tool_call", "data": {
            "name": "bola_observed_post_case", "call_id": "case-call",
            "arguments": {"case_id": "case"},
        }},
        {"event": "tool_result", "data": {
            "name": "bola_observed_post_case", "call_id": "case-call",
            "status": "ok", "synthetic": False, "truncated": False,
            "content": json.dumps({
                "case_id": "case", "source_transaction_id": "source",
                "transaction_ids": ids, "status": "REVIEW",
                "source_worker_run_id": "worker", "source_request_sha256": "f" * 64,
                "source_url": "https://bank.example/update",
                "manual_recovery_required": True, "final_state_confirmed": False,
            }),
        }},
        {"event": "finding", "data": {
            "call_id": "case-call", "finding": {"check": "bola", "verdict": "REVIEW"},
        }},
    ]
    reviewed = _bola_post_verifications(events, transactions)
    assert len(reviewed) == 1 and reviewed[0].verdict is Verdict.REVIEW
    assert reviewed[0].final_state_confirmed is False
    assert reviewed[0].cross_transaction_id == "cross"
    blocked = json.loads(events[1]["data"]["content"])
    blocked["transaction_ids"] = ids[:2]
    events[1]["data"]["content"] = json.dumps(blocked)
    assert _bola_post_verifications(events, transactions) == ()
    blocked["transaction_ids"] = ids
    events[1]["data"]["content"] = json.dumps(blocked)
    transactions["cross"]["execution"]["proxy_attested"] = False
    assert _bola_post_verifications(events, transactions) == ()
    transactions["cross"]["execution"]["proxy_attested"] = True
    transactions.pop("cross")
    assert _bola_post_verifications(events, transactions) == ()
    transactions["cross"] = record("cross", "https://bank.example/update", "{}")
    transactions["cross"]["request"]["method"] = "POST"
    transactions["cross"]["execution"]["proxy_attested"] = True
    events[1]["data"]["content"] = json.dumps({
        "case_id": "case", "source_transaction_id": "source", "transaction_ids": ids,
        "status": "PASS", "source_worker_run_id": "worker",
        "source_request_sha256": "f" * 64,
        "source_url": "https://bank.example/update",
        "manual_recovery_required": False, "final_state_confirmed": True,
    })
    events[2]["data"]["finding"]["verdict"] = "PASS"
    assert len(_bola_post_verifications(events, transactions)) == 1
    mismatched = json.loads(events[1]["data"]["content"])
    mismatched["source_request_sha256"] = "e" * 64
    events[1]["data"]["content"] = json.dumps(mismatched)
    assert _bola_post_verifications(events, transactions) == ()
    mismatched["source_request_sha256"] = "f" * 64
    events[1]["data"]["content"] = json.dumps(mismatched)
    transactions.pop("source")  # normal verifier worker holds the source capsule privately
    assert len(_bola_post_verifications(events, transactions)) == 1
    payload = json.loads(events[1]["data"]["content"])
    payload["source_url"] = "https://bank.example/other"
    events[1]["data"]["content"] = json.dumps(payload)
    assert _bola_post_verifications(events, transactions)[0].source_url.endswith("/other")
    payload["source_url"] = "https://bank.example/update"
    events[1]["data"]["content"] = json.dumps(payload)
    transactions["cross"]["execution"]["proxy_attested"] = False
    assert _bola_post_verifications(events, transactions) == ()


def test_closed_sqlite_post_report_binds_exact_source_cross_and_final_restore(tmp_path):
    run_id = "post-run"
    source_url = "https://bank.example/update?view=one"
    candidate = BolaApiCandidate(
        "case", "POST", source_url, "observed_post", "source-intent",
        "source-worker", "source", "source", location="json",
        selector_json='{"pointer": "/account_id"}', original_id="B",
        source_request_sha256="f" * 64,
    )
    ids = [
        "owner-pre", "b-own", "cross", "owner-post", "restore", "owner-final",
        "a-me", "b-me",
    ]
    transactions = {tx_id: record(tx_id, source_url, "{}") for tx_id in ids}
    for tx in transactions.values():
        tx["run_id"] = "verifier-worker"
    transactions["cross"]["request"]["method"] = "POST"
    transactions["cross"]["execution"]["proxy_attested"] = True
    transactions["restore"]["request"]["method"] = "POST"
    transactions["restore"]["execution"]["proxy_attested"] = True
    events = [
        {"event": "tool_call", "data": {
            "name": "bola_observed_post_case", "call_id": "case-call",
            "arguments": {"case_id": candidate.candidate_id},
        }},
        {"event": "tool_result", "data": {
            "name": "bola_observed_post_case", "call_id": "case-call", "status": "ok",
            "synthetic": False, "truncated": False,
            "content": json.dumps({
                "case_id": candidate.candidate_id, "source_transaction_id": "source",
                "source_worker_run_id": "source-worker",
                "source_request_sha256": "f" * 64, "source_url": source_url,
                "transaction_ids": ids, "status": "FAIL",
                "manual_recovery_required": False, "final_state_confirmed": False,
            }),
        }},
        {"event": "finding", "data": {
            "call_id": "case-call", "finding": {"check": "bola", "verdict": "FAIL"},
        }},
    ]
    assert _bola_post_verifications(events, transactions) == ()
    result_payload = json.loads(events[1]["data"]["content"])
    result_payload["final_state_confirmed"] = True
    events[1]["data"]["content"] = json.dumps(result_payload)
    verified = _bola_post_verifications(events, transactions)
    assert len(verified) == 1
    source_summary = IntentExecutionSummary(
        "source-intent", "source-worker", 1, "source", source_url,
        StopReason.COMPLETED, "", 1, 1, transaction_ids=("source",),
        discovered_bola_candidates=(candidate,),
    )
    verifier_summary = IntentExecutionSummary(
        "verify-intent", "verifier-worker", 2, "verify", source_url,
        StopReason.COMPLETED, "", 2, 2, transaction_ids=tuple(ids),
        bola_post_verifications=verified,
    )
    inventory_store = TransactionStore()
    html_capture = record(
        "html", "https://bank.example/", '<script src="/assets/app.js?v=1"></script>',
        "text/html",
    )
    js_capture = record(
        "js", "https://bank.example/assets/app.js?v=1", '"GET /api/accounts/{object}";',
        "application/javascript",
    )
    inventory_store.add("html-worker", html_capture)
    inventory_store.add("js-worker", js_capture)
    inventory_tool = api_inventory_tool(inventory_store)
    inventory_intent = IntentTask("inventory", "inspect", "inspect", "", (), 1, 0)
    inventory_result = RunResult(
        "worker", "inventory", StopReason.COMPLETED, "", (), 1, 1, "", "",
    )

    def inventory_summary(worker, capture, round_index):
        document = json.loads(inventory_tool.handler(
            {"origin": "https://bank.example"},
            ToolContext(worker, "inventory", frozenset({capture["transaction_id"]})),
        ).content)
        return _summarize_worker(
            intent=inventory_intent, worker_run_id=worker, round_index=round_index,
            result=inventory_result, records=[],
            masked_transactions={capture["transaction_id"]: capture},
            api_inventories=[("inventory", document)],
        )

    html_summary = inventory_summary("html-worker", html_capture, 1)
    js_summary = inventory_summary("js-worker", js_capture, 2)
    selected = IntentTask(
        "verify-intent", "verify", "verify", "", (), 3, 2,
        bola_candidate_id=candidate.candidate_id,
    )
    state = ExplorationState(
        run_id=run_id, round_index=2,
        decisions=(PlannerDecision(2, PlannerAction.CONTINUE, "verify", (selected,)),),
        summaries=(source_summary, verifier_summary, html_summary, js_summary),
        bola_candidates=(candidate,),
    )
    assert candidate_attempts(state)[candidate.candidate_id] is verifier_summary
    assert not candidate_attempted(replace(candidate, url=source_url + "-other"), verifier_summary)
    assert not candidate_attempted(
        candidate, replace(verifier_summary, transaction_ids=tuple(ids[:-1]))
    )
    bola_spec = ObjectiveSpec("BOLA observed POST", metadata={"planner_guidance": "bola"})
    acc = _RunAccumulator(run_id, bola_spec)
    acc.summaries.extend(state.summaries)
    acc.bola_candidates.extend(state.bola_candidates)
    _record_bola_omissions(acc, bola_spec, 2, "completed", frozenset({"general", "bola_idor"}))
    assert not any(item.reason == "bola_inventory_partial" for item in acc.incomplete_work)
    source = tmp_path / "writer" / "run.sqlite3"
    source.parent.mkdir()
    with closing(sqlite3.connect(source)) as db, db:
        db.executescript(SCHEMA)
        db.execute(
            "INSERT INTO archive(singleton,run,version,head) VALUES(1,?,?,0)",
            (run_id, VERSION),
        )
    settlement = SettlementStore(source)
    criteria = Criteria((Rule("proof", "csv", columns=("id",)),))
    settlement.start(run_id, criteria)
    receipt = b"id\ncase\n"
    settlement.receive(
        run_id, "proof", origin=run_id, attempt="case-call",
        sha256=sha256(receipt).hexdigest(), completed=True, data=receipt,
    )
    decision = settlement.settle(
        run_id, "completed", EngineStopReason.PLANNER_COMPLETED.value,
        coverage_unfinished=(),
    )
    assert decision["objective_outcome"] == "achieved"
    incomplete_db = tmp_path / "missing-final.sqlite3"
    incomplete = SettlementStore(incomplete_db)
    incomplete.start("missing-final", criteria)
    incomplete.receive(
        "missing-final", "proof", origin="missing-final", attempt="case-call",
        sha256=sha256(receipt).hexdigest(), completed=True, data=receipt,
    )
    blocked = incomplete.settle(
        "missing-final", "completed", EngineStopReason.PLANNER_COMPLETED.value,
        coverage_unfinished=(candidate.candidate_id,),
    )
    assert blocked["objective_outcome"] == "incomplete"
    assert blocked["reason"] == "coverage_unfinished"
    public = render_report_json(EngineRunResult(
        run_id, ObjectiveSpec("BOLA observed POST"), RunLifecycleStatus.COMPLETED,
        EngineStopReason.PLANNER_COMPLETED, state, settlement=decision,
    )).encode()
    with closing(sqlite3.connect(source)) as db, db:
        db.execute(
            "INSERT INTO public_reports VALUES(?,?,?,?)",
            (0, json.dumps({"run_id": run_id, "revision": 0}), public, b"# report\n"),
        )
    detached = tmp_path / "detached" / "run.sqlite3"
    detached.parent.mkdir()
    shutil.copyfile(source, detached)
    source.unlink()
    stored = RunDB(detached).report(run_id, "json", 0)
    assert stored == public
    restored = RunDB(detached).result(run_id, revision=0)
    assert effective_inventory_partial_counts(restored.state) == (0, 0, 0, 0)
    assert restored.state.summaries[2].bola_inventory_pending_fetches == (
        ("https://bank.example/assets/app.js?v=1",),
    )
    report = json.loads(stored)
    post = report["state"]["summaries"][1]["bola_post_verifications"][0]
    assert report["settlement"]["objective_outcome"] == "achieved"
    assert report["state"]["bola_candidates"][0]["url"] == source_url
    assert report["settlement"]["selected"]["proof"] == sha256(receipt).hexdigest()
    assert post["source_url"] == source_url
    assert post["transaction_ids"] == ids
    assert post["cross_transaction_id"] == "cross"
    assert post["final_state_confirmed"] is True
    assert "source" not in report["state"]["summaries"][1]["transaction_ids"]


def test_inventory_excludes_redacted_earlier_worker_captures(tmp_path):
    sink = TrafficStore(tmp_path / "traffic.sqlite3")
    try:
        store = TransactionStore(durable_sink=sink)
        store.bind_worker("first", "main", "inspect", lambda url: (True, ""))
        store.add("first", record(
            "page", "https://bank.example/",
            '<a href="/api/private-token-123">Private</a>'
            '<script src="/assets/private-token-123.js"></script>',
            "text/html",
        ))
        credential = record("credential", "https://bank.example/api/me", "{}")
        credential["request"]["headers"] = [
            {"name": "Authorization", "value": "Bearer private-token-123"}
        ]
        store.add("first", credential)
        store.discard("first")
        store.bind_worker("second", "main", "inventory", lambda url: (True, ""))
        output = api_inventory_tool(store).handler(
            {"origin": "https://bank.example", "max_transactions": 2},
            ToolContext("second", "call"),
        )
        assert not output.is_error
        data = json.loads(output.content)
        assert data["transactions_examined"] == 0
        assert data["endpoints"] == []
        assert data["next_fetches"] == []
        assert data["truncated"] is False
        assert data["analysis_status"] == "completed"
        assert "private-token-123" not in output.content
    finally:
        sink.close()


def test_inventory_does_not_read_other_runs_or_expose_secret_query():
    store = TransactionStore()
    store.add("worker", record(
        "private", "https://bank.example/api/me?token=private-value", '{"id":1}',
    ))
    store.add("other", record("other", "https://bank.example/api/other", '{"id":2}'))
    output = api_inventory_tool(store).handler(
        {"origin": "https://bank.example"},
        ToolContext("worker", "call", frozenset({"private"})),
    )
    assert "private-value" not in output.content
    assert "api/other" not in output.content


def test_inventory_keeps_openapi_declarations_distinct_from_observed_requests():
    store = TransactionStore()
    document = json.dumps({
        "openapi": "3.0.0",
        "paths": {"/accounts/{accountId}": {"get": {}, "post": {}}},
    })
    store.add("worker", record(
        "spec", "https://bank.example/openapi.json", document, "application/json",
    ))
    data = json.loads(api_inventory_tool(store).handler(
        {"origin": "https://bank.example"},
        ToolContext("worker", "call", frozenset({"spec"})),
    ).content)
    declared = [e for e in data["endpoints"] if "{accountId}" in e["url"]]
    assert {e["method"] for e in declared} == {"GET", "POST"}
    assert all(e["sources"][0]["kind"] == "openapi" for e in declared)
    assert all(e["observed_statuses"] == [] for e in declared)


def test_inventory_redacts_credentials_across_captured_records():
    store = TransactionStore()
    first = record("auth", "https://bank.example/api/me", "{}")
    first["request"]["headers"] = [{"name": "Authorization", "value": "Bearer private-token-123"}]
    store.add("worker", first)
    store.add("worker", record(
        "page", "https://bank.example/",
        '<a href="/api/private-token-123">Account</a><a href="/api/safe">Safe</a>',
        "text/html",
    ))
    data = json.loads(api_inventory_tool(store).handler(
        {"origin": "https://bank.example"},
        ToolContext("worker", "inventory", frozenset({"auth", "page"})),
    ).content)
    assert "private-token-123" not in json.dumps(data)
    assert "https://bank.example/api/safe" in [item["url"] for item in data["endpoints"]]


def test_inventory_uses_unselected_current_capture_for_secret_filtering():
    store = TransactionStore()
    store.add("worker", record(
        "page", "https://bank.example/",
        '<a href="/api/private-token-123">Private</a><a href="/api/safe">Safe</a>',
        "text/html",
    ))
    credential = record("auth", "https://bank.example/api/me", "{}")
    credential["request"]["headers"] = [
        {"name": "Authorization", "value": "Bearer private-token-123"}
    ]
    store.add("worker", credential)
    data = json.loads(api_inventory_tool(store).handler(
        {"origin": "https://bank.example"},
        ToolContext("worker", "inventory", frozenset({"page"})),
    ).content)
    assert [item["url"] for item in data["endpoints"]] == ["https://bank.example/api/safe"]
    assert "private-token-123" not in json.dumps(data)


def test_inventory_keeps_safe_path_when_discarded_query_contains_secret():
    store = TransactionStore()
    store.add("worker", record(
        "query", "https://bank.example/api/accounts?token=private-token-123", "{}",
    ))
    data = json.loads(api_inventory_tool(store).handler(
        {"origin": "https://bank.example"},
        ToolContext("worker", "inventory", frozenset({"query"})),
    ).content)
    assert [item["url"] for item in data["endpoints"]] == [
        "https://bank.example/api/accounts"
    ]
    assert "private-token-123" not in json.dumps(data)


@pytest.mark.parametrize("failure", ["truncated", "unsupported_type"])
def test_inventory_reports_partial_when_successful_body_cannot_be_inspected(failure):
    store = TransactionStore()
    captured = record("capture", "https://bank.example/api/accounts", "{}")
    if failure == "truncated":
        captured["response"]["body"]["truncated"] = True
    else:
        captured["response"]["headers"][0]["value"] = "application/octet-stream"
    store.add("worker", captured)
    data = json.loads(api_inventory_tool(store).handler(
        {"origin": "https://bank.example"},
        ToolContext("worker", "inventory", frozenset({"capture"})),
    ).content)
    assert data["analysis_status"] == "partial"
    assert data["issues"]
    assert data["truncated"] is False


def test_inventory_does_not_count_current_worker_twice_for_truncation(tmp_path):
    sink = TrafficStore(tmp_path / "traffic.sqlite3")
    try:
        store = TransactionStore(durable_sink=sink)
        store.bind_worker("worker", "main", "inventory", lambda url: (True, ""))
        for index in range(2):
            store.add("worker", record(
                f"capture-{index}", f"https://bank.example/api/accounts/{index}", "{}",
            ))
        data = json.loads(api_inventory_tool(store).handler(
            {"origin": "https://bank.example", "max_transactions": 3},
            ToolContext("worker", "inventory", frozenset({"capture-0", "capture-1"})),
        ).content)
        assert data["transactions_examined"] == 2
        assert data["truncated"] is False
        assert data["analysis_status"] == "completed"
    finally:
        sink.close()


def test_inventory_withholds_paths_when_record_201_may_hold_a_secret():
    store = TransactionStore()
    store.add("worker", record(
        "page", "https://bank.example/",
        '<a href="/api/private-token-123">Private</a><a href="/api/safe">Safe</a>',
        "text/html",
    ))
    for index in range(2, 201):
        store.add("worker", record(
            f"filler-{index}", "https://bank.example/api/filler", "{}",
        ))
    credential = record("credential", "https://bank.example/api/me", "{}")
    credential["request"]["headers"] = [
        {"name": "Authorization", "value": "Bearer private-token-123"}
    ]
    store.add("worker", credential)
    context = ToolContext("worker", "inventory", frozenset(store.ids("worker")))
    tool = api_inventory_tool(store)

    limited = json.loads(tool.handler({"origin": "https://bank.example"}, context).content)
    assert limited["endpoints"] == []
    assert limited["next_fetches"] == []
    assert limited["analysis_status"] == "partial"
    assert limited["truncated"] is True
    assert "private-token-123" not in json.dumps(limited)

    complete = json.loads(tool.handler(
        {"origin": "https://bank.example", "max_transactions": 201}, context,
    ).content)
    assert complete["truncated"] is False
    assert "https://bank.example/api/safe" in [item["url"] for item in complete["endpoints"]]
    assert "private-token-123" not in json.dumps(complete)


def test_inventory_uses_fresh_js_after_prior_credentials_without_leaking_routes(tmp_path):
    sink = TrafficStore(tmp_path / "traffic.sqlite3")
    try:
        store = TransactionStore(durable_sink=sink)
        store.bind_worker("first", "main", "inspect", lambda url: (True, ""))
        store.add("first", record(
            "first-page", "https://bank.example/",
            '<a href="/api/first-safe">Safe</a>', "text/html",
        ))
        first_output = json.loads(api_inventory_tool(store).handler(
            {"origin": "https://bank.example"},
            ToolContext("first", "inventory", frozenset({"first-page"})),
        ).content)
        assert "https://bank.example/api/first-safe" in [
            item["url"] for item in first_output["endpoints"]
        ]
        store.add("first", record(
            "page", "https://bank.example/",
            '<a href="/api/private-token-123">Private</a>', "text/html",
        ))
        credential = record("credential", "https://bank.example/api/me", "{}")
        credential["request"]["headers"] = [
            {"name": "Authorization", "value": "Bearer private-token-123"}
        ]
        store.add("first", credential)
        store.discard("first")
        store.bind_worker("second", "main", "inventory", lambda url: (True, ""))
        store.add("second", record(
            "current", "https://bank.example/app.js",
            'Q("GET", `/api/accounts/${accountId}/transactions`);'
            'Q("GET", `/api/private-token-123/${accountId}`);',
            "application/javascript",
        ))
        data = json.loads(api_inventory_tool(store).handler(
            {"origin": "https://bank.example", "max_transactions": 2},
            ToolContext("second", "inventory", frozenset({"current"})),
        ).content)
        assert [item["url"] for item in data["endpoints"]] == [
            "https://bank.example/api/accounts/{object}/transactions"
        ]
        assert data["next_fetches"] == []
        assert data["transactions_examined"] == 1
        assert data["analysis_status"] == "completed"
        assert data["truncated"] is False
        assert "private-token-123" not in json.dumps(data)
    finally:
        sink.close()


def test_inventory_filters_prior_secret_without_durable_sink():
    store = TransactionStore()
    store.bind_worker("first", "main", "inspect")
    credential = record("credential", "https://bank.example/api/me", "{}")
    credential["request"]["headers"] = [
        {"name": "Authorization", "value": "Bearer private-token-123"}
    ]
    store.add("first", credential)
    store.discard("first")
    store.bind_worker("second", "main", "inventory")
    store.add("second", record(
        "current", "https://bank.example/",
        '<a href="/api/private-token-123">Private</a>'
        '<script src="/assets/private-token-123.js"></script>'
        '<a href="/api/current-safe">Safe</a>',
        "text/html",
    ))
    data = json.loads(api_inventory_tool(store).handler(
        {"origin": "https://bank.example"},
        ToolContext("second", "inventory", frozenset({"current"})),
    ).content)
    assert [item["url"] for item in data["endpoints"]] == [
        "https://bank.example/api/current-safe"
    ]
    assert data["next_fetches"] == []
    assert data["analysis_status"] == "completed"
    assert "private-token-123" not in json.dumps(data)
    assert store.run_secret_index_state("second") == (True, 2)
    store.clear_run_secret_index("main")
    assert store.run_secret_index_state("second") == (True, 0)


def test_inventory_withholds_when_durable_capture_was_not_secret_indexed(tmp_path):
    sink = TrafficStore(tmp_path / "traffic.sqlite3")
    try:
        store = TransactionStore(durable_sink=sink)
        sink.append(
            run_id="main", intent_id="proxy", worker_run_id="proxy",
            record=record("proxy-capture", "https://bank.example/api/me", "{}"),
            source="proxy", context_scope="proxy",
        )
        store.bind_worker("second", "main", "inventory")
        store.add("second", record(
            "current", "https://bank.example/app.js",
            'Q("GET", `/api/accounts/${accountId}`)', "application/javascript",
        ))
        data = json.loads(api_inventory_tool(store).handler(
            {"origin": "https://bank.example"},
            ToolContext("second", "inventory", frozenset({"current"})),
        ).content)
        assert data["endpoints"] == []
        assert data["analysis_status"] == "partial"
        assert "run-wide secret coverage is incomplete" in " ".join(data["issues"])
        assert any("[secret_coverage_incomplete]" in issue for issue in data["issues"])
    finally:
        sink.close()


def test_inventory_withholds_proxy_injected_auth_missing_from_tool_record(tmp_path):
    sink = TrafficStore(tmp_path / "traffic.sqlite3")
    try:
        store = TransactionStore(durable_sink=sink)
        store.bind_worker("first", "main", "authenticated-read")
        proxied = record("proxied", "https://bank.example/api/me", "{}")
        proxied["request"]["headers"] = [
            {"name": "Authorization", "value": "Bearer proxy-only-secret"}
        ]
        sink.append(
            run_id="main", intent_id="authenticated-read", worker_run_id="first",
            record=proxied, source="proxy", context_scope="first",
        )
        tool_record = record("proxied", "https://bank.example/api/me", "{}")
        tool_record["request"]["auth_context_id"] = "ctx-1"
        store.add("first", tool_record)
        assert store.run_secret_index_state("first") == (False, 1)
        store.discard("first")
        store.bind_worker("second", "main", "inventory")
        store.add("second", record(
            "current", "https://bank.example/app.js",
            'Q("GET", `/api/proxy-only-secret/${accountId}`);'
            'Q("GET", `/api/accounts/${accountId}`);',
            "application/javascript",
        ))
        data = json.loads(api_inventory_tool(store).handler(
            {"origin": "https://bank.example"},
            ToolContext("second", "inventory", frozenset({"current"})),
        ).content)
        assert data["endpoints"] == []
        assert data["analysis_status"] == "partial"
        assert "run-wide secret coverage is incomplete" in " ".join(data["issues"])
        assert "proxy-only-secret" not in json.dumps(data)
    finally:
        sink.close()


@pytest.mark.parametrize(
    ("header", "value", "secret"),
    [
        ("Authorization", "Bearer static-token-123", "static-token-123"),
        ("Cookie", "PHPSESSID=operator-session-123", "operator-session-123"),
    ],
)
def test_inventory_filters_static_auth_registered_before_first_capture(header, value, secret):
    store = TransactionStore()
    auth = AuthContextStore(
        secret_observer=lambda values: store.register_run_secrets("main", *values)
    )
    auth.register(
        "experiment_auth", origin="https://bank.example",
        headers={header: value},
    )
    store.bind_worker("later", "main", "inventory")
    store.add("later", record(
        "bundle", "https://bank.example/app.js",
        f'Q("GET", `/api/{secret}/${{accountId}}`);'
        'Q("GET", `/api/accounts/${accountId}`);',
        "application/javascript",
    ))
    data = json.loads(api_inventory_tool(store).handler(
        {"origin": "https://bank.example"},
        ToolContext("later", "inventory", frozenset({"bundle"})),
    ).content)
    assert [item["url"] for item in data["endpoints"]] == [
        "https://bank.example/api/accounts/{object}"
    ]
    assert secret not in json.dumps(data)


def test_inventory_withholds_after_failed_auth_context_request():
    store = TransactionStore()
    store.bind_worker("first", "main", "authenticated-read")
    auth = AuthContextStore()
    auth.register(
        "ctx", origin="https://bank.example",
        headers={"Authorization": "Bearer failed-request-token"},
    )

    def fail(request):
        assert request.headers["Authorization"] == "Bearer failed-request-token"
        raise httpx.ReadTimeout("synthetic timeout", request=request)

    request_tool = next(
        item for item in http_tools(
            store, ToolLimits(), transport=httpx.MockTransport(fail), auth_store=auth
        ) if item.name == "http_request"
    )
    failed = request_tool.handler(
        {"url": "https://bank.example/api/me", "auth_context_id": "ctx"},
        ToolContext("first", "failed"),
    )
    assert failed.is_error
    assert store.run_secret_index_state("first") == (False, 1)
    store.discard("first")
    store.bind_worker("second", "main", "inventory")
    store.add("second", record(
        "bundle", "https://bank.example/app.js",
        'Q("GET", `/api/failed-request-token/${accountId}`);',
        "application/javascript",
    ))
    data = json.loads(api_inventory_tool(store).handler(
        {"origin": "https://bank.example"},
        ToolContext("second", "inventory", frozenset({"bundle"})),
    ).content)
    assert data["endpoints"] == []
    assert data["analysis_status"] == "partial"
    assert "failed-request-token" not in json.dumps(data)


def test_inventory_keeps_safe_routes_after_successful_authenticated_http_capture():
    store = TransactionStore()
    store.bind_worker("first", "main", "authenticated-read")
    auth = AuthContextStore()
    auth.register(
        "ctx", origin="https://bank.example",
        headers={"Authorization": "Bearer successful-token-123"},
    )

    def respond(request):
        assert request.headers["Authorization"] == "Bearer successful-token-123"
        return httpx.Response(200, json={"ok": True})

    request_tool = next(
        item for item in http_tools(
            store, ToolLimits(), transport=httpx.MockTransport(respond), auth_store=auth
        ) if item.name == "http_request"
    )
    output = request_tool.handler(
        {"url": "https://bank.example/api/me", "auth_context_id": "ctx"},
        ToolContext("first", "baseline"),
    )
    assert not output.is_error
    assert store.run_secret_index_state("first") == (True, 1)
    store.discard("first")
    store.bind_worker("second", "main", "inventory")
    store.add("second", record(
        "bundle", "https://bank.example/app.js",
        'Q("GET", `/api/successful-token-123/${accountId}`);'
        'Q("GET", `/api/accounts/${accountId}`);',
        "application/javascript",
    ))
    data = json.loads(api_inventory_tool(store).handler(
        {"origin": "https://bank.example"},
        ToolContext("second", "inventory", frozenset({"bundle"})),
    ).content)
    assert [item["url"] for item in data["endpoints"]] == [
        "https://bank.example/api/accounts/{object}"
    ]
    assert data["analysis_status"] == "completed"
    assert "successful-token-123" not in json.dumps(data)


def test_inventory_withholds_after_failed_cookie_session_request():
    store = TransactionStore()
    store.bind_worker("first", "main", "session-read")

    def respond(request):
        if request.url.path == "/login":
            return httpx.Response(200, headers={"Set-Cookie": "sid=session-token-123; Path=/"})
        assert request.headers["Cookie"] == "sid=session-token-123"
        raise httpx.ReadTimeout("synthetic timeout", request=request)

    request_tool = next(
        item for item in http_tools(
            store, ToolLimits(), transport=httpx.MockTransport(respond)
        ) if item.name == "http_request"
    )
    request_tool.handler(
        {"url": "https://bank.example/login", "session_id": "account"},
        ToolContext("first", "login"),
    )
    failed = request_tool.handler(
        {"url": "https://bank.example/api/me", "session_id": "account"},
        ToolContext("first", "failed"),
    )
    assert failed.is_error
    assert store.run_secret_index_state("first") == (False, 2)
    store.discard("first")
    store.bind_worker("second", "main", "inventory")
    store.add("second", record(
        "bundle", "https://bank.example/app.js",
        'Q("GET", `/api/session-token-123/${accountId}`);',
        "application/javascript",
    ))
    data = json.loads(api_inventory_tool(store).handler(
        {"origin": "https://bank.example"},
        ToolContext("second", "inventory", frozenset({"bundle"})),
    ).content)
    assert data["endpoints"] == []
    assert "session-token-123" not in json.dumps(data)


def test_inventory_result_limit_keeps_safe_candidates_when_captures_are_complete():
    store = TransactionStore()
    store.add("worker", record(
        "page", "https://bank.example/",
        '<a href="/api/one">One</a><a href="/api/two">Two</a>', "text/html",
    ))
    data = json.loads(api_inventory_tool(store).handler(
        {"origin": "https://bank.example", "max_results": 1},
        ToolContext("worker", "inventory", frozenset({"page"})),
    ).content)
    assert [item["url"] for item in data["endpoints"]] == ["https://bank.example/api/one"]
    assert data["truncated"] is True
    assert data["analysis_status"] == "partial"
    assert "endpoint results limited by max_results" in data["issues"]


@pytest.mark.parametrize("script_count, expected_truncated", [(50, False), (51, True)])
def test_inventory_reports_when_next_fetches_limit_omits_scripts(
    script_count, expected_truncated,
):
    store = TransactionStore()
    scripts = "".join(
        f'<script src="/assets/app-{index:02d}.js"></script>'
        for index in range(script_count)
    )
    store.add("worker", record("page", "https://bank.example/", scripts, "text/html"))
    data = json.loads(api_inventory_tool(store).handler(
        {"origin": "https://bank.example"},
        ToolContext("worker", "inventory", frozenset({"page"})),
    ).content)
    assert len(data["next_fetches"]) == min(script_count, 50)
    assert data["next_fetches"][0]["url"] == "https://bank.example/assets/app-00.js"
    assert data["truncated"] is expected_truncated
    assert data["analysis_status"] == "partial"
    assert ("next_fetches limited to 50 JavaScript URLs" in data["issues"]) is expected_truncated



# --- Identical JavaScript bundles: one complete inventory closes every byte-identical capture.
# Contract owner: bola_coverage.inventory_gaps / coverage._inventory_gaps. Observable failure
# otherwise: one inventoried bundle fetched by N workers settles as N-1 bola_inventory_unfinished
# items, so a run whose discovery is complete reports coverage_unfinished.

_BUNDLE = "https://bank.example/assets/index-0000.js"
_BUNDLE_SHA = sha256(b'const r="/api/accounts/{id}"').hexdigest()
_OTHER_SHA = sha256(b'const r="/api/cards/{id}"').hexdigest()
_SIBLING_WORKERS = (
    "js-bundle-inv", "xss-js-discover", "acct-tx-route", "route-closure-inv",
    "catalog-route-closure",
)


def _js_worker(intent_id, transaction_id, *, url=_BUNDLE, digest=_BUNDLE_SHA, done=False,
               round_index=1):
    return IntentExecutionSummary(
        intent_id, intent_id + "-run", round_index, "BOLA", url, StopReason.COMPLETED, "", 1, 1,
        observed_js_captures=(BolaJsCapture(transaction_id, url, digest),),
        completed_js_inventories=(transaction_id,) if done else (),
    )


def _sibling_state(*, inventoried_index=None, digest=_BUNDLE_SHA):
    return ExplorationState("run", summaries=tuple(
        _js_worker(intent_id, f"tx-{index}", digest=digest, done=index == inventoried_index,
                   round_index=index + 1)
        for index, intent_id in enumerate(_SIBLING_WORKERS)
    ))


def test_one_inventory_of_identical_bundle_closes_every_sibling_capture():
    # Before any inventory every capture is a lead (the gate is not "always closed").
    assert [gap[0] for gap in inventory_gaps(_sibling_state(), declared=True)] == list(
        _SIBLING_WORKERS
    )
    # The fifth worker inventoried it; the four earlier captures of the same bytes close too.
    for index in range(len(_SIBLING_WORKERS)):
        assert inventory_gaps(_sibling_state(inventoried_index=index), declared=True) == ()


def test_sibling_closure_needs_the_same_url_and_the_same_body_digest():
    done = _js_worker("inventory", "tx-a", done=True)
    cases = {
        "other body at the same url": _js_worker("other", "tx-b", digest=_OTHER_SHA),
        "same body at another origin": _js_worker(
            "origin", "tx-c", url="https://other.example/assets/index-0000.js"
        ),
        "same body at another path": _js_worker(
            "path", "tx-d", url="https://bank.example/assets/index-1111.js"
        ),
        "capture recorded without a digest": _js_worker("legacy", "tx-e", digest=""),
        "malformed digest": _js_worker("malformed", "tx-f", digest=_BUNDLE_SHA.upper()),
    }
    for label, summary in cases.items():
        gaps = inventory_gaps(ExplorationState("run", summaries=(done, summary)), declared=True)
        assert [gap[0] for gap in gaps] == [summary.intent_id], label


def test_sibling_closure_ignores_a_digest_whose_own_inventory_did_not_complete():
    # Two captures of the same bytes, neither inventoried: matching digests alone close nothing.
    first = _js_worker("first", "tx-a")
    second = _js_worker("second", "tx-b", round_index=2)
    assert len(inventory_gaps(ExplorationState("run", summaries=(first, second)),
                              declared=True)) == 2
    # An inventoried capture without a digest closes only itself.
    legacy_done = _js_worker("legacy", "tx-c", digest="", done=True)
    assert [gap[0] for gap in inventory_gaps(
        ExplorationState("run", summaries=(legacy_done, second)), declared=True
    )] == ["second"]


def test_runtime_records_no_inventory_omission_for_an_inventoried_identical_bundle():
    spec = ObjectiveSpec("BOLA bundle dedupe", metadata={"planner_guidance": "bola"})
    profiles = frozenset({"general", "bola_idor"})

    def omissions(state):
        acc = _RunAccumulator("run", spec)
        acc.summaries.extend(state.summaries)
        _record_bola_omissions(acc, spec, 9, "completed", profiles)
        return sorted(
            item.intent_id for item in acc.incomplete_work
            if item.reason == "bola_inventory_unfinished"
        )

    assert omissions(_sibling_state(inventoried_index=0)) == []
    # Paired: a different body at the same URL still records its own omission.
    state = _sibling_state(inventoried_index=0)
    changed = replace(state, summaries=(
        *state.summaries, _js_worker("rebuilt", "tx-new", digest=_OTHER_SHA, round_index=9),
    ))
    assert omissions(changed) == ["rebuilt-run:tx-new"]


_JS_TEXT = 'const route="/api/accounts/{id}"'
_JS_TEXT_SHA = sha256(_JS_TEXT.encode("utf-8")).hexdigest()


def _js_record(**body):
    tx = record("js", _BUNDLE, _JS_TEXT, "application/javascript")
    tx["response"]["body"].update(body)
    return tx


def _without_text(**body):
    tx = _js_record(**body)
    del tx["response"]["body"]["text"]
    return tx


# Each record is a capture whose bytes the harness cannot vouch for: the digest must be "".
_UNTRUSTED_BODIES = {
    "missing text": _without_text,
    "empty text": lambda: _js_record(text=""),
    "non-string text": lambda: _js_record(text=None),
    "truncated": lambda: _js_record(truncated=True),
    "truncation unknown": lambda: _js_record(truncated=None),
    "not captured": lambda: _js_record(state="omitted"),
    "stored digest disagrees": lambda: _js_record(sha256="a" * 64),
    "stored digest malformed": lambda: _js_record(sha256="not-a-digest"),
    "stored digest of other casing": lambda: _js_record(sha256=_JS_TEXT_SHA.upper()),
    "stored digest only": lambda: _without_text(sha256=_JS_TEXT_SHA),
    "unencodable text": lambda: _js_record(text="\ud800"),
}


def test_javascript_body_digest_is_computed_from_the_captured_text_only():
    # Paired allow: captured, untruncated text, with or without an agreeing stored digest.
    assert _captured_js_body_sha256(_js_record()) == _JS_TEXT_SHA
    assert _captured_js_body_sha256(_js_record(sha256=_JS_TEXT_SHA)) == _JS_TEXT_SHA
    for label, make in _UNTRUSTED_BODIES.items():
        assert _captured_js_body_sha256(make()) == "", label


def test_untrusted_javascript_body_never_closes_a_sibling_capture():
    done = _js_worker("inventory", "tx-a", digest=_JS_TEXT_SHA, done=True)
    for label, make in _UNTRUSTED_BODIES.items():
        sibling = _js_worker("sibling", "tx-b", digest=_captured_js_body_sha256(make()))
        gaps = inventory_gaps(ExplorationState("run", summaries=(done, sibling)), declared=True)
        assert [gap[0] for gap in gaps] == ["sibling"], label
        # Nor does an inventoried capture with an untrusted body close a trusted sibling.
        trusted = _js_worker("trusted", "tx-c", digest=_JS_TEXT_SHA)
        untrusted_done = _js_worker(
            "untrusted", "tx-d", digest=_captured_js_body_sha256(make()), done=True
        )
        gaps = inventory_gaps(
            ExplorationState("run", summaries=(untrusted_done, trusted)), declared=True
        )
        assert [gap[0] for gap in gaps] == ["trusted"], label


def test_public_summary_serializers_omit_the_javascript_body_digest():
    from base_harness.types import to_jsonable as _to_jsonable
    from base_harness.verdict_tiers import (
        public_state_view,
        public_summary_view,
        without_private_summary_fields,
    )

    summary = _js_worker("inventory", "tx-a", digest=_JS_TEXT_SHA, done=True)
    raw = _to_jsonable(summary)
    assert raw["observed_js_captures"][0]["body_sha256"] == _JS_TEXT_SHA   # internal copy
    snapshot = json.dumps(raw, sort_keys=True)
    views = {
        "public_summary_view": public_summary_view(raw),
        "without_private_summary_fields": without_private_summary_fields(raw),
        "public_state_view": public_state_view(_to_jsonable(
            ExplorationState("run", summaries=(summary,))
        ))["summaries"][0],
    }
    for name, view in views.items():
        assert "body_sha256" not in json.dumps(view), name
        assert _JS_TEXT_SHA not in json.dumps(view), name
        # Paired: the capture itself is still published.
        assert view["observed_js_captures"] == [{"transaction_id": "tx-a", "url": _BUNDLE}], name
    assert json.dumps(raw, sort_keys=True) == snapshot   # the input is not mutated
    # Coverage still reads the digest from the in-memory summary.
    assert inventory_gaps(ExplorationState("run", summaries=(
        summary, _js_worker("sibling", "tx-b", digest=_JS_TEXT_SHA),
    )), declared=True) == ()



def test_public_summary_serializers_fail_closed_on_malformed_javascript_captures():
    from collections import UserDict

    from base_harness.verdict_tiers import public_summary_view, without_private_summary_fields

    capture = {"transaction_id": "tx-a", "url": _BUNDLE, "body_sha256": _JS_TEXT_SHA}
    malformed = {
        "single object": capture,
        "tuple container": (capture,),
        "string": json.dumps(capture),
        "nested pairs in a list": [[["body_sha256", _JS_TEXT_SHA]], capture],
        "string item in a list": [json.dumps(capture), capture],
        "UserDict item in a list": [UserDict(capture), capture],
    }
    for label, value in malformed.items():
        raw = {"intent_id": "inventory", "observed_js_captures": value}
        for serializer in (public_summary_view, without_private_summary_fields):
            view = serializer(raw)
            text = json.dumps(view)
            assert "body_sha256" not in text and _JS_TEXT_SHA not in text, (label, serializer)
            assert view["intent_id"] == "inventory"
            # Paired: well-formed list items survive, stripped; malformed containers are dropped.
            if isinstance(value, list):
                assert view["observed_js_captures"] == [
                    {"transaction_id": "tx-a", "url": _BUNDLE}
                ], (label, serializer)
            else:
                assert "observed_js_captures" not in view, (label, serializer)
