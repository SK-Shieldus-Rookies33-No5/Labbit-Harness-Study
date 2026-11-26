"""A surface-map suggestion cannot authorize a new GET or invent its URL."""

from __future__ import annotations

import json
from copy import deepcopy
from dataclasses import replace
from hashlib import sha256

from base_harness.app import _extract_xss_input_candidates, _summarize_worker
from base_harness.config import LoopLimits, PolicyConfig
from base_harness.engine.runtime import _RunAccumulator
from base_harness.planner.iterative import build_decision_messages
from base_harness.tools import ToolRegistry
from base_harness.types import (
    ExplorationState,
    IntentExecutionSummary,
    IntentTask,
    ObjectiveSpec,
    RunResult,
    StopReason,
    XssDiscoveryFollowup,
)
from base_harness.xss_discovery_followup import extract_xss_discovery_followups

SOURCE = "https://lab.example.invalid/exam17/noticelist.php?pageIndex=1&keyword=x%2Dy&sorting=DESC"
POLICY = PolicyConfig(allowed_hosts=("lab.example.invalid",))


def _transaction(url: str = SOURCE, body: str = "<p>등록된 게시물이 없습니다</p>") -> dict:
    return {
        "request": {"method": "GET", "url": url},
        "response": {
            "status": 200,
            "headers": [{"name": "Content-Type", "value": "text/html; charset=utf-8"}],
            "body": {"state": "captured", "truncated": False, "text": body},
        },
        "execution": {"error": None, "timeout": False},
    }


def _map(source_id: str = "seed", parameter: str = "keyword") -> list[tuple[str, dict]]:
    return [
        (
            "map",
            {
                "source_kind": "same_run_saved_http",
                "input_call_ids": ["seed"],
                "recovery_actions": [
                    {
                        "action": "clear_query_parameter",
                        "source_call_id": source_id,
                        "parameter": parameter,
                        "reason": "no_distinct_html_link_input_observed",
                        "requires_repeat_safe_get": True,
                    }
                ],
            },
        )
    ]


def test_followup_uses_saved_request_and_preserves_untouched_query_bytes() -> None:
    proposals = extract_xss_discovery_followups(_map(), {"seed": _transaction()}, POLICY)
    assert len(proposals) == 1
    assert proposals[0].url == (
        "https://lab.example.invalid/exam17/noticelist.php?pageIndex=1&keyword=&sorting=DESC"
    )
    assert proposals[0].source_call_id == "seed"
    assert proposals[0].parameter == "keyword"


def test_forged_or_out_of_scope_recovery_is_not_promoted() -> None:
    malformed = _map()
    malformed[0][1]["input_call_ids"] = [[]]
    assert extract_xss_discovery_followups(malformed, {"seed": _transaction()}, POLICY) == ()
    assert (
        extract_xss_discovery_followups(_map(source_id="unknown"), {"seed": _transaction()}, POLICY)
        == ()
    )
    assert (
        extract_xss_discovery_followups(
            _map(),
            {"seed": _transaction(url=SOURCE.replace("lab.example.invalid", "else.invalid"))},
            POLICY,
        )
        == ()
    )
    assert (
        extract_xss_discovery_followups(
            _map(), {"seed": _transaction(url=SOURCE + "&access_token=secret")}, POLICY
        )
        == ()
    )
    assert (
        extract_xss_discovery_followups(
            _map(), {"seed": _transaction(url=SOURCE + "&keyword=second")}, POLICY
        )
        == ()
    )
    assert (
        extract_xss_discovery_followups(
            _map(parameter="pageIndex"), {"seed": _transaction()}, POLICY
        )
        == ()
    )
    assert (
        extract_xss_discovery_followups(
            _map(), {"seed": _transaction(url=SOURCE + "&action=save")}, POLICY
        )
        == ()
    )
    assert (
        extract_xss_discovery_followups(
            _map(),
            {"seed": _transaction(url=SOURCE.replace("noticelist.php", "save.php"))},
            POLICY,
        )
        == ()
    )


def test_incomplete_source_or_existing_detail_link_does_not_trigger_recovery() -> None:
    truncated = _transaction()
    truncated["response"]["body"]["truncated"] = True
    failed = _transaction()
    failed["execution"]["error"] = "timeout"
    detail = _transaction(body='<a href="/exam17/noticeview.php?board_id=17">notice</a>')
    for source in (truncated, failed, detail):
        assert extract_xss_discovery_followups(_map(), {"seed": source}, POLICY) == ()


def test_menu_query_links_do_not_block_neutral_search_followup() -> None:
    menu = _transaction(
        body='<a href="/login.php?next=notices">Sign in</a>'
        '<a href="/support/search.php?category=notice">Menu</a>'
        '<a href="/exam17/noticeview.php?keyword=help">Help</a>'
        '<a href="/exam17/noticeedit.php?board_id=17">Edit</a>'
    )
    proposals = extract_xss_discovery_followups(_map(), {"seed": menu}, POLICY)
    assert len(proposals) == 1
    assert proposals[0].url.endswith("pageIndex=1&keyword=&sorting=DESC")


def test_external_base_prevents_relative_detail_link_from_blocking_recovery() -> None:
    external = _transaction(
        body='<base href="https://else.invalid/">'
        '<a href="exam17/noticeview.php?board_id=17">External detail</a>'
    )
    assert len(extract_xss_discovery_followups(_map(), {"seed": external}, POLICY)) == 1


def test_recovery_keeps_original_evidence_unchanged() -> None:
    source = _transaction()
    before = deepcopy(source)
    extract_xss_discovery_followups(_map(), {"seed": source}, POLICY)
    assert source == before


def test_worker_summary_carries_only_validated_followup() -> None:
    summary = _summarize_worker(
        intent=IntentTask(
            id="discover",
            intent="Find paths",
            task="Read list",
            instructions="",
            target=SOURCE,
            tools=("http_request", "xss_surface_map"),
            max_steps=3,
            max_tool_calls=2,
        ),
        worker_run_id="worker-1",
        round_index=1,
        result=RunResult("worker-1", "Find paths", StopReason.COMPLETED, "", (), 1, 1, "", ""),
        records=[],
        masked_transactions={"seed": _transaction()},
        surface_maps=_map(),
        candidate_policy=POLICY,
    )
    assert len(summary.discovery_followups) == 1
    assert summary.discovery_followups[0].url.endswith("pageIndex=1&keyword=&sorting=DESC")


def test_linked_candidate_keeps_observed_record_id_only_when_anchor_matches() -> None:
    detail = "https://lab.example.invalid/exam17/noticeview.php"
    identifier = (
        "input_"
        + sha256("\x00".join(("GET", detail, "query", "board_id")).encode()).hexdigest()[:16]
    )
    candidate = {
        "candidate_id": identifier,
        "method": "GET",
        "url": detail,
        "location": "query",
        "parameter": "board_id",
        "requires_approval": False,
        "priority_score": 25,
        "evidence_call_ids": ["seed"],
        "observed_in": ["html_link"],
        "discovered_by": ["http_html"],
    }
    surface_map = [
        (
            "map",
            {
                "source_kind": "same_run_saved_http",
                "input_call_ids": ["seed"],
                "candidates": [candidate],
                "recovery_actions": [],
            },
        )
    ]
    intent = IntentTask(
        id="discover",
        intent="Find paths",
        task="Read list",
        instructions="",
        tools=("http_request", "xss_surface_map"),
        max_steps=3,
        max_tool_calls=2,
    )
    result = RunResult("worker-1", "Find paths", StopReason.COMPLETED, "", (), 1, 1, "", "")

    def summarize(body: str) -> IntentExecutionSummary:
        return _summarize_worker(
            intent=intent,
            worker_run_id="worker-1",
            round_index=1,
            result=result,
            records=[],
            masked_transactions={"seed": _transaction(body=body)},
            surface_maps=surface_map,
            candidate_policy=POLICY,
        )

    observed = summarize('<a href="/exam17/noticeview.php?board_id=17">공지</a>')
    assert observed.discovered_input_candidates[0].observed_url == detail + "?board_id=17"
    forged = summarize("<p>No detail link</p>")
    assert forged.discovered_input_candidates[0].observed_url == ""


def test_later_saved_link_promotes_same_candidate_with_fresh_provenance() -> None:
    detail = "https://lab.example.invalid/exam17/noticeview.php"
    candidate_id = (
        "input_"
        + sha256("\x00".join(("GET", detail, "query", "board_id")).encode()).hexdigest()[:16]
    )

    def surface(call_id: str) -> list[tuple[str, dict]]:
        return [
            (
                "map_" + call_id,
                {
                    "source_kind": "same_run_saved_http",
                    "input_call_ids": [call_id],
                    "candidates": [
                        {
                            "candidate_id": candidate_id,
                            "method": "GET",
                            "url": detail,
                            "location": "query",
                            "parameter": "board_id",
                            "requires_approval": False,
                            "priority_score": 25,
                            "evidence_call_ids": [call_id],
                            "observed_in": ["html_link"],
                            "discovered_by": ["http_html"],
                        }
                    ],
                },
            )
        ]

    empty = _transaction(body="<p>No records</p>")
    linked = _transaction(
        url=SOURCE.replace("keyword=x%2Dy", "keyword="),
        body='<a href="/exam17/noticeview.php?board_id=17">공지</a>',
    )
    first = _extract_xss_input_candidates(surface("first"), {"first": empty}, POLICY)
    later = _extract_xss_input_candidates(surface("later"), {"later": linked}, POLICY)
    assert first[0].observed_url == ""
    assert later[0].observed_url == detail + "?board_id=17"
    same_worker = _extract_xss_input_candidates(
        surface("first") + surface("later"),
        {"first": empty, "later": linked},
        POLICY,
    )
    assert same_worker[0].observed_url == later[0].observed_url
    assert same_worker[0].evidence_call_ids == ("later",)

    accumulator = _RunAccumulator("run", ObjectiveSpec("Find XSS"))
    for intent_id, candidate in (("first", first[0]), ("later", later[0])):
        intent = IntentTask(
            id=intent_id,
            intent="Find input",
            task="Read list",
            instructions="",
            target=SOURCE,
            tools=("http_request",),
            max_steps=1,
            max_tool_calls=1,
        )
        summary = IntentExecutionSummary(
            intent_id=intent_id,
            worker_run_id="worker_" + intent_id,
            round_index=1 if intent_id == "first" else 2,
            intent="Find input",
            target=SOURCE,
            stop_reason=StopReason.COMPLETED,
            final_text="",
            steps=1,
            tool_calls=1,
            discovered_input_candidates=(
                replace(candidate, source_worker_run_id="worker_" + intent_id),
            ),
        )
        accumulator.record_summary(intent, summary)
    assert len(accumulator.input_candidates) == 1
    assert accumulator.input_candidates[0].observed_url == detail + "?board_id=17"
    assert accumulator.input_candidates[0].source_worker_run_id == "worker_later"


def test_planner_receives_bounded_recovery_status_without_reusing_source_call() -> None:
    followup = XssDiscoveryFollowup(
        url="https://lab.example.invalid/exam17/noticelist.php?keyword=",
        parameter="keyword",
        source_call_id="seed",
    )
    source = IntentExecutionSummary(
        intent_id="discover",
        worker_run_id="worker-1",
        round_index=1,
        intent="Find input paths",
        target=SOURCE,
        stop_reason=StopReason.COMPLETED,
        final_text="",
        steps=2,
        tool_calls=2,
        discovery_followups=(followup,),
    )
    state = ExplorationState(run_id="run", summaries=(source,))

    def payload(current: ExplorationState) -> dict:
        messages = build_decision_messages(
            ObjectiveSpec("Find XSS"),
            current,
            ToolRegistry(),
            LoopLimits(),
            2,
            (2, 10, 10, 1),
        )
        return json.loads(messages[-1].content)

    assert payload(state)["discovery_followups"] == [
        {
            "url": followup.url,
            "parameter": "keyword",
            "reason_code": followup.reason_code,
            "source_intent_id": "discover",
            "status": "pending",
        }
    ]
    attempted = IntentExecutionSummary(
        intent_id="retry",
        worker_run_id="worker-2",
        round_index=2,
        intent="Read neutral list",
        target=followup.url,
        stop_reason=StopReason.COMPLETED,
        final_text="",
        steps=1,
        tool_calls=1,
    )
    assert (
        payload(ExplorationState(run_id="run", summaries=(source, attempted)))[
            "discovery_followups"
        ][0]["status"]
        == "attempted"
    )
