"""Offline XSS surface-map feedback across Planner and Worker rounds."""

from __future__ import annotations

import json
from collections.abc import Sequence
from dataclasses import replace
from hashlib import sha256
from pathlib import Path
from threading import Lock
from typing import Any

import httpx
import pytest

from base_harness.app import Harness
from base_harness.config import HarnessConfig, PolicyConfig, ToolLimits
from base_harness.tools.builtin.common.http import http_tools
from base_harness.tools.builtin.xss.surface_map import xss_surface_map_tool
from base_harness.tools.transactions import TransactionStore
from base_harness.types import (
    EvidenceRef,
    Finding,
    FinishReason,
    Message,
    ModelResponse,
    ObjectiveSpec,
    PlannerAction,
    PlannerDecision,
    RunConstraints,
    ScopeSpec,
    ToolCall,
    ToolOutput,
    ToolSpec,
    Verdict,
)
from base_harness.xss_workflow import xss_completion_issue

SEED_URL = "http://127.0.0.1:18081/noticelist.php?keyword=test&pageIndex=1"
SEARCH_URL = "http://127.0.0.1:18081/noticelist.php"
DETAIL_URL = "http://127.0.0.1:18081/noticeview.php"
KEYWORD_PROBE_URL = SEARCH_URL + "?keyword=probe&pageIndex=1"
PAGE_INDEX_PROBE_URL = SEARCH_URL + "?keyword=test&pageIndex=2"


def _text(value: str) -> ModelResponse:
    return ModelResponse(Message("assistant", value), FinishReason.STOP)


def _calls(*items: tuple[str, str, dict[str, Any]]) -> ModelResponse:
    return ModelResponse(
        Message(
            "assistant",
            tool_calls=tuple(ToolCall(call_id, name, args) for call_id, name, args in items),
        ),
        FinishReason.TOOL_CALLS,
    )


def _decision(
    action: str,
    *,
    intent_id: str = "",
    tools: tuple[str, ...] = (),
    candidate_id: str = "",
    target: str = "",
    max_tool_calls: int = 2,
) -> ModelResponse:
    intents: list[dict[str, Any]] = []
    if intent_id:
        intent = {
            "id": intent_id,
            "intent": f"Check {intent_id}",
            "task": f"Execute {intent_id}",
            "instructions": "Use only the named tools and record their actual results.",
            "tools": list(tools),
            "max_steps": 3,
            "max_tool_calls": max_tool_calls,
            "target": target or (SEED_URL if intent_id == "discover" else ""),
        }
        if candidate_id:
            intent["candidate_id"] = candidate_id
        intents.append(intent)
    return _text(json.dumps({"action": action, "summary": action, "intents": intents}))


class _Model:
    def __init__(self, fn) -> None:
        self._fn = fn
        self._lock = Lock()
        self.planner_states: list[dict[str, Any]] = []

    def complete(
        self, messages: Sequence[Message], tools: Sequence[dict[str, Any]]
    ) -> ModelResponse:
        with self._lock:
            if "iterative exploration planner" in messages[0].content:
                state = json.loads(messages[-1].content)
                self.planner_states.append(state)
                return self._fn("planner", state, messages)
            return self._fn("worker", None, messages)


def _candidate(
    url: str,
    parameter: str,
    *,
    method: str = "GET",
    location: str = "query",
    evidence_call_ids: list[str] | None = None,
    requires_approval: bool = False,
) -> dict[str, Any]:
    candidate_id = "input_" + sha256(
        "\x00".join((method, url, location, parameter)).encode("utf-8")
    ).hexdigest()[:16]
    return {
        "candidate_id": candidate_id,
        "method": method,
        "url": url,
        "location": location,
        "parameter": parameter,
        "requires_approval": requires_approval,
        "get_side_effects_assessed": False,
        "probe_authorized": False,
        "probe_permission_status": "repeat_safety_unassessed",
        "observed_in": ["html_link"],
        "discovered_by": ["http_html"],
        "evidence_call_ids": ["seed"] if evidence_call_ids is None else evidence_call_ids,
        "priority_score": 40,
        "priority_reasons": ["html_link"],
        "source_sink_status": "not_established",
    }


def _surface_map(candidates: list[dict[str, Any]]) -> str:
    return json.dumps(
        {
            "source_kind": "same_run_saved_http",
            "analysis_status": "completed",
            "input_call_ids": ["seed"],
            "total_merged_candidates": len(candidates),
            "source_candidate_list_capped": False,
            "output_limited": False,
            "endpoints": [],
            "candidates": candidates,
            "edges": [],
            "issues": [],
            "xss_verdict": "REVIEW",
            "interpretation": "Input leads only; execution is unverified.",
        }
    )


def _harness(
    tmp_path: Path,
    model: _Model,
    map_content: str,
    *,
    max_output_chars: int = 20_000,
    inspected: list[str] | None = None,
    finding_for: str = "",
    finding_evidence_call_ids: tuple[str, ...] = ("fresh",),
) -> Harness:
    store = TransactionStore()
    limits = ToolLimits(max_output_chars=max_output_chars)

    def respond(request: httpx.Request) -> httpx.Response:
        assert str(request.url) in {SEED_URL, KEYWORD_PROBE_URL, PAGE_INDEX_PROBE_URL}
        return httpx.Response(
            200,
            text='<a href="/noticeview.php?board_id=17">notice</a>',
            headers={"Content-Type": "text/html"},
        )

    request = http_tools(store, limits, transport=httpx.MockTransport(respond))[0]

    def surface_handler(_arguments, context) -> ToolOutput:
        assert "seed" in context.evidence_ids
        return ToolOutput(map_content)

    surface = ToolSpec(
        "xss_surface_map",
        "Offline saved-HTTP candidate map",
        {
            "type": "object",
            "properties": {"response_call_ids": {"type": "array", "items": {"type": "string"}}},
            "required": ["response_call_ids"],
        },
        surface_handler,
    )

    def inspect_handler(arguments, _context) -> ToolOutput:
        if inspected is not None:
            inspected.append(arguments["parameter"])
        verdict = "PASS" if arguments["parameter"] == "keyword" else "REVIEW"
        findings = ()
        if arguments["parameter"] == finding_for:
            findings = (
                Finding(
                    check="xss",
                    verdict=Verdict.FAIL,
                    title="Browser execution verified",
                    target=arguments["url"],
                    rationale="Observed execution on the tested candidate",
                    evidence=tuple(EvidenceRef(call_id) for call_id in finding_evidence_call_ids),
                    reason_code="XSS_BROWSER_EXECUTION",
                ),
            )
        return ToolOutput(
            json.dumps({"verdict": verdict, "parameter": arguments["parameter"]}),
            findings=findings,
        )

    inspect = ToolSpec(
        "inspect_candidate",
        "Offline candidate inspection",
        {
            "type": "object",
            "properties": {
                "url": {"type": "string"},
                "parameter": {"type": "string"},
                "probe_url": {"type": "string"},
            },
            "required": ["url", "parameter"],
            "additionalProperties": False,
        },
        inspect_handler,
        url_params=("url", "probe_url"),
    )
    return Harness(
        HarnessConfig(
            capture_model_exchanges=False,
            log_dir=tmp_path,
            policy=PolicyConfig(allowed_hosts=("127.0.0.1",)),
            tools=limits,
        ),
        model=model,
        tools=[request, surface, inspect],
        store=store,
    )


def _spec() -> ObjectiveSpec:
    return ObjectiveSpec(
        "Find and assess XSS input candidates",
        scope=ScopeSpec(
            allowed_hosts=("127.0.0.1",),
            target_urls=(SEED_URL,),
        ),
        constraints=RunConstraints(max_rounds=4, max_concurrency=1),
    )


def test_filtered_list_recovery_reaches_linked_board_id_in_planner_state(
    tmp_path: Path,
) -> None:
    """A saved empty list leads to one neutral GET, then an observed detail input."""
    neutral_url = "http://127.0.0.1:18081/noticelist.php?keyword=&pageIndex=1"
    observed_url = DETAIL_URL + "?board_id=17"
    requests: list[str] = []

    def respond(request: httpx.Request) -> httpx.Response:
        url = str(request.url)
        requests.append(url)
        assert url in {SEED_URL, neutral_url}
        html = (
            "<html><body><p>No notices found</p></body></html>"
            if url == SEED_URL
            else '<html><body><a href="/noticeview.php?board_id=17">Notice</a></body></html>'
        )
        return httpx.Response(200, text=html, headers={"Content-Type": "text/html"})

    def model_fn(kind: str, state: dict[str, Any] | None, messages: Sequence[Message]):
        if kind == "planner":
            assert state is not None
            if state["round_index"] == 1:
                return _decision(
                    "continue", intent_id="discover_seed",
                    tools=("http_request", "xss_surface_map"), target=SEED_URL,
                )
            if state["round_index"] == 2:
                assert not any(
                    row["parameter"] == "board_id" for row in state["input_candidates"]
                )
                assert state["discovery_followups"] == [{
                    "url": neutral_url,
                    "parameter": "keyword",
                    "reason_code": "no_distinct_html_link_input_observed",
                    "source_intent_id": "discover_seed",
                    "status": "pending",
                }]
                return _decision(
                    "continue", intent_id="discover_neutral",
                    tools=("http_request", "xss_surface_map"), target=neutral_url,
                )
            assert state["round_index"] == 3
            linked = [
                row for row in state["input_candidates"]
                if row["parameter"] == "board_id"
            ]
            assert len(linked) == 1
            assert linked[0]["url"] == DETAIL_URL
            assert linked[0]["observed_url"] == observed_url
            assert linked[0]["observed_in"] == ["html_link"]
            assert state["discovery_followups"][0]["status"] == "attempted"
            return _decision("complete")

        if messages[-1].role == "user":
            if "Assigned exploration intent (discover_seed)" in messages[0].content:
                return _calls(
                    ("seed", "http_request", {"url": SEED_URL}),
                    ("seed_map", "xss_surface_map", {"response_call_ids": ["seed"]}),
                )
            return _calls(
                ("neutral", "http_request", {"url": neutral_url}),
                ("neutral_map", "xss_surface_map", {"response_call_ids": ["neutral"]}),
            )
        return _text("Saved HTTP inputs mapped")

    store = TransactionStore()
    limits = ToolLimits(max_output_chars=20_000)
    request = http_tools(store, limits, transport=httpx.MockTransport(respond))[0]
    model = _Model(model_fn)
    harness = Harness(
        HarnessConfig(
            capture_model_exchanges=False,
            log_dir=tmp_path,
            policy=PolicyConfig(allowed_hosts=("127.0.0.1",)),
            tools=limits,
        ),
        model=model, tools=[request, xss_surface_map_tool(store)], store=store,
    )
    spec = replace(_spec(), constraints=RunConstraints(max_rounds=3, max_concurrency=1))
    result = harness.run_iterative(spec)

    assert result.status.value == "completed"
    assert requests == [SEED_URL, neutral_url]
    assert len(model.planner_states) == 3
    assert len(result.state.summaries[0].discovery_followups) == 1
    linked = next(
        row for row in result.state.input_candidates if row.parameter == "board_id"
    )
    assert linked.observed_url == observed_url
    guarded_spec = replace(
        spec, metadata={"goal_kind": "xss_execution", "xss_repeat_safe_get": "confirmed"},
    )
    issue = xss_completion_issue(
        guarded_spec, result.state,
        PlannerDecision(3, PlannerAction.COMPLETE, "No XSS"),
        remaining_intents=2, remaining_steps=12, remaining_tool_calls=10,
    )
    assert issue is not None and f"candidate_id={linked.candidate_id}" in issue
    assert "assess GET repeat safety" in issue


def test_surface_map_candidates_reach_next_planner_round_and_both_get_checked(
    tmp_path: Path,
) -> None:
    candidates = [
        _candidate(SEARCH_URL, "keyword"),
        _candidate(DETAIL_URL, "board_id"),
    ]
    inspected: list[str] = []

    def model_fn(kind: str, state: dict[str, Any] | None, messages: Sequence[Message]):
        if kind == "planner":
            assert state is not None
            round_index = state["round_index"]
            if round_index == 1:
                return _decision(
                    "continue", intent_id="discover", tools=("http_request", "xss_surface_map")
                )
            rows = {item["candidate_id"]: item for item in state["input_candidates"]}
            assert set(rows) == {item["candidate_id"] for item in candidates}
            source_run_id = state["prior_summaries"][0]["worker_run_id"]
            for expected in candidates:
                actual = rows[expected["candidate_id"]]
                actual_key = (
                    actual["url"], actual["parameter"], actual["method"], actual["location"]
                )
                expected_key = (expected["url"], expected["parameter"], "GET", "query")
                assert actual_key == expected_key
                assert actual["requires_approval"] is expected["requires_approval"]
                assert actual["get_side_effects_assessed"] is False
                assert actual["probe_authorized"] is False
                assert actual["probe_permission_status"] == "repeat_safety_unassessed"
                assert actual["evidence_call_ids"] == ["seed"]
                assert actual["source_call_id"] == "map"
                assert actual["source_intent_id"] == "discover"
                assert actual["source_worker_run_id"] == source_run_id
            if round_index == 2:
                return _decision(
                    "continue",
                    intent_id="keyword",
                    tools=("inspect_candidate",),
                    candidate_id=candidates[0]["candidate_id"],
                    target=SEARCH_URL,
                )
            if round_index == 3:
                previous = state["prior_summaries"][1]
                assert previous["intent_id"] == "keyword"
                assert previous["tool_activities"][0]["tool_name"] == "inspect_candidate"
                previous_result = json.loads(previous["tool_activities"][0]["preview"])
                assert previous_result == {"verdict": "PASS", "parameter": "keyword"}
                assessment = state["candidate_assessments"][0]
                assert assessment["candidate_id"] == candidates[0]["candidate_id"]
                assert assessment["verdict"] == "REVIEW"
                assert assessment["reason_code"] == "XSS_CANDIDATE_UNVERIFIED"
                assert assessment["evidence_call_ids"] == []
                return _decision(
                    "continue",
                    intent_id="board_id",
                    tools=("inspect_candidate",),
                    candidate_id=candidates[1]["candidate_id"],
                    target=DETAIL_URL,
                )
            previous = state["prior_summaries"][2]
            assert json.loads(previous["tool_activities"][0]["preview"]) == {
                "verdict": "REVIEW",
                "parameter": "board_id",
            }
            assert [item["verdict"] for item in state["candidate_assessments"]] == [
                "REVIEW", "REVIEW"
            ]
            return _decision("complete")

        if messages[-1].role == "user":
            system = messages[0].content
            if "Assigned exploration intent (discover)" in system:
                return _calls(
                    ("seed", "http_request", {"url": SEED_URL}),
                    ("map", "xss_surface_map", {"response_call_ids": ["seed"]}),
                )
            if "Assigned exploration intent (board_id)" in system:
                return _calls(
                    (
                        "check_board",
                        "inspect_candidate",
                        {"url": DETAIL_URL, "parameter": "board_id"},
                    )
                )
            return _calls(
                ("check_keyword", "inspect_candidate", {"url": SEARCH_URL, "parameter": "keyword"})
            )
        return _text("Inspection recorded")

    model = _Model(model_fn)
    result = _harness(tmp_path, model, _surface_map(candidates), inspected=inspected).run_iterative(
        _spec()
    )

    # Planner completion means the run ended; it does not turn tool prose into XSS PASS.
    assert result.status.value == "completed"
    assert result.settlement["reason"] == "criteria_unspecified"
    assert [summary.intent_id for summary in result.state.summaries] == [
        "discover", "keyword", "board_id"
    ]
    assert inspected == ["keyword", "board_id"]
    assert len(result.state.input_candidates) == 2
    assert len(result.state.summaries[0].discovered_input_candidates) == 2
    assert [item.verdict for item in result.state.candidate_assessments] == [
        Verdict.REVIEW, Verdict.REVIEW
    ]
    from base_harness.run_db import RunDB
    report = json.loads(RunDB(result.reports["run_db"]).report(result.run_id, "json"))
    assert {item["candidate_id"] for item in report["state"]["input_candidates"]} == {
        item["candidate_id"] for item in candidates
    }
    assert [item["verdict"] for item in report["state"]["candidate_assessments"]] == [
        "REVIEW", "REVIEW"
    ]
    assert len(model.planner_states) == 4


@pytest.mark.parametrize(
    ("probe_url", "expected_verdict", "expected_reason"),
    [
        (KEYWORD_PROBE_URL, "FAIL", "XSS_BROWSER_EXECUTION"),
        (PAGE_INDEX_PROBE_URL, "REVIEW", "XSS_CANDIDATE_UNVERIFIED"),
    ],
)
def test_candidate_assessment_requires_a_probe_of_the_selected_parameter(
    tmp_path: Path,
    probe_url: str,
    expected_verdict: str,
    expected_reason: str,
) -> None:
    candidate = _candidate(SEARCH_URL, "keyword")
    other_candidate = _candidate(SEARCH_URL, "pageIndex")

    def model_fn(kind: str, state: dict[str, Any] | None, messages: Sequence[Message]):
        if kind == "planner":
            assert state is not None
            if state["round_index"] == 1:
                return _decision(
                    "continue", intent_id="discover", tools=("http_request", "xss_surface_map")
                )
            if state["round_index"] == 2:
                assert {item["candidate_id"] for item in state["input_candidates"]} == {
                    candidate["candidate_id"],
                    other_candidate["candidate_id"],
                }
                return _decision(
                    "continue",
                    intent_id="keyword",
                    tools=("http_request", "inspect_candidate"),
                    candidate_id=candidate["candidate_id"],
                    target=SEARCH_URL,
                    max_tool_calls=3,
                )
            assessment = state["candidate_assessments"][0]
            assert assessment["candidate_id"] == candidate["candidate_id"]
            assert assessment["intent_id"] == "keyword"
            assert assessment["verdict"] == expected_verdict
            assert assessment["reason_code"] == expected_reason
            assert assessment["evidence_call_ids"] == (
                ["baseline", "probe"] if expected_verdict == "FAIL" else []
            )
            assert assessment["worker_run_id"] == state["prior_summaries"][1]["worker_run_id"]
            return _decision("complete")

        if messages[-1].role == "user":
            if "Assigned exploration intent (discover)" in messages[0].content:
                return _calls(
                    ("seed", "http_request", {"url": SEED_URL}),
                    ("map", "xss_surface_map", {"response_call_ids": ["seed"]}),
                )
            return _calls(
                ("baseline", "http_request", {"url": SEED_URL}),
                ("probe", "http_request", {"url": probe_url}),
                (
                    "finding",
                    "inspect_candidate",
                    {"url": SEARCH_URL, "parameter": "keyword", "probe_url": probe_url},
                ),
            )
        return _text("Checked against fresh same-worker HTTP evidence")

    model = _Model(model_fn)
    result = _harness(
        tmp_path,
        model,
        _surface_map([candidate, other_candidate]),
        finding_for="keyword",
        finding_evidence_call_ids=("baseline", "probe"),
    ).run_iterative(_spec())

    assert result.status.value == "completed" and not result.completed
    assert len(result.state.candidate_assessments) == 1
    assert result.state.candidate_assessments[0].verdict.value == expected_verdict
    assert result.state.candidate_assessments[0].evidence_call_ids == (
        ("baseline", "probe") if expected_verdict == "FAIL" else ()
    )
    from base_harness.run_db import RunDB
    report = json.loads(RunDB(result.reports["run_db"]).report(result.run_id, "json"))
    assert {item["candidate_id"] for item in report["state"]["input_candidates"]} == {
        candidate["candidate_id"],
        other_candidate["candidate_id"],
    }
    assert report["state"]["candidate_assessments"][0]["verdict"] == expected_verdict


@pytest.mark.parametrize(
    "failure",
    [
        "truncated",
        "unknown_evidence",
        "outside_scope",
        "bad_method",
        "bad_location",
        "bad_observed_in",
        "bad_discovered_by",
    ],
)
def test_invalid_surface_map_candidate_is_not_promoted(tmp_path: Path, failure: str) -> None:
    candidate = _candidate(
        "http://outside.invalid/noticelist.php" if failure == "outside_scope" else SEARCH_URL,
        "keyword",
    )
    if failure == "unknown_evidence":
        candidate["evidence_call_ids"] = ["missing_call"]
    elif failure == "bad_method":
        candidate["method"] = 17
    elif failure == "bad_location":
        candidate["location"] = {"query": "keyword"}
    elif failure == "bad_observed_in":
        candidate["observed_in"] = ["html_link", 17]
    elif failure == "bad_discovered_by":
        candidate["discovered_by"] = ["http_html", 17]
    map_content = _surface_map([candidate])
    max_output_chars = 350 if failure == "truncated" else 20_000
    if failure == "truncated":
        map_content += " " * 1000

    def model_fn(kind: str, state: dict[str, Any] | None, messages: Sequence[Message]):
        if kind == "planner":
            assert state is not None
            if state["round_index"] == 1:
                return _decision(
                    "continue", intent_id="discover", tools=("http_request", "xss_surface_map")
                )
            assert state["input_candidates"] == []
            return _decision("complete")
        if messages[-1].role == "user":
            return _calls(
                ("seed", "http_request", {"url": SEED_URL}),
                ("map", "xss_surface_map", {"response_call_ids": ["seed"]}),
            )
        return _text("Discovery recorded")

    model = _Model(model_fn)
    result = _harness(
        tmp_path,
        model,
        map_content,
        max_output_chars=max_output_chars,
    ).run_iterative(_spec())

    assert result.status.value == "completed" and not result.completed
    assert result.state.input_candidates == ()
    assert result.state.summaries[0].discovered_input_candidates == ()
