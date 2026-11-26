"""Keep the operator's baseline query when an XSS worker probes one field."""

import json
from dataclasses import replace

import pytest

from base_harness.app import _ForwardingEventSink, _summarize_worker
from base_harness.config import LoopLimits
from base_harness.errors import PlannerError
from base_harness.model import ScriptedClient
from base_harness.planner import Planner
from base_harness.planner.iterative import build_decision_messages
from base_harness.tools import ToolRegistry
from base_harness.types import (
    EventType,
    ExplorationState,
    IntentExecutionSummary,
    IntentTask,
    ObjectiveSpec,
    PlannerAction,
    PlannerDecision,
    RunResult,
    ScopeSpec,
    StopReason,
    ToolActivitySummary,
    ToolSpec,
    ToolStatus,
    Verdict,
    XssCandidateAssessment,
    XssDiscoveryFollowup,
    XssInputCandidate,
)
from base_harness.xss_workflow import (
    preserve_xss_observed_link_query,
    preserve_xss_seed_query,
    xss_completion_issue,
    xss_workflow_issue,
)


def test_multi_field_seed_url_is_required_for_reflected_intent() -> None:
    seed = "https://example.test/search?page=1&keyword=hello&sort=recent"
    path = "https://example.test/search"
    spec = ObjectiveSpec(
        "Confirm reflected XSS",
        scope=ScopeSpec(target_urls=(seed,)),
        metadata={"goal_kind": "xss_execution"},
    )
    intent = IntentTask(
        id="check", intent="Check keyword", task="Probe keyword",
        instructions="Keep the other query fields", target=path,
        tools=("http_request", "xss_probe_plan", "xss_browser_probe", "xss_verify_reflected"),
        max_steps=8, max_tool_calls=5,
    )
    request = {"tool": "http_request", "method": "GET", "url": path, "max_calls": 2}
    decision = PlannerDecision(
        round_index=1, action=PlannerAction.CONTINUE, summary="Check keyword",
        intents=(intent,), permission_requests=(request,), permission_intents={0: ("check",)},
    )
    issue = xss_workflow_issue(spec, decision)
    assert issue is not None
    assert issue[0] == "check" and issue[1] == "xss_workflow_plan"

    normalized = preserve_xss_seed_query(spec, decision)
    assert normalized.intents[0].target == seed
    assert normalized.permission_requests == decision.permission_requests
    assert "unchanged query field" in normalized.intents[0].instructions
    assert xss_workflow_issue(spec, normalized) is None

    corrected = replace(decision, intents=(replace(intent, target=seed),))
    assert xss_workflow_issue(spec, corrected) is None


def test_linked_candidate_intent_keeps_observed_id_and_prefix() -> None:
    detail = "https://example.test/noticeview.php"
    observed = detail + "?board_id=17&pageIndex=1"
    spec = ObjectiveSpec("Find XSS", metadata={"goal_kind": "xss_execution"})
    candidate = XssInputCandidate(
        candidate_id="input_board", method="GET", url=detail,
        observed_url=observed, location="query", parameter="board_id",
        observed_in=("html_link",), evidence_call_ids=("seed",),
        source_worker_run_id="worker-1", requires_approval=False,
    )
    intent = IntentTask(
        id="check", intent="Check linked detail", task="Probe board_id", instructions="",
        target=detail, candidate_id=candidate.candidate_id,
        tools=("http_request", "xss_probe_plan", "xss_browser_probe", "xss_verify_reflected"),
        max_steps=8, max_tool_calls=5,
    )
    decision = PlannerDecision(
        round_index=2, action=PlannerAction.CONTINUE, summary="Check detail",
        intents=(intent,),
        permission_requests=({"tool": "http_request", "method": "GET", "url": detail,
                              "max_calls": 2},),
        permission_intents={0: ("check",)},
    )
    state = ExplorationState(run_id="run", input_candidates=(candidate,))
    normalized = preserve_xss_observed_link_query(spec, state, decision)
    assert normalized.intents[0].target == observed
    assert "marker_prefix=17" in normalized.intents[0].instructions
    assert normalized.permission_requests == decision.permission_requests
    assert xss_workflow_issue(spec, normalized) is None
    assert preserve_xss_observed_link_query(spec, state, normalized) == normalized

    forged = replace(candidate, observed_url="https://other.test/noticeview.php?board_id=17")
    assert preserve_xss_observed_link_query(
        spec, replace(state, input_candidates=(forged,)), decision
    ) == decision


def test_browser_blocker_summary_keeps_only_safe_retry_hints() -> None:
    intent = IntentTask(
        id="check", intent="Check XSS", task="Probe", instructions="",
        tools=("xss_browser_probe",), max_steps=1, max_tool_calls=1,
    )
    blocked = {
        "reason_code": "XSS_BROWSER_BLOCKED_REQUESTS",
        "blocked_request_paths": ["/static/app.js", "[other-origin]"],
        "blocked_other_origins": ["https://fonts.googleapis.com"],
        "secret": "must-not-be-public" * 50,
    }
    class AuditSink:
        def emit(self, *_args, **_kwargs):
            pass

    sink = _ForwardingEventSink(AuditSink(), "worker", None)
    sink.emit(
        EventType.TOOL_RESULT, call_id="browser", name="xss_browser_probe",
        status="error", content=json.dumps(blocked),
    )
    summary = _summarize_worker(
        intent=intent, worker_run_id="worker", round_index=1,
        result=RunResult("worker", "Check XSS", StopReason.COMPLETED, "", (), 1, 1, "", ""),
        records=sink.records,
        masked_transactions={},
    )
    preview = json.loads(summary.tool_activities[0].preview)
    assert preview["blocked_request_paths"] == ["/static/app.js", "[other-origin]"]
    assert preview["blocked_other_origins"] == ["https://fonts.googleapis.com"]
    assert "secret" not in preview


def test_xss_goal_cannot_finish_with_untested_seed_candidate_and_worker_budget() -> None:
    seed = "https://example.test/search?pageIndex=1&keyword=hello"
    spec = ObjectiveSpec(
        "Find XSS", scope=ScopeSpec(target_urls=(seed,)),
        metadata={"goal_kind": "xss_execution", "xss_repeat_safe_get": "confirmed"},
    )
    candidate = XssInputCandidate(
        candidate_id="input_page", method="GET", url=seed.partition("?")[0],
        location="query", parameter="pageIndex", requires_approval=False,
    )
    state = ExplorationState(run_id="run", input_candidates=(candidate,))
    complete = PlannerDecision(1, PlannerAction.COMPLETE, "Nothing else to test")
    kwargs = {"remaining_intents": 2, "remaining_steps": 12, "remaining_tool_calls": 10}
    issue = xss_completion_issue(spec, state, complete, **kwargs)
    assert issue is not None and "pageIndex" in issue
    assert xss_completion_issue(
        spec, state, complete, remaining_intents=0,
        remaining_steps=12, remaining_tool_calls=10,
    ) is None
    assessed = XssCandidateAssessment(
        candidate_id="input_page", intent_id="page_check", worker_run_id="worker",
        verdict=Verdict.REVIEW, reason_code="XSS_EVIDENCE_INCOMPLETE",
    )
    review_issue = xss_completion_issue(
        spec, replace(state, candidate_assessments=(assessed,)), complete, **kwargs
    )
    assert review_issue is not None
    assert "candidate_id=input_page" in review_issue
    assert "REVIEW" in review_issue
    assert "browser" in review_issue.lower()

    # A second unresolved assessment must remain visible, but must not force an
    # unlimited sequence of identical probe requests.
    second_review = replace(assessed, intent_id="page_retry", worker_run_id="worker_retry")
    assert xss_completion_issue(
        spec,
        replace(state, candidate_assessments=(assessed, second_review)),
        complete,
        **kwargs,
    ) is None
    confirmed = replace(second_review, verdict=Verdict.PASS, reason_code="XSS_BROWSER_SAFE_RENDER")
    assert xss_completion_issue(
        spec,
        replace(state, candidate_assessments=(assessed, confirmed)),
        complete,
        **kwargs,
    ) is None


def test_xss_goal_prioritizes_unchecked_seed_input_before_review_retry() -> None:
    seed = "https://example.test/search?pageIndex=1&keyword=hello"
    spec = ObjectiveSpec(
        "Find XSS", scope=ScopeSpec(target_urls=(seed,)),
        metadata={"goal_kind": "xss_execution", "xss_repeat_safe_get": "confirmed"},
    )
    reviewed = XssInputCandidate(
        candidate_id="input_reviewed", method="GET", url=seed.partition("?")[0],
        location="query", parameter="keyword", requires_approval=False,
        priority_score=100,
    )
    unchecked = replace(
        reviewed, candidate_id="input_unchecked", parameter="pageIndex", priority_score=1
    )
    review = XssCandidateAssessment(
        candidate_id="input_reviewed", intent_id="first", worker_run_id="worker",
        verdict=Verdict.REVIEW, reason_code="XSS_BROWSER_CONFLICT",
    )
    state = ExplorationState(
        run_id="run", input_candidates=(reviewed, unchecked), candidate_assessments=(review,),
    )
    issue = xss_completion_issue(
        spec, state, PlannerDecision(1, PlannerAction.COMPLETE, "Done"),
        remaining_intents=2, remaining_steps=12, remaining_tool_calls=10,
    )
    assert issue is not None and "candidate_id=input_unchecked" in issue


def test_xss_review_followup_depends_on_reason_and_available_budget() -> None:
    seed = "https://example.test/search?keyword=hello"
    spec = ObjectiveSpec(
        "Find XSS", scope=ScopeSpec(target_urls=(seed,)),
        metadata={"goal_kind": "xss_execution", "xss_repeat_safe_get": "confirmed"},
    )
    candidate = XssInputCandidate(
        candidate_id="input_keyword", method="GET", url=seed.partition("?")[0],
        location="query", parameter="keyword", requires_approval=False,
    )
    complete = PlannerDecision(1, PlannerAction.COMPLETE, "Done")
    review = XssCandidateAssessment(
        candidate_id=candidate.candidate_id, intent_id="first", worker_run_id="worker",
        verdict=Verdict.REVIEW, reason_code="XSS_BROWSER_CONFLICT",
    )
    state = ExplorationState(
        run_id="run", input_candidates=(candidate,), candidate_assessments=(review,),
    )
    kwargs = {"remaining_intents": 1, "remaining_steps": 6, "remaining_tool_calls": 5}
    issue = xss_completion_issue(spec, state, complete, **kwargs)
    assert issue is not None and "different valid probe" in issue
    assert xss_completion_issue(
        spec, state, complete, remaining_intents=1,
        remaining_steps=5, remaining_tool_calls=5,
    ) is None

    # A marker with no classified context needs a different input or page, not
    # an identical automatic replay of this candidate.
    unsupported = replace(review, reason_code="XSS_MARKER_CONTEXT_MISSING")
    assert xss_completion_issue(
        spec, replace(state, candidate_assessments=(unsupported,)), complete, **kwargs
    ) is None


def test_xss_goal_requires_one_neutral_discovery_get_then_stops_repeating() -> None:
    seed = "https://example.test/noticelist.php?pageIndex=1&keyword=1"
    neutral = "https://example.test/noticelist.php?pageIndex=1&keyword="
    spec = ObjectiveSpec(
        "Find XSS", scope=ScopeSpec(target_urls=(seed,)),
        metadata={"goal_kind": "xss_execution", "xss_repeat_safe_get": "confirmed"},
    )
    followup = XssDiscoveryFollowup(
        url=neutral, parameter="keyword", source_call_id="seed_get",
    )
    discovery = IntentExecutionSummary(
        intent_id="discovery", worker_run_id="worker", round_index=1,
        intent="Find inputs", target=seed, stop_reason=StopReason.COMPLETED,
        final_text="", steps=3, tool_calls=2,
        discovery_followups=(followup,),
    )
    state = ExplorationState(run_id="run", summaries=(discovery,))
    complete = PlannerDecision(2, PlannerAction.COMPLETE, "No XSS")
    kwargs = {"remaining_intents": 1, "remaining_steps": 3, "remaining_tool_calls": 2}
    issue = xss_completion_issue(spec, state, complete, **kwargs)
    assert issue is not None
    assert "source_call_id=seed_get" in issue and "xss_surface_map" in issue
    assert xss_completion_issue(
        spec, state, complete, remaining_intents=1,
        remaining_steps=2, remaining_tool_calls=2,
    ) is None

    # A failed GET still consumes the sole automatic recovery attempt. Its
    # outcome stays incomplete; the guard must not induce unlimited retries.
    attempted = replace(
        discovery, intent_id="neutral", worker_run_id="worker2", round_index=2,
        target=neutral, discovery_followups=(),
        tool_activities=(ToolActivitySummary(
            call_id="neutral_get", tool_name="http_request",
            status=ToolStatus.ERROR, target=neutral,
        ),),
    )
    assert xss_completion_issue(
        spec, replace(state, summaries=(discovery, attempted)), complete, **kwargs
    ) is None

    # A scheduled recovery that was denied before tool execution also cannot
    # force repeated permission requests from the planner.
    planned = PlannerDecision(
        2, PlannerAction.CONTINUE, "Retry discovery",
        intents=(IntentTask(
            id="neutral", intent="Find inputs", task="GET neutral list", instructions="",
            target=neutral, tools=("http_request", "xss_surface_map"),
            max_steps=3, max_tool_calls=2,
        ),),
    )
    assert xss_completion_issue(
        spec, replace(state, decisions=(planned,)), complete, **kwargs
    ) is None


def test_observed_linked_get_candidate_is_prioritized_without_granting_safety() -> None:
    seed = "https://example.test/noticelist.php?keyword=a"
    detail = "https://example.test/noticeview.php"
    spec = ObjectiveSpec(
        "Find XSS", scope=ScopeSpec(target_urls=(seed,)),
        metadata={"goal_kind": "xss_execution", "xss_repeat_safe_get": "confirmed"},
    )
    seed_input = XssInputCandidate(
        candidate_id="input_keyword", method="GET", url=seed.partition("?")[0],
        location="query", parameter="keyword", requires_approval=False,
        priority_score=100,
    )
    linked = XssInputCandidate(
        candidate_id="input_board", method="GET", url=detail,
        observed_url=detail + "?board_id=17",
        location="query", parameter="board_id", requires_approval=False,
        evidence_call_ids=("seed_get",), source_worker_run_id="worker",
        observed_in=("html_link",), priority_score=1,
    )
    state = ExplorationState(run_id="run", input_candidates=(seed_input, linked))
    complete = PlannerDecision(2, PlannerAction.COMPLETE, "No XSS")
    kwargs = {"remaining_intents": 1, "remaining_steps": 6, "remaining_tool_calls": 5}
    issue = xss_completion_issue(spec, state, complete, **kwargs)
    assert issue is not None and "candidate_id=input_board" in issue
    assert "assess GET repeat safety" in issue
    assert "Discovery alone grants no probe" in issue

    # A linked path without saved same-worker evidence or with another origin
    # cannot become an automatic continuation lead.
    unproven = replace(linked, evidence_call_ids=())
    foreign = replace(linked, url="https://other.test/noticeview.php")
    for rejected in (unproven, foreign):
        issue = xss_completion_issue(
            spec, replace(state, input_candidates=(rejected,)), complete, **kwargs
        )
        assert issue is None

    # A planned GET for the linked candidate counts as a bounded attempt even
    # when permission is denied before a worker can produce an assessment.
    planned = PlannerDecision(
        2, PlannerAction.CONTINUE, "Check observed link",
        intents=(IntentTask(
            id="linked_check", intent="Check board ID", task="Probe linked page",
            instructions="", target=detail, candidate_id=linked.candidate_id,
            tools=("http_request", "xss_probe_plan", "xss_browser_probe", "xss_verify_reflected"),
            max_steps=6, max_tool_calls=5,
        ),),
    )
    assert xss_completion_issue(
        spec,
        replace(state, input_candidates=(linked,), decisions=(planned,)),
        complete,
        **kwargs,
    ) is None


def test_xss_candidate_window_advances_beyond_first_fifty_assessments() -> None:
    seed = "https://example.test/search?keyword=1"
    path = seed.partition("?")[0]
    spec = ObjectiveSpec(
        "Find XSS", scope=ScopeSpec(target_urls=(seed,)),
        metadata={"goal_kind": "xss_execution", "xss_repeat_safe_get": "confirmed"},
    )
    candidates = tuple(
        XssInputCandidate(
            candidate_id=f"input_{index:03d}", method="GET", url=path,
            location="query", parameter=f"p{index}", requires_approval=False,
            priority_score=100 - index,
        )
        for index in range(1, 56)
    )
    state = ExplorationState(run_id="run", input_candidates=candidates)
    registry = ToolRegistry()

    def planner_ids(current: ExplorationState) -> list[str]:
        messages = build_decision_messages(
            spec, current, registry, LoopLimits(), 2, (10, 100, 100, 4),
        )
        return [
            row["candidate_id"]
            for row in json.loads(messages[-1].content)["input_candidates"]
        ]

    assert planner_ids(state) == [f"input_{index:03d}" for index in range(1, 51)]
    completed = tuple(
        XssCandidateAssessment(
            candidate_id=item.candidate_id, intent_id=f"check_{index}",
            worker_run_id=f"worker_{index}", verdict=Verdict.PASS,
            reason_code="XSS_BROWSER_SAFE_RENDER",
        )
        for index, item in enumerate(candidates[:50], start=1)
    )
    advanced = replace(state, candidate_assessments=completed)
    visible = planner_ids(advanced)
    assert visible[:5] == [f"input_{index:03d}" for index in range(51, 56)]
    assert len(visible) == 50
    issue = xss_completion_issue(
        spec, advanced, PlannerDecision(2, PlannerAction.COMPLETE, "Done"),
        remaining_intents=1, remaining_steps=6, remaining_tool_calls=5,
    )
    assert issue is not None and "candidate_id=input_051" in issue
    assert "input_051" in visible


def test_actionable_review_is_visible_ahead_of_unapproved_bulk_leads() -> None:
    seed = "https://example.test/search?keyword=1"
    spec = ObjectiveSpec(
        "Find XSS", scope=ScopeSpec(target_urls=(seed,)),
        metadata={"goal_kind": "xss_execution", "xss_repeat_safe_get": "confirmed"},
    )
    review_candidate = XssInputCandidate(
        candidate_id="input_review", method="GET", url=seed.partition("?")[0],
        location="query", parameter="keyword", requires_approval=False,
    )
    unapproved = tuple(
        XssInputCandidate(
            candidate_id=f"input_post_{index:03d}", method="POST",
            url="https://example.test/save", location="form_body",
            parameter=f"p{index}", requires_approval=True, priority_score=1000,
        )
        for index in range(60)
    )
    review = XssCandidateAssessment(
        candidate_id=review_candidate.candidate_id, intent_id="check",
        worker_run_id="worker", verdict=Verdict.REVIEW,
        reason_code="XSS_BROWSER_CONFLICT",
    )
    state = ExplorationState(
        run_id="run", input_candidates=(*unapproved, review_candidate),
        candidate_assessments=(review,),
    )
    messages = build_decision_messages(
        spec, state, ToolRegistry(), LoopLimits(), 2, (10, 100, 100, 4),
    )
    visible = [
        row["candidate_id"] for row in json.loads(messages[-1].content)["input_candidates"]
    ]
    assert len(visible) == 50 and visible[0] == "input_review"
    issue = xss_completion_issue(
        spec, state, PlannerDecision(2, PlannerAction.COMPLETE, "Done"),
        remaining_intents=1, remaining_steps=6, remaining_tool_calls=5,
    )
    assert issue is not None and "candidate_id=input_review" in issue


def test_candidate_intent_target_must_match_candidate_origin_and_path() -> None:
    candidate = XssInputCandidate(
        candidate_id="input_board", method="GET",
        url="https://example.test/noticeview.php", location="query",
        parameter="board_id", requires_approval=False,
    )
    state = ExplorationState(run_id="run", input_candidates=(candidate,))
    registry = ToolRegistry()
    registry.register(ToolSpec(
        "http_request", "Mock HTTP", {"type": "object"},
        lambda _args, _context: "ok",
    ))
    planner = Planner(ScriptedClient([]), registry)
    base = {
        "action": "continue",
        "summary": "Check selected board_id",
        "intents": [{
            "id": "check_board", "intent": "Check board ID", "task": "Probe selected URL",
            "instructions": "Use the candidate URL", "tools": ["http_request"],
            "max_steps": 3, "max_tool_calls": 2,
            "candidate_id": candidate.candidate_id,
            "target": "https://example.test/noticeview.php?board_id=17",
        }],
    }
    spec = ObjectiveSpec("Find XSS")
    allowed = planner.parse_decision(spec, json.dumps(base), state)
    assert allowed.intents[0].candidate_id == candidate.candidate_id

    for invalid_target in (
        "https://example.test/noticelist.php?board_id=17",
        "https://other.test/noticeview.php?board_id=17",
        "http://example.test/noticeview.php?board_id=17",
        "https://example.test:8443/noticeview.php?board_id=17",
    ):
        malformed = {**base, "intents": [{**base["intents"][0], "target": invalid_target}]}
        with pytest.raises(PlannerError, match="candidate target path mismatch"):
            planner.parse_decision(spec, json.dumps(malformed), state)
