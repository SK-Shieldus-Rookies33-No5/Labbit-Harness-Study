"""Keep the operator's baseline query when an XSS worker probes one field."""

import json
from dataclasses import replace

from base_harness.app import _ForwardingEventSink, _summarize_worker
from base_harness.types import (
    EventType,
    ExplorationState,
    IntentTask,
    ObjectiveSpec,
    PlannerAction,
    PlannerDecision,
    RunResult,
    ScopeSpec,
    StopReason,
    Verdict,
    XssCandidateAssessment,
    XssInputCandidate,
)
from base_harness.xss_workflow import (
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
    assert xss_completion_issue(
        spec, replace(state, candidate_assessments=(assessed,)), complete, **kwargs
    ) is None
