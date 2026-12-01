"""An observed POST lead receives a complete, individually approved XSS chain."""

from dataclasses import replace

from base_harness.types import (
    ExplorationState,
    IntentTask,
    ObjectiveSpec,
    PlannerAction,
    PlannerDecision,
    ScopeSpec,
    XssInputCandidate,
)
from base_harness.xss_workflow import xss_workflow_issue

TARGET = "https://example.test/search"


def _case(location: str = "form_body") -> tuple[ObjectiveSpec, ExplorationState, PlannerDecision]:
    spec = ObjectiveSpec(
        "Confirm XSS", scope=ScopeSpec(target_urls=(TARGET,)),
        metadata={"goal_kind": "xss_execution"},
    )
    candidate = XssInputCandidate(
        candidate_id="post-q", method="POST", url=TARGET, location=location,
        parameter="q", requires_approval=True, observed_in=("html_form",),
        evidence_call_ids=("seed",),
    )
    intent = IntentTask(
        id="check-post", intent="Check POST q", task="Check reflected XSS",
        instructions="Use observed form", target=TARGET, candidate_id=candidate.candidate_id,
        profile_id="xss_proof",
        tools=(
            "http_send", "xss_probe_plan", "xss_send_planned_post",
            "xss_browser_probe_post", "xss_verify_reflected",
        ),
        max_steps=8, max_tool_calls=6,
    )
    requests = tuple(
        {"tool": tool, "method": "POST", "url": TARGET, "max_calls": 1}
        for tool in (
            "http_send", "xss_send_planned_post", "xss_browser_probe_post",
            "xss_browser_probe_post",
        )
    )
    decision = PlannerDecision(
        round_index=1, action=PlannerAction.CONTINUE, summary="Check POST",
        intents=(intent,), permission_requests=requests,
        permission_intents={index: (intent.id,) for index in range(len(requests))},
    )
    return spec, ExplorationState(run_id="run", input_candidates=(candidate,)), decision


def test_reflected_form_post_needs_four_single_call_permissions() -> None:
    spec, state, decision = _case()
    assert xss_workflow_issue(spec, decision, state=state) is None

    requests = list(decision.permission_requests)
    requests[1] = {**requests[1], "max_calls": 2}
    bad = replace(decision, permission_requests=tuple(requests))
    assert xss_workflow_issue(spec, bad, state=state)[1] == "xss_post_approval_missing"


def test_reflected_post_requires_xss_proof_profile_before_permission() -> None:
    spec, state, decision = _case()
    general = replace(decision, intents=(replace(decision.intents[0], profile_id="general"),))
    assert xss_workflow_issue(spec, general, state=state)[1] == "xss_profile_required"


def test_json_post_does_not_claim_original_browser_document_proof() -> None:
    spec, state, decision = _case("json_body")
    assert xss_workflow_issue(spec, decision, state=state)[1] == "xss_post_browser_unsupported"


def test_observed_html_form_uses_private_marker_tool_and_source_get() -> None:
    spec, state, decision = _case()
    intent = replace(
        decision.intents[0],
        tools=(
            "http_request", "xss_send_marker_post", "xss_probe_plan",
            "xss_send_planned_post", "xss_browser_probe_post", "xss_verify_reflected",
        ),
        max_steps=8, max_tool_calls=7,
    )
    requests = (
        {"tool": "http_request", "method": "GET", "url": TARGET, "max_calls": 1},
        {"tool": "xss_send_marker_post", "method": "POST", "url": TARGET, "max_calls": 1},
        *decision.permission_requests[1:],
    )
    adapted = replace(
        decision, intents=(intent,), permission_requests=requests,
        permission_intents={index: (intent.id,) for index in range(len(requests))},
    )
    assert xss_workflow_issue(spec, adapted, state=state) is None
    no_source = replace(adapted, permission_requests=adapted.permission_requests[1:])
    assert xss_workflow_issue(spec, no_source, state=state)[1] == (
        "xss_post_form_source_missing"
    )
