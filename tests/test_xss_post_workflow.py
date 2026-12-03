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
        {"tool": "http_request", "method": "GET",
         "url": "https://example.test/form", "max_calls": 1},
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


def test_stored_post_approves_observed_write_and_separate_read_path() -> None:
    spec, state, decision = _case()
    write_url = "https://example.test/profile/save"
    read_url = "https://example.test/profile"
    display_url = "https://example.test/ui/profile"
    candidate = replace(state.input_candidates[0], url=write_url)
    state = replace(state, input_candidates=(candidate,))
    intent = replace(
        decision.intents[0], target=display_url,
        tools=(
            "http_request", "http_send", "xss_probe_plan",
            "xss_browser_observe_stored_generic", "xss_verify_stored_generic",
        ),
        max_steps=7, max_tool_calls=6,
    )
    requests = (
        {"tool": "http_request", "method": "GET", "url": read_url, "max_calls": 2},
        {"tool": "http_send", "method": "POST", "url": write_url, "max_calls": 1},
    )
    approved = replace(
        decision, intents=(intent,), permission_requests=requests,
        permission_intents={0: (intent.id,), 1: (intent.id,)},
    )
    assert xss_workflow_issue(spec, approved, state=state) is None
    no_intent_target = replace(approved, intents=(replace(intent, target=""),))
    assert xss_workflow_issue(spec, no_intent_target, state=state) is None
    default_port_candidate = replace(candidate, url="https://example.test:443/profile/save")
    default_port_state = replace(state, input_candidates=(default_port_candidate,))
    default_port = replace(approved, permission_requests=(
        requests[0], {**requests[1], "url": default_port_candidate.url},
    ))
    assert xss_workflow_issue(spec, default_port, state=default_port_state) is None
    query_candidate = replace(candidate, url=write_url + "?kind=profile")
    query_state = replace(state, input_candidates=(query_candidate,))
    query_post = replace(approved, permission_requests=(
        requests[0], {**requests[1], "url": query_candidate.url},
    ))
    assert xss_workflow_issue(spec, query_post, state=query_state) is None

    wrong_write = replace(approved, permission_requests=(
        requests[0], {**requests[1], "url": "https://example.test/other/save"},
    ))
    assert xss_workflow_issue(spec, wrong_write, state=state)[1] == (
        "xss_post_approval_missing"
    )
    wrong_read = replace(approved, permission_requests=(
        {**requests[0], "url": "https://other.test/profile"}, requests[1],
    ))
    assert xss_workflow_issue(spec, wrong_read, state=state)[1] == (
        "xss_stored_read_unapproved"
    )
    for bad_get in (
        {**requests[0], "url": read_url + "?view=full"},
        {**requests[0], "max_calls": 1},
        {**requests[0], "url": "https://example.test/*"},
    ):
        invalid = replace(approved, permission_requests=(bad_get, requests[1]))
        assert xss_workflow_issue(spec, invalid, state=state)[1] == (
            "xss_stored_read_unapproved"
        )
    wrong_origin = replace(state, input_candidates=(
        replace(candidate, url="https://other.test/profile/save"),
    ))
    assert xss_workflow_issue(spec, approved, state=wrong_origin)[1] == (
        "xss_workflow_plan"
    )
    wrong_method = replace(state, input_candidates=(
        replace(candidate, method="GET"),
    ))
    assert xss_workflow_issue(spec, approved, state=wrong_method)[1] == (
        "xss_post_surface_unsupported"
    )
    mixed = replace(approved, intents=(replace(
        intent,
        tools=(*intent.tools, "xss_verify_reflected"),
    ),))
    assert xss_workflow_issue(spec, mixed, state=state)[1] == "xss_workflow_plan"


def test_stored_post_without_candidate_still_needs_approval() -> None:
    spec, state, decision = _case()
    intent = replace(
        decision.intents[0], candidate_id="",
        tools=(
            "http_request", "http_send", "xss_probe_plan",
            "xss_browser_observe_stored_generic", "xss_verify_stored_generic",
        ),
    )
    unapproved = replace(decision, intents=(intent,), permission_requests=())
    assert xss_workflow_issue(spec, unapproved, state=state)[1] == (
        "xss_post_approval_missing"
    )
    exact = replace(
        unapproved, intents=(replace(intent, target=""),),
        permission_requests=(
            {"tool": "http_request", "method": "GET",
             "url": "https://example.test/read", "max_calls": 2},
            {"tool": "http_send", "method": "POST",
             "url": "https://example.test/write", "max_calls": 1},
        ),
        permission_intents={0: (intent.id,), 1: (intent.id,)},
    )
    assert xss_workflow_issue(spec, exact, state=state) is None
    unrelated_post = replace(
        exact,
        permission_requests=(
            {"tool": "http_request", "method": "POST",
             "url": "https://other.test/write", "max_calls": 1},
            {"tool": "http_request", "method": "GET",
             "url": "https://other.test/read", "max_calls": 2},
            exact.permission_requests[1],
        ),
        permission_intents={index: (intent.id,) for index in range(3)},
    )
    assert xss_workflow_issue(spec, unrelated_post, state=state)[1] == (
        "xss_stored_read_unapproved"
    )
    get_write = replace(unapproved, intents=(replace(
        intent,
        tools=(
            "http_request", "xss_probe_plan",
            "xss_browser_observe_stored_generic", "xss_verify_stored_generic",
        ),
    ),))
    # No POST candidate or tool is selected; the existing stored GET guard owns this path.
    assert xss_workflow_issue(spec, get_write, state=state) is None
    wildcard_write = replace(unapproved, permission_requests=(
        {"tool": "http_send", "method": "POST",
         "url": "https://example.test/*", "max_calls": 1},
    ), permission_intents={0: (intent.id,)})
    assert xss_workflow_issue(spec, wildcard_write, state=state)[1] == (
        "xss_post_approval_missing"
    )


def test_nickname_stored_chain_requires_profile_budget_and_exact_routes() -> None:
    spec, state, decision = _case("json_body")
    read_url = "https://example.test/lab/accounts"
    write_url = read_url + "/A1/nickname"
    display_url = "https://example.test/lab/ui/accounts"
    candidate = replace(state.input_candidates[0], url=write_url, parameter="nickname")
    state = replace(state, input_candidates=(candidate,))
    intent = replace(
        decision.intents[0], target=display_url,
        tools=("http_request", "http_send", "xss_browser_observe", "xss_verify_stored"),
        max_steps=6, max_tool_calls=5,
    )
    requests = (
        {"tool": "http_request", "method": "GET", "url": read_url, "max_calls": 2},
        {"tool": "http_send", "method": "POST", "url": write_url, "max_calls": 1},
    )
    approved = replace(
        decision, intents=(intent,), permission_requests=requests,
        permission_intents={0: (intent.id,), 1: (intent.id,)},
    )
    assert xss_workflow_issue(spec, approved, state=state) is None
    general = replace(approved, intents=(replace(intent, profile_id="general"),))
    assert xss_workflow_issue(spec, general, state=state)[1] == "xss_profile_required"
    short = replace(approved, intents=(replace(intent, max_tool_calls=4),))
    assert xss_workflow_issue(spec, short, state=state)[1] == "xss_workflow_budget"
    wrong_read = replace(approved, permission_requests=(
        {**requests[0], "url": display_url}, requests[1],
    ))
    assert xss_workflow_issue(spec, wrong_read, state=state)[1] == (
        "xss_stored_read_unapproved"
    )
    wrong_field = replace(state, input_candidates=(
        replace(candidate, parameter="bio"),
    ))
    assert xss_workflow_issue(spec, approved, state=wrong_field)[1] == (
        "xss_post_surface_unsupported"
    )

    no_candidate = replace(approved, intents=(replace(intent, candidate_id="", target=""),))
    assert xss_workflow_issue(spec, no_candidate, state=state) is None
    ambiguous = replace(
        no_candidate,
        permission_requests=(
            *requests,
            {**requests[1], "url": read_url + "/A2/nickname"},
        ),
        permission_intents={0: (intent.id,), 1: (intent.id,), 2: (intent.id,)},
    )
    assert xss_workflow_issue(spec, ambiguous, state=state)[1] == "xss_workflow_plan"


def test_shared_one_call_approvals_cannot_fund_two_proof_intents() -> None:
    spec, state, decision = _case("json_body")
    read_url = "https://example.test/lab/accounts"
    write_url = read_url + "/A1/nickname"
    candidate = replace(state.input_candidates[0], url=write_url, parameter="nickname")
    state = replace(state, input_candidates=(candidate,))
    first = replace(
        decision.intents[0], target="https://example.test/lab/ui/accounts",
        tools=("http_request", "http_send", "xss_browser_observe", "xss_verify_stored"),
        max_steps=6, max_tool_calls=5,
    )
    second = replace(first, id="check-post-2")
    both = (first.id, second.id)
    requests = (
        {"tool": "http_request", "method": "GET", "url": read_url, "max_calls": 2},
        {"tool": "http_send", "method": "POST", "url": write_url, "max_calls": 1},
    )
    shared = replace(
        decision, intents=(first, second), permission_requests=requests,
        permission_intents={0: both, 1: both},
    )
    assert xss_workflow_issue(spec, shared, state=state)[1] == (
        "xss_post_approval_missing"
    )

    funded = replace(
        shared,
        permission_requests=(*requests, *requests),
        permission_intents={
            0: (first.id,), 1: (first.id,),
            2: (second.id,), 3: (second.id,),
        },
    )
    assert xss_workflow_issue(spec, funded, state=state) is None
    shared_get_with_capacity = replace(
        funded,
        permission_requests=({**requests[0], "max_calls": 4}, requests[1], requests[1]),
        permission_intents={0: both, 1: (first.id,), 2: (second.id,)},
    )
    assert xss_workflow_issue(spec, shared_get_with_capacity, state=state)[1] == (
        "xss_stored_read_unapproved"
    )
    discovery = replace(
        first, id="discover", profile_id="general", tools=("http_request",),
        candidate_id="", max_steps=2, max_tool_calls=1,
    )
    shared_with_discovery = replace(
        funded,
        intents=(*funded.intents, discovery),
        permission_intents={
            **funded.permission_intents, 0: (first.id, discovery.id),
        },
    )
    assert xss_workflow_issue(spec, shared_with_discovery, state=state)[1] == (
        "xss_stored_read_unapproved"
    )
