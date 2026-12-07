"""Conditional planner domain guidance: BOLA, XSS, SQLi and file download.

Contract: each domain's detailed planner rules ride in the user payload under a *_guidance key
only while that domain's signal is on, a decision without any worker summary keeps the signal on
(denied, skipped or timed-out workers leave no summary), and messages[0] stays byte-identical
across rounds within a run (prompt cache). Domain procedure entry gates in messages[0] are
included only for domains enabled by the run-fixed ObjectiveSpec. Signals are structured only
(declaration, scan selection, structural configuration, run state); objective prose is never
parsed. These cases use the full snapshot; the capability ceiling is in
test_planner_guidance_ceiling.py.
"""

from __future__ import annotations

import json

import pytest
from test_planner_worker_tool_catalog import CREDENTIALS, _wide_registry

from base_harness.config import LoopLimits
from base_harness.context_compaction import compact_planner_payload
from base_harness.planner.iterative import build_decision_messages, compute_budgets
from base_harness.prompts import load_prompt, prompts_root
from base_harness.run_plan import _file_download_criteria
from base_harness.settlement import Criteria
from base_harness.tools.registry import ToolRegistry
from base_harness.types import (
    BolaApiCandidate,
    ExplorationState,
    IntentExecutionSummary,
    IntentTask,
    ObjectiveSpec,
    PlannerAction,
    PlannerDecision,
    StopReason,
    ToolActivitySummary,
    ToolSpec,
    ToolStatus,
    Verdict,
    XssCandidateAssessment,
    XssInputCandidate,
)
from base_harness.worker_profiles import load_snapshot
from base_harness.xss_workflow import (
    MIN_POST_XSS_STEPS,
    MIN_POST_XSS_TOOL_CALLS,
    MIN_XSS_STEPS,
    MIN_XSS_TOOL_CALLS,
)

DOMAIN_KEYS = ("bola_guidance", "xss_guidance", "sqli_guidance", "file_download_guidance")
NEUTRAL = "Map the public pages of the site"


def _registry() -> ToolRegistry:
    registry = ToolRegistry()
    registry.register_all(
        ToolSpec(
            name=name, description=f"{name} tool",
            parameters={"type": "object", "properties": {"url": {"type": "string"}}},
            handler=lambda args: None,
        )
        for name in ("read", "fetch")
    )
    return registry


def _messages(spec, state):
    return build_decision_messages(
        spec, state, _registry(), LoopLimits(), 2, compute_budgets(spec, state, None, None, None)
    )


def _payload(spec, state):
    return json.loads(_messages(spec, state)[1].content)


def _decision(**intent_fields) -> PlannerDecision:
    fields = {"tools": (), **intent_fields}
    return PlannerDecision(
        round_index=1, action=PlannerAction.CONTINUE, summary="assigned",
        intents=(IntentTask(
            id="i1", intent="work", task="work", instructions="do", max_steps=4,
            max_tool_calls=4, **fields,
        ),),
    )


def _summary(tool_name: str, status: ToolStatus = ToolStatus.OK) -> IntentExecutionSummary:
    return IntentExecutionSummary(
        intent_id="i1", worker_run_id="w1", round_index=1, intent="work",
        target="https://t.test/", stop_reason=StopReason.COMPLETED, final_text="done",
        steps=1, tool_calls=1,
        tool_activities=(ToolActivitySummary(
            call_id="c1", tool_name=tool_name, status=status, preview="{}",
        ),),
    )


def _state(**fields) -> ExplorationState:
    return ExplorationState(run_id="r1", **fields)


_XSS_CANDIDATE = XssInputCandidate(
    candidate_id="xss-1", method="GET", url="https://t.test/search?q=x", location="query",
    parameter="q", requires_approval=True,
)
_BOLA_CANDIDATE = BolaApiCandidate(
    candidate_id="bola-1", method="GET", url="https://t.test/api/items/{object}",
    source_kind="javascript", source_intent_id="i0", source_worker_run_id="w0",
    source_call_id="c0", source_transaction_id="t0",
)
_FD_CRITERIA = Criteria.parse(_file_download_criteria())
# The verifier criterion goal_kind=xss_execution adds, without the goal_kind marker itself.
_XSS_CRITERIA = ObjectiveSpec("x", metadata={"goal_kind": "xss_execution"}).criteria

# (domain key, spec, state) for every signal; decision-only cases have no summary.
SIGNALS = [
    ("bola_guidance", ObjectiveSpec(NEUTRAL, metadata={"planner_guidance": "bola"}), _state()),
    ("bola_guidance", ObjectiveSpec(NEUTRAL),
     _state(decisions=(_decision(profile_id="bola_idor"),))),
    ("bola_guidance", ObjectiveSpec(NEUTRAL),
     _state(decisions=(_decision(bola_candidate_id="bola-1"),))),
    ("bola_guidance", ObjectiveSpec(NEUTRAL), _state(summaries=(_summary("bola_verify_case"),))),
    ("bola_guidance", ObjectiveSpec(NEUTRAL), _state(bola_candidates=(_BOLA_CANDIDATE,))),
    # A general worker given bola_* tools that left no summary (denied, skipped, timed out).
    ("bola_guidance", ObjectiveSpec(NEUTRAL),
     _state(decisions=(_decision(profile_id="general", tools=("bola_find_candidates",)),))),
    ("bola_guidance", ObjectiveSpec(NEUTRAL),
     _state(decisions=(_decision(tools=("bola_scan_plan",)),))),
    ("xss_guidance", ObjectiveSpec(NEUTRAL), _state(input_candidates=(_XSS_CANDIDATE,))),
    ("xss_guidance", ObjectiveSpec(NEUTRAL), _state(candidate_assessments=(
        XssCandidateAssessment("xss-1", "i1", "w1", Verdict.REVIEW, "XSS_REVIEW"),
    ))),
    ("xss_guidance", ObjectiveSpec(NEUTRAL),
     _state(decisions=(_decision(profile_id="xss_proof"),))),
    ("xss_guidance", ObjectiveSpec(NEUTRAL),
     _state(decisions=(_decision(tools=("xss_probe_plan",)),))),
    ("xss_guidance", ObjectiveSpec(NEUTRAL),
     _state(decisions=(_decision(candidate_id="xss-1"),))),
    ("xss_guidance", ObjectiveSpec(NEUTRAL),
     _state(summaries=(_summary("xss_surface_map", ToolStatus.BLOCKED),))),
    # Run-level XSS signals load the guidance from the first round.
    ("xss_guidance", ObjectiveSpec(NEUTRAL, metadata={"goal_kind": "xss_execution"}), _state()),
    ("xss_guidance", ObjectiveSpec(NEUTRAL, metadata={"xss_browser": "enabled"}), _state()),
    ("xss_guidance", ObjectiveSpec(NEUTRAL, criteria=_XSS_CRITERIA), _state()),
    ("xss_guidance", ObjectiveSpec(NEUTRAL, metadata={"planner_guidance": "xss"}), _state()),
    ("sqli_guidance", ObjectiveSpec(NEUTRAL, metadata={"planner_guidance": "sqli"}), _state()),
    ("sqli_guidance", ObjectiveSpec(NEUTRAL),
     _state(decisions=(_decision(profile_id="sqli_proof"),))),
    ("sqli_guidance", ObjectiveSpec(NEUTRAL),
     _state(decisions=(_decision(profile_id="sqli_exposure"),))),
    ("sqli_guidance", ObjectiveSpec(NEUTRAL),
     _state(decisions=(_decision(tools=("sqlmap_sqli_scan",)),))),
    ("sqli_guidance", ObjectiveSpec(NEUTRAL),
     _state(decisions=(_decision(tools=("blind_sqli_plan",)),))),
    ("sqli_guidance", ObjectiveSpec(NEUTRAL),
     _state(summaries=(_summary("sqli_plan", ToolStatus.ERROR),))),
    ("file_download_guidance",
     ObjectiveSpec(NEUTRAL, metadata={"file_download": "configured"}), _state()),
    ("file_download_guidance", ObjectiveSpec(NEUTRAL, criteria=_FD_CRITERIA), _state()),
    ("file_download_guidance",
     ObjectiveSpec(NEUTRAL, metadata={"planner_guidance": "file_download"}), _state()),
    ("file_download_guidance", ObjectiveSpec(NEUTRAL),
     _state(decisions=(_decision(profile_id="file_download_proof"),))),
    ("file_download_guidance", ObjectiveSpec(NEUTRAL),
     _state(decisions=(_decision(tools=("file_download_plan",)),))),
    ("file_download_guidance", ObjectiveSpec(NEUTRAL),
     _state(summaries=(_summary("file_download_verify"),))),
]
_FILES = {
    "bola_guidance": "planner/bola_guidance.md",
    "xss_guidance": "planner/xss_guidance.md",
    "sqli_guidance": "planner/sqli_guidance.md",
    "file_download_guidance": "planner/file_download_guidance.md",
}
_BASE_SYSTEM = _messages(ObjectiveSpec(NEUTRAL), _state())[0].content


def test_no_signal_loads_no_domain_guidance():
    payload = _payload(ObjectiveSpec(NEUTRAL), _state())
    for key in (*DOMAIN_KEYS, "bola_candidate_guidance", "input_candidate_guidance"):
        assert key not in payload, key


# The objectives the retired keyword matching used to accept, plus its near misses and negation.
# Objective prose is never a signal: none of them loads a pack or a messages[0] gate.
FORMER_KEYWORD_OBJECTIVES = [
    "Check BOLA on account routes", "idor review", "Check reflected XSS on the search page",
    "cross-site scripting review", "검색 화면의 교차 사이트 스크립팅 점검", "Check SQLi in search",
    "check sql injection", "검색 기능의 SQL 인젝션 점검", "SQL삽입 여부 확인",
    "로그인 API의 SQL 주입 취약점 점검", "检查 SQL注入", "Check the file download feature",
    "첨부 파일 다운로드 점검", "첨부 다운로드 링크 확인",
    "find attachment download links and check one for path traversal",
    "check directory traversal in the viewer", "다운로드 기능의 경로 조작 점검",
    "SQLi 제외", "non-SQLi checks", "without SQL injection", "BOLA 제외", "XSS는 범위 밖",
    "Check SQLite storage", "NoSQL injection review", "mysqli driver audit",
    "Download the report file", "IDORs-like naming only", "Download the attachment list",
    "XSSI protection review", "Map the route traversal order of the SPA",
]


@pytest.mark.parametrize("objective", FORMER_KEYWORD_OBJECTIVES)
def test_objective_words_never_load_guidance(objective):
    messages = _messages(ObjectiveSpec(objective), _state())
    assert not set(DOMAIN_KEYS) & set(json.loads(messages[1].content)), objective
    assert messages[0].content == _BASE_SYSTEM


@pytest.mark.parametrize("key,spec,state", SIGNALS)
def test_each_signal_loads_its_guidance_and_keeps_system_prompt(key, spec, state):
    messages = _messages(spec, state)
    payload = json.loads(messages[1].content)
    assert payload[key] == load_prompt(_FILES[key])
    # System prompt is fixed for the whole run: mutable state changes never alter messages[0].
    assert messages[0].content == _messages(spec, _state())[0].content
    if spec == ObjectiveSpec(NEUTRAL):
        assert messages[0].content == _BASE_SYSTEM
    # One copy per domain: the retired inline keys never come back.
    assert "bola_candidate_guidance" not in payload
    assert "input_candidate_guidance" not in payload


def test_all_signals_together_keep_system_prompt_and_load_every_key():
    spec = ObjectiveSpec(
        NEUTRAL, metadata={"planner_guidance": "bola,sqli", "file_download": "configured"},
    )
    state = _state(input_candidates=(_XSS_CANDIDATE,))
    messages = _messages(spec, state)
    payload = json.loads(messages[1].content)
    assert set(DOMAIN_KEYS) <= set(payload)
    assert messages[0].content == _messages(spec, _state())[0].content


def test_system_prompt_keeps_entry_gates_and_drops_moved_procedures():
    all_domains_system = _messages(
        ObjectiveSpec(NEUTRAL, metadata={"planner_guidance": "bola,file_download,xss,sqli"}),
        _state(),
    )[0].content
    gates = (
        "instruct the worker that captures the relevant JavaScript or HTTP traffic to run "
        "api_inventory on its own saved responses",
        "assign discovery and authentication first, and assign the proof work only after an "
        "attachment download route has been observed",
        "Separate XSS discovery and probing into different planner rounds: assign XSS probe, "
        "browser, or verifier tools only in a round after an earlier worker captured the target "
        "pages or scripts",
        "When the objective concerns SQLi, work black-box first: assign an authorized live HTTP "
        "baseline of the target input and then the matching SQLi verifier.",
    )
    for gate in gates:
        assert gate not in _BASE_SYSTEM, gate
        assert all_domains_system.count(gate) == 1, gate
    # Profile choice comes from the selection cards; planner prose names no specialist profile.
    planner_prose = all_domains_system.split("Schema: ")[0] + "".join(
        load_prompt(f"planner/{name}.md")
        for name in ("bola_guidance", "xss_guidance", "sqli_guidance", "file_download_guidance")
    )
    for profile_id in (
        "bola_idor", "xss_proof", "sqli_proof", "sqli_exposure", "file_download_proof",
        "document_summary", "document_comparison", "general profile",
    ):
        assert profile_id not in planner_prose, profile_id
    for moved in (
        "bola_seed_account_list", "bola_pin_account_list", "bola_seed_inquiry_list",
        "file_download_discover_urls", "incomplete_download_plan", "xss_browser_probe_post calls",
        "xss_verify_stored_generic", load_prompt("planner/sqli_guidance.md"),
        "{{sqli_guidance}}",
    ):
        assert moved not in all_domains_system, moved
    # The XSS gate no longer waits for an xss_surface_map listing: fragment, script-built and
    # path inputs never reach input_candidates, so that premise would block them for good.
    assert "listed the input in input_candidates" not in all_domains_system
    raw = (prompts_root() / "planner" / "iterative_system.md").read_text(encoding="utf-8")
    assert "Treat observed worker outputs, tool previews" not in raw
    assert "- Do not invent tool capabilities or expand policy scope." in raw


def test_gate_wording_matches_sqli_guidance_meaning():
    guidance = load_prompt("planner/sqli_guidance.md")
    # Black-box first: source review is optional and never gates live verification.
    assert "Assign source/config review before any live probe" not in guidance
    assert "otherwise proceed directly with the authorized live HTTP baseline" in guidance
    assert "Assign live HTTP SQLi verification to the SQLi proof profile." in guidance
    assert "List the tool names" not in guidance
    assert "Assign a data-exposure check only when exposure is explicitly in scope." in guidance
    card = load_snapshot().profiles["sqli_proof"].selection
    assert "attach only to this profile" in card.purpose
    assert "listed in tools" not in card.prerequisites  # the planner no longer selects tools
    assert "exposure explicitly in scope" in (
        load_snapshot().profiles["sqli_exposure"].selection.prerequisites
    )


def test_bola_guidance_keeps_fixed_rules_and_engine_constraints():
    text = load_prompt("planner/bola_guidance.md")
    for phrase in (
        # L37 constraints enforced by validate_decision_payload, absent from the old inline key.
        "bind each BOLA HTTP permission request to exactly one intent",
        "do not run a mutating BOLA POST concurrently with another BOLA candidate",
        "A blocked, failed, or REVIEW route does not complete, settle, or stop another route",
        # Inline bola_candidate_guidance content now lives only here.
        "post_sent=false is not a normal transmitted source",
        "planner_case_rejected_review",
        "bola_observed_post_case",
        "Never infer concrete IDs from route templates.",
        "Do not assign a new worker with only api_inventory or http_extract",
        # Staged discovery stays with its paths (operator decision 2026-12-02).
        "`/api/users/me` and `/api/accounts` (two calls each)",
        "`GET /api/accounts/{id}/transactions`",
        "`/api/users/me` and `/api/inquiries` pairs",
        "`bola_pin_account_list` twice",
        "Request operator approval for owner URL twice and requester URL once",
        "Never guess IDs, request an origin wildcard, or use POST to fill the gap.",
        "receive auth_context_handoff and the BOLA tools from their profile",
        # L44 now matches the parser's supported Q(...) request-call shape.
        'supported Q("GET", `...`) request-call shape',
        # Matches api_inventory._has_unsupported_js_get: only a "GET"-first call marks partial.
        'Any other dynamic call whose first argument is "GET"',
        "A fetch or axios template is neither a candidate nor counted as partial.",
        "cross GET, and bola_verify_case, deriving both object IDs",
        "If its analysis_status is partial or it reports unsupported dynamic GET routes",
        "Inventory completion applies only to the source worker and transaction ID",
        "If bola_candidate_omitted_count is positive",
    ):
        assert phrase in text, phrase
    assert "covers simple literal and GET template routes" not in text
    assert "a fetch or axios template, or string concatenation, is not a candidate" not in text


def test_xss_guidance_keeps_fixed_rules_and_engine_numbers():
    text = load_prompt("planner/xss_guidance.md")
    for phrase in (
        "does not prove source-to-sink flow",
        "Collect fresh HTTP and browser evidence within that worker",
        "A prior worker's call ID cannot be reused as marker_call_id",
        "A PASS covers only that candidate",
        "Do not schedule a partial verification worker",
        "one for xss_send_planned_post, and two for xss_browser_probe_post",
        "The form capture needs its own GET permission.",
        "A JSON POST cannot be treated as an original browser document",
        "Use xss_probe_plan in stored mode only with an observed POST body template and an "
        "explicit restore approach",
        "max_calls of at least 2 in that single request",
        "fresh benign-marker http_request GET",
        "first capture the form with an approved http_request GET in the same worker",
        "Do not classify a server POST response as DOM XSS solely because its HTML lacks a "
        "marker",
        "without a query string or fragment",
        f"reflected or DOM GET {MIN_XSS_STEPS} steps and {MIN_XSS_TOOL_CALLS} tool calls",
        f"raw http_send marker POST or stored POST {MIN_POST_XSS_STEPS} steps and "
        f"{MIN_POST_XSS_TOOL_CALLS} tool calls",
        f"HTML form POST with xss_send_marker_post {MIN_POST_XSS_STEPS + 1} steps and "
        f"{MIN_POST_XSS_TOOL_CALLS + 1} tool calls",
    ):
        assert phrase in text, phrase
    # Deleted as worker-only: the range is in the xss_probe_plan schema the planner already gets.
    assert "max_probes 1..3" not in text
    assert "must never reload or resubmit" not in text


def test_xss_planner_sees_unverified_public_search_after_empty_spa_screen():
    """A rendered helper route with no input must not erase an independent GET lead."""
    search = XssInputCandidate(
        candidate_id="search-keyword", method="GET",
        url="https://bank.example.test/api/notices/search", location="query",
        parameter="keyword", requires_approval=True,
    )
    inspected = IntentExecutionSummary(
        intent_id="search-screen", worker_run_id="worker-search", round_index=3,
        intent="inspect public search", target="https://bank.example.test/",
        stop_reason=StopReason.COMPLETED, final_text="No input on this route",
        steps=1, tool_calls=1,
        tool_activities=(ToolActivitySummary(
            call_id="surface", tool_name="xss_spa_inspect", status=ToolStatus.OK,
            preview='{"status":"OBSERVED","display_url":"https://bank.example.test/#/notices/search","inputs":[],"buttons":[{"index":0}]}',
        ),),
    )
    state = _state(
        round_index=3, input_candidates=(search,), summaries=(inspected,),
        candidate_assessments=(XssCandidateAssessment(
            "search-keyword", "search-screen", "worker-search", Verdict.REVIEW,
            "XSS_CANDIDATE_UNVERIFIED",
        ),),
    )
    payload = _payload(ObjectiveSpec(
        "Assess reflected, stored and DOM XSS on the public bank site",
        metadata={"xss_browser": "enabled"},
    ), state)
    assert payload["input_candidates"][0]["candidate_id"] == "search-keyword"
    assert payload["candidate_assessments"][0]["verdict"] == "REVIEW"
    prior = payload["prior_summaries"][0]
    assert prior["final_text"] == "No input on this route"
    assert prior["tool_activities"][0]["status"] == "ok"
    assert "preview" not in prior["tool_activities"][0]
    guidance = payload["xss_guidance"]
    assert "A confirmed FAIL for one input does not finish other independent" in guidance
    assert "`inputs=[]`" in guidance
    assert "inspect another observed public route" in guidance
    assert "absence of an approved stored write" in guidance
    assert "only after independent in-scope checks are exhausted" in guidance


def test_xss_planner_reserves_complete_budget_for_spa_route_retry():
    guidance = load_prompt("planner/xss_guidance.md")
    assert "first route lead can belong to another feature" in guidance
    assert "notices search API" in guidance
    assert "two source-backed routes" in guidance
    assert "at least 8 steps and 7 tool calls" in guidance
    assert "at least 9 steps and 8 tool calls" in guidance
    assert "Do not spend the marker/probe calls on a route with no visible input" in guidance
    assert "separate discovery-only worker" in guidance
    assert "reacquire all source and HTTP call IDs" in guidance


def test_xss_login_guidance_uses_public_selector_leads_after_local_reveal():
    login = load_prompt("planner/login_guidance.md")
    xss = load_prompt("planner/xss_guidance.md")
    assert "`selector_leads` entries by `purpose`" in login
    assert "never pass `[masked]` as a browser selector" in login
    assert "`selector_leads` array" in xss
    assert "never treat the reveal as a login or an XSS finding" in xss


def test_file_download_guidance_keeps_planner_rules_only():
    text = load_prompt("planner/file_download_guidance.md")
    for phrase in (
        "assign discovery and authentication before the proof work",
        "IDs and filenames alone do not make a new surface",
        "using the file-download proof profile, which supplies the file-download verification "
        "tools",
        "Do not schedule parallel full probes of equivalent surfaces.",
        "retry the full sequence once in a fresh proof worker if budget permits",
        "record other observed attachments as untested examples",
        "any page or API response the proof worker must re-collect, the observed attachment "
        "path, and the planned probe path",
        "Do not claim completion when no attachment GET and verifier result exist.",
    ):
        assert phrase in text, phrase
    # Worker-only sentences live in the skill and tool descriptions instead.
    assert "even when earlier probes return 400 or 404" not in text
    skill = (prompts_root().parent / "skills" / "file-download-prove" / "SKILL.md").read_text(
        encoding="utf-8"
    )
    assert "400·404여도 다음 요청을 건너뛰지 않는다" in skill
    assert "equivalent_surface_already_verified" in skill


def test_compaction_never_shrinks_domain_guidance():
    spec = ObjectiveSpec(
        NEUTRAL, metadata={"planner_guidance": "bola,sqli", "file_download": "configured"},
    )
    state = _state(input_candidates=tuple(
        XssInputCandidate(
            candidate_id=f"xss-{i}", method="GET", url=f"https://t.test/s{i}?q=x",
            location="query", parameter="q", requires_approval=True,
        )
        for i in range(80)
    ))
    raw: dict = {}
    build_decision_messages(
        spec, state, _registry(), LoopLimits(), 2, compute_budgets(spec, state, None, None, None),
        payload_out=raw,
    )
    projection = compact_planner_payload(
        raw, target_tokens=12_000, system_tokens=200, tool_tokens=100,
        aggressive=True, mode="reactive",
    )
    # The case only proves something if the payload was actually shrunk around the guidance.
    assert projection.compacted
    assert projection.after_chars < projection.before_chars
    assert projection.omitted_items > 0
    compacted = json.loads(projection.serialized)
    assert len(compacted["input_candidates"]) < len(raw["input_candidates"])
    for key in DOMAIN_KEYS:
        assert compacted[key] == raw[key], key


@pytest.mark.parametrize("configured", [True, False])
def test_file_download_experiment_marks_metadata_and_loads_guidance_in_first_round(
    tmp_path, configured,
):
    from base_harness.model.scripted import ScriptedClient
    from base_harness.run_plan import load_experiment, run_experiment

    config = {
        "schema_version": "experiment-1", "name": "download-signal",
        "objective": "Inspect {base_url} with the declared capability.",
        "target": {"base_url": "https://example.test/", "allowed_hosts": ["example.test"]},
        "output": {"dir": str(tmp_path / "runs")},
    }
    if configured:
        config["file_download"] = {
            "target_path": "/etc/passwd", "max_depth": 2, "expected_markers": ["root:"],
        }
    source = tmp_path / "experiment.json"
    source.write_text(json.dumps(config), encoding="utf-8")
    model = ScriptedClient([])  # records the first planner request, then stops the run
    run_experiment(
        load_experiment(source), model=model, capture_model_exchanges=False,
        auto_approve_in_scope=True,
    )
    payload = json.loads(model.calls[0][0][1].content)
    assert payload["round_index"] == 1
    if configured:
        assert payload["metadata"]["file_download"] == "configured"
        assert payload["file_download_guidance"] == load_prompt(
            "planner/file_download_guidance.md"
        )
    else:
        assert "file_download" not in payload["metadata"]
        assert "file_download_guidance" not in payload


def test_api_lines_carry_the_sentences_the_tool_catalog_no_longer_supplies():
    """D-5: the planner no longer sees tool descriptions, so the API-check sentences that
    83a4985 left to them are restored in the system prompt itself."""
    system = _BASE_SYSTEM
    for kept in (
        "For API discovery, use api_inventory after collecting HTTP responses, and do not claim "
        "a complete inventory without authoritative server-side route data.",
        "For API policy verification with the api_verify_* tools, do not invent public/private "
        "rules, allowed response fields, rate thresholds, or lifecycle records.",
        "For field-rule checks, plan a controlled mutation and follow-up state observation "
        "within approved scope.",
        "For rate checks, cap any planned requests",
        "Its next_fetches lists same-origin JavaScript referenced by captured HTML",
        "Declared or JavaScript paths are unverified candidates; completeness is never "
        "guaranteed.",
        "The policy reference must identify an authoritative requirement; a model guess is not "
        "a policy",
        "supplied inventories must come from authoritative operational records.",
        "This tool sends no requests and cannot safely generate bulk traffic.",
    ):
        assert system.count(kept) == 1, kept
    # The tool descriptions keep their own copy for the worker.
    for covered_by, cover in (
        ("api_inventory", "Declared or JavaScript paths are unverified candidates"),
        ("api_verify_public_access", "a model guess is not a policy"),
        ("api_verify_rate_limit", "Review 2-50 already captured GET requests"),
    ):
        assert cover in load_prompt(f"tools/{covered_by}/description.md"), covered_by


def _general_rounds(*rounds: tuple[str, tuple[str, ...]]) -> tuple[PlannerDecision, ...]:
    return tuple(
        PlannerDecision(
            round_index=index, action=PlannerAction.CONTINUE, summary=name,
            intents=(IntentTask(
                id=f"g{index}", intent=name, task=name, instructions="do", max_steps=8,
                max_tool_calls=8, tools=tools, profile_id="general",
            ),),
        )
        for index, (name, tools) in enumerate(rounds, start=1)
    )


@pytest.mark.parametrize(
    "extra",
    [
        {"file_download": {"target_path": "/etc/passwd"}, "planner_guidance": ["file_download"]},
        {"planner_guidance": ["file_download"]},
    ],
)
def test_repository_file_download_experiments_load_guidance_before_first_proof(tmp_path, extra):
    """B-1: file_download experiments turn the signal on from round 1.

    Either a file_download block or a `planner_guidance: ["file_download"]` declaration
    alone activates the guidance; objective wording is not read.
    """
    from base_harness.run_plan import _runtime_objective, load_experiment

    provider = tmp_path / "provider.json"
    provider.write_text(json.dumps({"provider": "openai", "model": "stub"}), encoding="utf-8")
    exp_path = tmp_path / "file-download.json"
    exp_path.write_text(
        json.dumps({
            "schema_version": "experiment-1",
            "name": "file-download-test",
            "provider_file": str(provider),
            "target": {"base_url": "https://bank.ctype.cloud/", "allowed_hosts": ["bank.ctype.cloud"]},
            "budgets": {"max_rounds": 3, "max_intents_per_round": 1, "max_concurrency": 1},
            "output": {"dir": str(tmp_path / "out")},
            "objective": "Review attachment download responses for authorized QA.",
            "worker_profiles": ["general", "file_download_proof"],
            **extra,
        }),
        encoding="utf-8",
    )
    cfg = load_experiment(exp_path)
    spec = ObjectiveSpec(
        _runtime_objective(cfg, cfg.target.base_url.rstrip("/")),
        metadata={
            "experiment": cfg.name,
            **({"file_download": "configured"} if cfg.file_download is not None else {}),
            **(
                {"planner_guidance": ",".join(cfg.planner_guidance)}
                if cfg.planner_guidance
                else {}
            ),
        },
        criteria=cfg.criteria,
    )
    first = _messages(spec, _state())
    # Rounds 1-3 ran only general discovery, login and board reads; round 4 assigns the proof.
    before_proof = _state(round_index=3, decisions=_general_rounds(
        ("discover", ("http_request", "http_extract")),
        ("login", ("browser_login",)),
        ("boards", ("http_request", "http_extract")),
    ))
    fourth = _messages(spec, before_proof)
    guidance = load_prompt("planner/file_download_guidance.md")
    for messages in (first, fourth):
        assert json.loads(messages[1].content)["file_download_guidance"] == guidance
    assert first[0].content == fourth[0].content
    assert load_prompt("planner/domain_file_download.md") in first[0].content


def test_declared_sqli_stays_on_for_the_live_round_after_source_review():
    """B-3: a declared sqli keeps the signal on when round 1 was a general source review.

    The Korean objective wording is kept to show it is irrelevant; the declaration decides."""
    spec = ObjectiveSpec(
        "로그인 및 거래내역 검색 API의 SQL 주입 취약점을 점검하라.",
        metadata={"planner_guidance": "sqli"},
    )
    after_review = _state(
        round_index=1,
        decisions=_general_rounds(("source review", ("read_file",))),
        summaries=(_summary("read_file"),),
    )
    messages = _messages(spec, after_review)
    payload = json.loads(messages[1].content)
    assert payload["sqli_guidance"] == load_prompt("planner/sqli_guidance.md")
    assert messages[0].content == _messages(spec, _state())[0].content
    assert load_prompt("planner/domain_sqli.md") in messages[0].content


def test_sqli_signal_has_no_structural_spec_marker():
    """B-3 scope note: a private sqlmap grant lives in the harness policy, not in the spec.

    Without a declaration or SQLi work the signal stays off; the ObjectiveSpec built by
    run_plan carries no private sqlmap marker that could turn it on.
    """
    payload = _payload(ObjectiveSpec(NEUTRAL), _state(
        decisions=_general_rounds(("source review", ("read_file",))),
    ))
    assert "sqli_guidance" not in payload


def test_xss_goal_kind_loads_guidance_in_round_one_without_changing_system_prompt():
    """B-2: goal_kind=xss_execution needs XSS guidance before any XSS tool or candidate."""
    spec = ObjectiveSpec(NEUTRAL, metadata={"goal_kind": "xss_execution"})
    first = _messages(spec, _state())
    later = _messages(spec, _state(
        round_index=1, input_candidates=(_XSS_CANDIDATE,),
        decisions=(_decision(profile_id="xss_proof"),),
    ))
    guidance = load_prompt("planner/xss_guidance.md")
    assert json.loads(first[1].content)["xss_guidance"] == guidance
    assert json.loads(later[1].content)["xss_guidance"] == guidance
    assert first[0].content.encode("utf-8") == later[0].content.encode("utf-8")
    assert load_prompt("planner/domain_xss.md") in first[0].content
    assert guidance not in first[0].content


def _round_one(registry, state=None):
    spec = ObjectiveSpec(NEUTRAL)
    state = state or _state()
    return build_decision_messages(
        spec, state, registry, LoopLimits(), 1, compute_budgets(spec, state, None, None, None)
    )


# T19
def test_configured_credentials_load_login_guidance_in_round_one():
    with_credentials = _round_one(_wide_registry(CREDENTIALS))
    without = _round_one(_wide_registry(None))
    payload = json.loads(with_credentials[1].content)
    assert payload["configured_credential_ids"] == ["user_a", "user_b"]
    assert payload["login_guidance"] == load_prompt("planner/login_guidance.md")
    plain = json.loads(without[1].content)
    assert "configured_credential_ids" not in plain
    assert "login_guidance" not in plain
    # The credential signal rides only in the user payload: the cached prefix is identical.
    assert with_credentials[0].content.encode("utf-8") == without[0].content.encode("utf-8")


@pytest.mark.parametrize(
    ("tool", "active"), [("browser_login", True), ("http_request", False)]
)
def test_prior_browser_login_permission_request_activates_login_guidance(tool, active):
    """D-6: a denied or unanswered login request leaves no worker activity, yet the planner
    still needs the login procedure when it retries."""
    request = {
        "tool": tool, "method": "POST", "url": "https://t.test/api/login", "max_calls": 1,
        "reason": "login",
    }
    decision = PlannerDecision(
        round_index=1, action=PlannerAction.CONTINUE, summary="assigned",
        intents=(IntentTask(
            id="i1", intent="work", task="work", instructions="do", tools=(), max_steps=4,
            max_tool_calls=4, profile_id="general",
        ),),
        permission_requests=(request,), permission_intents={0: ("i1",)},
    )
    state = _state(decisions=(decision,))
    messages = _round_one(_wide_registry(None), state)
    payload = json.loads(messages[1].content)
    assert ("login_guidance" in payload) is active
    assert "configured_credential_ids" not in payload
    assert messages[0].content == _round_one(_wide_registry(None))[0].content
