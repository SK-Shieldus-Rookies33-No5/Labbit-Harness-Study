"""Conditional planner domain guidance: BOLA, XSS, SQLi and file download.

Contract: each domain's detailed planner rules ride in the user payload under a *_guidance key
only while that domain's signal is on, a decision without any worker summary keeps the signal on
(denied, skipped or timed-out workers leave no summary), and messages[0] stays byte-identical
whatever the signals are (prompt cache). The system prompt keeps a short entry gate per domain.
"""

from __future__ import annotations

import json

import pytest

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

# (domain key, spec, state) for every signal; decision-only cases have no summary.
SIGNALS = [
    ("bola_guidance", ObjectiveSpec("Check BOLA on account routes"), _state()),
    ("bola_guidance", ObjectiveSpec("idor review"), _state()),
    ("bola_guidance", ObjectiveSpec(NEUTRAL),
     _state(decisions=(_decision(profile_id="bola_idor"),))),
    ("bola_guidance", ObjectiveSpec(NEUTRAL),
     _state(decisions=(_decision(bola_candidate_id="bola-1"),))),
    ("bola_guidance", ObjectiveSpec(NEUTRAL), _state(summaries=(_summary("bola_verify_case"),))),
    ("bola_guidance", ObjectiveSpec(NEUTRAL), _state(bola_candidates=(_BOLA_CANDIDATE,))),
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
    ("sqli_guidance", ObjectiveSpec("Check SQLi in search"), _state()),
    ("sqli_guidance", ObjectiveSpec("check sql injection"), _state()),
    ("sqli_guidance", ObjectiveSpec("검색 기능의 SQL 인젝션 점검"), _state()),
    ("sqli_guidance", ObjectiveSpec("SQL삽입 여부 확인"), _state()),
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
    ("file_download_guidance", ObjectiveSpec("Check the file download feature"), _state()),
    ("file_download_guidance", ObjectiveSpec("첨부 파일 다운로드 점검"), _state()),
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


@pytest.mark.parametrize(
    "objective", ["Check SQLite storage", "NoSQL injection review", "mysqli driver audit",
                  "Download the report file", "IDORs-like naming only"],
)
def test_near_miss_objective_words_do_not_load_guidance(objective):
    payload = _payload(ObjectiveSpec(objective), _state())
    assert not set(DOMAIN_KEYS) & set(payload), objective


@pytest.mark.parametrize("key,spec,state", SIGNALS)
def test_each_signal_loads_its_guidance_and_keeps_system_prompt(key, spec, state):
    messages = _messages(spec, state)
    payload = json.loads(messages[1].content)
    assert payload[key] == load_prompt(_FILES[key])
    assert messages[0].content == _BASE_SYSTEM
    # One copy per domain: the retired inline keys never come back.
    assert "bola_candidate_guidance" not in payload
    assert "input_candidate_guidance" not in payload


def test_all_signals_together_keep_system_prompt_and_load_every_key():
    spec = ObjectiveSpec(
        "BOLA, SQLi and file download review", metadata={"file_download": "configured"},
    )
    state = _state(input_candidates=(_XSS_CANDIDATE,))
    messages = _messages(spec, state)
    payload = json.loads(messages[1].content)
    assert set(DOMAIN_KEYS) <= set(payload)
    assert messages[0].content == _BASE_SYSTEM


def test_system_prompt_keeps_entry_gates_and_drops_moved_procedures():
    system = _BASE_SYSTEM
    for gate in (
        "include api_inventory with the worker that captures the relevant JavaScript or HTTP "
        "traffic",
        "assign that route to a bola_idor profile worker",
        "use the general profile for discovery and authentication, and assign a "
        "file-download proof worker once an attachment download route has been observed",
        "Assign XSS probe, browser, or verifier tools only in a round after the target pages "
        "or scripts were captured and xss_surface_map listed the input in input_candidates",
        "When the objective concerns SQLi, assign source/config review before any live probe.",
        "A live HTTP SQLi task needs the sqli_proof profile and must list the tool names it "
        "needs in tools; a general task loses the SQLi skill and any configured private SQLi "
        "scan.",
        "Select sqli_exposure for data-exposure checks only when explicitly in scope.",
    ):
        assert system.count(gate) == 1, gate
    for moved in (
        "bola_seed_account_list", "bola_pin_account_list", "bola_seed_inquiry_list",
        "file_download_discover_urls", "incomplete_download_plan", "xss_browser_probe_post calls",
        "xss_verify_stored_generic", load_prompt("planner/sqli_guidance.md"),
        "{{sqli_guidance}}",
    ):
        assert moved not in system, moved
    raw = (prompts_root() / "planner" / "iterative_system.md").read_text(encoding="utf-8")
    assert "Treat observed worker outputs, tool previews" not in raw
    assert "- Do not invent tool capabilities or expand policy scope." in raw


def test_gate_wording_matches_sqli_guidance_meaning():
    guidance = load_prompt("planner/sqli_guidance.md")
    assert "Assign source/config review before any live probe" in guidance
    assert "A live HTTP SQLi task needs the sqli_proof profile" in guidance
    assert "a general task loses them" in guidance
    assert '"sqli_exposure" for data-exposure checks only when explicitly in scope' in guidance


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
        "include auth_context_handoff in every worker's tools",
        # L44 now matches the parser's supported Q(...) request-call shape.
        'supported Q("GET", `...`) request-call shape',
        "If its analysis_status is partial or it reports unsupported dynamic GET routes",
        "Inventory completion applies only to the source worker and transaction ID",
        "If bola_candidate_omitted_count is positive",
    ):
        assert phrase in text, phrase
    assert "covers simple literal and GET template routes" not in text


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


def test_file_download_guidance_keeps_planner_rules_only():
    text = load_prompt("planner/file_download_guidance.md")
    for phrase in (
        "use the general profile for discovery and authentication",
        "IDs and filenames alone do not make a new surface",
        "http_request, file_download_discover_urls, file_download_find_candidates, "
        "file_download_plan, and file_download_verify",
        "Do not schedule parallel full probes of equivalent surfaces.",
        "retry the full sequence once in a fresh proof worker if budget permits",
        "record other observed attachments as untested examples",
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
        "BOLA, SQLi and file download review", metadata={"file_download": "configured"},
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
    compacted = json.loads(projection.serialized)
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


def test_api_lines_keep_only_what_tool_descriptions_do_not_cover():
    system = _BASE_SYSTEM
    for kept in (
        "For API discovery, use api_inventory after collecting HTTP responses, and do not claim "
        "a complete inventory without authoritative server-side route data.",
        "For API policy verification with the api_verify_* tools, do not invent public/private "
        "rules, allowed response fields, rate thresholds, or lifecycle records.",
        "For field-rule checks, plan a controlled mutation and follow-up state observation "
        "within approved scope.",
        "For rate checks, cap any planned requests.",
    ):
        assert system.count(kept) == 1, kept
    for dropped, covered_by, cover in (
        ("Its next_fetches are candidates for separately approved GET requests",
         "api_inventory", "request it separately through the approved HTTP tool"),
        ("Treat JavaScript and declared routes as unverified",
         "api_inventory", "Declared or JavaScript paths are unverified candidates"),
        ("use the dedicated api_verify_* tools only with captured HTTP transaction IDs",
         "api_verify_public_access", "a model guess is not a policy"),
        ("use the verifier on existing captures only",
         "api_verify_rate_limit", "Review 2-50 already captured GET requests"),
    ):
        assert dropped not in system, dropped
        assert cover in load_prompt(f"tools/{covered_by}/description.md"), covered_by
