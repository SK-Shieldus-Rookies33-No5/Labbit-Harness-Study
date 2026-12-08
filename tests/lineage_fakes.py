"""Fixed fixture inputs and fakes for the intent-lineage contract (RFC v6, Wave 1).

The first half of this module uses only baseline (`298520b`) code: the fixture spec and the
exploration states whose legacy planner payloads are recorded as
`tests/fixtures/intent_lineage/wire/legacy_*.json` (the RFC v6 section 9.2 entry gate). Those
files were written by `write_legacy_fixtures()` from a clean `298520b` worktree and must never be
regenerated from changed code: T1-9 compares the current builders with them.
"""

from __future__ import annotations

import json
from pathlib import Path
from typing import Any

from base_harness.config import LoopLimits
from base_harness.planner.iterative import (
    build_decision_messages,
    build_finalize_messages,
    compute_budgets,
)
from base_harness.tools.registry import ToolRegistry
from base_harness.types import (
    ExplorationState,
    Finding,
    FindingAssessment,
    IncompleteWork,
    IntentExecutionSummary,
    IntentTask,
    ObjectiveSpec,
    PlannerAction,
    PlannerDecision,
    ScopeSpec,
    StopReason,
    ToolActivitySummary,
    ToolSpec,
    ToolStatus,
    Verdict,
)

WIRE_DIR = Path(__file__).resolve().parent / "fixtures" / "intent_lineage" / "wire"
BASE_COMMIT = "298520b604b641b979a0c87b540fee1f9f22ab59"
RUN_ID = "run-lineage-fixture"
ORIGIN = "https://bank.example"
SEARCH = ORIGIN + "/api/notices/search"

SCOPE = ScopeSpec(allowed_hosts=("bank.example",), target_urls=(ORIGIN + "/",))
# One spec for every fixture, so the run-invariant prefix before `intent_ledger` is shared. It
# declares one required-work entry listing two intent IDs (W-4); which entries are open is an
# explicit input of each lineage fixture (the payload builder receives the open set).
SPEC = ObjectiveSpec(
    "Assess the bank.example notices API for injection flaws",
    scope=SCOPE,
    required_work={"login_and_list": ("r6_login", "r6_list")},
)


def fixture_registry() -> ToolRegistry:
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


def _task(identifier: str, label: str, target: str, **fields: Any) -> IntentTask:
    return IntentTask(
        id=identifier, intent=label, task=label, instructions="do the work", tools=(),
        max_steps=8, max_tool_calls=16, target=target, **fields,
    )


# --------------------------------------------------------------------------- round 2 (W-3)

R1_SCAN = _task("r1_scan", "scan notices search", ORIGIN + "/api/notices/search?q=1")
R1_ADMIN = _task("r1_admin", "admin export check", ORIGIN + "/admin/export")
R1_SCAN_FINDING = Finding(
    check="sqli", verdict=Verdict.FAIL, title="SQL error on q", target=SEARCH,
    rationale="database error text", reason_code="SQLI_ERROR_TEXT",
)
R1_SCAN_SUMMARY = IntentExecutionSummary(
    intent_id="r1_scan", worker_run_id="w-1a2b", round_index=1, intent="scan notices search",
    target=ORIGIN + "/api/notices/search?q=1", stop_reason=StopReason.COMPLETED,
    final_text="Search endpoint reflects the q parameter.", steps=3, tool_calls=1,
    tool_activities=(
        ToolActivitySummary("call_3", "http_request", ToolStatus.OK, SEARCH),
    ),
    findings=(R1_SCAN_FINDING,), transaction_ids=("call_3",), progressed=True,
)


def state_round2() -> ExplorationState:
    return ExplorationState(
        run_id=RUN_ID, round_index=1,
        decisions=(PlannerDecision(
            round_index=1, action=PlannerAction.CONTINUE, summary="scan and check export",
            intents=(R1_SCAN, R1_ADMIN),
        ),),
        summaries=(R1_SCAN_SUMMARY,),
        findings=(R1_SCAN_FINDING,),
        incomplete_work=(IncompleteWork("r1_admin", 1, "skipped", "permission_denied"),),
    )


# --------------------------------------------------------------------------- round 6 (W-4)

R3_RECON = _task("r3_recon_notices", "recon of notices", ORIGIN + "/api/notices")
R5_PARAMS = _task(
    "r5_params_notices", "param_discover on notices search",
    ORIGIN + "/api/notices/search?q=1", profile_id="general",
)
R5_EXPORT = _task("r5_export", "export probe", "")
R5_FINDING = Finding(
    check="sqli", verdict=Verdict.REVIEW, title="q is a candidate",
    target=ORIGIN + "/api/notices/search", rationale="timing difference",
    reason_code="UNVERIFIED_CANDIDATE",
)
R5_ASSESSMENT = FindingAssessment(
    assurance_tier="specialist_verifier", reason_code="UNVERIFIED_CANDIDATE",
    producer_kind="verifier", producer_tool="sqli_verify", producer_call_id="call_21",
    worker_run_id="w-9f0c", finding_index=0, claim_digest="0" * 64,
)
R3_SUMMARY = IntentExecutionSummary(
    intent_id="r3_recon_notices", worker_run_id="w-77aa", round_index=3,
    intent="recon of notices", target=ORIGIN + "/api/notices",
    stop_reason=StopReason.COMPLETED, final_text="Listed the notices API.", steps=2,
    tool_calls=2,
    tool_activities=(
        ToolActivitySummary("call_4", "http_request", ToolStatus.OK, ORIGIN + "/api/notices"),
        ToolActivitySummary(
            "call_5", "http_request", ToolStatus.BLOCKED, ORIGIN + "/admin",
            "blocked by policy [scope_denied]",
        ),
    ),
    transaction_ids=("call_4",), progressed=True,
)
R5_SUMMARY = IntentExecutionSummary(
    intent_id="r5_params_notices", worker_run_id="w-9f0c", round_index=5,
    intent="param_discover on notices search", target=ORIGIN + "/api/notices/search?q=1",
    stop_reason=StopReason.COMPLETED, final_text="Parameter q is a candidate.", steps=4,
    tool_calls=3,
    tool_activities=(
        ToolActivitySummary("call_17", "http_request", ToolStatus.OK, SEARCH),
        ToolActivitySummary("call_18", "http_request", ToolStatus.OK, SEARCH),
        ToolActivitySummary("call_21", "sqli_verify", ToolStatus.OK, SEARCH),
    ),
    findings=(R5_FINDING,), evidence_ids=("call_21",), transaction_ids=("call_17", "call_18"),
    progressed=True,
)


def state_round6() -> ExplorationState:
    return ExplorationState(
        run_id=RUN_ID, round_index=5,
        decisions=(
            PlannerDecision(
                round_index=3, action=PlannerAction.CONTINUE, summary="recon",
                intents=(R3_RECON,),
            ),
            PlannerDecision(
                round_index=5, action=PlannerAction.CONTINUE, summary="parameters and export",
                intents=(R5_PARAMS, R5_EXPORT),
            ),
        ),
        summaries=(R3_SUMMARY, R5_SUMMARY),
        findings=(R5_FINDING,),
        incomplete_work=(IncompleteWork("r5_export", 5, "budget", "budget"),),
    )


def state_empty() -> ExplorationState:
    return ExplorationState(run_id=RUN_ID)


# --------------------------------------------------------------------------- legacy recording

# name -> (kind, spec, state factory, round index planned)
LEGACY_CASES: dict[str, tuple[str, ObjectiveSpec, Any, int]] = {
    "legacy_decide_empty": ("decide", SPEC, state_empty, 1),
    "legacy_decide_round2": ("decide", SPEC, state_round2, 2),
    "legacy_decide_round6": ("decide", SPEC, state_round6, 6),
    "legacy_finalize_empty": ("finalize", SPEC, state_empty, 1),
    "legacy_finalize_round6": ("finalize", SPEC, state_round6, 6),
}


def build_legacy(name: str) -> dict[str, Any]:
    """The system prompt and serialized user message the baseline builders produce."""
    kind, spec, factory, round_index = LEGACY_CASES[name]
    state = factory()
    if kind == "decide":
        messages = build_decision_messages(
            spec, state, fixture_registry(), LoopLimits(), round_index,
            compute_budgets(spec, state, None, None, None),
        )
    else:
        messages = build_finalize_messages(spec, state, remaining_steps=1)
    return {
        "base_commit": BASE_COMMIT,
        "builder": "build_decision_messages" if kind == "decide" else "build_finalize_messages",
        "round_index": round_index,
        "system": messages[0].content,
        "user": messages[1].content,
    }


def legacy_to_jsonable() -> dict[str, Any]:
    """T1-9 literals: the baseline JSON of an intent without refs and of default constraints."""
    from base_harness.types import RunConstraints, to_jsonable

    return {
        "base_commit": BASE_COMMIT,
        "intent_task": json.dumps(to_jsonable(R5_PARAMS), ensure_ascii=False, sort_keys=False),
        "run_constraints": json.dumps(to_jsonable(RunConstraints()), ensure_ascii=False),
    }


def write_legacy_fixtures() -> list[Path]:
    """Entry gate only: run from a clean `298520b` tree. Never rerun on changed code."""
    WIRE_DIR.mkdir(parents=True, exist_ok=True)
    written = []
    for name in LEGACY_CASES:
        path = WIRE_DIR / f"{name}.json"
        path.write_text(json.dumps(build_legacy(name), ensure_ascii=False, indent=1) + "\n")
        written.append(path)
    path = WIRE_DIR / "legacy_to_jsonable.json"
    path.write_text(json.dumps(legacy_to_jsonable(), ensure_ascii=False, indent=1) + "\n")
    written.append(path)
    return written


def load_legacy(name: str) -> dict[str, Any]:
    return json.loads((WIRE_DIR / f"{name}.json").read_text())
