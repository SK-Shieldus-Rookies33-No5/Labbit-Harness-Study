"""Fixed fixture inputs and fakes for the intent-lineage contract (RFC v6, Wave 1).

The first half of this module uses only baseline (`298520b`) code: the fixture spec and the
exploration states whose legacy planner payloads are recorded as
`tests/fixtures/intent_lineage/wire/legacy_*.json` (the RFC v6 section 9.2 entry gate). Those
files were written by `write_legacy_fixtures()` from a clean `298520b` worktree and must never be
regenerated from changed code: T1-9 compares the current builders with them.
"""

from __future__ import annotations

import json
from collections.abc import Iterable, Sequence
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


# =========================================================================== lineage fakes
# Everything below needs the Wave 1 lineage code; nothing above it does.

from dataclasses import replace  # noqa: E402

from base_harness.intent_context import (  # noqa: E402
    POLICY_1,
    AccountStates,
    DisclosurePolicy,
    ExclusionEpoch,
    ExclusionState,
    IntentContextRecord,
    IntentContextStore,
    LineageHandoff,
    LineageRoundInput,
    ReferenceKind,
    SkipKind,
    append_projected,
    build_policy,
    build_private_record,
    build_record,
    build_skipped_record,
    collect_account_states,
    freeze_handoff,
)
from base_harness.types import (  # noqa: E402
    Discovery,
    RunResult,
    VulnerabilityRecord,
    VulnerabilityStatus,
    WorkerExecutionArtifact,
)


class FakeLineageHost:
    """A LineageHost over in-memory sets: context IDs ever registered and run secrets.

    `exclusion_state` returns a new immutable state each call. The probe follows the membership
    and coverage split of design 2.3: True on a hit, False on a miss with a complete index, None
    on a miss with an incomplete one.
    """

    def __init__(
        self, run_id: str = RUN_ID, *, context_ids: Iterable[str] = (),
        secrets: Iterable[str] = (), complete: bool = True,
        accounts: Sequence[tuple[str, str, str]] | None = None,
    ) -> None:
        self.run_id = run_id
        self.context_ids = set(context_ids)
        self.secrets = list(dict.fromkeys(secrets))
        self.complete = complete
        self.accounts = None if accounts is None else list(accounts)
        self.state_reads = 0

    def register(self, *context_ids: str) -> None:
        self.context_ids.update(context_ids)

    def add_secret(self, *values: str) -> None:
        self.secrets.extend(v for v in values if v not in self.secrets)

    def exclusion_state(self, run_id: str) -> ExclusionState:
        self.state_reads += 1
        secrets = tuple(self.secrets)
        complete = self.complete

        def probe(text: str) -> bool | None:
            if any(secret in text for secret in secrets):
                return True
            return False if complete else None

        return ExclusionState(
            run_id, ExclusionEpoch(len(self.context_ids), len(secrets), complete),
            frozenset(self.context_ids), probe,
        )

    def account_lease_states(
        self, run_id: str, origins: Sequence[str],
    ) -> tuple[tuple[str, str, str], ...] | None:
        if self.accounts is None or run_id != self.run_id:
            return None
        return tuple(self.accounts)


def artifact_for(
    summary: IntentExecutionSummary, masked_keys: Sequence[str] = (), *, clean: bool = True,
) -> WorkerExecutionArtifact:
    result = RunResult(
        run_id=summary.worker_run_id, task=summary.intent,
        stop_reason=summary.stop_reason if clean else StopReason.MAX_STEPS,
        final_text=summary.final_text, findings=summary.findings, steps=summary.steps,
        tool_calls=summary.tool_calls, started_at="2026-12-08T00:00:00Z",
        ended_at="2026-12-08T00:00:01Z",
    )
    return WorkerExecutionArtifact(
        intent_id=summary.intent_id, worker_run_id=summary.worker_run_id, result=result,
        log_path="", transactions_path="", summary=summary,
        masked_transactions={key: {"id": key} for key in masked_keys},
    )


def vulnerability(
    intent_id: str, worker: str, finding: Finding, assessment: FindingAssessment | None,
    *, run_id: str = RUN_ID, number: int = 0,
) -> VulnerabilityRecord:
    return VulnerabilityRecord(
        vulnerability_id=f"v-{intent_id}-{number}", run_id=run_id, intent_id=intent_id,
        worker_run_id=worker, finding=finding, status=VulnerabilityStatus.OPEN,
        assessment=assessment,
    )


def assessed(
    worker: str, index: int, *, tier: str = "specialist_verifier", kind: str = "verifier",
    reason: str = "UNVERIFIED_CANDIDATE",
) -> FindingAssessment:
    return FindingAssessment(
        assurance_tier=tier, reason_code=reason, producer_kind=kind, producer_tool="verify",
        producer_call_id=f"call-{index}", worker_run_id=worker, finding_index=index,
        claim_digest="0" * 64,
    )


def round2_records(*, assurance: bool) -> tuple[IntentContextRecord, ...]:
    """W-3 inputs: r1_scan executed with a FAIL finding, r1_admin skipped (permission)."""
    vulns = [vulnerability(
        "r1_scan", "w-1a2b", R1_SCAN_FINDING,
        assessed("w-1a2b", 0, tier="llm_assessed", kind="model", reason="SQLI_ERROR_TEXT"),
    )]
    scan = build_record(
        root_run_id=RUN_ID, round_index=1, entry_seq=0, attempt=1, task=R1_SCAN,
        summary=R1_SCAN_SUMMARY, artifact=artifact_for(R1_SCAN_SUMMARY, ("call_3",)),
        vulnerabilities=vulns, assurance_policy_present=assurance,
    )
    admin = build_skipped_record(
        root_run_id=RUN_ID, round_index=1, entry_seq=1, attempt=1, task=R1_ADMIN,
        skip_kind=SkipKind.NOT_ADMITTED, reason_code="permission_denied",
        assurance_policy_present=assurance,
    )
    return scan, admin


R5_PARAMS_LINEAGE = replace(R5_PARAMS, prior_intent_refs=("r3_recon_notices",))


def round6_records(*, assurance: bool = True) -> tuple[IntentContextRecord, ...]:
    """W-4 inputs: r3 executed (a BLOCKED activity), r5 executed with one assessed REVIEW and
    a prior_intent_ref to r3, r5_export skipped for budget."""
    recon = build_record(
        root_run_id=RUN_ID, round_index=3, entry_seq=0, attempt=1, task=R3_RECON,
        summary=R3_SUMMARY, artifact=artifact_for(R3_SUMMARY, ("call_4",)), vulnerabilities=(),
        assurance_policy_present=assurance,
    )
    params = build_record(
        root_run_id=RUN_ID, round_index=5, entry_seq=0, attempt=1, task=R5_PARAMS_LINEAGE,
        summary=R5_SUMMARY, artifact=artifact_for(R5_SUMMARY, ("call_17", "call_18")),
        vulnerabilities=[vulnerability("r5_params_notices", "w-9f0c", R5_FINDING, R5_ASSESSMENT)],
        assurance_policy_present=assurance,
    )
    export = build_skipped_record(
        root_run_id=RUN_ID, round_index=5, entry_seq=1, attempt=1, task=R5_EXPORT,
        skip_kind=SkipKind.NOT_ADMITTED, reason_code="budget", assurance_policy_present=assurance,
    )
    return recon, params, export


def wide_scan_record() -> IntentContextRecord:
    """W-7 input: sqli_exposure producer with 16 assessed outcomes, 9 transaction, 4 evidence
    and 2 discovery pointers."""
    worker = "w-wide"
    task = _task("r7_wide_scan", "wide scan", SEARCH, profile_id="sqli_exposure")
    findings = tuple(
        Finding(
            check="sqli", verdict=(Verdict.FAIL, Verdict.REVIEW, Verdict.PASS)[n % 3],
            title=f"case {n}", target=SEARCH, rationale="r", reason_code=f"CASE_{n}",
        )
        for n in range(16)
    )
    summary = IntentExecutionSummary(
        intent_id="r7_wide_scan", worker_run_id=worker, round_index=7, intent="wide scan",
        target=SEARCH, stop_reason=StopReason.COMPLETED, final_text="Wide scan done.", steps=9,
        tool_calls=9, findings=findings, evidence_ids=tuple(f"ev_{n}" for n in range(4)),
        tool_activities=(ToolActivitySummary("tx_0", "sqli_scan", ToolStatus.OK, SEARCH),),
        discoveries=tuple(
            Discovery(f"disc_00000000000{n}", "path", f"/p{n}", "r7_wide_scan", worker, "c")
            for n in range(2)
        ),
    )
    vulns = [
        vulnerability("r7_wide_scan", worker, finding, assessed(worker, n), number=n)
        for n, finding in enumerate(findings)
    ]
    return build_record(
        root_run_id=RUN_ID, round_index=7, entry_seq=0, attempt=1, task=task, summary=summary,
        artifact=artifact_for(summary, tuple(f"tx_{n}" for n in range(9))),
        vulnerabilities=vulns, assurance_policy_present=True,
    )


def issue(
    records: Sequence[IntentContextRecord], *, for_round: int, assurance: bool = True,
    host: FakeLineageHost | None = None, policy: DisclosurePolicy = POLICY_1,
    accounts: AccountStates | None = None, origins: Sequence[str] = (ORIGIN,),
    read_accounts: bool = False,
) -> tuple[LineageRoundInput, LineageHandoff, IntentContextStore, FakeLineageHost]:
    """Seal `records` into a fresh store, issue the round input and freeze the handoff the way
    the engine does (the journal membership is the sealed one)."""
    host = host or FakeLineageHost()
    store = IntentContextStore(RUN_ID, policy, assurance)
    append_projected(store, records, host.exclusion_state(RUN_ID))
    state = host.exclusion_state(RUN_ID)
    if read_accounts:
        accounts = collect_account_states(host, RUN_ID, for_round, origins, state)
    round_input = store.issue_round_input(for_round=for_round, exclusion=state, accounts=accounts)
    handoff = freeze_handoff(
        round_input, run_id=RUN_ID, round_index=for_round, policy_id=policy.policy_id,
        assurance_policy_present=assurance, journal_membership=round_input.membership,
        exclusion=state,
    )
    return round_input, handoff, store, host


def empty_accounts(round_index: int) -> AccountStates:
    return AccountStates(RUN_ID, round_index, (), 0, 0)


def identity_only_policy() -> DisclosurePolicy:
    return build_policy([("general", "general")], outcome=False, pointer_kinds=())


def wide_scan_policy() -> DisclosurePolicy:
    return build_policy(
        [("sqli_exposure", "general")], outcome=True,
        pointer_kinds=(ReferenceKind.TRANSACTION,),
    )


def private_record(**fields: Any) -> IntentContextRecord:
    base = dict(
        root_run_id=RUN_ID, round_index=1, entry_seq=0, intent_id="p1", attempt=1,
        profile_id="document_reader", depends_on=(), worker_run_id="w-doc",
        skip_kind=SkipKind.NONE, reason_code="", completed_ok=True,
    )
    base.update(fields)
    return build_private_record(**base)


# --------------------------------------------------------------------------- synthetic inputs

_PROFILES = ("general", "sqli_exposure", "sqli_proof", "xss_proof", "bola_idor",
             "pentest_oracle", "file_download_proof")
_VERDICTS = (Verdict.FAIL, Verdict.REVIEW, Verdict.PASS)


def synthetic_record(
    round_index: int, entry_seq: int, *, profile: str = "general",
    outcomes: Sequence[tuple[str, Verdict, str]] = (), blocked_tools: Sequence[str] = (),
    detail: str = "done", stop: StopReason = StopReason.COMPLETED, tool_errors: int = 0,
    refs: Sequence[str] = (), subject_path: str | None = None, txn: int = 1,
    skip: SkipKind | None = None, skip_reason: str = "budget", intent_id: str | None = None,
    attempt: int = 1,
) -> IntentContextRecord:
    identifier = intent_id or f"s{round_index}_{entry_seq}"
    worker = f"w-{round_index}-{entry_seq}"
    target = ORIGIN + (subject_path or f"/api/r{round_index}/e{entry_seq}")
    task = _task(identifier, f"work {identifier}", target, profile_id=profile,
                 prior_intent_refs=tuple(refs))
    if skip is not None:
        return build_skipped_record(
            root_run_id=RUN_ID, round_index=round_index, entry_seq=entry_seq, attempt=attempt,
            task=task, skip_kind=skip, reason_code=skip_reason, assurance_policy_present=True,
        )
    findings = tuple(
        Finding(check=check, verdict=verdict, title="t", target=target, rationale="r",
                reason_code=reason)
        for check, verdict, reason in outcomes
    )
    summary = IntentExecutionSummary(
        intent_id=identifier, worker_run_id=worker, round_index=round_index,
        intent=f"work {identifier}", target=target, stop_reason=stop, final_text=detail,
        steps=1, tool_calls=1,
        # One successful call: a SHAREABLE record needs one (artifact_disclosable, design 4.1).
        tool_activities=(ToolActivitySummary("ok0", "http_request", ToolStatus.OK, target),)
        + tuple(
            ToolActivitySummary(f"b{n}", name, ToolStatus.BLOCKED, target)
            for n, name in enumerate(blocked_tools)
        ),
        findings=findings, tool_error_count=tool_errors,
    )
    vulns = [
        vulnerability(identifier, worker, finding, assessed(worker, n), number=n)
        for n, finding in enumerate(findings)
    ]
    return build_record(
        root_run_id=RUN_ID, round_index=round_index, entry_seq=entry_seq, attempt=attempt,
        task=task, summary=summary,
        artifact=artifact_for(
            summary, tuple(f"t{round_index}_{entry_seq}_{n}" for n in range(txn)),
        ),
        vulnerabilities=vulns, assurance_policy_present=True,
    )


OVER_CAPS_ROUND = 11
OVER_CAPS_WORK = {f"work_{n:02d}": (f"req_{n:02d}_a", f"req_{n:02d}_b") for n in range(40)}


def over_caps_records() -> tuple[IntentContextRecord, ...]:
    """17 overlay candidates (rounds 8-10), 200 test-matrix source rows, 31 executed records."""
    records = []
    per_round = {**{r: 2 for r in range(1, 8)}, **{8: 6, 9: 6, 10: 6}}
    row = 0
    for round_index, count in per_round.items():
        for seq in range(count):
            n = len(records)
            outcomes = []
            for _ in range(8):
                if row >= 200:
                    break
                outcomes.append((f"c{row:03d}", _VERDICTS[row % 3], f"R_{row % 5}"))
                row += 1
            records.append(synthetic_record(
                round_index, seq, profile=_PROFILES[n % 7], outcomes=outcomes,
                blocked_tools=("http_request",) if n % 4 == 0 else (),
            ))
    # One round-10 entry is skipped, so exactly 17 records of rounds 8-10 are candidates.
    records[-1] = synthetic_record(10, 5, skip=SkipKind.NOT_ADMITTED)
    return tuple(records)


def over_caps_accounts() -> list[tuple[str, str, str]]:
    return [(ORIGIN, f"user{n:02d}", "lease_fresh") for n in range(33)]


COMPACTION_ROUND = 11
LONG = "Observed response details. " * 60   # 1,620 characters


def compaction_records() -> tuple[IntentContextRecord, ...]:
    """70 records over rounds 1-10: long details, retryable ends, refs, 120 matrix rows and 20
    blocker groups, so every lineage step of section 7.1 changes something."""
    records = []
    for round_index in range(1, 11):
        for seq in range(7):
            n = len(records)
            kwargs: dict[str, Any] = {"detail": LONG}
            if seq < 3:
                kwargs["outcomes"] = [
                    (f"k{n:02d}{j}", _VERDICTS[(n + j) % 3], "R_X") for j in range(4)
                ]
            if seq in (2, 5):
                kwargs["blocked_tools"] = (f"tool_{n:02d}",)
            if seq == 3 and round_index >= 7:
                kwargs["stop"] = StopReason.MAX_STEPS
            if seq == 4 and round_index in (9, 10):
                kwargs["refs"] = (f"s{round_index - 3}_0",)
            if seq == 6:
                kwargs["skip"] = SkipKind.NOT_ADMITTED
            records.append(synthetic_record(round_index, seq, profile=_PROFILES[n % 7], **kwargs))
    return tuple(records)


# --------------------------------------------------------------------------- fixture writer

FIXTURE_DIR = WIRE_DIR
SPLICE_LEGACY = {
    "decide_empty": "legacy_decide_empty",
    "finalize_empty": "legacy_finalize_empty",
    "decide_no_policy": "legacy_decide_round2",
    "decide_normal": "legacy_decide_round6",
    "decide_empty_no_policy": "legacy_decide_empty",
    "finalize_empty_no_policy": "legacy_finalize_empty",
    "decide_partial_grant": "legacy_decide_round6",
    "decide_accounts_unavailable": "legacy_decide_round6",
}
W_SOURCE = {
    "decide_empty": "W-1", "finalize_empty": "W-2", "decide_no_policy": "W-3",
    "decide_normal": "W-4", "worker_view_full": "W-5", "worker_view_identity": "W-6",
    "worker_view_minimal": "W-7", "tombstone_and_fold": "W-8", "decide_empty_no_policy": "W-9",
    "finalize_empty_no_policy": "W-10",
}


def load_wire_lines() -> dict[str, dict[str, str]]:
    return json.loads((WIRE_DIR / "wire_lines.json").read_text())


def load_fixture(name: str) -> dict[str, Any]:
    return json.loads((WIRE_DIR / f"{name}.json").read_text())


def tombstone_example_record() -> IntentContextRecord:
    """W-8 card input: a shareable round-4 record whose worker run ID is later registered as a
    context ID, so re-projection turns it into a tombstone."""
    return synthetic_record(4, 0, intent_id="r4_probe")


def fold_example_records() -> tuple[IntentContextRecord, ...]:
    """W-8 fold input: 100 FAIL and 100 REVIEW source rows under one profile."""
    records = []
    for n in range(25):
        verdict = Verdict.FAIL if n < 12 or (n == 12) else Verdict.REVIEW
        outcomes = []
        for j in range(8):
            row = n * 8 + j
            outcomes.append((f"f{row:03d}", Verdict.FAIL if row < 100 else Verdict.REVIEW, "R"))
        del verdict
        records.append(synthetic_record(1 + n // 5, n % 5, outcomes=outcomes))
    return tuple(records)


def _sha(text: str) -> str:
    import hashlib

    return hashlib.sha256(text.encode("utf-8")).hexdigest()


def compute_fixtures() -> dict[str, dict[str, Any]]:
    """Every Wave 1 wire fixture from its typed input, through the reference serializer."""
    import lineage_wire_reference as ref

    from base_harness.intent_context import (
        POLICY_1_ID,
        disclose_prior_intent,
        render_worker_view,
    )

    required = dict(SPEC.required_work)
    out: dict[str, dict[str, Any]] = {}

    def add(name: str, value: Any, inputs: dict[str, Any], seg: Any = None) -> None:
        line = value if isinstance(value, str) else ref.dumps(value)
        fixture = {
            "fixture": name, "source": W_SOURCE.get(name, "reference"), "input": inputs,
            "segment": line, "segment_sha256": _sha(line),
        }
        if name in SPLICE_LEGACY:
            fixture["legacy"] = SPLICE_LEGACY[name]
            fixture["expected_user"] = ref.splice(
                load_legacy(SPLICE_LEGACY[name])["user"], seg if seg is not None else value,
            )
        out[name] = fixture

    def seg_case(name, ri, *, decide, open_work=frozenset(), inputs, work=None):
        seg = ref.segment(ri, decide=decide, required_work=work or required, open_work=open_work)
        add(name, seg, inputs)
        return seg

    def view(ri, handoff, producer, consumer, policy_id, **kw):
        disclosure = disclose_prior_intent(
            ri, handoff, expected_run_id=RUN_ID, consumer_round_index=ri.round_index,
            expected_policy_id=policy_id, producer_intent_id=producer,
            consumer_profile=consumer, consumer_has_private_inputs=False,
        )
        return render_worker_view(disclosure.view, **kw)[1]

    base = {"policy": "POLICY_1", "open_work": [], "required_work": "SPEC.required_work"}
    ri, *_ = issue((), for_round=1, accounts=empty_accounts(1))
    seg_case("decide_empty", ri, decide=True, inputs={
        **base, "records": [], "for_round": 1, "assurance_policy_present": True,
        "accounts": "empty reader"})
    ri, *_ = issue((), for_round=1)
    seg_case("finalize_empty", ri, decide=False, inputs={
        **base, "records": [], "for_round": 1, "assurance_policy_present": True,
        "accounts": None})
    ri, *_ = issue(round2_records(assurance=False), for_round=2, assurance=False)
    seg_case("decide_no_policy", ri, decide=True, inputs={
        **base, "records": "round2_records(assurance=False)", "for_round": 2,
        "assurance_policy_present": False, "accounts": None})
    host = FakeLineageHost(accounts=[(ORIGIN, "alice", "lease_fresh")])
    ri, handoff, *_ = issue(round6_records(), for_round=6, host=host, read_accounts=True)
    normal = seg_case("decide_normal", ri, decide=True, open_work=frozenset({"login_and_list"}),
                      inputs={**base, "records": "round6_records()", "for_round": 6,
                              "assurance_policy_present": True, "open_work": ["login_and_list"],
                              "accounts": [[ORIGIN, "alice", "lease_fresh"]]})
    add("worker_view_full", view(ri, handoff, "r5_params_notices", "general", POLICY_1_ID), {
        "records": "round6_records()", "for_round": 6, "policy": "POLICY_1",
        "producer": "r5_params_notices", "consumer_profile": "general"})
    ri, *_ = issue((), for_round=1, assurance=False, accounts=empty_accounts(1))
    seg_case("decide_empty_no_policy", ri, decide=True, inputs={
        **base, "records": [], "for_round": 1, "assurance_policy_present": False,
        "accounts": "empty reader"})
    ri, *_ = issue((), for_round=1, assurance=False)
    seg_case("finalize_empty_no_policy", ri, decide=False, inputs={
        **base, "records": [], "for_round": 1, "assurance_policy_present": False,
        "accounts": None})

    policy = identity_only_policy()
    ri, handoff, *_ = issue(round6_records(), for_round=6, policy=policy)
    add("worker_view_identity", view(ri, handoff, "r5_params_notices", "general",
                                     policy.policy_id), {
        "records": "round6_records()", "for_round": 6, "policy": "identity_only_policy()",
        "producer": "r5_params_notices", "consumer_profile": "general"})
    policy = wide_scan_policy()
    ri, handoff, *_ = issue((wide_scan_record(),), for_round=8, policy=policy)
    add("worker_view_minimal", view(ri, handoff, "r7_wide_scan", "general", policy.policy_id,
                                    max_bytes=290), {
        "records": "(wide_scan_record(),)", "for_round": 8, "policy": "wide_scan_policy()",
        "producer": "r7_wide_scan", "consumer_profile": "general", "max_bytes": 290})

    host = FakeLineageHost()
    ri, *_ = issue((tombstone_example_record(),), for_round=5, host=host)
    host.register("w-4-0")
    store_input = ri
    _, _, store, _ = issue((tombstone_example_record(),), for_round=5, host=host)
    del store_input
    tomb_input = store.issue_round_input(
        for_round=5, exclusion=host.exclusion_state(RUN_ID), accounts=None,
    )
    ri_fold, *_ = issue(fold_example_records(), for_round=6)
    fold_rows, _ = ref.project_matrix(ref.matrix_source_rows(ri_fold.snapshot.records))
    add("tombstone_and_fold", [ref.card_json(tomb_input.snapshot.records[0]), fold_rows[-1]], {
        "card": "tombstone_example_record() after registering w-4-0",
        "fold": "fold_example_records(): last test_matrix row"})

    # Partial grant: the planner segment does not depend on grants; the view does.
    policy = build_policy([("general", "general")], outcome=False,
                          pointer_kinds=(ReferenceKind.TRANSACTION,))
    host = FakeLineageHost(accounts=[(ORIGIN, "alice", "lease_fresh")])
    ri, handoff, *_ = issue(round6_records(), for_round=6, host=host, read_accounts=True,
                            policy=policy)
    seg = ref.segment(ri, decide=True, required_work=required,
                      open_work=frozenset({"login_and_list"}))
    add("decide_partial_grant", seg, {
        "records": "round6_records()", "for_round": 6,
        "policy": "identity + pointer:transaction for (general, general)",
        "open_work": ["login_and_list"], "accounts": [[ORIGIN, "alice", "lease_fresh"]]})
    out["decide_partial_grant"]["worker_view"] = view(
        ri, handoff, "r5_params_notices", "general", policy.policy_id)
    out["decide_partial_grant"]["segment_equals"] = "decide_normal"
    assert seg == normal

    host = FakeLineageHost(accounts=None)
    ri, *_ = issue(round6_records(), for_round=6, host=host, read_accounts=True)
    seg_case("decide_accounts_unavailable", ri, decide=True,
             open_work=frozenset({"login_and_list"}),
             inputs={**base, "records": "round6_records()", "for_round": 6,
                     "assurance_policy_present": True, "open_work": ["login_and_list"],
                     "accounts": "host without an account reader"})

    host = FakeLineageHost(accounts=over_caps_accounts())
    ri, *_ = issue(over_caps_records(), for_round=OVER_CAPS_ROUND, host=host, read_accounts=True)
    seg_case("decide_over_caps", ri, decide=True, open_work=frozenset(OVER_CAPS_WORK),
             work=OVER_CAPS_WORK, inputs={
                 "records": "over_caps_records()", "for_round": OVER_CAPS_ROUND,
                 "policy": "POLICY_1", "assurance_policy_present": True,
                 "required_work": "OVER_CAPS_WORK", "open_work": "all 40 entries",
                 "accounts": "over_caps_accounts() (33 rows)"})

    host = FakeLineageHost(accounts=[(ORIGIN, "alice", "lease_fresh")])
    ri, *_ = issue(compaction_records(), for_round=COMPACTION_ROUND, host=host,
                   read_accounts=True)
    start = ref.segment(ri, decide=True, required_work=required)
    inputs = {"records": "compaction_records()", "for_round": COMPACTION_ROUND,
              "policy": "POLICY_1", "assurance_policy_present": True, "open_work": [],
              "accounts": [[ORIGIN, "alice", "lease_fresh"]], "aggressive": False}
    add("decide_compaction_input", start, inputs)
    ladder = ref.lineage_ladder(start, COMPACTION_ROUND)
    for step, value in ladder:
        add(f"decide_compacted_{step}", value, {**inputs, "from": "decide_compaction_input",
                                               "cumulative_through": step})
    twice = ref.lineage_ladder(ladder[-1][1], COMPACTION_ROUND)[-1][1]
    add("decide_compacted_twice", twice, {**inputs, "from": "decide_compacted_step9",
                                          "ladder": "applied again"})
    ri, *_ = issue(compaction_records(), for_round=COMPACTION_ROUND)
    fstart = ref.segment(ri, decide=False, required_work=required)
    add("finalize_compacted", ref.lineage_ladder(fstart, COMPACTION_ROUND)[-1][1], {
        **inputs, "accounts": None, "mode": "finalize", "cumulative_through": "step9"})
    return out


def write_lineage_fixtures() -> list[Path]:
    written = []
    for name, fixture in compute_fixtures().items():
        path = WIRE_DIR / f"{name}.json"
        path.write_text(json.dumps(fixture, ensure_ascii=False, indent=1) + "\n")
        written.append(path)
    return written


# =========================================================================== Wave 2 seams (9.2)
# Named fakes for the two seams W1 defines in `base_harness.protocols`: `payload_builder`
# (PayloadBuilder, slice A -> slice B) and `lineage_ops` (LineageOps, engine -> slice D). Slice
# tests use these; production implementations are wired in Wave 3 (section 9.4).

from dataclasses import dataclass, field  # noqa: E402

from base_harness.intent_context import (  # noqa: E402
    LineageRejection,
    RejectionCode,
    RoundMembership,
    build_entry_record,
    check_prior_intent_refs,
    classify_own_id,
    rejected_id_placeholder,
    require_round_input,
)


class FakePayloadBuilder:
    """A PayloadBuilder over the reference serializer (section 6, no compaction).

    It emits the current (Iteration 2) top-level key order: `ref.splice_payload` hoists the
    static `*_guidance` keys before the segment, as production does. Everything else Iteration 2
    added to `LineagePayloadBuilder` is production-only and deliberately not modelled: the
    `prior_decisions` intent-ID scrub, the decide-payload `findings` fold (with
    `findings_folded` and the Iteration 3 owner stamp), the `prior_decisions` summary fold and
    the ENH-01 `retry_requests` projection and the ENH-02 `final_review_sweep` marker (both
    arguments are accepted and ignored).
    A test that needs those bytes must use the production builder.
    """

    def __init__(self) -> None:
        self.calls: list[tuple[str, int]] = []

    def _build(
        self, legacy_payload: Any, round_input: LineageRoundInput, handoff: LineageHandoff, *,
        decide: bool, expected_run_id: str, round_index: int, expected_policy_id: str,
        open_required_work: Any,
    ) -> dict[str, Any]:
        import lineage_wire_reference as ref

        verified = require_round_input(
            round_input, handoff, expected_run_id=expected_run_id, round_index=round_index,
            expected_policy_id=expected_policy_id,
        )
        work = {key: tuple(ids) for key, ids in open_required_work.items()}
        seg = ref.segment(verified, decide=decide, required_work=work, open_work=frozenset(work))
        self.calls.append(("decide" if decide else "finalize", round_index))
        return ref.splice_payload(legacy_payload, seg, hoist=True)

    def decide_payload(self, legacy_payload, round_input, handoff, *, expected_run_id,
                       round_index, expected_policy_id, open_required_work,
                       retry_requests=None, final_review_sweep=None):
        return self._build(
            legacy_payload, round_input, handoff, decide=True, expected_run_id=expected_run_id,
            round_index=round_index, expected_policy_id=expected_policy_id,
            open_required_work=open_required_work,
        )

    def finalize_payload(self, legacy_payload, round_input, handoff, *, expected_run_id,
                         round_index, expected_policy_id, open_required_work,
                         retry_requests=None):
        return self._build(
            legacy_payload, round_input, handoff, decide=False, expected_run_id=expected_run_id,
            round_index=round_index, expected_policy_id=expected_policy_id,
            open_required_work=open_required_work,
        )


@dataclass
class FakeJournalEntry:
    round_index: int
    entry_seq: int
    attempt: int
    task: IntentTask
    skip_kind: SkipKind
    reason_code: str = ""
    summary: IntentExecutionSummary | None = None
    artifact: WorkerExecutionArtifact | None = None
    vulnerabilities: tuple[VulnerabilityRecord, ...] = ()

    @property
    def worker(self) -> str:
        return self.summary.worker_run_id if self.summary is not None else ""


@dataclass
class FakeJournal:
    """The engine-side journal of section 5.6, reduced to what the seams read."""

    run_id: str = RUN_ID
    policy: DisclosurePolicy = POLICY_1
    assurance: bool = True
    entries: list[FakeJournalEntry] = field(default_factory=list)

    def _add(self, round_index: int, task: IntentTask, **fields: Any) -> FakeJournalEntry:
        entry = FakeJournalEntry(
            round_index=round_index,
            entry_seq=sum(1 for e in self.entries if e.round_index == round_index),
            attempt=1 + sum(1 for e in self.entries if e.task.id == task.id), task=task,
            **fields,
        )
        self.entries.append(entry)
        return entry

    def executed(self, round_index: int, task: IntentTask, summary: IntentExecutionSummary,
                 artifact: WorkerExecutionArtifact, vulnerabilities: Sequence[Any] = ()):
        return self._add(round_index, task, skip_kind=SkipKind.NONE, summary=summary,
                         artifact=artifact, vulnerabilities=tuple(vulnerabilities))

    def skipped(self, round_index: int, task: IntentTask, skip_kind: SkipKind, reason: str):
        return self._add(round_index, task, skip_kind=skip_kind, reason_code=reason)

    def ledger(self, through_round: int) -> list[FakeJournalEntry]:
        return sorted((e for e in self.entries if e.round_index <= through_round),
                      key=lambda e: (e.round_index, e.entry_seq))

    def membership(self, through_round: int) -> RoundMembership:
        rows = self.ledger(through_round)
        return RoundMembership(
            tuple((e.task.id, e.worker, e.attempt) for e in rows if e.skip_kind is SkipKind.NONE),
            tuple((e.task.id, e.attempt, e.skip_kind) for e in rows
                  if e.skip_kind is not SkipKind.NONE),
        )


@dataclass
class FakeAdmission:
    round_input: LineageRoundInput
    handoff: LineageHandoff
    receipts: tuple[tuple[int, str, Any], ...]     # (intent_index, public_id, code or None)


class FakeLineageOps:
    """A LineageOps that follows sections 5.5 and 5.6 over a FakeJournal."""

    def __init__(self) -> None:
        self.calls: list[str] = []

    def seal_round(self, store, journal, *, through_round, host, known_secrets, cancelled):
        self.calls.append("seal_round")
        state = host.exclusion_state(journal.run_id)          # the one state of this seal
        batch = []
        for e in journal.ledger(through_round):
            if store.check_identity(e.round_index, e.entry_seq, intent_id=e.task.id,
                                    attempt=e.attempt, worker_run_id=e.worker,
                                    skip_kind=e.skip_kind):
                continue
            batch.append(build_entry_record(
                root_run_id=journal.run_id, round_index=e.round_index, entry_seq=e.entry_seq,
                attempt=e.attempt, task=e.task, skip_kind=e.skip_kind, reason_code=e.reason_code,
                summary=e.summary, artifact=e.artifact, vulnerabilities=e.vulnerabilities,
                assurance_policy_present=journal.assurance, known_secrets=known_secrets,
            ))
        return append_projected(store, batch, state)

    def issue_round(self, store, journal, *, round_index, host, origins):
        self.calls.append("issue_round")
        state = host.exclusion_state(journal.run_id)
        accounts = collect_account_states(host, journal.run_id, round_index, origins, state)
        round_input = store.issue_round_input(
            for_round=round_index, exclusion=state, accounts=accounts,
        )
        handoff = freeze_handoff(
            round_input, run_id=journal.run_id, round_index=round_index,
            policy_id=journal.policy.policy_id, assurance_policy_present=journal.assurance,
            journal_membership=journal.membership(round_index - 1), exclusion=state,
        )
        return round_input, handoff

    def receive_decision(self, decision, *, round_index, round_input, handoff, final_ids,
                         journal):
        self.calls.append("receive_decision")
        receipts, kept, seen = [], [], set()
        for index, task in enumerate(decision.intents):
            code = classify_own_id(task.id, exclusion=round_input.exclusion, final_ids=final_ids)
            if code is None and task.id in seen:
                code = RejectionCode.ID_MALFORMED
            seen.add(task.id)
            public = task.id if code is None else rejected_id_placeholder(round_index, index)
            receipts.append((index, public, code))
            if code is None:
                kept.append(task)
        return replace(decision, intents=tuple(kept)), FakeAdmission(
            round_input, handoff, tuple(receipts),
        )

    def admit_round(self, decision, admission, *, context_mode, expected_run_id, round_index):
        self.calls.append("admit_round")
        round_ids = frozenset(task.id for task in decision.intents)
        # intent_index is the position in the *received* decision (RFC section 3): G0 removals
        # shift the working decision, so map each survivor back to its original index.
        original = [index for index, _, code in admission.receipts if code is None]
        if len(original) != len(decision.intents):
            raise AssertionError("working decision does not match the G0 receipts")
        kept, rejections = [], []
        for index, task in zip(original, decision.intents, strict=True):
            codes = check_prior_intent_refs(
                context_mode=context_mode, round_input=admission.round_input,
                handoff=admission.handoff, expected_run_id=expected_run_id,
                round_index=round_index, expected_policy_id=admission.handoff.policy_id,
                intent_id=task.id, refs=task.prior_intent_refs, round_intent_ids=round_ids,
                consumer_profile=task.profile_id, consumer_has_private_inputs=bool(task.inputs),
            )
            if codes:
                rejections.append(LineageRejection(index, task.id, "g1", codes))
            else:
                kept.append(task)
        return replace(decision, intents=tuple(kept)), tuple(rejections)
