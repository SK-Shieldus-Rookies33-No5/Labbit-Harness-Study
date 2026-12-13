"""Verdict tier redesign, Phase 1 (assurance-1): host-issued tiers beside PASS/FAIL/REVIEW.

Contracts protected here and who owns them:
- verdict_tiers.assess_finding: default-deny admission order (Round 2 lock) and the material
  witness rule. A wrong tier would publish a model claim as verifier-confirmed, or a claim the
  host could not read from a stored response as an LLM assessment.
- verdict_tiers.finalize_assessment / engine _RunAccumulator: the engine binds each candidate
  to its exact occurrence and rechecks it against the accepted artifact and built snapshots.
  A missing, swapped or rejected candidate is REVIEW; the raw proposal is never published.
- Settlement: the worker's own findings and the accepted collection are the only inputs, so
  receipt and decision bytes are the same for zero, one or many report-only model rows.
- Public outputs (events, state, summaries, artifacts, initial export, revisions, API): one
  finalized finding everywhere, built from explicit allowlists; no proof record leaks.
- run_db: (verdict, tier) pairs, tier summary and the assurance binding are checked on publish
  and on read; historical archives without tiers still read as not_recorded.
"""

from __future__ import annotations

import hashlib
import json
import shutil
import sqlite3
import subprocess
import sys
import time
from dataclasses import asdict, replace
from datetime import UTC, datetime
from pathlib import Path
from urllib.parse import quote_plus, unquote_plus

import pytest
from jsonschema import Draft202012Validator

from base_harness.config import LoopLimits, PolicyConfig, ToolLimits
from base_harness.engine import ExplorationEngine
from base_harness.engine.run_state import _RunAccumulator
from base_harness.loop import AgentLoop
from base_harness.model import ScriptedClient
from base_harness.policy import DefaultPolicyGuard
from base_harness.publication_fields import _rendered_field, decision_header_lines
from base_harness.report.exporter import render_report_json, render_report_markdown
from base_harness.report.json_reporter import JsonReporter
from base_harness.report.reporter import TrafficReporter
from base_harness.report.summary import assurance_tally, impact_scope, summarize_findings
from base_harness.run_db import NAME as RUN_DB_NAME
from base_harness.run_db import RunDB, _decode_public_run_result, _validate_json_verdict
from base_harness.server.api import _serialize_result
from base_harness.settlement import (
    Criteria,
    Rule,
    SettlementStore,
    verified_file_download_rows,
    verified_xss_rows,
)
from base_harness.tools import DefaultToolExecutor, ToolRegistry
from base_harness.tools.builtin.sqli import bind_sqli_verifier
from base_harness.tools.builtin.xss.api_spa import (
    _probe_value,
    xss_api_spa_verify_tool,
    xss_spa_inspect_tool,
)
from base_harness.tools.builtin.xss.browser_runtime import (
    BrowserObservationRequest,
    BrowserObservationResult,
)
from base_harness.tools.builtin.xss.verdict import XssObservationStore
from base_harness.tools.transactions import TransactionStore
from base_harness.traffic import TrafficStore
from base_harness.types import (
    ASSURANCE_TIERS,
    AssurancePolicy,
    AttestedSqliReview,
    EngineRunResult,
    EngineStopReason,
    EvidenceRef,
    EvidenceSnapshot,
    ExplorationState,
    Finding,
    FindingAssessment,
    FinishReason,
    IntentExecutionSummary,
    IntentTask,
    Message,
    ModelResponse,
    ObjectiveSpec,
    PlannerAction,
    PlannerDecision,
    RevalidationStatus,
    RunLifecycleStatus,
    RunResult,
    SqliChainRecord,
    SqliReviewRecord,
    StopReason,
    ToolActivitySummary,
    ToolCall,
    ToolContext,
    ToolOutput,
    ToolResult,
    ToolSpec,
    ToolStatus,
    Verdict,
    VerifiedFileDownloadExecution,
    VerifiedSqliExecution,
    VerifiedXssExecution,
    VulnerabilityRecord,
    VulnerabilityStatus,
    WorkerExecutionArtifact,
    to_jsonable,
)
from base_harness.verdict_tiers import (
    ABSENCE_COLLECTION_NOT_CITED,
    ABSENCE_CONTAINER,
    ABSENCE_PASS_NOT_ADMISSIBLE,
    AMBIGUOUS_FAMILY,
    ASSESSMENT_BINDING_MISMATCH,
    ASSESSMENT_MISSING,
    COMPARISON_NOT_SUPPORTED,
    EVIDENCE_ADMITTED,
    EVIDENCE_NOT_LINKED,
    FAMILY_AMBIGUOUS,
    LIMITATION_CITED_SAMPLES,
    LIMITATION_PRINCIPAL,
    MISSING_EVIDENCE_DECLARED,
    PASS_NOT_ADMISSIBLE_FOR_FAMILY,
    PRODUCER_NOT_ADMITTED,
    PRODUCER_OUTPUT_UNSUCCESSFUL,
    PUBLIC_SUMMARY_FIELDS,
    PUBLIC_WORKER_RESULT_FIELDS,
    SUBJECT_MISMATCH,
    SUBJECT_UNRESOLVED,
    VERIFIER_ATTESTED,
    VERIFIER_OUTCOME_UNATTESTED,
    VERIFIER_REQUIRED,
    VERIFIER_TOOLS,
    WITNESS_NOT_ADMISSIBLE,
    _binding_digest,
    _origin,
    accepted_evidence_ids,
    assess_finding,
    bind_public_assurance,
    claim_digest,
    effective_finding,
    families_of,
    finalize_assessment,
    host_family_for_intent,
    impact_digest,
    impact_is_witnessed,
    is_valid_pair,
    policy_from_requirements,
    public_assessment,
    public_vulnerabilities_view,
    read_assurance_tier,
    validate_public_assurance,
)
from base_harness.worker_profiles import (
    AUTH_TOKEN_TAMPER_TOOL,
    HOST_VERIFIER_TOOLS,
    PASSIVE_HTTP_VERIFY_TOOL,
    VERIFIER_GATES,
    VerifierRequirements,
)

ROOT = Path(__file__).resolve().parents[1]
WORKER = "worker-1"
ORIGIN = "http://shop.example"
GENERAL = AssurancePolicy(reserved_families=())  # general-only run: no verifier reserved
ALL_RESERVED = policy_from_requirements(VerifierRequirements())


def _record(
    call_id: str,
    *,
    status: int | None = 200,
    url: str = f"{ORIGIN}/items?id=1",
    method: str = "GET",
    body: str = '{"owner": "alice", "card": "4111"}',
    headers: list | None = None,
    truncated: bool = False,
    error: str | None = None,
    timeout: bool = False,
    context_ref: str | None = None,
    run_id: str = WORKER,
    body_state: str = "captured",
    **extra,
) -> dict:
    request = {"method": method, "url": url, "headers": []}
    if context_ref is not None:
        request["context_ref"] = context_ref
    response = None
    if status is not None:
        response = {
            "status": status,
            "headers": headers if headers is not None else [
                {"name": "Content-Type", "value": "application/json"}
            ],
            "body": {"state": body_state, "text": body, "truncated": truncated},
        }
    return {
        "transaction_id": call_id,
        "run_id": run_id,
        "request": request,
        "response": response,
        "execution": {"error": error, "timeout": timeout},
        **extra,
    }


def _finding(
    verdict: Verdict = Verdict.FAIL,
    *,
    check: str = "sensitive-data-exposure",
    target: str = f"{ORIGIN}/items?id=1",
    evidence: tuple[EvidenceRef, ...] = (EvidenceRef("h1", field="/response/body/text",
                                                     quote='"card": "4111"'),),
    reason_code: str = "DATA_EXPOSED",
    **extra,
) -> Finding:
    return Finding(
        check=check, verdict=verdict, title="t", target=target, rationale="r",
        evidence=evidence, reason_code=reason_code, **extra,
    )


def _assess(
    finding: Finding,
    *,
    records: dict | None = None,
    tool: str = "report_finding",
    policy: AssurancePolicy = GENERAL,
    attested: bool = False,
    host_check: str = "",
    host_family: str = "",
    successful: dict | None = None,
    producer_succeeded: bool = True,
) -> FindingAssessment:
    records = {"h1": _record("h1")} if records is None else records
    calls = successful if successful is not None else dict.fromkeys(records, "http_request")
    return assess_finding(
        finding,
        policy=policy,
        producer_tool=tool,
        producer_call_id="find-1",
        worker_run_id=WORKER,
        finding_index=0,
        host_check=host_check,
        host_family=host_family,
        verifier_attested=attested,
        producer_succeeded=producer_succeeded,
        successful_calls=calls,
        evidence_lookup=records.get,
    )


# --------------------------------------------------------------------------- model


@pytest.mark.parametrize("tier", ASSURANCE_TIERS)
@pytest.mark.parametrize("verdict", list(Verdict))
def test_valid_newly_issued_pairs(tier: str, verdict: Verdict) -> None:
    expected = {
        "specialist_verifier": {"PASS", "FAIL"},
        "host_contract": {"PASS", "FAIL"},
        "llm_assessed": {"PASS", "FAIL"},
        "unassessed": {"REVIEW"},
    }[tier]
    assert is_valid_pair(verdict, tier) is (verdict.value in expected)
    assert not is_valid_pair(verdict, "not_recorded")  # reader-only state, never issued


def test_assessment_rejects_values_writers_must_not_emit() -> None:
    base = dict(
        reason_code="X", producer_kind="model", producer_tool="report_finding",
        producer_call_id="c", worker_run_id=WORKER, finding_index=0, claim_digest="0" * 64,
    )
    for bad in ({"assurance_tier": "not_recorded"}, {"assurance_tier": "verified"}):
        with pytest.raises(ValueError):
            FindingAssessment(**base, **bad)
    with pytest.raises(ValueError):
        FindingAssessment(assurance_tier="unassessed", **{**base, "producer_kind": "tool"})
    with pytest.raises(ValueError):
        FindingAssessment(assurance_tier="unassessed", proposed_verdict="MAYBE", **base)
    with pytest.raises(ValueError):
        AssurancePolicy(reserved_families=("ssrf",))
    with pytest.raises(ValueError):
        AssurancePolicy(judge_mode="always")


def test_policy_reserves_exactly_the_gated_families() -> None:
    assert ALL_RESERVED.reserved_families == ("bola", "file_download", "sqli", "xss")
    assert ALL_RESERVED.policy_version == "assurance-1"
    partial = policy_from_requirements(
        VerifierRequirements(sqli=True, bola=False, xss=False, file_download=True),
        contract_mode=True,
    )
    assert partial.reserved_families == ("file_download", "sqli")
    assert partial.contract_mode is True and partial.judge_mode == "disabled"


def test_legacy_records_read_as_not_recorded_and_are_never_inferred() -> None:
    legacy = VulnerabilityRecord(
        "v1", "run", "i1", WORKER, _finding(), VulnerabilityStatus.OPEN,
    )
    assert read_assurance_tier(legacy) == "not_recorded"
    assert read_assurance_tier({"finding": {"verdict": "FAIL"}}) == "not_recorded"
    assert read_assurance_tier(None) == "not_recorded"
    issued = _assess(_finding())
    assert read_assurance_tier(replace(legacy, assessment=issued)) == "llm_assessed"
    assert read_assurance_tier({"assessment": public_assessment(issued)}) == "llm_assessed"
    with pytest.raises(ValueError):
        read_assurance_tier({"assessment": {"assurance_tier": "verified"}})


# --------------------------------------------------------------------------- admission order


def test_every_review_is_unassessed_and_keeps_producer_and_reason() -> None:
    model_review = _assess(_finding(Verdict.REVIEW, reason_code="NEEDS_LOGIN"))
    assert (model_review.assurance_tier, model_review.reason_code) == ("unassessed", "NEEDS_LOGIN")
    assert model_review.producer_kind == "model" and model_review.proposed_verdict is None

    attested_review = _assess(
        _finding(Verdict.REVIEW, check="sqli", reason_code="CONFLICTING"),
        tool="sqli_verify", attested=True, policy=ALL_RESERVED,
    )
    assert attested_review.assurance_tier == "unassessed"
    assert attested_review.producer_kind == "verifier"
    assert attested_review.reason_code == "CONFLICTING"
    assert attested_review.observation_form == "verifier_attestation"
    assert attested_review.decisive_evidence_refs == ({"call_id": "h1",
                                                       "role": "verifier_evidence"},)
    no_code = _assess(_finding(Verdict.REVIEW, reason_code=""), tool="api_verify_field_rule")
    assert (no_code.reason_code, no_code.producer_kind) == ("PRODUCER_REVIEW",
                                                            "model_directed_rule")


@pytest.mark.parametrize(
    ("tool", "check", "verdict"),
    [
        ("sqli_verify", "sqli", Verdict.PASS),
        ("sqli_verify", "sqli", Verdict.FAIL),
        ("file_download_verify", "file-download-path-traversal", Verdict.PASS),
        ("xss_verify_reflected", "xss", Verdict.FAIL),
    ],
)
def test_attested_verifier_outcome_is_specialist(tool, check, verdict) -> None:
    assessment = _assess(_finding(verdict, check=check), tool=tool, attested=True,
                         policy=ALL_RESERVED)
    assert assessment.assurance_tier == "specialist_verifier"
    assert assessment.reason_code == VERIFIER_ATTESTED
    assert assessment.proposed_verdict is None
    assert assessment.derived_scope["anchors"][0]["path"] == "/items"


@pytest.mark.parametrize("policy", [GENERAL, ALL_RESERVED])
@pytest.mark.parametrize(
    ("tool", "check", "verdict"),
    [
        ("blind_sqli_verify", "sqli", Verdict.FAIL),  # no attestation adapter exists
        ("bola_verify_case", "bola", Verdict.FAIL),  # not joined to a finding ordinal
        ("xss_verify_dom", "xss", Verdict.PASS),  # only FAIL is attested for XSS
        ("sqli_verify", "sqli", Verdict.PASS),  # attestation failed
    ],
)
def test_unattested_verifier_is_review_never_llm_assessed(policy, tool, check, verdict) -> None:
    # The evidence would pass the model gate; a failed proof must not borrow it.
    assessment = _assess(_finding(verdict, check=check), tool=tool, attested=False,
                         policy=policy)
    assert assessment.assurance_tier == "unassessed"
    assert assessment.reason_code == VERIFIER_OUTCOME_UNATTESTED
    assert assessment.proposed_verdict == verdict.value
    assert assessment.producer_kind == "verifier"
    published = effective_finding(_finding(verdict, check=check), assessment)
    assert published.verdict is Verdict.REVIEW
    assert published.reason_code == VERIFIER_OUTCOME_UNATTESTED
    assert f"Proposed {verdict.value}" in published.limitations[-1]


# BUG-24 (live run 73611f85): an attested FAIL of a program-owned XSS verifier that the gate did
# not list was read as a model-directed rule and demoted to VERIFIER_REQUIRED.
BUG24_XSS_VERIFIERS = ("xss_api_spa_verify", "xss_verify_stored_flow", "xss_verify_admin_stored")


@pytest.mark.parametrize("verdict", [Verdict.FAIL, Verdict.PASS])
@pytest.mark.parametrize("tool", BUG24_XSS_VERIFIERS)
def test_attested_xss_verifier_outcome_is_specialist_not_verifier_required(tool, verdict) -> None:
    finding = _finding(verdict, check="xss", reason_code="XSS_BROWSER_EXECUTION")
    assessment = _assess(finding, tool=tool, attested=True, policy=ALL_RESERVED)
    assert assessment.producer_kind == "verifier"
    assert assessment.assurance_tier == "specialist_verifier"
    assert assessment.reason_code == VERIFIER_ATTESTED
    assert assessment.proposed_verdict is None
    assert effective_finding(finding, assessment) == finding


@pytest.mark.parametrize("tool", BUG24_XSS_VERIFIERS)
def test_unattested_xss_verifier_outcome_stays_review(tool) -> None:
    # Naming the verifier earns nothing: without the loop's attestation of that exact call the
    # claim is REVIEW and never falls through to the model evidence gate.
    finding = _finding(Verdict.FAIL, check="xss", reason_code="XSS_BROWSER_EXECUTION")
    for policy in (GENERAL, ALL_RESERVED):
        assessment = _assess(finding, tool=tool, attested=False, policy=policy)
        assert assessment.assurance_tier == "unassessed"
        assert assessment.reason_code == VERIFIER_OUTCOME_UNATTESTED
        assert assessment.proposed_verdict == "FAIL"
        published = effective_finding(finding, assessment)
        assert published.verdict is Verdict.REVIEW
        assert f"from {tool} was not admitted by the host: VERIFIER_OUTCOME_UNATTESTED" in (
            published.limitations[-1]
        )


@pytest.mark.parametrize("attested", [False, True])
def test_model_authored_xss_fail_still_requires_the_verifier(attested) -> None:
    # The attestation flag cannot lift a report_finding claim: only a verifier tool reads it.
    finding = _finding(Verdict.FAIL, check="xss", reason_code="XSS_BROWSER_EXECUTION")
    assessment = _assess(finding, tool="report_finding", attested=attested, policy=ALL_RESERVED)
    assert assessment.producer_kind == "model"
    assert assessment.assurance_tier == "unassessed"
    assert assessment.reason_code == VERIFIER_REQUIRED
    assert effective_finding(finding, assessment).verdict is Verdict.REVIEW


def test_every_program_owned_xss_verdict_tool_is_in_the_xss_gate() -> None:
    """profiles/workers/xss_proof.json is the list of XSS tools a worker can call. Each of its
    deterministic verdict tools (xss_verify_*, xss_api_spa_verify) must be a gate verifier, or
    its attested outcome is demoted to VERIFIER_REQUIRED; the gate names no unlisted tool."""
    profile = json.loads((ROOT / "profiles/workers/xss_proof.json").read_text(encoding="utf-8"))
    listed = set(profile["allowed_tools"])
    verdict_tools = {
        name for name in listed
        if name.startswith("xss_verify_") or name == "xss_api_spa_verify"
    }
    gate_profile, gate_tools = VERIFIER_GATES["xss"]
    assert gate_profile == profile["id"] == "xss_proof"
    assert set(BUG24_XSS_VERIFIERS) <= verdict_tools
    assert verdict_tools == gate_tools
    assert verdict_tools <= VERIFIER_TOOLS


@pytest.mark.parametrize(
    ("check", "host_check"),
    [
        ("sqli", ""),
        ("SQL Injection (error based)", ""),  # renamed check, same family
        ("error-message-disclosure", "sqli"),  # host-assigned intent check decides first
        ("bola-idor", ""),
        ("stored_xss", ""),
        ("path_traversal", ""),
    ],
)
def test_reserved_family_requires_verifier(check: str, host_check: str) -> None:
    assessment = _assess(_finding(check=check), policy=ALL_RESERVED, host_check=host_check,
                         tool="custom_scanner")
    assert (assessment.assurance_tier, assessment.reason_code) == ("unassessed",
                                                                   VERIFIER_REQUIRED)
    assert assessment.proposed_verdict == "FAIL"


def test_ambiguous_family_is_review() -> None:
    for check, host in (("xss-or-sqli", ""), ("sqli", "xss")):
        assessment = _assess(_finding(check=check), host_check=host)
        assert assessment.reason_code == FAMILY_AMBIGUOUS
        assert assessment.assurance_tier == "unassessed"


def test_contract_mode_keeps_producer_not_admitted() -> None:
    contract = AssurancePolicy(contract_mode=True)
    for tool in ("report_finding", "api_verify_field_rule"):
        assessment = _assess(_finding(), tool=tool, policy=contract)
        assert assessment.reason_code == PRODUCER_NOT_ADMITTED
        assert assessment.proposed_verdict == "FAIL"
    # Other producers keep their path and still face the evidence gate.
    admitted = _assess(_finding(), tool="e2e_verdict", policy=contract)
    assert admitted.assurance_tier == "llm_assessed"
    assert admitted.producer_kind == "model_directed_rule"


@pytest.mark.parametrize("check", ["sqli", "xss", "bola", "file_download"])
def test_unreserved_specialist_family_admits_fail_only(check: str) -> None:
    passing = _assess(_finding(Verdict.PASS, check=check,
                               evidence=(EvidenceRef("h1", field="/response/status"),)))
    assert (passing.assurance_tier, passing.reason_code) == ("unassessed",
                                                             PASS_NOT_ADMISSIBLE_FOR_FAMILY)
    assert passing.proposed_verdict == "PASS"
    if check == "bola":
        return  # a BOLA FAIL also needs a cross-principal comparison (tested below)

    failing = _assess(_finding(check=check, target=f"{ORIGIN}/claimed/elsewhere"))
    assert failing.assurance_tier == "llm_assessed"
    # Scope comes from the decisive anchor, not from the model's target prose.
    assert [dict(anchor) for anchor in failing.derived_scope["anchors"]] == [
        {"context_ref": "", "method": "GET", "origin": ORIGIN, "path": "/items"}
    ]


def _bola_pair(first: dict, second: dict) -> FindingAssessment:
    return _assess(
        _finding(check="bola", evidence=(
            EvidenceRef("h1", field="/response/status"),
            EvidenceRef("h2", field="/response/body/text", quote='"owner": "alice"'),
        )),
        records={"h1": first, "h2": second},
    )


def test_bola_fail_needs_one_resource_under_distinct_context_handles() -> None:
    pair = _bola_pair(_record("h1", context_ref="ctx-a"), _record("h2", context_ref="ctx-b"))
    assert pair.assurance_tier == "llm_assessed"
    assert pair.derived_scope["claim_scope"] == "cross_principal_comparison"
    assert sorted(a["context_ref"] for a in pair.derived_scope["anchors"]) == ["ctx-a", "ctx-b"]
    assert LIMITATION_PRINCIPAL in effective_finding(_finding(check="bola"), pair).limitations
    # The query is compared normalized: parameter order does not make another resource.
    reordered = _bola_pair(
        _record("h1", context_ref="ctx-a", url=f"{ORIGIN}/items?id=1&view=full"),
        _record("h2", context_ref="ctx-b", url=f"{ORIGIN}/items?view=full&id=1"),
    )
    assert reordered.derived_scope["claim_scope"] == "cross_principal_comparison"
    # Repeated selectors in the same order, with another key moved around them.
    repeated = _bola_pair(
        _record("h1", context_ref="ctx-a", url=f"{ORIGIN}/items?id=1&id=2&view=full"),
        _record("h2", context_ref="ctx-b", url=f"{ORIGIN}/items?view=full&id=1&id=2"),
    )
    assert repeated.derived_scope["claim_scope"] == "cross_principal_comparison"


@pytest.mark.parametrize(
    ("first", "second"),
    [
        # one context only: the cross-principal claim has no second role
        (_record("h1", context_ref="ctx-a"), _record("h2", context_ref="ctx-a")),
        # a context handle the host did not record
        (_record("h1", context_ref="ctx-a"), _record("h2")),
        # two handles, unrelated requests: not comparable resources
        (_record("h1", context_ref="ctx-a"),
         _record("h2", context_ref="ctx-b", url=f"{ORIGIN}/profile")),
        (_record("h1", context_ref="ctx-a"),
         _record("h2", context_ref="ctx-b", method="POST")),
        # two handles, one path, different query-selected objects
        (_record("h1", context_ref="ctx-a", url=f"{ORIGIN}/items?id=1"),
         _record("h2", context_ref="ctx-b", url=f"{ORIGIN}/items?id=2")),
        (_record("h1", context_ref="ctx-a", url=f"{ORIGIN}/items?id=1"),
         _record("h2", context_ref="ctx-b", url=f"{ORIGIN}/items")),
        (_record("h1", context_ref="ctx-a", url=f"{ORIGIN}/items?id=1"),
         _record("h2", context_ref="ctx-b", url=f"{ORIGIN}/items?id=1&id=2")),
        # The reviewed case: a repeated object selector with its values reversed.
        (_record("h1", context_ref="ctx-a", url=f"{ORIGIN}/items?id=1&id=2"),
         _record("h2", context_ref="ctx-b", url=f"{ORIGIN}/items?id=2&id=1")),
        (_record("h1", context_ref="ctx-a", url=f"{ORIGIN}/items?id=1&v=x&id=2"),
         _record("h2", context_ref="ctx-b", url=f"{ORIGIN}/items?id=2&v=x&id=1")),
    ],
)
def test_unsupported_cross_principal_claim_is_review_not_a_scoped_disclosure(
    first: dict, second: dict
) -> None:
    assessment = _bola_pair(first, second)
    assert (assessment.assurance_tier, assessment.reason_code) == ("unassessed",
                                                                   COMPARISON_NOT_SUPPORTED)
    published = effective_finding(_finding(check="bola"), assessment)
    # The cross-principal row is not published as a FAIL under any narrowed scope.
    assert published.verdict is Verdict.REVIEW and assessment.derived_scope == {}
    single = _assess(_finding(check="bola"), records={"h1": _record("h1", context_ref="ctx-a")})
    assert single.reason_code == COMPARISON_NOT_SUPPORTED


@pytest.mark.parametrize(
    ("intent", "family"),
    [
        ({"profile_id": "xss_proof"}, "xss"),
        ({"profile_id": "sqli_proof"}, "sqli"),
        ({"profile_id": "bola_idor"}, "bola"),
        ({"profile_id": "file_download_proof"}, "file_download"),
        ({"profile_id": "general"}, ""),
        ({"profile_id": "general", "candidate_id": "xss-candidate-1"}, "xss"),
        ({"profile_id": "general", "bola_candidate_id": "api-1"}, "bola"),
        ({"profile_id": "general", "xss_chain": "reflected"}, "xss"),
        ({"profile_id": "sqli_proof", "bola_candidate_id": "api-1"}, AMBIGUOUS_FAMILY),
    ],
)
def test_host_family_comes_from_the_dispatched_work(intent: dict, family: str) -> None:
    assert host_family_for_intent(**intent) == family


def test_renamed_check_cannot_leave_the_host_assigned_family() -> None:
    renamed = _finding(check="input-handling-issue")  # an ordinary name, evidence would pass
    assert _assess(renamed).assurance_tier == "llm_assessed"
    reserved = _assess(renamed, policy=ALL_RESERVED, host_family="xss")
    assert (reserved.assurance_tier, reserved.reason_code) == ("unassessed", VERIFIER_REQUIRED)
    unreserved_pass = _assess(
        _finding(Verdict.PASS, check="input-handling-issue",
                 evidence=(EvidenceRef("h1", field="/response/status"),)),
        host_family="xss",
    )
    assert unreserved_pass.reason_code == PASS_NOT_ADMISSIBLE_FOR_FAMILY
    for host_family in (AMBIGUOUS_FAMILY, "ssrf"):
        assert _assess(renamed, host_family=host_family).reason_code == FAMILY_AMBIGUOUS
    assert _assess(_finding(check="sqli"), host_family="xss").reason_code == FAMILY_AMBIGUOUS


# --------------------------------------------------------------------------- evidence gate


@pytest.mark.parametrize(
    ("records", "successful"),
    [
        ({}, None),  # missing transaction
        ({"h1": _record("h1", status=None)}, None),  # no response
        ({"h1": _record("h1", error="BOLA_READ_EXACT_GRANT_REQUIRED")}, None),  # blocked
        ({"h1": _record("h1", error="connect failed")}, None),  # transport error
        ({"h1": _record("h1", timeout=True)}, None),
        ({"h1": _record("h1", synthetic=True)}, None),
        ({"h1": _record("h1", reference={"kind": "read_only_reference"})}, None),
        ({"h1": _record("h1", run_id="other-worker")}, None),
        ({"h1": _record("h2")}, None),  # stored under another transaction id
        ({"h1": _record("h1")}, {}),  # call was not a successful call of this worker
        ({"h1": _record("h1")}, {"h1": "http_extract"}),  # not an HTTP capture tool
        ({"h1": _record("h1", run_id="")}, None),  # an owner must be named, not assumed
        ({"h1": {k: v for k, v in _record("h1").items() if k != "run_id"}}, None),  # absent owner
        ({"h1": _record("h1", status=0)}, None),  # not an HTTP status
        ({"h1": _record("h1", status=600)}, None),
        ({"h1": _record("h1", status=100)}, None),  # interim 1xx is not a final response
        ({"h1": _record("h1", status=103)}, None),
        ({"h1": _record("h1", status=199)}, None),
        ({"h1": _record("h1", status=True)}, None),
        ({"h1": _record("h1", url="/items?id=1")}, None),  # request origin does not resolve
    ],
)
def test_evidence_gate_rejects_unlinked_or_unreal_responses(records, successful) -> None:
    assessment = _assess(_finding(), records=records, successful=successful)
    assert (assessment.assurance_tier, assessment.reason_code) == ("unassessed",
                                                                   EVIDENCE_NOT_LINKED)
    assert assessment.proposed_verdict == "FAIL"


def test_evidence_gate_other_refusals() -> None:
    assert _assess(_finding(evidence=())).reason_code == EVIDENCE_NOT_LINKED
    missing = _assess(_finding(missing_evidence=("second account",)))
    assert missing.reason_code == MISSING_EVIDENCE_DECLARED
    elsewhere = _assess(_finding(target="https://other.example/items"))
    assert elsewhere.reason_code == SUBJECT_MISMATCH
    # A subject the host cannot resolve is not skipped: relative, malformed or empty targets.
    for target in ("/items?id=1", "shop.example/items", "http://[::1", "", "items page"):
        unresolved = _assess(_finding(target=target))
        assert (unresolved.assurance_tier, unresolved.reason_code) == ("unassessed",
                                                                       SUBJECT_UNRESOLVED)
    no_policy_lookup = assess_finding(
        _finding(), policy=GENERAL, producer_tool="report_finding", producer_call_id="c",
        worker_run_id=WORKER, finding_index=0,
    )
    assert no_policy_lookup.reason_code == EVIDENCE_NOT_LINKED  # default deny


def test_real_denial_response_is_eligible_evidence() -> None:
    assessment = _assess(
        _finding(evidence=(EvidenceRef("h1", field="/response/status"),)),
        records={"h1": _record("h1", status=403, body="")},
    )
    assert assessment.assurance_tier == "llm_assessed"
    assert assessment.observation_form == "status_observation"


@pytest.mark.parametrize(
    ("ref", "record", "admitted", "form_or_code"),
    [
        (EvidenceRef("h1", field="/response/status"), _record("h1"), True,
         "status_observation"),
        (EvidenceRef("h1", field="/response/body/text", quote='"owner": "alice"'),
         _record("h1"), True, "quoted_body"),
        (EvidenceRef("h1", field="/response/headers/0/value", quote="application/json"),
         _record("h1"), True, "header_observation"),
        (EvidenceRef("h1", field="/response/headers"), _record("h1"), False,
         ABSENCE_PASS_NOT_ADMISSIBLE),
        (EvidenceRef("h1"), _record("h1"), False, WITNESS_NOT_ADMISSIBLE),
        (EvidenceRef("h1", field="/response/body/text", quote="not in body"), _record("h1"),
         False, WITNESS_NOT_ADMISSIBLE),
        (EvidenceRef("h1", field="/response/body/text", quote='"owner": "alice"'),
         _record("h1", truncated=True), False, WITNESS_NOT_ADMISSIBLE),
        (EvidenceRef("h1", field="/request/url", quote="items"), _record("h1"), False,
         EVIDENCE_NOT_LINKED),  # request context only: no observation of the response
        # The redaction sentinel is not a response value.
        (EvidenceRef("h1", field="/response/headers/0/value", quote="[masked]"),
         _record("h1", headers=[{"name": "Set-Cookie", "value": "[masked]"}]), False,
         WITNESS_NOT_ADMISSIBLE),
        (EvidenceRef("h1", field="/response/body/text", quote="[masked]"),
         _record("h1", body='{"token": "[masked]"}'), False, WITNESS_NOT_ADMISSIBLE),
        # Capture metadata is not a response value.
        (EvidenceRef("h1", field="/response/body/state", quote="captured"), _record("h1"),
         False, WITNESS_NOT_ADMISSIBLE),
        (EvidenceRef("h1", field="/execution/timeout", quote="false"), _record("h1"), False,
         WITNESS_NOT_ADMISSIBLE),
        (EvidenceRef("h1", field="/response/headers/7/value", quote="x"), _record("h1"), False,
         WITNESS_NOT_ADMISSIBLE),  # the cited field does not exist
    ],
)
def test_pass_needs_an_affirmative_host_checkable_observation(
    ref, record, admitted, form_or_code
) -> None:
    finding = _finding(Verdict.PASS, check="security-headers", evidence=(ref,))
    assessment = _assess(finding, records={"h1": record})
    if admitted:
        assert assessment.assurance_tier == "llm_assessed"
        assert assessment.reason_code == EVIDENCE_ADMITTED
        assert assessment.observation_form == form_or_code
        assert LIMITATION_CITED_SAMPLES in effective_finding(finding, assessment).limitations
    else:
        assert assessment.assurance_tier == "unassessed"
        assert assessment.reason_code == form_or_code
        assert effective_finding(finding, assessment).verdict is Verdict.REVIEW


def test_fail_may_rest_on_a_complete_container_absence_claim() -> None:
    finding = _finding(check="security-headers",
                       evidence=(EvidenceRef("h1", field="/response/headers"),))
    assessment = _assess(finding)
    assert (assessment.assurance_tier, assessment.observation_form) == ("llm_assessed",
                                                                       ABSENCE_CONTAINER)
    assert "호스트 미검증" in effective_finding(finding, assessment).limitations[-1]
    truncated = _assess(
        _finding(check="x", evidence=(EvidenceRef("h1", field="/response/body"),)),
        records={"h1": _record("h1", truncated=True)},
    )
    assert truncated.reason_code == WITNESS_NOT_ADMISSIBLE
    # A named container is resolved, not assumed: an omitted headers collection is no witness.
    omitted = _record("h1")
    del omitted["response"]["headers"]
    for field in ("/response/headers", "/response"):
        missing = _assess(_finding(check="security-headers",
                                   evidence=(EvidenceRef("h1", field=field),)),
                          records={"h1": omitted})
        assert (missing.assurance_tier, missing.reason_code) == ("unassessed",
                                                                 WITNESS_NOT_ADMISSIBLE)


@pytest.mark.parametrize(
    ("ref", "record"),
    [
        (EvidenceRef("h1"), _record("h1")),  # bare transaction ID
        (EvidenceRef("h1", field="/response/body/text", quote="not in body"), _record("h1")),
        (EvidenceRef("h1", field="/response/body/text", quote='"card": "4111"'),
         _record("h1", truncated=True)),  # matching quote, truncated body
        (EvidenceRef("h1", field="/response/body/text", quote='"card": "4111"'),
         _record("h1", body_state="omitted")),
        (EvidenceRef("h1", field="/response/headers/0/name"), _record("h1")),  # no quote
        # A redaction marker is never a witness: the marker itself, any part of it, or a
        # quote that runs into or across it.
        *(
            (EvidenceRef("h1", field="/response/body/text", quote=quote),
             _record("h1", body="token=[MASKED] owner=alice"))
            for quote in ("[MASKED]", "MASKED", "masked", "ASKE", "[MASK", "D]",
                          "token=[MASK", "] owner", "token=[MASKED] owner", "token= owner", " ")
        ),
        (EvidenceRef("h1", field="/response/body/text", quote="REDACTED"),
         _record("h1", body='{"note": "x [redacted] y"}')),
        # The reviewed case: the marker spelled with JSON escapes hides its content too.
        *(
            (EvidenceRef("h1", field="/response/body/text", quote=quote), _record("h1", body=body))
            for quote in ("MASKED", "[MASKED]", "ASKE", "MASKED]")
            for body in (
                '{"token": "\\u005bMASKED\\u005d", "owner": "alice"}',
                '{"token": "\\u005BMASKED]", "owner": "alice"}',
                '{"\\u005bMASKED\\u005d": "alice"}',
                'token=\\u005bMASKED\\u005d owner=alice',
            )
        ),
    ],
)
def test_fail_needs_a_material_witness_for_every_cited_response(ref, record) -> None:
    lone = _assess(_finding(evidence=(ref,)), records={"h1": record})
    assert (lone.assurance_tier, lone.reason_code) == ("unassessed", WITNESS_NOT_ADMISSIBLE)
    # A good reference beside it does not carry the failed one: nothing is silently dropped.
    beside = _assess(
        _finding(evidence=(EvidenceRef("h2", field="/response/status"), replace(ref))),
        records={"h1": record, "h2": _record("h2")},
    )
    assert (beside.assurance_tier, beside.reason_code) == ("unassessed", WITNESS_NOT_ADMISSIBLE)


def test_text_beside_a_redaction_marker_is_still_a_witness() -> None:
    for body, quotes in (
        ("token=[MASKED] owner=alice", ("owner=alice", "token=")),
        ('{"token": "\\u005bMASKED\\u005d", "owner": "alice"}', ("alice", '"owner": "alice"')),
        ('{"name": "caf\\u00e9 owner"}', ("café owner",)),  # escapes decode outside markers
    ):
        for quote in quotes:
            admitted = _assess(
                _finding(evidence=(EvidenceRef("h1", field="/response/body/text",
                                               quote=quote),)),
                records={"h1": _record("h1", body=body)},
            )
            assert (admitted.assurance_tier, admitted.observation_form) == (
                "llm_assessed", "quoted_body"), (body, quote)


def test_final_status_range_is_a_response_witness() -> None:
    for status in (200, 204, 302, 403, 500, 599):
        admitted = _assess(_finding(evidence=(EvidenceRef("h1", field="/response/status"),)),
                           records={"h1": _record("h1", status=status)})
        assert admitted.assurance_tier == "llm_assessed", status
    assert accepted_evidence_ids({"i1": _artifact((), (), records={
        "h1": _record("h1", status=103), "h2": _record("h2", status=200),
    })}) == ["collected-worker-1-h2"]


def test_a_quoted_directive_value_is_not_absence_wording() -> None:
    """The reviewed failure: 'none' inside a quoted CSP directive read as a missing header."""
    value = "script-src 'unsafe-inline'; object-src 'none'"
    record = _record("h1", headers=[{"name": "Content-Security-Policy", "value": value}])
    for title, quote in (
        (f"CSP header declares {value}", value),
        (f"Content-Security-Policy is {value}", "'unsafe-inline'"),
        ('CSP header is "default-src none" with unsafe-inline scripts', "'unsafe-inline'"),
        ("Cache-Control header is no-store only for HTML", value),
        ("Referrer-Policy header no-referrer-when-downgrade leaks the path", value),
    ):
        finding = replace(
            _finding(check="response-hardening", reason_code="HARDENING_GAP",
                     evidence=(EvidenceRef("h1", field="/response/headers/0/value",
                                           quote=quote),)),
            title=title,
        )
        admitted = _assess(finding, records={"h1": record})
        assert (admitted.assurance_tier, admitted.observation_form, admitted.reason_code) == (
            "llm_assessed", "header_observation", EVIDENCE_ADMITTED), title
    # The claim's own wording still decides: the same quote under an absence claim.
    body_quote = EvidenceRef("h1", field="/response/body/text", quote='"owner": "alice"')
    header_quote = EvidenceRef("h1", field="/response/headers/0/value", quote=value)
    for title in ("No CSP header", "CSP header was not set",
                  "CSP lacks object-src 'none'", "No object-src 'none' in the CSP header",
                  "Header X-Frame-Options isn't returned",
                  # the reviewed cases: unquoted "none" in the claim's prose
                  "None of the responses included a CSP header",
                  "CSP headers returned: none",
                  "CSP header allows unsafe-inline; object-src none"):
        # On body-only evidence, and on a quoted header value, the collection is required.
        for evidence in ((body_quote,), (header_quote,)):
            finding = replace(
                _finding(check="response-hardening", reason_code="HARDENING_GAP",
                         evidence=evidence),
                title=title,
            )
            refused = _assess(finding, records={"h1": record})
            assert (refused.assurance_tier, refused.reason_code) == (
                "unassessed", ABSENCE_COLLECTION_NOT_CITED), title
        cited = _assess(
            replace(finding, evidence=(body_quote,
                                       EvidenceRef("h1", field="/response/headers"))),
            records={"h1": record},
        )
        assert (cited.assurance_tier, cited.observation_form) == ("llm_assessed",
                                                                  ABSENCE_CONTAINER), title


def test_cited_references_are_accounted_for_by_role() -> None:
    finding = _finding(evidence=(
        EvidenceRef("h1", field="/response/body/text", quote='"card": "4111"'),
        EvidenceRef("h1", field="/request/url", quote="id=1"),
        EvidenceRef("x1"),  # another successful call, named as context only
    ))
    calls = {"h1": "http_request", "x1": "http_extract"}
    assessment = _assess(finding, successful=calls)
    assert assessment.assurance_tier == "llm_assessed"
    assert [(dict(r)["call_id"], dict(r)["role"], dict(r)["observation_form"])
            for r in assessment.decisive_evidence_refs] == [
        ("h1", "witness", "quoted_body"),
        ("h1", "request_context", "field_reference"),
        ("x1", "supplemental", ""),
    ]
    # The host cannot read a field or quote of a non-HTTP call, so such a claim is refused.
    claimed = replace(finding, evidence=(*finding.evidence[:2],
                                         EvidenceRef("x1", quote="admin panel")))
    assert _assess(claimed, successful=calls).reason_code == EVIDENCE_NOT_LINKED
    unexecuted = replace(finding, evidence=(*finding.evidence[:2], EvidenceRef("never-ran")))
    assert _assess(unexecuted, successful=calls).reason_code == EVIDENCE_NOT_LINKED


def test_absence_claim_is_bound_to_its_collection() -> None:
    """A claim that headers are missing is witnessed by the headers collection only."""
    body_quote = (EvidenceRef("h1", field="/response/body/text", quote='"owner": "alice"'),)
    for check, code in (("security-headers", "MISSING_SECURITY_HEADERS"),
                        ("missing-csp-header", "CSP"), ("x", "HEADER_ABSENT")):
        quoted = _assess(_finding(check=check, reason_code=code, evidence=body_quote))
        assert (quoted.assurance_tier, quoted.reason_code) == ("unassessed",
                                                               ABSENCE_COLLECTION_NOT_CITED)
        body_container = _assess(_finding(
            check=check, reason_code=code,
            evidence=(EvidenceRef("h1", field="/response/body"),),
        ))
        assert body_container.reason_code == ABSENCE_COLLECTION_NOT_CITED
        bound = _assess(_finding(
            check=check, reason_code=code,
            evidence=(*body_quote, EvidenceRef("h1", field="/response/headers")),
        ))
        assert (bound.assurance_tier, bound.observation_form) == ("llm_assessed",
                                                                  ABSENCE_CONTAINER)
    # The same claim worded only in the title, under a neutral check name and reason code.
    for title in ("Missing security headers", "Response without CSP header",
                  "X-Frame-Options header is absent",
                  # the reviewed cases
                  "No CSP header", "CSP header was not set",
                  "Content-Security-Policy not set", "HSTS is not sent",
                  "The response does not include a Strict-Transport-Security header",
                  "Header X-Content-Type-Options isn't returned", "No X-Frame-Options",
                  "Security headers were never configured"):
        titled = replace(
            _finding(check="response-hardening", reason_code="HARDENING_GAP",
                     evidence=body_quote),
            title=title,
        )
        refused = _assess(titled)
        assert (refused.assurance_tier, refused.reason_code) == (
            "unassessed", ABSENCE_COLLECTION_NOT_CITED), title
        # The body container is not the collection a header absence is claimed of.
        assert _assess(replace(titled, evidence=(EvidenceRef("h1", field="/response/body"),))
                       ).reason_code == ABSENCE_COLLECTION_NOT_CITED
        cited = _assess(replace(
            titled, evidence=(*body_quote, EvidenceRef("h1", field="/response/headers")),
        ))
        assert (cited.assurance_tier, cited.observation_form) == ("llm_assessed",
                                                                  ABSENCE_CONTAINER)
    for title in ("Card number in the response", "Server header discloses the version",
                  "Permissive CORS header reflects the origin"):
        affirmative = replace(_finding(check="response-hardening", reason_code="HARDENING_GAP",
                                       evidence=body_quote), title=title)
        assert _assess(affirmative).observation_form == "quoted_body", title
    # An absence that names no header needs some complete container, worded with "not".
    for title in ("Rate limit is not enforced", "Lockout never applied", "CSRF token absent"):
        unnamed = replace(_finding(check="hardening", reason_code="GAP", evidence=body_quote),
                          title=title)
        assert _assess(unnamed).reason_code == ABSENCE_COLLECTION_NOT_CITED, title
        assert _assess(replace(unnamed, evidence=(EvidenceRef("h1", field="/response/body"),))
                       ).observation_form == ABSENCE_CONTAINER
    # Another absence needs some complete container, and an affirmative claim needs none.
    assert _assess(_finding(check="rate-limit", reason_code="RATE_LIMIT_MISSING",
                            evidence=body_quote)).reason_code == ABSENCE_COLLECTION_NOT_CITED
    assert _assess(_finding(check="rate-limit", reason_code="RATE_LIMIT_MISSING",
                            evidence=(EvidenceRef("h1", field="/response"),))
                   ).assurance_tier == "llm_assessed"
    assert _assess(_finding(evidence=body_quote)).observation_form == "quoted_body"


@pytest.mark.parametrize("verdict", [Verdict.PASS, Verdict.FAIL])
@pytest.mark.parametrize("tool", ["report_finding", "sqli_verify", "e2e_verdict"])
def test_unsuccessful_or_synthetic_producer_output_is_never_admitted(verdict, tool) -> None:
    finding = _finding(verdict, check="sqli" if tool == "sqli_verify" else "exposure",
                       evidence=(EvidenceRef("h1", field="/response/status"),))
    ok = _assess(finding, tool=tool, attested=True)
    assert ok.assurance_tier in {"llm_assessed", "specialist_verifier"}
    failed = _assess(finding, tool=tool, attested=True, producer_succeeded=False)
    assert (failed.assurance_tier, failed.reason_code) == ("unassessed",
                                                           PRODUCER_OUTPUT_UNSUCCESSFUL)
    assert failed.proposed_verdict == verdict.value
    review = _assess(_finding(Verdict.REVIEW, check="sqli", reason_code="CONFLICTING"),
                     tool="sqli_verify", attested=True, producer_succeeded=False)
    assert (review.assurance_tier, review.observation_form) == ("unassessed", "")


# --------------------------------------------------------------------------- claim digest


def test_claim_digest_is_canonical_and_detects_tampering() -> None:
    finding = _finding(evidence=(EvidenceRef("h1", "note", "/response/status", ""),
                                 EvidenceRef("h2", "", "/response/body/text", "q")),
                       confirmed_impact="read card")
    canonical = json.dumps(
        ["sensitive-data-exposure", f"{ORIGIN}/items?id=1", "FAIL", "DATA_EXPOSED",
         [["h1", "/response/status", ""], ["h2", "/response/body/text", "q"]], "read card"],
        ensure_ascii=False, separators=(",", ":"),
    )
    assert claim_digest(finding) == hashlib.sha256(canonical.encode()).hexdigest()
    assert claim_digest(finding) == claim_digest(replace(finding))
    # Presentation text is not part of the claim.
    assert claim_digest(finding) == claim_digest(replace(finding, rationale="x", title="y"))
    for tampered in (
        replace(finding, target=f"{ORIGIN}/other"),
        replace(finding, verdict=Verdict.PASS),
        replace(finding, check="xss"),
        replace(finding, reason_code="OTHER"),
        replace(finding, confirmed_impact="dumped the database"),  # the impact assertion
        replace(finding, evidence=tuple(reversed(finding.evidence))),
        replace(finding, evidence=(finding.evidence[0], replace(finding.evidence[1], quote="Q"))),
    ):
        assert claim_digest(tampered) != claim_digest(finding)
    # The digest of a rewritten row still names the producer's original claim.
    rewritten = _assess(replace(finding, check="sqli", verdict=Verdict.PASS))
    assert rewritten.claim_digest == claim_digest(replace(finding, check="sqli",
                                                          verdict=Verdict.PASS))


# --------------------------------------------------------------------------- agent loop


class _Catalog:
    def get(self, name):
        return None

    def names(self):
        return ["http_request", "report_finding"]

    def schemas(self):
        return []


class _Sink:
    def __init__(self):
        self.findings = []

    def emit(self, event, **data):
        if event == "finding":
            self.findings.append(data["finding"])


class _Executor:
    def __init__(self, outputs):
        self.outputs = outputs

    def execute(self, call, context):
        produce = self.outputs.get(call.id)
        if produce is None:
            return ToolResult(call.id, call.name, ToolStatus.OK, "ok")
        return produce(call)


def _calls(*calls):
    return ModelResponse(Message("assistant", tool_calls=calls), FinishReason.TOOL_CALLS)


def _stop():
    return ModelResponse(Message("assistant", "done"), FinishReason.STOP)


LIMITS = LoopLimits(max_steps=6, max_tool_calls=40, repeat_call_limit=50)


def _finding_result(*findings, dispatched=None):
    def produce(call):
        return ToolResult(call.id, call.name, ToolStatus.OK,
                          json.dumps(asdict(findings[0])) if findings else "",
                          findings=findings, dispatched_spec=dispatched)
    return produce


def _run_loop(calls, outputs, *, policy=GENERAL, records=None, **loop_kw):
    records = records if records is not None else {"h1": _record("h1")}
    sink = _Sink()
    loop = AgentLoop(
        ScriptedClient([*(_calls(*batch) for batch in calls), _stop()]),
        _Catalog(), _Executor(outputs), sink, LIMITS,
        assurance_policy=policy, evidence_lookup=records.get, **loop_kw,
    )
    return loop.run("task", run_id=WORKER), sink


def test_loop_assesses_every_finding_without_changing_the_worker_findings() -> None:
    fail = _finding()
    sqli_pass = _finding(Verdict.PASS, check="sqli",
                         evidence=(EvidenceRef("h1", field="/response/status"),))
    result, sink = _run_loop(
        [(ToolCall("h1", "http_request", {"url": f"{ORIGIN}/items?id=1"}),),
         (ToolCall("f1", "report_finding", {}), ToolCall("f2", "report_finding", {}))],
        {"f1": _finding_result(fail), "f2": _finding_result(sqli_pass)},
    )
    # The worker's findings are the private settlement input and stay as produced.
    assert result.findings == (fail, sqli_pass)
    tiers = [(a.assurance_tier, a.reason_code, a.finding_index, a.producer_call_id)
             for a in result.assessments]
    assert tiers == [
        ("llm_assessed", EVIDENCE_ADMITTED, 0, "f1"),
        ("unassessed", PASS_NOT_ADMISSIBLE_FOR_FAMILY, 1, "f2"),
    ]
    # The emitted event is the finding as assessed, never the unadmitted proposal.
    assert sink.findings == [
        effective_finding(finding, assessment)
        for finding, assessment in zip(result.findings, result.assessments, strict=True)
    ]
    assert [f.verdict for f in sink.findings] == [Verdict.FAIL, Verdict.REVIEW]
    assert sink.findings[1].reason_code == PASS_NOT_ADMISSIBLE_FOR_FAMILY


@pytest.mark.parametrize(
    "produce",
    [
        lambda call, f: ToolResult(call.id, call.name, ToolStatus.ERROR, "boom", findings=(f,)),
        lambda call, f: ToolResult(call.id, call.name, ToolStatus.OK, "x", findings=(f,),
                                   synthetic=True),
        lambda call, f: ToolResult("other-call", call.name, ToolStatus.OK, "x", findings=(f,)),
    ],
)
def test_loop_fails_closed_on_unsuccessful_or_synthetic_producer_output(produce) -> None:
    fail = _finding()  # would be admitted on a successful producer output
    result, sink = _run_loop(
        [(ToolCall("h1", "http_request", {}),), (ToolCall("f1", "report_finding", {}),)],
        {"f1": lambda call: produce(call, fail)},
    )
    (assessment,) = result.assessments
    assert (assessment.assurance_tier, assessment.reason_code) == ("unassessed",
                                                                   PRODUCER_OUTPUT_UNSUCCESSFUL)
    assert [f.verdict for f in sink.findings] == [Verdict.REVIEW]


def test_loop_passes_the_host_family_into_admission() -> None:
    renamed = _finding(check="input-handling-issue")
    calls = [(ToolCall("h1", "http_request", {}),), (ToolCall("f1", "report_finding", {}),)]
    sink = _Sink()
    loop = AgentLoop(
        ScriptedClient([*(_calls(*batch) for batch in calls), _stop()]),
        _Catalog(), _Executor({"f1": _finding_result(renamed)}), sink, LIMITS,
        assurance_policy=ALL_RESERVED, evidence_lookup={"h1": _record("h1")}.get,
    )
    result = loop.run("task", run_id=WORKER, host_family="xss")
    assert [a.reason_code for a in result.assessments] == [VERIFIER_REQUIRED]
    assert sink.findings[0].verdict is Verdict.REVIEW


def test_loop_cannot_cite_a_finding_call_or_an_unexecuted_call_as_anchor() -> None:
    cite_finding = _finding(evidence=(EvidenceRef("f1"),))
    result, _ = _run_loop(
        [(ToolCall("f1", "report_finding", {}),), (ToolCall("f2", "report_finding", {}),)],
        {"f1": _finding_result(_finding(Verdict.REVIEW)), "f2": _finding_result(cite_finding)},
        records={"h1": _record("h1"), "f1": _record("f1")},
    )
    assert [a.reason_code for a in result.assessments] == ["DATA_EXPOSED", EVIDENCE_NOT_LINKED]


def test_loop_without_policy_keeps_the_legacy_result() -> None:
    sink = _Sink()
    loop = AgentLoop(
        ScriptedClient([_calls(ToolCall("f1", "report_finding", {})), _stop()]),
        _Catalog(), _Executor({"f1": _finding_result(_finding())}), sink, LIMITS,
    )
    result = loop.run("task", run_id=WORKER)
    assert result.assessments == ()
    assert result.findings == (_finding(),)


def test_loop_custom_verifier_name_without_trusted_dispatch_is_unattested() -> None:
    xss = _finding(check="xss", reason_code="XSS_BROWSER_EXECUTION")
    result, _ = _run_loop(
        [(ToolCall("h1", "http_request", {}),), (ToolCall("v1", "xss_verify_reflected", {}),)],
        {"v1": _finding_result(xss)},
        trusted_xss_verifiers=False,
    )
    assert result.verified_xss_executions == ()
    (assessment,) = result.assessments
    assert assessment.reason_code == VERIFIER_OUTCOME_UNATTESTED
    assert assessment.proposed_verdict == "FAIL"


ADMIN_STORED_IDS = ("b1", "w1", "r1", "o1")


def _admin_stored_run(*, trusted: bool):
    finding = _finding(
        Verdict.FAIL, check="xss", reason_code="XSS_BROWSER_EXECUTION",
        evidence=tuple(EvidenceRef(call_id) for call_id in ADMIN_STORED_IDS),
    )
    args = dict(zip(
        ("baseline_call_id", "write_call_id", "read_call_id", "observation_call_id"),
        ADMIN_STORED_IDS, strict=True,
    ))
    return _run_loop(
        [(ToolCall("b1", "http_request", {}), ToolCall("w1", "http_send", {}),
          ToolCall("r1", "http_request", {}),
          ToolCall("o1", "xss_browser_observe_admin_stored", {})),
         (ToolCall("v1", "xss_verify_admin_stored", args),)],
        {"v1": _finding_result(finding)},
        policy=ALL_RESERVED,
        records={call_id: _record(call_id) for call_id in ("b1", "w1", "r1")},
        trusted_xss_verifiers=trusted,
    )


def test_loop_attested_admin_stored_xss_fail_is_specialist() -> None:
    # BUG-24: the loop attested this FAIL, but the tool was missing from the XSS gate, so the
    # host read it as a model-directed rule and published REVIEW / VERIFIER_REQUIRED.
    result, _ = _admin_stored_run(trusted=True)
    assert [proof.verifier_tool_name for proof in result.verified_xss_executions] == [
        "xss_verify_admin_stored"
    ]
    (assessment,) = result.assessments
    assert (assessment.producer_kind, assessment.assurance_tier, assessment.reason_code) == (
        "verifier", "specialist_verifier", VERIFIER_ATTESTED
    )
    assert result.findings[0].verdict is Verdict.FAIL


def test_loop_untrusted_admin_stored_xss_fail_is_unattested() -> None:
    result, _ = _admin_stored_run(trusted=False)
    assert result.verified_xss_executions == ()
    (assessment,) = result.assessments
    assert (assessment.producer_kind, assessment.reason_code) == (
        "verifier", VERIFIER_OUTCOME_UNATTESTED
    )
    assert assessment.proposed_verdict == "FAIL"


# --------------------------------------------------------------------------- BUG-24b: API/SPA
# xss_api_spa_verify observes the browser in its own call. Its proof is the worker's earlier
# SPA surface observation and the two JSON GETs, in that order; its own call is never evidence.

SPA_IDS = ("s1", "h1", "h2")
SPA_ARGS = {"surface_call_id": "s1", "baseline_call_id": "h1", "probe_call_id": "h2"}
SPA_TARGET = "https://bank.example/#/support/notices"


def _spa_output(finding, *, observation="v1", **extra):
    """What xss_api_spa_verify shows the model: the finding plus its API/SPA fields."""
    def produce(call):
        content = {**asdict(finding), "observation_call_id": observation,
                   "display_url": finding.target, "browser_error_type": "",
                   "browser_diagnostics": [], **extra}
        return ToolResult(call.id, call.name, ToolStatus.OK, json.dumps(content),
                          findings=(finding,))
    return produce


def _spa_run(*, evidence=SPA_IDS, verdict=Verdict.FAIL, order=("s1", "h1", "h2"),
             tools=None, args=SPA_ARGS, output=None, policy=ALL_RESERVED, trusted=True,
             surface_url=SPA_TARGET):
    tools = tools or {"s1": "xss_spa_inspect", "h1": "http_request", "h2": "http_request"}
    # The SPA route the surface call observed (its display_url argument).
    call_args = {"s1": {"display_url": surface_url}}
    finding = _finding(
        verdict, check="xss", target=SPA_TARGET,
        reason_code="XSS_BROWSER_EXECUTION" if verdict is Verdict.FAIL else "XSS_NOT_EXECUTED",
        evidence=tuple(EvidenceRef(call_id) for call_id in evidence),
    )
    return _run_loop(
        [tuple(ToolCall(call_id, tools[call_id], call_args.get(call_id, {})) for call_id in order),
         (ToolCall("v1", "xss_api_spa_verify", dict(args)),)],
        {"v1": (output or _spa_output)(finding)},
        policy=policy, trusted_xss_verifiers=trusted,
        records={"h1": _record("h1"), "h2": _record("h2")},
    )


def test_loop_attests_an_api_spa_xss_fail_as_specialist() -> None:
    result, sink = _spa_run()
    assert result.verified_xss_executions == (
        VerifiedXssExecution("v1", "xss_api_spa_verify", 0, SPA_IDS),
    )
    (assessment,) = result.assessments
    assert (assessment.producer_kind, assessment.assurance_tier, assessment.reason_code) == (
        "verifier", "specialist_verifier", VERIFIER_ATTESTED
    )
    assert [f.verdict for f in sink.findings] == [Verdict.FAIL]


@pytest.mark.parametrize("change", [
    # The live shape of run 73611f85 before BUG-24b: the finding also cites the verifier's own
    # call, which is never an evidence ID.
    {"evidence": ("s1", "h1", "h2", "v1")},
    {"evidence": ("h1", "h2")},  # the surface observation is missing
    {"evidence": ("s1", "h2", "h1")},  # the right calls in another order
    {"evidence": ("s1", "h1", "h3")},  # a call the arguments do not name
    {"args": {**SPA_ARGS, "probe_call_id": "h1"}},  # baseline and probe are one call
    {"order": ("s1", "h2", "h1")},  # the probe GET ran before the baseline GET
    {"order": ("h1", "s1", "h2")},  # the baseline GET ran before the surface was seen
    {"tools": {"s1": "http_request", "h1": "http_request", "h2": "http_request"}},
    {"tools": {"s1": "xss_spa_inspect", "h1": "xss_browser_observe", "h2": "http_request"}},
    {"output": lambda f: _spa_output(f, observation="s1")},  # not this call's observation
    {"output": lambda f: _spa_output(f, verdict="PASS")},  # the model saw another verdict
    {"output": lambda f: _spa_output(f, extra="x")},  # an output field the tool never writes
    {"output": _finding_result},  # no observation ID at all
    {"verdict": Verdict.PASS},  # the tool never writes a PASS; a fabricated one stays REVIEW
    {"trusted": False},  # the name alone, without the code-owned registry
], ids=lambda change: "-".join(f"{key}={value}" for key, value in change.items())[:60])
def test_loop_api_spa_fail_closes_on_unlinked_or_fabricated_proof(change) -> None:
    result, sink = _spa_run(**change)
    assert result.verified_xss_executions == ()
    (assessment,) = result.assessments
    assert (assessment.producer_kind, assessment.reason_code) == (
        "verifier", VERIFIER_OUTCOME_UNATTESTED
    )
    assert assessment.reason_code != VERIFIER_REQUIRED
    assert [f.verdict for f in sink.findings] == [Verdict.REVIEW]


def test_model_finding_cannot_cite_the_api_spa_verifier_call() -> None:
    # The verifier's call is a verdict, not evidence. A model FAIL that cites it next to the
    # captured GET is not linked, even in a run that reserves no family.
    cited = _finding(check="xss", reason_code="XSS_BROWSER_EXECUTION",
                     evidence=(EvidenceRef("h1", field="/response/status"), EvidenceRef("v1")))
    spa = _finding(check="xss", target=SPA_TARGET, reason_code="XSS_BROWSER_EXECUTION",
                   evidence=tuple(EvidenceRef(call_id) for call_id in SPA_IDS))
    result, _ = _run_loop(
        [(ToolCall("s1", "xss_spa_inspect", {"display_url": SPA_TARGET}),
          ToolCall("h1", "http_request", {}), ToolCall("h2", "http_request", {})),
         (ToolCall("v1", "xss_api_spa_verify", dict(SPA_ARGS)),),
         (ToolCall("f1", "report_finding", {}),)],
        {"v1": _spa_output(spa), "f1": _finding_result(cited)},
        trusted_xss_verifiers=True, records={"h1": _record("h1"), "h2": _record("h2")},
    )
    assert [a.reason_code for a in result.assessments] == [VERIFIER_ATTESTED, EVIDENCE_NOT_LINKED]


# The real chain: xss_spa_inspect and xss_api_spa_verify run through the real registry,
# executor (with the Policy Guard) and loop; engine finalization and SQLite settlement read
# the worker artifact. Scripted: the browser observer and the JSON API (an http_request
# fixture that records a captured GET for its call ID).
SPA_ORIGIN = "https://bank.example"
SPA_DISPLAY = SPA_ORIGIN + "/#/support/notices"
SPA_MARKER = "Marker123456"
SPA_PROBE_ID = "__xss_probe_0123456789ab"
SPA_RUN = "run-spa"
SPA_INTENT = IntentTask("i1", "xss", "task", SPA_DISPLAY, (), 3, 3, profile_id="xss_proof")


def _spa_browser(*, executes: bool):
    """A browser that shows one input and button, and runs the probe when told to."""
    def observe(request: BrowserObservationRequest) -> BrowserObservationResult:
        controls = request.inspect_visible_controls
        api_body = json.dumps({"keyword": request.observed_value})
        executed = executes and request.observed_value == _probe_value(SPA_PROBE_ID)
        digest = hashlib.sha256(api_body.encode()).hexdigest()
        return BrowserObservationResult(
            observation_complete=True, render_mode="html" if executed else "text",
            literal_value_visible=True, dom_element_created=executed, probe_executed=executed,
            reproduced_after_reload=True, probe_before_render=None,
            probe_after_render=1 if executed else None,
            probe_after_reload=1 if executed else None,
            requests_seen=4, observation_window_ms=1500, blocked_requests=0,
            visible_inputs=(("a" * 64, "text", "Search"),) if controls else (),
            visible_buttons=(("b" * 64, "button", "Search"),) if controls else (),
            api_get_count=1, api_status=200, api_body_sha256=digest,
            api_reload_get_count=1, api_reload_status=200, api_reload_body_sha256=digest,
            api_execution_before_click=False, api_reload_execution_before_click=False,
            api_execution_after_response=executed,
            api_reload_execution_after_response=executed,
        )
    return observe


def _spa_capture(store: TransactionStore):
    """http_request fixture: one captured, unauthenticated GET per call (its JSON echoes q)."""
    def handler(arguments, context: ToolContext) -> ToolOutput:
        time.sleep(0.002)  # the verifier requires surface < baseline < probe send times
        url = arguments["url"]
        if url.endswith(".js"):
            media, body = "application/javascript", 'const route="/support/notices";'
        else:
            keyword = unquote_plus(url.split("keyword=", 1)[1])
            media, body = "application/json", json.dumps({"keyword": keyword})
        store.add(context.run_id, {
            "run_id": context.run_id, "transaction_id": context.call_id,
            "request": {"method": "GET", "url": url, "auth_context_id": "", "headers": []},
            "response": {"status": 200, "headers": [{"name": "Content-Type", "value": media}],
                         "body": {"state": "captured", "truncated": False, "text": body}},
            "execution": {"error": None, "timeout": False, "redirects": [],
                          "sent_at": datetime.now(UTC).isoformat()},
        })
        return ToolOutput(json.dumps({"status": 200}))
    return ToolSpec(name="http_request", description="", handler=handler, url_params=("url",),
                    parameters={"type": "object", "properties": {"url": {"type": "string"}},
                                "required": ["url"], "additionalProperties": False})


def _spa_chain(*, trusted: bool = True, executes: bool = True):
    """One worker run of the API/SPA chain; returns the loop result and the worker artifact."""
    store, observations = TransactionStore(), XssObservationStore()
    observer = _spa_browser(executes=executes)
    policy = PolicyConfig(allowed_hosts=("bank.example",),
                          repeat_safe_get_targets=(SPA_ORIGIN + "/",))
    probe_url = (SPA_ORIGIN + "/api/notices?keyword="
                 + quote_plus(_probe_value(SPA_PROBE_ID), safe=""))
    registry = ToolRegistry()
    for spec in (
        _spa_capture(store),
        xss_spa_inspect_tool(store, observations, observer, policy=policy),
        xss_api_spa_verify_tool(
            store, observations, observer, policy=policy,
            repeat_safe_target_check=lambda url: url.startswith(SPA_ORIGIN + "/api/notices?"),
        ),
    ):
        registry.register(spec)
    calls = [
        (ToolCall("js", "http_request", {"url": SPA_ORIGIN + "/assets/app.js"}),),
        (ToolCall("s1", "xss_spa_inspect", {"source_call_id": "js", "display_url": SPA_DISPLAY}),),
        (ToolCall("h1", "http_request",
                  {"url": SPA_ORIGIN + "/api/notices?keyword=" + SPA_MARKER}),),
        (ToolCall("h2", "http_request", {"url": probe_url}),),
        (ToolCall("v1", "xss_api_spa_verify", {
            **SPA_ARGS, "marker": SPA_MARKER, "parameter": "keyword",
            "probe_id": SPA_PROBE_ID, "input_index": 0, "button_index": 0,
        }),),
    ]
    loop = AgentLoop(
        ScriptedClient([*(_calls(*batch) for batch in calls), _stop()]),
        registry, DefaultToolExecutor(registry, DefaultPolicyGuard(policy), ToolLimits()),
        _Sink(), LIMITS, assurance_policy=ALL_RESERVED,
        evidence_lookup=lambda call_id: store.record(WORKER, call_id),
        trusted_xss_verifiers=trusted,
    )
    result = loop.run("task", run_id=WORKER)
    order = [call.id for (call,) in calls]
    tools = {call.id: call.name for (call,) in calls}
    artifact = WorkerExecutionArtifact(
        intent_id="i1", worker_run_id=WORKER, result=result, log_path="", transactions_path="",
        summary=IntentExecutionSummary(
            intent_id="i1", worker_run_id=WORKER, round_index=1, intent="xss",
            target=SPA_DISPLAY, stop_reason=result.stop_reason, final_text="", steps=1,
            tool_calls=len(order),
            tool_activities=tuple(
                ToolActivitySummary(call_id=c, tool_name=tools[c], status=ToolStatus.OK)
                for c in order
            ),
            findings=result.findings,
            evidence_ids=tuple(c for c in order if c != "v1"),
        ),
        masked_transactions=store.records(WORKER),
    )
    return result, artifact


def _spa_settle(tmp_path: Path, artifact, snapshots) -> dict:
    spec = ObjectiveSpec("Confirm SPA XSS", metadata={"goal_kind": "xss_execution"})
    store = SettlementStore(tmp_path / "settlement.sqlite3")
    store.start(SPA_RUN, spec.criteria)
    store.collect_outputs(SPA_RUN, spec.criteria, {artifact.intent_id: artifact}, snapshots)
    return store.settle(SPA_RUN, "completed", "planner_completed")


def test_api_spa_fail_is_attested_finalized_and_settled_end_to_end(tmp_path: Path) -> None:
    result, artifact = _spa_chain()
    (finding,) = result.findings
    assert (finding.verdict, finding.reason_code) == (Verdict.FAIL, "XSS_BROWSER_EXECUTION")
    assert [ref.call_id for ref in finding.evidence] == list(SPA_IDS)
    assert result.verified_xss_executions == (
        VerifiedXssExecution("v1", "xss_api_spa_verify", 0, SPA_IDS),
    )
    (candidate,) = result.assessments
    assert (candidate.assurance_tier, candidate.reason_code) == (
        "specialist_verifier", VERIFIER_ATTESTED)
    # Engine finalization: the settlement proof predicate accepts this exact occurrence.
    acc = _RunAccumulator(SPA_RUN, ObjectiveSpec("objective"), ALL_RESERVED)
    (row,) = acc.record_findings_and_snapshots(SPA_INTENT, artifact, revalidator=None)
    assert (row.finding.verdict, row.assessment.assurance_tier, row.assessment.reason_code,
            row.assessment.producer_tool) == (
        Verdict.FAIL, "specialist_verifier", VERIFIER_ATTESTED, "xss_api_spa_verify")
    # Settlement: the verifier row, and the XSS goal achieved in a real SQLite store.
    assert verified_xss_rows(SPA_RUN, {"i1": artifact}, acc.snapshots) == [(WORKER, "v1")]
    assert _spa_settle(tmp_path, artifact, acc.snapshots)["objective_outcome"] == "achieved"


def test_api_spa_fail_without_trusted_dispatch_is_never_settled(tmp_path: Path) -> None:
    # Paired: the same real chain, the verifier not handed to the loop as trusted.
    result, artifact = _spa_chain(trusted=False)
    assert [f.verdict for f in result.findings] == [Verdict.FAIL]
    assert result.verified_xss_executions == ()
    acc = _RunAccumulator(SPA_RUN, ObjectiveSpec("objective"), ALL_RESERVED)
    (row,) = acc.record_findings_and_snapshots(SPA_INTENT, artifact, revalidator=None)
    assert (row.finding.verdict, row.assessment.reason_code) == (
        Verdict.REVIEW, VERIFIER_OUTCOME_UNATTESTED)
    assert verified_xss_rows(SPA_RUN, {"i1": artifact}, acc.snapshots) == []
    assert _spa_settle(tmp_path, artifact, acc.snapshots)["objective_outcome"] == "incomplete"


def test_api_spa_review_without_execution_is_not_a_proof() -> None:
    result, artifact = _spa_chain(executes=False)
    assert [(f.verdict, f.reason_code) for f in result.findings] == [
        (Verdict.REVIEW, "XSS_API_SPA_EVIDENCE_INCOMPLETE")]
    assert result.verified_xss_executions == ()
    acc = _RunAccumulator(SPA_RUN, ObjectiveSpec("objective"), ALL_RESERVED)
    acc.record_findings_and_snapshots(SPA_INTENT, artifact, revalidator=None)
    assert verified_xss_rows(SPA_RUN, {"i1": artifact}, acc.snapshots) == []


def _spa_tampered(artifact, *, proof=None, activities=None, records=None, evidence_ids=None):
    result = artifact.result
    summary = artifact.summary
    return replace(
        artifact,
        result=replace(result, verified_xss_executions=proof or result.verified_xss_executions),
        summary=replace(
            summary,
            tool_activities=activities or summary.tool_activities,
            evidence_ids=evidence_ids if evidence_ids is not None else summary.evidence_ids,
        ),
        masked_transactions=records or artifact.masked_transactions,
    )


def _activities(*pairs):
    return tuple(ToolActivitySummary(call_id=c, tool_name=t, status=ToolStatus.OK)
                 for c, t in pairs)


def _foreign_baseline(records):
    moved = json.loads(json.dumps(records["h1"]))
    moved["request"]["url"] = "https://other.example/api/notices?keyword=" + SPA_MARKER
    return {**records, "h1": moved}


@pytest.mark.parametrize("tamper", [
    # The verifier's own call cited as evidence (the pre-BUG-24b proof shape).
    lambda a: _spa_tampered(a, proof=(VerifiedXssExecution(
        "v1", "xss_api_spa_verify", 0, (*SPA_IDS, "v1")),)),
    # A prior call missing from the worker's evidence IDs.
    lambda a: _spa_tampered(a, evidence_ids=("js", "s1", "h2")),
    # The surface observation recorded as another tool.
    lambda a: _spa_tampered(a, activities=_activities(
        ("js", "http_request"), ("s1", "http_request"), ("h1", "http_request"),
        ("h2", "http_request"), ("v1", "xss_api_spa_verify"))),
    # The probe GET executed before the baseline GET.
    lambda a: _spa_tampered(a, activities=_activities(
        ("js", "http_request"), ("s1", "xss_spa_inspect"), ("h2", "http_request"),
        ("h1", "http_request"), ("v1", "xss_api_spa_verify"))),
    # The verifier executed before its probe GET.
    lambda a: _spa_tampered(a, activities=_activities(
        ("js", "http_request"), ("s1", "xss_spa_inspect"), ("h1", "http_request"),
        ("v1", "xss_api_spa_verify"), ("h2", "http_request"))),
    # A baseline GET on another origin than the displayed SPA route.
    lambda a: _spa_tampered(a, records=_foreign_baseline(a.masked_transactions)),
    # The proof names another verifier tool than the activity record.
    lambda a: _spa_tampered(a, proof=(VerifiedXssExecution(
        "v1", "xss_verify_dom", 0, SPA_IDS),)),
], ids=["self-cited", "not-evidence", "surface-tool", "probe-first", "verifier-early",
        "foreign-origin", "tool-mismatch"])
def test_settlement_rejects_an_api_spa_proof_it_cannot_reconstruct(tamper) -> None:
    _result, artifact = _spa_chain()
    acc = _RunAccumulator(SPA_RUN, ObjectiveSpec("objective"), ALL_RESERVED)
    acc.record_findings_and_snapshots(SPA_INTENT, artifact, revalidator=None)
    # Paired: the untampered artifact is a proof with the same snapshots.
    assert verified_xss_rows(SPA_RUN, {"i1": artifact}, acc.snapshots) == [(WORKER, "v1")]
    assert verified_xss_rows(SPA_RUN, {"i1": tamper(artifact)}, acc.snapshots) == []


# --------------------------------------------------------------------------- BUG-24b review
# Astra 6.2 review of 7cdd4a9: four ways the API/SPA proof could still diverge from the claim
# engine finalization publishes. Each case is paired with the accepted artifact or run.

SPA_OTHER_ROUTE = SPA_ORIGIN + "/#/support/other"


def _spa_settle_in(path: Path, artifact, snapshots) -> dict:
    path.mkdir()
    return _spa_settle(path, artifact, snapshots)


def _spa_snapshots(artifact):
    acc = _RunAccumulator(SPA_RUN, ObjectiveSpec("objective"), ALL_RESERVED)
    rows = acc.record_findings_and_snapshots(SPA_INTENT, artifact, revalidator=None)
    return rows, acc.snapshots


def test_settlement_binds_the_attested_api_spa_claim(tmp_path: Path) -> None:
    # Only the SPA route of the finding changes after the loop attested it. Finalization sees
    # another claim than the bound candidate; settlement must not prove it either.
    _result, artifact = _spa_chain()
    (finding,) = artifact.result.findings
    moved_finding = replace(finding, target=SPA_OTHER_ROUTE)
    moved = replace(
        artifact,
        result=replace(artifact.result, findings=(moved_finding,)),
        summary=replace(artifact.summary, findings=(moved_finding,)),
    )
    (row,), snapshots = _spa_snapshots(moved)
    assert (row.finding.verdict, row.assessment.reason_code) == (
        Verdict.REVIEW, ASSESSMENT_BINDING_MISMATCH)
    assert {snap.finding_target for snap in snapshots} == {SPA_OTHER_ROUTE}
    assert verified_xss_rows(SPA_RUN, {"i1": moved}, snapshots) == []
    assert _spa_settle_in(tmp_path / "moved", moved, snapshots)["objective_outcome"] == (
        "incomplete")
    # A candidate rebound to the moved claim by anyone but the loop names another producer
    # call, so it is no binding either.
    (candidate,) = artifact.result.assessments
    forged = replace(moved, result=replace(moved.result, assessments=(
        replace(candidate, claim_digest=claim_digest(moved_finding), producer_call_id="s1"),)))
    assert verified_xss_rows(SPA_RUN, {"i1": forged}, snapshots) == []
    # Paired: the attested claim itself is finalized and settled.
    (row,), snapshots = _spa_snapshots(artifact)
    assert row.assessment.reason_code == VERIFIER_ATTESTED
    assert verified_xss_rows(SPA_RUN, {"i1": artifact}, snapshots) == [(WORKER, "v1")]
    assert _spa_settle_in(tmp_path / "attested", artifact, snapshots)["objective_outcome"] == (
        "achieved")


def _unlinked(snapshots, call_id, **changes):
    return [replace(snap, **changes) if snap.call_id == call_id else snap for snap in snapshots]


@pytest.mark.parametrize("call_id, changes", [
    ("h1", {"transaction_id": "", "masked_transaction": {}}),  # cleared baseline link
    ("h2", {"transaction_id": "", "masked_transaction": {}}),  # cleared probe link
    ("h2", {"masked_transaction": {}}),  # a link with no stored transaction
    ("h2", {"transaction_id": "h1"}),  # linked to another call's transaction
], ids=["baseline-cleared", "probe-cleared", "probe-empty-record", "probe-mislinked"])
def test_settlement_requires_linked_api_spa_http_snapshots(tmp_path: Path, call_id, changes):
    _result, artifact = _spa_chain()
    _rows, snapshots = _spa_snapshots(artifact)
    # Paired: the built snapshots link both GETs to their captured transactions.
    assert verified_xss_rows(SPA_RUN, {"i1": artifact}, snapshots) == [(WORKER, "v1")]
    unlinked = _unlinked(snapshots, call_id, **changes)
    assert verified_xss_rows(SPA_RUN, {"i1": artifact}, unlinked) == []
    assert _spa_settle_in(tmp_path / "unlinked", artifact, unlinked)["objective_outcome"] == (
        "incomplete")


def _malformed_target(artifact, snapshots):
    # The claim and every snapshot name a target urlsplit cannot parse; the loop's candidate
    # is rebound to it so that only the URL check can reject it.
    (finding,) = artifact.result.findings
    bad = replace(finding, target="https://[bank.example/#/support/notices")
    (candidate,) = artifact.result.assessments
    result = replace(artifact.result, findings=(bad,),
                     assessments=(replace(candidate, claim_digest=claim_digest(bad)),))
    return (replace(artifact, result=result),
            [replace(snap, finding_target=bad.target) for snap in snapshots])


def _malformed_record_url(artifact, snapshots):
    records = json.loads(json.dumps(artifact.masked_transactions))
    records["h1"]["request"]["url"] = "https://[bank.example/api/notices?keyword=" + SPA_MARKER
    return replace(artifact, masked_transactions=records), snapshots


def _malformed_port(artifact, snapshots):
    records = json.loads(json.dumps(artifact.masked_transactions))
    records["h2"]["request"]["url"] = "https://bank.example:99999/api/notices?keyword=x"
    return replace(artifact, masked_transactions=records), snapshots


@pytest.mark.parametrize("malform", [_malformed_target, _malformed_record_url, _malformed_port],
                         ids=["finding-target", "baseline-url", "probe-port"])
def test_settlement_rejects_malformed_api_spa_urls_without_raising(tmp_path: Path, malform):
    _result, artifact = _spa_chain()
    _rows, snapshots = _spa_snapshots(artifact)
    # Paired: the well-formed artifact is a proof.
    assert verified_xss_rows(SPA_RUN, {"i1": artifact}, snapshots) == [(WORKER, "v1")]
    bad, bad_snapshots = malform(artifact, snapshots)
    assert verified_xss_rows(SPA_RUN, {"i1": bad}, bad_snapshots) == []
    assert _spa_settle_in(tmp_path / "bad", bad, bad_snapshots)["objective_outcome"] == (
        "incomplete")


# Astra 6.2 review of 6878f44: urlsplit keeps a space or an invisible format character inside
# the host and silently drops tabs and newlines, so a claim and its GETs that all name the
# same malformed host resolved to one "origin" and settled as a proof.

@pytest.mark.parametrize("url", [
    "https://bad host/api",
    "https://bad\thost/api",  # urlsplit would read badhost
    "https://bad\nhost/api",
    "https://bank.example\r/api",
    " https://bank.example/api",  # urlsplit would strip the leading space
    "https://bad\u00a0host/api",  # no-break space
    "https://bank\u200b.example/api",  # zero-width space (a format character)
    "https://bank.example\x00/api",
    "https://bank.example\x7f/api",
    "https://user name@bank.example/api",
    "https://bad<host>/api",
    "https://bank.example:8 443/api",
], ids=repr)
def test_origin_rejects_whitespace_and_controls_in_the_authority(url) -> None:
    assert _origin(url) is None


@pytest.mark.parametrize("url, origin", [
    ("https://Bank.Example/api", "https://bank.example"),
    ("https://bank.example:443/api", "https://bank.example"),
    ("http://bank.example:8080", "http://bank.example:8080"),
    ("https://[::1]:8443/api", "https://::1:8443"),
    ("https://bank.example/#/support/notices", "https://bank.example"),
    # Outside the authority a space is not part of the origin.
    ("https://bank.example/api?keyword=a b", "https://bank.example"),
])
def test_origin_accepts_well_formed_authorities(url, origin) -> None:
    # Paired: an implementation that rejects every URL fails here.
    assert _origin(url) == origin


def _swap_host(url: str, host: str) -> str:
    assert url.startswith(SPA_ORIGIN)
    return "https://" + host + url[len(SPA_ORIGIN):]


def _rehosted(artifact, snapshots, host):
    """The claim, both captured GETs and every snapshot consistently name another host."""
    (finding,) = artifact.result.findings
    moved = replace(finding, target=_swap_host(finding.target, host))
    (candidate,) = artifact.result.assessments
    result = replace(artifact.result, findings=(moved,),
                     assessments=(replace(candidate, claim_digest=claim_digest(moved)),))
    records = json.loads(json.dumps(artifact.masked_transactions))
    for record in records.values():
        record["request"]["url"] = _swap_host(record["request"]["url"], host)

    def rehost(snap):
        record = json.loads(json.dumps(snap.masked_transaction))
        if isinstance(record.get("request"), dict):
            record["request"]["url"] = _swap_host(record["request"]["url"], host)
        return replace(snap, finding_target=moved.target, masked_transaction=record)

    return (replace(artifact, result=result, masked_transactions=records),
            [rehost(snap) for snap in snapshots])


@pytest.mark.parametrize("host", ["bad host", "bad\thost", "bank\u200b.example"],
                         ids=["space", "tab", "zero-width"])
def test_settlement_rejects_an_api_spa_proof_on_a_malformed_host(tmp_path: Path, host):
    _result, artifact = _spa_chain()
    _rows, snapshots = _spa_snapshots(artifact)
    # Paired: the same rewrite to a well-formed host is still a proof, so only the host
    # syntax decides the case below.
    good, good_snapshots = _rehosted(artifact, snapshots, "bank2.example")
    assert verified_xss_rows(SPA_RUN, {"i1": good}, good_snapshots) == [(WORKER, "v1")]
    assert _spa_settle_in(tmp_path / "good", good, good_snapshots)["objective_outcome"] == (
        "achieved")
    bad, bad_snapshots = _rehosted(artifact, snapshots, host)
    assert verified_xss_rows(SPA_RUN, {"i1": bad}, bad_snapshots) == []
    assert _spa_settle_in(tmp_path / "bad", bad, bad_snapshots)["objective_outcome"] == (
        "incomplete")


# Astra 6.2 review of 18e48c2: a host with a colon skipped the name-character check on the
# assumption that urlsplit had validated it as IPv6, but urlsplit also admits bracketed
# IPvFuture text ("v1." and then anything) and an IPv6 zone ID with any punctuation in it.
# Only a plain IPv6 address may carry a colon in the host.

_BAD_BRACKETED_HOSTS = [
    "[v1.bad!host]",  # IPvFuture without a colon: the name-character check rejects it
    "[v1.a:b!c]",  # IPvFuture with a colon
    "[v7.x:y]",
    "[v1.:]",
    "[fe80::1%25bad!x]",  # zone ID with punctuation
    "[fe80::1%25eth0]",  # a zone ID names a local interface, not a remote origin
]


@pytest.mark.parametrize("host", _BAD_BRACKETED_HOSTS)
def test_origin_rejects_ipvfuture_and_zoned_bracketed_hosts(host) -> None:
    assert _origin(f"https://{host}/api") is None


@pytest.mark.parametrize("url, origin", [
    ("https://[::1]/api", "https://::1"),
    ("https://[2001:db8::1]:8443/api", "https://2001:db8::1:8443"),
    ("https://[2001:DB8::1]/api", "https://2001:db8::1"),
    ("https://[::ffff:192.0.2.1]/api", "https://::ffff:192.0.2.1"),
])
def test_origin_accepts_ipv6_literals(url, origin) -> None:
    # Paired: an implementation that rejects every colon-bearing host fails here.
    assert _origin(url) == origin


@pytest.mark.parametrize("bad, good", [
    ("[v1.a:b!c]", "[::1]"),
    ("[v1.bad!host]", "[::1]"),
    ("[fe80::1%25bad!x]", "[2001:db8::1]:8443"),
], ids=["ipvfuture-colon", "ipvfuture", "zone-id"])
def test_settlement_rejects_an_api_spa_proof_on_a_bracketed_non_ipv6_host(
        tmp_path: Path, bad, good):
    _result, artifact = _spa_chain()
    _rows, snapshots = _spa_snapshots(artifact)
    # Paired: the same rewrite to an IPv6 literal is still a proof, so only the bracketed
    # host's syntax decides the case below.
    ok, ok_snapshots = _rehosted(artifact, snapshots, good)
    assert verified_xss_rows(SPA_RUN, {"i1": ok}, ok_snapshots) == [(WORKER, "v1")]
    assert _spa_settle_in(tmp_path / "good", ok, ok_snapshots)["objective_outcome"] == (
        "achieved")
    rejected, rejected_snapshots = _rehosted(artifact, snapshots, bad)
    assert verified_xss_rows(SPA_RUN, {"i1": rejected}, rejected_snapshots) == []
    assert _spa_settle_in(tmp_path / "bad", rejected, rejected_snapshots)[
        "objective_outcome"] == "incomplete"


@pytest.mark.parametrize("change", [
    # The verifier output shows another SPA route than the finding it returned.
    {"output": lambda f: _spa_output(f, display_url=SPA_OTHER_ROUTE)},
    {"output": lambda f: _spa_output(f, display_url=None)},
    # The finding and its output agree, but the surface call observed another route.
    {"surface_url": SPA_OTHER_ROUTE},
], ids=["output-route", "output-route-missing", "surface-route"])
def test_loop_rejects_an_api_spa_attestation_with_a_contradictory_display_url(change) -> None:
    # Paired: the same run with one consistent route is attested.
    accepted, _ = _spa_run()
    assert accepted.verified_xss_executions == (
        VerifiedXssExecution("v1", "xss_api_spa_verify", 0, SPA_IDS),
    )
    result, sink = _spa_run(**change)
    assert result.verified_xss_executions == ()
    (assessment,) = result.assessments
    assert (assessment.producer_kind, assessment.reason_code) == (
        "verifier", VERIFIER_OUTCOME_UNATTESTED)
    assert [f.verdict for f in sink.findings] == [Verdict.REVIEW]


SQLI_IDS = [f"s{i}" for i in range(9)]


def _sqli_run(*, verdict, code, dispatched_matches=True):
    anchor = bind_sqli_verifier(TransactionStore()).verify
    other = bind_sqli_verifier(TransactionStore()).verify
    finding = Finding(
        check="sqli", verdict=verdict, title="t", target=f"{ORIGIN}/items?id=1",
        rationale="r", evidence=tuple(EvidenceRef(i) for i in SQLI_IDS), reason_code=code,
    )
    records = {i: _record(i) for i in SQLI_IDS}
    return _run_loop(
        [tuple(ToolCall(i, "http_request", {}) for i in SQLI_IDS),
         (ToolCall("v1", "sqli_verify", {"parameter": "id", "transaction_ids": SQLI_IDS}),)],
        {"v1": _finding_result(finding, dispatched=anchor if dispatched_matches else other)},
        policy=ALL_RESERVED, records=records, trusted_sqli_verifier=anchor,
    )


def test_loop_sqli_attestation_decides_specialist_tier() -> None:
    attested, _ = _sqli_run(verdict=Verdict.PASS, code="NO_SQLI_OBSERVED_IN_SCOPE")
    assert attested.verified_sqli_executions[0] == VerifiedSqliExecution(
        "v1", 0, "id", tuple(SQLI_IDS)
    )
    (assessment,) = attested.assessments
    assert (assessment.assurance_tier, assessment.reason_code) == ("specialist_verifier",
                                                                   VERIFIER_ATTESTED)

    spoofed, _ = _sqli_run(verdict=Verdict.PASS, code="NO_SQLI_OBSERVED_IN_SCOPE",
                           dispatched_matches=False)
    assert spoofed.verified_sqli_executions == ()
    (assessment,) = spoofed.assessments
    assert assessment.reason_code == VERIFIER_OUTCOME_UNATTESTED

    review, _ = _sqli_run(verdict=Verdict.REVIEW, code="CONFLICTING")
    assert review.attested_sqli_reviews == (
        AttestedSqliReview("v1", 0, "id", "CONFLICTING", tuple(SQLI_IDS)),
    )
    (assessment,) = review.assessments
    assert (assessment.assurance_tier, assessment.producer_kind,
            assessment.observation_form) == ("unassessed", "verifier", "verifier_attestation")


# --------------------------------------------------------------------------- engine stage


INTENT = IntentTask("i1", "probe", "task", "", ("http_request",), 3, 3)
STATUS_REF = (EvidenceRef("h1", field="/response/status"),)


def _artifact(findings, assessments, *, records=None, activities=None, worker=WORKER,
              **result_kw) -> WorkerExecutionArtifact:
    """A worker artifact as the engine receives it. `activities` is the host summary's ordered
    list of successful (call_id, tool_name); None leaves the artifact without a summary."""
    findings = tuple(findings)
    result = RunResult(
        run_id=worker, task="t", stop_reason=StopReason.COMPLETED, final_text="",
        findings=findings, steps=1, tool_calls=1, started_at="a", ended_at="b",
        assessments=tuple(assessments), **result_kw,
    )
    summary = None
    if activities is not None:
        producers = {"report_finding", "sqli_verify", "file_download_verify"}
        summary = IntentExecutionSummary(
            intent_id="i1", worker_run_id=worker, round_index=1, intent="probe", target="",
            stop_reason=StopReason.COMPLETED, final_text="", steps=1, tool_calls=1,
            tool_activities=tuple(
                ToolActivitySummary(call_id=c, tool_name=t, status=ToolStatus.OK)
                for c, t in activities
            ),
            findings=findings,
            evidence_ids=tuple(c for c, t in activities if t not in producers),
            sqli_chain_records=result_kw.pop("chains", ()),
        )
    return WorkerExecutionArtifact(
        intent_id="i1", worker_run_id=worker, result=result, log_path="",
        transactions_path="", summary=summary,
        masked_transactions={"h1": _record("h1")} if records is None else records,
    )


def _finalized(artifact, *, policy=GENERAL, intent=INTENT):
    acc = _RunAccumulator("run-1", ObjectiveSpec("objective"), policy)
    return acc, acc.record_findings_and_snapshots(intent, artifact, revalidator=None)


def test_engine_finalizes_the_occurrence_and_keeps_the_proposal_private() -> None:
    proposed = _finding(Verdict.PASS, check="sqli", evidence=STATUS_REF)
    admitted = _finding()
    artifact = _artifact(
        (proposed, admitted),
        (replace(_assess(proposed), finding_index=0), replace(_assess(admitted), finding_index=1)),
        activities=[("h1", "http_request"), ("find-1", "report_finding")],
    )
    acc, (rewritten, kept) = _finalized(artifact)
    assert rewritten.finding.verdict is Verdict.REVIEW
    assert rewritten.finding.reason_code == PASS_NOT_ADMISSIBLE_FOR_FAMILY
    assert rewritten.status is VulnerabilityStatus.REVIEW
    assert rewritten.assessment.proposed_verdict == "PASS"
    assert (kept.finding.verdict, kept.assessment.assurance_tier) == (Verdict.FAIL,
                                                                    "llm_assessed")
    # Private settlement/planning input: the worker's own findings.
    assert acc.findings == [proposed, admitted]
    # Public state, graph label and snapshots carry the finalized occurrence.
    assert list(acc.build_public_state().findings) == [rewritten.finding, kept.finding]
    assert [node.label for node in acc.nodes if node.kind == "finding"] == [
        "sqli [REVIEW] t", "sensitive-data-exposure [FAIL] t",
    ]
    assert len(acc.snapshots) == 2 and rewritten.snapshot_ids == (acc.snapshots[0].snapshot_id,)

    # A legacy engine (no policy) keeps publishing worker findings as they are.
    legacy = _RunAccumulator("run-2", ObjectiveSpec("objective"))
    (old,) = legacy.record_findings_and_snapshots(
        INTENT, _artifact((proposed,), ()), revalidator=None
    )
    assert old.assessment is None and old.finding == proposed
    assert list(legacy.build_public_state().findings) == [proposed]


def test_engine_never_falls_back_to_the_proposal_without_a_bound_assessment() -> None:
    """The reviewed failure: tuple length alone decided whether assessments were used."""
    orphan = _finding(evidence=(EvidenceRef("never-captured", field="/response/status"),))
    # No assessment at all for a tier-aware run.
    _, (missing,) = _finalized(_artifact((orphan,), (), records={}))
    assert missing.finding.verdict is Verdict.REVIEW
    assert (missing.assessment.assurance_tier, missing.assessment.reason_code) == (
        "unassessed", ASSESSMENT_MISSING)
    assert missing.assessment.proposed_verdict == "FAIL"
    assert read_assurance_tier(missing) == "unassessed"  # never not_recorded on a new run

    # An assessment of another worker, ordinal 12.
    foreign = replace(_assess(_finding()), worker_run_id="worker-9", finding_index=12)
    _, (swapped,) = _finalized(_artifact((orphan,), (foreign,), records={}))
    assert (swapped.finding.verdict, swapped.assessment.reason_code) == (
        Verdict.REVIEW, ASSESSMENT_BINDING_MISMATCH)
    assert swapped.snapshot_ids and swapped.assessment.producer_tool == ""

    # One assessment short: the unmatched ordinal is REVIEW, the matched one is finalized.
    first, second = _finding(), _finding(target=f"{ORIGIN}/items?id=2")
    _, (kept, short) = _finalized(_artifact((first, second), (_assess(first),)))
    assert kept.assessment.assurance_tier == "llm_assessed"
    assert short.assessment.reason_code == ASSESSMENT_MISSING


def test_engine_rejects_swapped_and_misbound_worker_assessments() -> None:
    weak = _finding(evidence=())  # no evidence: the loop left it unassessed
    strong = _finding(target=f"{ORIGIN}/items?id=2")
    for_weak = replace(_assess(weak), finding_index=0)
    for_strong = replace(_assess(strong), finding_index=1)
    assert (for_weak.assurance_tier, for_strong.assurance_tier) == ("unassessed", "llm_assessed")
    # Swapped positions: each candidate names the other ordinal and the other claim.
    _, rows = _finalized(_artifact((weak, strong), (for_strong, for_weak)))
    assert [(r.finding.verdict, r.assessment.reason_code) for r in rows] == [
        (Verdict.REVIEW, ASSESSMENT_BINDING_MISMATCH)] * 2
    # Right ordinal, another claim's digest (the admitted tier moved onto the weak finding).
    moved = replace(for_strong, finding_index=0)
    _, (row,) = _finalized(_artifact((weak,), (moved,)))
    assert (row.finding.verdict, row.assessment.reason_code) == (Verdict.REVIEW,
                                                                 ASSESSMENT_BINDING_MISMATCH)
    # A forged digest still cannot pass the engine's own evidence gate.
    forged = replace(for_strong, finding_index=0, claim_digest=claim_digest(weak))
    _, (row,) = _finalized(_artifact((weak,), (forged,)))
    assert (row.finding.verdict, row.assessment.reason_code) == (Verdict.REVIEW,
                                                                 EVIDENCE_NOT_LINKED)
    # The producer named by the candidate must be the call the host summary recorded.
    lying = replace(_assess(strong, tool="e2e_verdict"), finding_index=0)
    _, (row,) = _finalized(_artifact(
        (strong,), (lying,), activities=[("h1", "http_request"), ("find-1", "report_finding")],
    ))
    assert row.assessment.reason_code == ASSESSMENT_BINDING_MISMATCH


def test_engine_rechecks_a_model_witness_against_the_built_snapshots() -> None:
    finding = _finding()
    candidate = _assess(finding)
    assert candidate.assurance_tier == "llm_assessed"
    _, (kept,) = _finalized(_artifact((finding,), (candidate,)))
    assert kept.assessment.assurance_tier == "llm_assessed"
    cases = {
        EVIDENCE_NOT_LINKED: {},  # the accepted artifact holds no such transaction
        WITNESS_NOT_ADMISSIBLE: {"h1": _record("h1", body="{}")},  # the quote is not there
    }
    for code, records in cases.items():
        _, (row,) = _finalized(_artifact((finding,), (candidate,), records=records))
        assert (row.finding.verdict, row.assessment.reason_code) == (Verdict.REVIEW, code)
        assert row.assessment.proposed_verdict == "FAIL"
    # The cited call is not a successful HTTP call in the host summary.
    _, (row,) = _finalized(_artifact(
        (finding,), (candidate,),
        activities=[("h1", "http_extract"), ("find-1", "report_finding")],
    ))
    assert row.assessment.reason_code == EVIDENCE_NOT_LINKED
    # The host family of the dispatched intent applies at finalization too.
    xss_intent = replace(INTENT, profile_id="xss_proof")
    _, (row,) = _finalized(_artifact((finding,), (candidate,)), policy=ALL_RESERVED,
                           intent=xss_intent)
    assert row.assessment.reason_code == VERIFIER_REQUIRED


def test_host_contract_tier_is_never_a_finding_row() -> None:
    finding = _finding()
    contract = replace(_assess(finding), assurance_tier="host_contract",
                       producer_kind="host_contract")
    _, (row,) = _finalized(_artifact((finding,), (contract,)))
    assert (row.finding.verdict, row.assessment.assurance_tier) == (Verdict.REVIEW,
                                                                    "unassessed")
    assert row.assessment.reason_code == ASSESSMENT_BINDING_MISMATCH
    with pytest.raises(ValueError):
        effective_finding(finding, contract)


DOWNLOAD_IDS = ("d1", "d2", "d3")


def _download_artifact(order: list[tuple[str, str]], **kw) -> WorkerExecutionArtifact:
    finding = Finding(
        check="file-download-path-traversal", verdict=Verdict.FAIL, title="t",
        target=f"{ORIGIN}/download?file=a.txt", rationale="r",
        evidence=tuple(EvidenceRef(i) for i in DOWNLOAD_IDS), reason_code="TRAVERSAL_READ",
        confirmed_impact="read /etc/passwd",
    )
    urls = {"d1": "a.txt", "d2": "../../etc/passwd", "d3": "a.txt"}
    records = {i: _record(i, url=f"{ORIGIN}/download?file={urls[i]}") for i in DOWNLOAD_IDS}
    candidate = assess_finding(
        finding, policy=ALL_RESERVED, producer_tool="file_download_verify",
        producer_call_id="v1", worker_run_id=WORKER, finding_index=0, verifier_attested=True,
        successful_calls=dict.fromkeys(DOWNLOAD_IDS, "http_request"),
        evidence_lookup=records.get,
    )
    assert candidate.assurance_tier == "specialist_verifier"  # what the loop would return
    return _artifact(
        (finding,), (candidate,), records=records, activities=order,
        verified_file_download_executions=(
            VerifiedFileDownloadExecution("v1", 0, DOWNLOAD_IDS),
        ),
        **kw,
    )


GOOD_ORDER = [("d1", "http_request"), ("c1", "file_download_find_candidates"),
              ("p1", "file_download_plan"), ("d2", "http_request"), ("d3", "http_request"),
              ("v1", "file_download_verify")]


def test_specialist_candidate_keeps_its_tier_only_under_the_settlement_proof() -> None:
    acc, (confirmed,) = _finalized(_download_artifact(GOOD_ORDER), policy=ALL_RESERVED)
    assert (confirmed.finding.verdict, confirmed.assessment.assurance_tier) == (
        Verdict.FAIL, "specialist_verifier")
    assert verified_file_download_rows(
        "run-1", {"i1": _download_artifact(GOOD_ORDER)}, acc.snapshots
    ) == [(WORKER, "v1")]
    assert [a["path"] for a in confirmed.assessment.derived_scope["anchors"]] == ["/download"]

    # Same loop candidate, same calls, but the plan ran before the candidate finder: the loop's
    # presence check passed, the per-finding settlement predicate (call order) does not.
    bad_order = [GOOD_ORDER[0], GOOD_ORDER[2], GOOD_ORDER[1], *GOOD_ORDER[3:]]
    acc, (rejected,) = _finalized(_download_artifact(bad_order), policy=ALL_RESERVED)
    assert verified_file_download_rows(
        "run-1", {"i1": _download_artifact(bad_order)}, acc.snapshots
    ) == []
    assert rejected.finding.verdict is Verdict.REVIEW
    assert (rejected.assessment.assurance_tier, rejected.assessment.reason_code) == (
        "unassessed", VERIFIER_OUTCOME_UNATTESTED)
    assert rejected.assessment.proposed_verdict == "FAIL"
    assert rejected.assessment.producer_kind == "verifier"
    assert [node.label for node in acc.nodes if node.kind == "finding"] == [
        "file-download-path-traversal [REVIEW] t"
    ]

    # A specialist tier the worker merely supplied, with one linked response and no proof.
    claimed = _finding(check="sqli")
    badge = replace(_assess(claimed, tool="sqli_verify", attested=True, policy=ALL_RESERVED))
    assert badge.assurance_tier == "specialist_verifier"
    _, (row,) = _finalized(_artifact((claimed,), (badge,)), policy=ALL_RESERVED)
    assert (row.finding.verdict, row.assessment.reason_code) == (Verdict.REVIEW,
                                                                 VERIFIER_OUTCOME_UNATTESTED)
    # Missing linked evidence: the proof needs every cited capture in the accepted artifact.
    partial = _download_artifact(GOOD_ORDER)
    partial = replace(partial, masked_transactions={
        k: v for k, v in partial.masked_transactions.items() if k != "d2"
    })
    _, (row,) = _finalized(partial, policy=ALL_RESERVED)
    assert (row.finding.verdict, row.assessment.reason_code) == (Verdict.REVIEW,
                                                                 VERIFIER_OUTCOME_UNATTESTED)


def test_sqli_specialist_needs_its_attested_chain_at_finalization() -> None:
    finding = Finding(
        check="sqli", verdict=Verdict.FAIL, title="t", target=f"{ORIGIN}/items?id=1",
        rationale="r", evidence=tuple(EvidenceRef(i) for i in SQLI_IDS),
        reason_code="SQLI_CONFIRMED",
    )
    records = {i: _record(i) for i in SQLI_IDS}
    candidate = assess_finding(
        finding, policy=ALL_RESERVED, producer_tool="sqli_verify", producer_call_id="v1",
        worker_run_id=WORKER, finding_index=0, verifier_attested=True,
        successful_calls=dict.fromkeys(SQLI_IDS, "http_request"), evidence_lookup=records.get,
    )
    order = [*((i, "http_request") for i in SQLI_IDS), ("v1", "sqli_verify")]
    chain = SqliChainRecord(
        verifier_call_id="v1", parameter="id", origin=ORIGIN, path="/items",
        transaction_ids=tuple(SQLI_IDS), request_sha256=("0" * 64,) * len(SQLI_IDS),
        response_statuses=(200,) * len(SQLI_IDS), chain_exact=True, bodies_complete=True,
        verdict="FAIL", reason_code="SQLI_CONFIRMED",
    )

    def build(*, proofs, chains):
        artifact = _artifact((finding,), (candidate,), records=records, activities=order,
                             verified_sqli_executions=proofs)
        return replace(artifact, summary=replace(artifact.summary, sqli_chain_records=chains))

    proof = (VerifiedSqliExecution("v1", 0, "id", tuple(SQLI_IDS)),)
    _, (kept,) = _finalized(build(proofs=proof, chains=(chain,)), policy=ALL_RESERVED)
    assert (kept.finding.verdict, kept.assessment.assurance_tier) == (Verdict.FAIL,
                                                                    "specialist_verifier")
    for proofs, chains in (
        ((), (chain,)), (proof, ()),
        ((VerifiedSqliExecution("v1", 3, "id", tuple(SQLI_IDS)),), (chain,)),
        # The private chain must state this very outcome. The reviewed case: a chain that
        # recorded PASS attested a proposed FAIL.
        (proof, (replace(chain, verdict="PASS"),)),
        (proof, (replace(chain, verdict="REVIEW"),)),
        (proof, (replace(chain, reason_code="NO_SQLI_OBSERVED_IN_SCOPE"),)),
        (proof, (replace(chain, transaction_ids=tuple(reversed(SQLI_IDS))),)),
        (proof, (replace(chain, verifier_call_id="v2"),)),
    ):
        _, (row,) = _finalized(build(proofs=proofs, chains=chains), policy=ALL_RESERVED)
        assert (row.finding.verdict, row.assessment.reason_code) == (
            Verdict.REVIEW, VERIFIER_OUTCOME_UNATTESTED)


def test_recorded_zero_successful_calls_is_not_an_absent_record() -> None:
    """The reviewed failure: producer and capture recorded as ERROR, yet FAIL / llm_assessed."""
    finding = _finding()
    candidate = _assess(finding)
    assert candidate.assurance_tier == "llm_assessed"
    ok = _artifact((finding,), (candidate,),
                   activities=[("h1", "http_request"), ("find-1", "report_finding")])
    _, (admitted,) = _finalized(ok)
    assert (admitted.finding.verdict, admitted.assessment.assurance_tier) == (
        Verdict.FAIL, "llm_assessed")

    def with_statuses(capture: ToolStatus, producer: ToolStatus, evidence_ids=()):
        return replace(ok, summary=replace(
            ok.summary,
            tool_activities=(
                ToolActivitySummary(call_id="h1", tool_name="http_request", status=capture),
                ToolActivitySummary(call_id="find-1", tool_name="report_finding",
                                    status=producer),
            ),
            evidence_ids=evidence_ids,
        ))

    for artifact, reason in (
        # both recorded as errors, no citable ID: an explicit record of zero successful calls
        (with_statuses(ToolStatus.ERROR, ToolStatus.ERROR), ASSESSMENT_BINDING_MISMATCH),
        (with_statuses(ToolStatus.TIMEOUT, ToolStatus.BLOCKED), ASSESSMENT_BINDING_MISMATCH),
        # the producer succeeded but no capture did
        (with_statuses(ToolStatus.ERROR, ToolStatus.OK), EVIDENCE_NOT_LINKED),
        # a summary that records no activity at all is still a record
        (replace(ok, summary=replace(ok.summary, tool_activities=(), evidence_ids=())),
         ASSESSMENT_BINDING_MISMATCH),
    ):
        _, (row,) = _finalized(artifact)
        assert (row.finding.verdict, row.assessment.assurance_tier, row.assessment.reason_code
                ) == (Verdict.REVIEW, "unassessed", reason)
        assert row.assessment.proposed_verdict == "FAIL"

    common = dict(policy=GENERAL, worker_run_id=WORKER, finding_index=0,
                  records={"h1": _record("h1")})
    # {} and frozenset-like emptiness mean "zero successful calls"; only None means "no record".
    explicit = finalize_assessment(finding, candidate, successful_calls={},
                                   call_tools={"find-1": "report_finding"}, **common)
    assert (explicit.assurance_tier, explicit.reason_code) == ("unassessed", EVIDENCE_NOT_LINKED)
    unbound = finalize_assessment(finding, candidate, successful_calls={}, call_tools={},
                                  **common)
    assert unbound.reason_code == ASSESSMENT_BINDING_MISMATCH
    absent = finalize_assessment(finding, candidate, successful_calls=None, call_tools=None,
                                 **common)
    assert absent.assurance_tier == "llm_assessed"


def test_finalization_reduces_nested_candidate_mappings_to_public_keys() -> None:
    review = _finding(Verdict.REVIEW, check="sqli", reason_code="CONFLICTING")
    candidate = replace(
        _assess(review, tool="sqli_verify", attested=True, policy=ALL_RESERVED),
        decisive_evidence_refs=({
            "call_id": "h1", "role": "verifier_evidence", "proof_marker": "secret-proof",
            "sqli_chain_record": {"request_sha256": "c0ffee"}, "field": 7,
        },),
        derived_scope={"private_proof": "secret-proof", "impact_witness": "0" * 64},
    )
    kept = finalize_assessment(review, candidate, policy=ALL_RESERVED, worker_run_id=WORKER,
                               finding_index=0)
    assert kept.assurance_tier == "unassessed" and kept.reason_code == "CONFLICTING"
    assert [dict(ref) for ref in kept.decisive_evidence_refs] == [
        {"call_id": "h1", "role": "verifier_evidence"}]
    assert dict(kept.derived_scope) == {}

    # The public projections apply the same nested allowlist to whatever they are given.
    public = public_assessment(candidate)
    assert public["decisive_evidence_refs"] == [{"call_id": "h1", "role": "verifier_evidence"}]
    assert public["derived_scope"] == {"impact_witness": "0" * 64}
    (row,) = public_vulnerabilities_view([{
        "vulnerability_id": "v", "finding": {"check": "sqli", "verdict": "REVIEW"},
        "assessment": {
            "assurance_tier": "unassessed", "private": 1,
            "decisive_evidence_refs": [{"call_id": "h1", "proof_marker": "secret-proof"}],
            "derived_scope": {"anchors": [{"method": "GET", "origin": ORIGIN, "path": "/",
                                           "context_ref": "", "token": "secret-proof"}],
                              "claim_scope": "observation", "private_proof": "secret-proof"},
        },
    }])
    assert row["assessment"] == {
        "assurance_tier": "unassessed",
        "decisive_evidence_refs": [{"call_id": "h1"}],
        "derived_scope": {"anchors": [{"method": "GET", "origin": ORIGIN, "path": "/",
                                       "context_ref": ""}], "claim_scope": "observation"},
    }
    assert "secret-proof" not in json.dumps(row) + json.dumps(public)


def test_impact_is_witnessed_only_by_an_independent_proof_record() -> None:
    """The reviewed failure: changing the impact text and its digest kept it confirmed."""
    def candidate_for(impact: str):
        finding = _finding(check="sqli", evidence=STATUS_REF, confirmed_impact=impact)
        candidate = _assess(finding, tool="sqli_verify", attested=True, policy=ALL_RESERVED)
        assert candidate.assurance_tier == "specialist_verifier"
        return finding, candidate

    def finalized(finding, candidate, **kw):
        return finalize_assessment(
            finding, candidate, policy=ALL_RESERVED, worker_run_id=WORKER, finding_index=0,
            records={"h1": _record("h1")}, specialist_proof=True, **kw,
        )

    claimed = "All customer records were deleted."
    finding, candidate = candidate_for(claimed)
    # Tier kept, digest matches the submitted text, and still nothing witnesses the impact.
    plain = finalized(finding, candidate)
    assert plain.assurance_tier == "specialist_verifier"
    assert plain.claim_digest == claim_digest(finding)
    assert "impact_witness" not in plain.derived_scope
    assert not impact_is_witnessed(finding, plain)
    # A witness the candidate wrote for itself is not carried over.
    smuggled = replace(candidate, derived_scope={"impact_witness": impact_digest(claimed)})
    assert not impact_is_witnessed(finding, finalized(finding, smuggled))
    # A proof record stating another impact does not witness this one.
    assert not impact_is_witnessed(
        finding, finalized(finding, candidate, attested_impact="Rows were read."))
    # Only a proof record stating this exact text does, and only for this text.
    witnessed = finalized(finding, candidate, attested_impact=claimed)
    assert impact_is_witnessed(finding, witnessed)
    reworded = replace(finding, confirmed_impact="Rows were read.")
    assert not impact_is_witnessed(reworded, witnessed)
    assert not impact_is_witnessed(
        reworded, replace(witnessed, claim_digest=claim_digest(reworded)))


def test_finalization_only_keeps_or_lowers() -> None:
    finding = _finding(evidence=())
    refused = _assess(finding)
    assert refused.reason_code == EVIDENCE_NOT_LINKED
    kept = finalize_assessment(finding, refused, policy=GENERAL, worker_run_id=WORKER,
                               finding_index=0, records={"h1": _record("h1")})
    assert public_assessment(kept) == public_assessment(refused)
    review = _finding(Verdict.REVIEW, reason_code="NEEDS_LOGIN")
    raised = replace(_assess(review), assurance_tier="llm_assessed")
    lowered = finalize_assessment(review, raised, policy=GENERAL, worker_run_id=WORKER,
                                  finding_index=0)
    assert (lowered.assurance_tier, lowered.reason_code) == ("unassessed", "NEEDS_LOGIN")


def test_engine_publishes_a_finding_event_only_as_finalized() -> None:
    """The reviewed failure: the worker's event said FAIL, the recorded vulnerability REVIEW.

    The loop admitted the candidate against a capture; the accepted artifact does not hold
    that capture, so engine finalization lowers the finding."""
    finding = _finding()
    candidate = _assess(finding)
    assert effective_finding(finding, candidate).verdict is Verdict.FAIL

    class _Planner:
        def decide(self, spec, state, **kwargs):
            if state.round_index == 0:
                return PlannerDecision(1, PlannerAction.CONTINUE, "round 1", (INTENT,))
            return PlannerDecision(2, PlannerAction.COMPLETE, "done")

    class _Worker:
        def __init__(self, records):
            self.records = records

        def execute_intent(self, intent, *, run_id, round_index, event_callback=None, **kw):
            if event_callback is not None:
                event_callback({"run_id": WORKER, "event": "tool_call",
                                "data": {"call_id": "find-1", "name": "report_finding"}})
                # What the loop emits: its own candidate verdict, before finalization.
                event_callback({"run_id": WORKER, "event": "finding", "data": {
                    "call_id": "find-1", "finding": {"check": finding.check, "verdict": "FAIL"},
                }})
            return _artifact(
                (finding,), (candidate,), records=self.records,
                activities=[("h1", "http_request"), ("find-1", "report_finding")],
            )

    def run(records, policy):
        events = []
        result = ExplorationEngine(
            _Planner(), _Worker(records), assurance_policy=policy,
        ).run("objective", on_event=events.append)
        worker_events = [dict(e.data["worker_event"]) for e in events
                         if e.event == "worker_event"]
        findings = [e for e in worker_events if e["event"] == "finding"]
        order = [e.event if e.event != "worker_event" else e.data["worker_event"]["event"]
                 for e in events]
        return result, worker_events, findings, order

    # Absent capture in the accepted artifact: finalized as REVIEW, and published only so.
    result, worker_events, findings, order = run({}, GENERAL)
    (vuln,) = result.vulnerabilities
    assert (vuln.finding.verdict, vuln.assessment.proposed_verdict) == (Verdict.REVIEW, "FAIL")
    assert [e["event"] for e in worker_events] == ["tool_call", "finding"]  # others forwarded
    (event,) = findings
    assert event["run_id"] == WORKER
    assert event["data"]["finding"]["verdict"] == "REVIEW"
    assert event["data"]["finding"]["reason_code"] == EVIDENCE_NOT_LINKED
    assert event["data"]["vulnerability_id"] == vuln.vulnerability_id
    assert event["data"]["call_id"] == "find-1"
    assert not any('"FAIL"' in json.dumps(e["data"]) for e in findings)
    # The finalized event follows the worker's completion and precedes the record event.
    assert order.index("finding") < order.index("vulnerability_recorded")

    # Paired allow case: with the capture accepted, the same event is published as FAIL.
    result, _events, findings, _order = run({"h1": _record("h1")}, GENERAL)
    assert result.vulnerabilities[0].finding.verdict is Verdict.FAIL
    assert [e["data"]["finding"]["verdict"] for e in findings] == ["FAIL"]

    # An engine without a policy forwards the worker's event unchanged, as before.
    result, _events, findings, _order = run({}, None)
    assert result.vulnerabilities[0].assessment is None
    assert findings == [{"run_id": WORKER, "event": "finding", "data": {
        "call_id": "find-1", "finding": {"check": finding.check, "verdict": "FAIL"},
    }}]


# --------------------------------------------------------------------------- settlement


def _settle_inventory(tmp_path: Path, name: str, findings: tuple[Finding, ...]):
    """One run with a fixed worker, captured transaction, criterion and completion state; only
    the report-only model finding rows differ. Returns (receipt bytes, decision bytes, rows)."""
    path = tmp_path / name / "run.sqlite3"
    path.parent.mkdir()
    store = SettlementStore(path)
    RunDB(path).initialize("run-1")
    criteria = Criteria((Rule(
        "evidence_inventory", "csv", columns=("snapshot_id",), producer="evidence_inventory",
    ),))
    store.start("run-1", criteria)
    artifact = _artifact(
        findings, tuple(replace(_assess(f), finding_index=i) for i, f in enumerate(findings)),
        activities=[("h1", "http_request"), ("find-1", "report_finding")],
    )
    acc = _RunAccumulator("run-1", ObjectiveSpec("objective"), GENERAL)
    acc.worker_artifacts["i1"] = artifact
    rows = acc.record_findings_and_snapshots(INTENT, artifact, revalidator=None)
    store.collect_outputs(
        "run-1", criteria, acc.worker_artifacts, acc.snapshots,
        evidence_membership=accepted_evidence_ids(acc.worker_artifacts),
    )
    decision = store.settle("run-1", "completed", "planner_completed")
    with sqlite3.connect(f"file:{path}?mode=ro", uri=True) as db:
        receipts = db.execute(
            "SELECT artifact, attempt, claimed, data FROM receipts WHERE run='run-1' ORDER BY seq"
        ).fetchall()
        (body,) = db.execute(
            "SELECT body FROM decisions WHERE run='run-1' AND id=?", (decision["id"],)
        ).fetchone()
    return receipts, body, rows, len(acc.snapshots)


def test_report_only_model_rows_do_not_change_settlement_bytes(tmp_path: Path) -> None:
    """Zero, one and repeated model finding rows over the same accepted collection settle to
    the same receipt bytes and the same decision bytes."""
    row = _finding()
    receipts, decisions, snapshot_counts = [], [], []
    for name, findings in (("zero", ()), ("one", (row,)), ("many", (row, row, row))):
        receipt, decision, rows, snapshots = _settle_inventory(tmp_path, name, findings)
        assert [r.assessment.assurance_tier for r in rows] == ["llm_assessed"] * len(findings)
        receipts.append(receipt)
        decisions.append(decision)
        snapshot_counts.append(snapshots)
    assert snapshot_counts == [0, 1, 3]  # the report rows really differ
    assert receipts[0] == receipts[1] == receipts[2]
    assert decisions[0] == decisions[1] == decisions[2]
    ((artifact, attempt, _sha, data),) = receipts[0]
    assert (artifact, attempt) == ("evidence_inventory", "inventory")
    # Membership is the accepted collection: the one capture the worker really made.
    assert bytes(data) == f"snapshot_id\r\ncollected-{WORKER}-h1\r\n".encode()
    assert json.loads(decisions[0])["objective_outcome"] == "achieved"


def test_historical_inventory_path_still_lists_finding_snapshots(tmp_path: Path) -> None:
    """A run without a policy keeps the receipt path existing archives were written with."""
    path = tmp_path / "run.sqlite3"
    store = SettlementStore(path)
    RunDB(path).initialize("run-1")
    criteria = Criteria((Rule(
        "evidence_inventory", "csv", columns=("snapshot_id",), producer="evidence_inventory",
    ),))
    store.start("run-1", criteria)
    artifact = _artifact((_finding(),), ())
    acc = _RunAccumulator("run-1", ObjectiveSpec("objective"))
    acc.record_findings_and_snapshots(INTENT, artifact, revalidator=None)
    store.collect_outputs("run-1", criteria, {"i1": artifact}, acc.snapshots)
    with sqlite3.connect(f"file:{path}?mode=ro", uri=True) as db:
        (data,) = db.execute("SELECT data FROM receipts WHERE run='run-1'").fetchone()
    assert bytes(data) == f"snapshot_id\r\n{acc.snapshots[0].snapshot_id}\r\n".encode()


def test_accepted_collection_counts_only_real_owned_captures() -> None:
    artifact = _artifact((), (), records={
        "h1": _record("h1"),
        "h2": _record("h2", status=None),  # no response
        "h3": _record("h3", run_id="other-worker"),
        "h4": _record("h4", error="blocked"),
        "h5": _record("h5", reference={"kind": "read_only_reference"}),
        "h6": _record("h6", status=403, body=""),  # a real denial is collected evidence
    })
    assert accepted_evidence_ids({"i1": artifact}) == [
        f"collected-{WORKER}-h1", f"collected-{WORKER}-h6",
    ]


# --------------------------------------------------------------------------- reporting


def _assessed(finding: Finding, tier: str, *, reason="R", proposed=None) -> FindingAssessment:
    return FindingAssessment(
        assurance_tier=tier, reason_code=reason,
        producer_kind="verifier" if tier == "specialist_verifier" else "model",
        producer_tool="sqli_verify" if tier == "specialist_verifier" else "report_finding",
        producer_call_id="c", worker_run_id=WORKER, finding_index=0,
        claim_digest=claim_digest(finding), proposed_verdict=proposed,
        derived_scope={"anchors": [{"method": "GET", "origin": ORIGIN, "path": "/items",
                                    "context_ref": ""}], "claim_scope": "observation"},
    )


def _engine_result(*, tiered: bool = True, contract: dict | None = None) -> EngineRunResult:
    rows = [
        # (verdict, tier, revalidation, linked snapshot, impact)
        (Verdict.FAIL, "specialist_verifier", RevalidationStatus.NOT_RUN, True, "dump"),
        (Verdict.FAIL, "specialist_verifier", RevalidationStatus.CONFIRMED, True, ""),
        (Verdict.FAIL, "specialist_verifier", RevalidationStatus.REFUTED, True, ""),
        (Verdict.FAIL, "specialist_verifier", RevalidationStatus.INCONCLUSIVE, True, ""),
        (Verdict.FAIL, "llm_assessed", RevalidationStatus.NOT_RUN, True, "read card"),
        (Verdict.PASS, "llm_assessed", RevalidationStatus.NOT_RUN, True, ""),
        (Verdict.REVIEW, "unassessed", RevalidationStatus.NOT_RUN, False, ""),
    ]
    vulns, snaps = [], []
    for index, (verdict, tier, reval, linked, impact) in enumerate(rows, start=1):
        call = f"h{index}"
        finding = _finding(verdict, evidence=(EvidenceRef(call),), confirmed_impact=impact,
                           reason_code=f"CODE_{index}")
        snap_ids = ()
        if linked:
            snaps.append(EvidenceSnapshot(
                snapshot_id=f"snap-{index}", run_id="run-1", intent_id="i1",
                worker_run_id=WORKER, call_id=call, transaction_id=call,
                finding_check=finding.check, finding_target=finding.target,
                masked_transaction=_record(call),
            ))
            snap_ids = (f"snap-{index}",)
        status = {Verdict.FAIL: VulnerabilityStatus.OPEN, Verdict.PASS: VulnerabilityStatus.PASSED,
                  Verdict.REVIEW: VulnerabilityStatus.REVIEW}[verdict]
        vulns.append(VulnerabilityRecord(
            f"vuln-{index}", "run-1", "i1", WORKER, finding, status, reval, snap_ids,
            assessment=_assessed(finding, tier) if tiered else None,
        ))
    return EngineRunResult(
        run_id="run-1", objective=ObjectiveSpec("objective"),
        status=RunLifecycleStatus.COMPLETED, stop_reason=EngineStopReason.PLANNER_COMPLETED,
        # One finalized finding per occurrence: the state copy holds exactly the rows.
        state=ExplorationState(run_id="run-1", findings=tuple(v.finding for v in vulns)),
        vulnerabilities=tuple(vulns),
        evidence_snapshots=tuple(snaps), contract=contract,
        assurance_policy=ALL_RESERVED if tiered else None,
    )


CONTRACT = {
    "catalog_id": "c", "catalog_sha256": "0" * 64, "planner_claim": "",
    "item_count": 2, "summary": {"FAIL": 1, "REVIEW": 1},
    "items": [{"item_id": "a", "verdict": "FAIL"}, {"item_id": "b", "verdict": "REVIEW"}],
}


def test_summary_counts_tiers_beside_the_frozen_legacy_alias() -> None:
    result = _engine_result(contract=CONTRACT)
    legacy = summarize_findings(result)
    tally = assurance_tally(result)
    assert legacy.confirmed_findings == 5  # legacy alias: every FAIL verdict
    assert tally["verifier_confirmed_findings"] == 2  # not_run/confirmed with linked evidence
    assert tally["verifier_disputed_findings"] == 2  # refuted + inconclusive
    assert tally["llm_assessed_failures"] == 1
    matrix = tally["by_assurance"]
    # A writer matrix holds exactly the four issued tiers; not_recorded is a reader state.
    assert list(matrix) == list(ASSURANCE_TIERS) and "not_recorded" not in matrix
    assert matrix["specialist_verifier"] == {"PASS": 0, "FAIL": 4, "REVIEW": 0}
    assert matrix["llm_assessed"] == {"PASS": 1, "FAIL": 1, "REVIEW": 0}
    assert matrix["unassessed"] == {"PASS": 0, "FAIL": 0, "REVIEW": 1}
    # Contract items are not finding rows.
    assert matrix["host_contract"] == {"PASS": 0, "FAIL": 0, "REVIEW": 0}
    assert sum(sum(row.values()) for row in matrix.values()) == len(result.vulnerabilities)
    assert tally["assurance_policy"] == {
        "policy_version": "assurance-1", "contract_mode": False, "judge_mode": "disabled",
        "reserved_families": ["bola", "file_download", "sqli", "xss"],
    }

    doc = json.loads(render_report_json(result))
    assert doc["schema_version"] == "base-harness-export-1"
    assert doc["summary"]["confirmed_findings"] == 5
    assert doc["summary"]["by_assurance"] == matrix
    # The three totals of the detailed revision are on the initial export too.
    assert doc["summary"]["verdicts"] == {"PASS": 1, "FAIL": 5, "REVIEW": 1}
    assert doc["summary"]["verdicts"] == dict(legacy.verdict_counts)
    assert doc["summary"]["contract"] == {"FAIL": 1, "REVIEW": 1}  # separate denominator
    # No proof record states an impact, so none is confirmed: both stay assessed.
    assert doc["impact_scope"]["confirmed"] == []
    assert [i["vulnerability_id"] for i in doc["impact_scope"]["assessed"]] == [
        "vuln-1", "vuln-5"]


def test_tier_aware_writer_refuses_rows_it_could_only_count_as_not_recorded() -> None:
    result = _engine_result()
    unassessed_row = replace(result.vulnerabilities[0], assessment=None)
    for rows in (
        (unassessed_row,),
        # impossible pairs: REVIEW under an assessed tier, FAIL under unassessed
        (replace(result.vulnerabilities[6],
                 assessment=_assessed(result.vulnerabilities[6].finding, "llm_assessed")),),
        (replace(result.vulnerabilities[0],
                 assessment=_assessed(result.vulnerabilities[0].finding, "unassessed")),),
        (replace(result.vulnerabilities[0],
                 assessment=replace(_assessed(result.vulnerabilities[0].finding, "llm_assessed"),
                                    assurance_tier="host_contract",
                                    producer_kind="host_contract")),),
    ):
        broken = replace(result, vulnerabilities=rows)
        with pytest.raises(ValueError):
            assurance_tally(broken)
        with pytest.raises(ValueError):
            render_report_json(broken)


def test_confirmed_impact_needs_an_independent_witness_and_linked_evidence() -> None:
    result = _engine_result()
    first = result.vulnerabilities[0]

    def groups(row: VulnerabilityRecord, **changes) -> dict:
        scoped = impact_scope(replace(result, vulnerabilities=(row,), **changes))
        return {key: [i["vulnerability_id"] for i in items] for key, items in scoped.items()}

    assessed = {"confirmed": [], "assessed": ["vuln-1"], "potential": []}
    # A specialist FAIL whose digest matches the submitted impact text: not a witness.
    assert first.assessment.claim_digest == claim_digest(first.finding)
    assert groups(first) == assessed
    # The reviewed case: other impact prose with its own matching digest.
    deleted = replace(first.finding, confirmed_impact="All customer records were deleted.")
    assert groups(replace(first, finding=deleted, assessment=replace(
        first.assessment, claim_digest=claim_digest(deleted)))) == assessed

    def witnessed(row: VulnerabilityRecord, text: str) -> VulnerabilityRecord:
        return replace(row, assessment=replace(row.assessment, derived_scope={
            **row.assessment.derived_scope, "impact_witness": impact_digest(text),
        }))

    # A host witness of exactly this text, with linked stored evidence.
    assert groups(witnessed(first, "dump")) == {
        "confirmed": ["vuln-1"], "assessed": [], "potential": [],
    }
    assert groups(witnessed(first, "dump"), evidence_snapshots=()) == assessed
    assert groups(witnessed(first, "another impact")) == assessed
    # A model-assessed impact is never confirmed, whatever its scope says.
    assert groups(witnessed(result.vulnerabilities[4], "read card")) == {
        "confirmed": [], "assessed": ["vuln-5"], "potential": [],
    }


def test_scope_display_shows_the_context_handle() -> None:
    result = _engine_result()
    row = result.vulnerabilities[4]
    anchors = [{"method": "GET", "origin": ORIGIN, "path": "/orders/7", "context_ref": handle}
               for handle in ("ctx-a", "ctx-b")]
    scoped = replace(row, assessment=replace(
        row.assessment, derived_scope={"anchors": anchors,
                                       "claim_scope": "cross_principal_comparison"},
    ))
    markdown = render_report_markdown(replace(result, vulnerabilities=(scoped,)))
    # Two authorized contexts on one method, origin and path no longer display identically.
    assert f"GET {ORIGIN}/orders/7 [문맥 ctx-a]; GET {ORIGIN}/orders/7 [문맥 ctx-b]" in markdown
    plain = render_report_markdown(replace(result, vulnerabilities=(row,)))
    assert "[문맥" not in plain


def test_legacy_run_export_has_no_tier_keys() -> None:
    result = _engine_result(tiered=False)
    doc = json.loads(render_report_json(result))
    assert "assurance_policy" not in doc
    assert set(doc["summary"]) == {
        "confirmed_findings", "review_findings", "authenticated_exploration_incomplete",
    }
    assert all("assessment" not in vuln for vuln in doc["vulnerabilities"])
    assert set(doc["impact_scope"]) == {"confirmed", "potential"}
    markdown = render_report_markdown(result)
    assert "검증 등급" not in markdown and " · " not in markdown.split("## 취약점")[1]


def test_tiered_markdown_badges_and_review_wording() -> None:
    result = _engine_result()
    markdown = render_report_markdown(result)
    assert "[FAIL · specialist_verifier]" in markdown
    assert "[FAIL · llm_assessed]" in markdown
    assert "[PASS · llm_assessed]" in markdown
    assert "[REVIEW · unassessed]" in markdown
    assert "not_recorded" not in markdown and "판정 등급 미기록" not in markdown
    assert "REVIEW: 판정 없음 · 추가 확인 필요" in markdown
    assert "통과" not in markdown and "양호" not in markdown
    assert "## 평가된 영향 (미확정)" in markdown
    # Tier header lines never parse as decision or outcome rows.
    legacy = render_report_markdown(_engine_result(tiered=False))
    fields = [
        [(line, field) for _, line in decision_header_lines(text.splitlines())
         if (field := _rendered_field(line)) is not None]
        for text in (markdown, legacy)
    ]
    assert fields[0] == fields[1]


def test_export_round_trip_restores_policy_and_assessments() -> None:
    result = _engine_result()
    rendered = render_report_json(result)
    restored = _decode_public_run_result(json.loads(rendered), "run-1", Path("x"))
    assert restored.assurance_policy == result.assurance_policy
    assert [v.assessment for v in restored.vulnerabilities] == [
        v.assessment for v in result.vulnerabilities
    ]
    assert render_report_json(restored) == rendered


# --------------------------------------------------------------------------- public allowlists


def _private_run_result() -> RunResult:
    finding = _finding()
    return RunResult(
        run_id=WORKER, task="t", stop_reason=StopReason.COMPLETED, final_text="done",
        findings=(finding, _finding(Verdict.REVIEW, confirmed_impact="x")),
        steps=1, tool_calls=2, started_at="a", ended_at="b",
        verified_sqli_executions=(VerifiedSqliExecution("v1", 0, "id", ("h1",)),),
        attested_sqli_reviews=(AttestedSqliReview("v1", 1, "id", "CONFLICTING", ("h1",)),),
        assessments=(_assess(finding), _assess(_finding(Verdict.REVIEW))),
    )


PRIVATE_KEYS = ("verified_sqli_executions", "attested_sqli_reviews", "assessments",
                "verified_xss_executions", "verified_file_download_executions",
                "claim_digest", "assurance_tier")


def test_standalone_v2_report_is_allowlisted_and_schema_valid() -> None:
    rendered = JsonReporter().render(_private_run_result())
    doc = json.loads(rendered)
    schema = json.loads((ROOT / "schemas" / "report-v2.schema.json").read_text("utf-8"))
    Draft202012Validator(schema).validate(doc)
    for key in PRIVATE_KEYS:
        assert key not in rendered
    assert list(doc["run"]) == [
        "run_id", "task", "stop_reason", "steps", "tool_calls", "started_at", "ended_at",
        "model", "usage", "error", "log_path",
    ]
    assert doc["summary"] == {"total": 2, "PASS": 0, "FAIL": 1, "REVIEW": 1}


def _published_engine_result() -> tuple[EngineRunResult, tuple[Finding, ...]]:
    """An engine result assembled the way the runtime does, from one worker whose summary
    carries populated internal proof records and whose proposals the host rewrote."""
    rewritten = _finding(Verdict.PASS, check="sqli", evidence=STATUS_REF)  # becomes REVIEW
    admitted = _finding()
    proposals = (rewritten, admitted)
    artifact = _artifact(
        proposals,
        tuple(replace(_assess(f), finding_index=i) for i, f in enumerate(proposals)),
        activities=[("h1", "http_request"), ("find-1", "report_finding")],
        verified_sqli_executions=(VerifiedSqliExecution("v1", 0, "id", ("h1",)),),
        attested_sqli_reviews=(AttestedSqliReview("v1", 1, "id", "CONFLICTING", ("h1",)),),
    )
    chain = SqliChainRecord(
        verifier_call_id="v-secret", parameter="id", origin=ORIGIN, path="/items",
        transaction_ids=("h1",), request_sha256=("c0ffee" * 10 + "abcd",),
        response_statuses=(200,), chain_exact=True, bodies_complete=True, verdict="PASS",
        reason_code="NO_SQLI_OBSERVED_IN_SCOPE",
    )
    review = SqliReviewRecord("v-secret", "id", ORIGIN, "/items", "CONFLICTING", ("h1",))
    # An injected summary also tries to add a finding its worker result does not hold.
    injected = _finding(target=f"{ORIGIN}/injected")
    artifact = replace(artifact, summary=replace(
        artifact.summary, findings=(*proposals, injected),
        sqli_chain_records=(chain,), sqli_review_records=(review,),
    ))
    acc = _RunAccumulator("run-1", ObjectiveSpec("objective"), GENERAL)
    acc.summaries.append(artifact.summary)
    acc.worker_artifacts["i1"] = artifact
    vulns = acc.record_findings_and_snapshots(INTENT, artifact, revalidator=None)
    result = EngineRunResult(
        run_id="run-1", objective=ObjectiveSpec("objective"),
        status=RunLifecycleStatus.COMPLETED, stop_reason=EngineStopReason.PLANNER_COMPLETED,
        state=acc.build_public_state(), vulnerabilities=tuple(vulns),
        evidence_snapshots=tuple(acc.snapshots), worker_artifacts=acc.public_worker_artifacts(),
        assurance_policy=GENERAL,
    )
    # The private settlement input keeps the worker's own findings.
    assert acc.worker_artifacts["i1"].result.findings == proposals
    assert acc.build_state().findings == proposals
    return result, proposals


def _verdicts(findings: list[dict]) -> list[tuple[str, str, str]]:
    return [(f["check"], f["verdict"], f["reason_code"]) for f in findings]


def test_every_public_path_publishes_the_same_finalized_finding() -> None:
    """vulnerabilities, state.findings, state.summaries[].findings and
    worker_artifacts[].result.findings agree in the result API and the initial export."""
    result, proposals = _published_engine_result()
    expected = [
        ("sqli", "REVIEW", PASS_NOT_ADMISSIBLE_FOR_FAMILY),
        ("sensitive-data-exposure", "FAIL", "DATA_EXPOSED"),
    ]
    assert [f.verdict for f in proposals] == [Verdict.PASS, Verdict.FAIL]

    api = _serialize_result(result)
    export = json.loads(render_report_json(result))
    paths = {
        "api.vulnerabilities": [v["finding"] for v in api["vulnerabilities"]],
        "api.state.findings": api["state"]["findings"],
        "api.state.summaries": api["state"]["summaries"][0]["findings"],
        "api.artifact.result": api["worker_artifacts"]["i1"]["result"]["findings"],
        "api.artifact.summary": api["worker_artifacts"]["i1"]["summary"]["findings"],
        "export.vulnerabilities": [v["finding"] for v in export["vulnerabilities"]],
        "export.state.findings": export["state"]["findings"],
        "export.state.summaries": export["state"]["summaries"][0]["findings"],
        "export.worker_summaries": export["worker_summaries"]["i1"]["summary"]["findings"],
    }
    for name, findings in paths.items():
        assert _verdicts(findings) == expected, name  # also: the injected finding is absent
    # The proposal survives only as explicit provenance.
    for doc in (api, export):
        assert doc["vulnerabilities"][0]["assessment"]["proposed_verdict"] == "PASS"
        assert "Proposed PASS" in doc["vulnerabilities"][0]["finding"]["limitations"][-1]
        dumped = json.dumps(doc)
        assert dumped.count('"verdict": "PASS"') == 0
        assert "/injected" not in dumped


def test_public_payloads_are_built_from_explicit_allowlists() -> None:
    result, _ = _published_engine_result()
    api = _serialize_result(result)
    export = json.loads(render_report_json(result))
    summary_names = set(PUBLIC_SUMMARY_FIELDS)
    assert {"sqli_chain_records", "sqli_review_records"}.isdisjoint(summary_names)
    finding_names = {
        "check", "verdict", "title", "target", "rationale", "evidence", "remediation",
        "reason_code", "missing_evidence", "limitations", "next_checks", "collection",
        "confirmed_impact", "potential_impact",
    }
    worker_result_names = {
        "run_id", "task", "stop_reason", "final_text", "findings", "steps", "tool_calls",
        "started_at", "ended_at", "model", "usage", "error", "log_path",
    }
    assert set(PUBLIC_WORKER_RESULT_FIELDS) == worker_result_names

    # Exact nested field names of the API result.
    assert set(api) == {
        "run_id", "objective", "status", "stop_reason", "state", "vulnerabilities",
        "evidence_snapshots", "worker_artifacts", "skipped_intent_ids",
        "reports", "exports", "started_at", "ended_at", "error", "settlement",
        "rounds_started", "rounds_decided", "planner_failure", "contract", "assurance_policy",
        "completed", "objective_outcome", "exit_code", "final_synthesis", "synthesis_status",
        "incomplete_work",
    }
    artifact = api["worker_artifacts"]["i1"]
    assert set(artifact) == {  # log_path and transactions_path are host paths (stripped)
        "intent_id", "worker_run_id", "result", "reports", "summary", "masked_transactions",
    }
    assert set(artifact["result"]) == worker_result_names - {"log_path"}  # a host path
    assert set(artifact["summary"]) == summary_names
    assert set(api["state"]["summaries"][0]) == summary_names
    assert set(export["state"]["summaries"][0]) == summary_names - {"final_text"}
    for finding in (*api["state"]["findings"], *artifact["result"]["findings"],
                    *artifact["summary"]["findings"], *export["state"]["findings"]):
        assert set(finding) == finding_names
        assert all(set(ref) == {"call_id", "note", "field", "quote"}
                   for ref in finding["evidence"])
    assert set(api["vulnerabilities"][0]) == {
        "vulnerability_id", "run_id", "intent_id", "worker_run_id", "finding", "status",
        "revalidation_status", "snapshot_ids", "assessment",
    }
    assert set(api["vulnerabilities"][0]["assessment"]) == set(public_assessment(
        result.vulnerabilities[0].assessment
    ))

    # The populated derived proof records and the raw attestations are in neither payload.
    for doc in (api, export):
        dumped = json.dumps(doc)
        for private in ("sqli_chain_records", "sqli_review_records", "request_sha256",
                        "v-secret", "c0ffee", "verified_sqli_executions",
                        "attested_sqli_reviews", '"assessments"', "verified_xss_executions",
                        "verified_file_download_executions"):
            assert private not in dumped, private


def test_no_candidate_marker_or_proof_record_reaches_a_public_payload() -> None:
    """Nested evidence-reference keys and the export of a result without a policy."""
    review = _finding(Verdict.REVIEW, check="sqli", reason_code="CONFLICTING",
                      evidence=STATUS_REF)
    candidate = replace(
        _assess(review, tool="sqli_verify", attested=True, policy=ALL_RESERVED),
        decisive_evidence_refs=({"call_id": "h1", "role": "verifier_evidence",
                                 "proof_marker": "secret-proof",
                                 "sqli_review_record": {"verifier_call_id": "v-secret"}},),
        derived_scope={"private_proof": "secret-proof"},
    )
    artifact = _artifact((review,), (candidate,),
                         activities=[("h1", "http_request"), ("find-1", "sqli_verify")])
    acc, (row,) = _finalized(artifact, policy=ALL_RESERVED)
    assert row.assessment.assurance_tier == "unassessed"
    acc.summaries.append(artifact.summary)
    acc.worker_artifacts["i1"] = artifact
    result = EngineRunResult(
        run_id="run-1", objective=ObjectiveSpec("objective"),
        status=RunLifecycleStatus.COMPLETED, stop_reason=EngineStopReason.PLANNER_COMPLETED,
        state=acc.build_public_state(), vulnerabilities=(row,),
        evidence_snapshots=tuple(acc.snapshots), worker_artifacts=acc.public_worker_artifacts(),
        assurance_policy=ALL_RESERVED,
    )
    # Even an assessment that reached a result with extra keys is reduced on the way out.
    smuggled = replace(result, vulnerabilities=(replace(row, assessment=replace(
        row.assessment, decisive_evidence_refs=candidate.decisive_evidence_refs,
        derived_scope=candidate.derived_scope)),))
    for subject in (result, smuggled):
        for dumped in (json.dumps(_serialize_result(subject)), render_report_json(subject)):
            assert "secret-proof" not in dumped and "v-secret" not in dumped
            assert "proof_marker" not in dumped and "private_proof" not in dumped
        (public,) = _serialize_result(subject)["vulnerabilities"]
        assert public["assessment"]["decisive_evidence_refs"] == [
            {"call_id": "h1", "role": "verifier_evidence"}]
        assert public["assessment"]["derived_scope"] == {}

    # A result rendered without a policy keeps its legacy shape, minus the proof records.
    published, _ = _published_engine_result()
    legacy = replace(
        published, assurance_policy=None,
        vulnerabilities=tuple(replace(v, assessment=None) for v in published.vulnerabilities),
    )
    assert legacy.state.summaries[0].sqli_review_records  # populated on the private value
    assert legacy.state.summaries[0].sqli_chain_records
    exported = json.loads(render_report_json(legacy))
    assert "assurance_policy" not in exported and "assurance_binding" not in exported
    summary = exported["state"]["summaries"][0]
    assert set(summary) == set(PUBLIC_SUMMARY_FIELDS) - {"final_text"}
    for dumped in (json.dumps(exported), json.dumps(_serialize_result(legacy))):
        for private in ("sqli_review_records", "sqli_chain_records", "v-secret", "c0ffee"):
            assert private not in dumped, private


def test_api_result_publishes_assessments_and_keeps_legacy_shape() -> None:
    result = replace(_engine_result(), worker_artifacts={"i1": WorkerExecutionArtifact(
        intent_id="i1", worker_run_id=WORKER, result=_private_run_result(), log_path="",
        transactions_path="",
    )})
    payload = _serialize_result(result)
    dumped = json.dumps(payload["worker_artifacts"])
    for key in PRIVATE_KEYS:
        assert key not in dumped
    assert payload["vulnerabilities"][0]["assessment"]["assurance_tier"] == "specialist_verifier"
    assert payload["assurance_policy"]["policy_version"] == "assurance-1"
    legacy = _serialize_result(_engine_result(tiered=False))
    assert "assurance_policy" not in legacy
    assert all("assessment" not in vuln for vuln in legacy["vulnerabilities"])


# --------------------------------------------------------------------------- app assembly


def test_custom_tool_engine_run_is_tier_aware_and_keeps_the_host_family(tmp_path: Path) -> None:
    """Through the real Harness assembly with a custom tool catalog (the constructor that
    used to return before the policy existed) and the real worker construction path."""
    from base_harness.app import Harness
    from base_harness.config import HarnessConfig
    from base_harness.types import ToolOutput, ToolSpec

    renamed = Finding(  # an XSS claim under an ordinary check name, with no evidence at all
        check="input-handling-issue", verdict=Verdict.FAIL, title="reflected input",
        target=f"{ORIGIN}/search?q=1", rationale="r", reason_code="REFLECTED",
    )
    report = ToolSpec(
        "report_finding", "Record a finding", {"type": "object"},
        lambda *_: ToolOutput(content="recorded", findings=(renamed,)),
    )

    def intent(profile: str) -> dict:
        return dict(id=profile, profile_id=profile, task=f"Do {profile}",
                    instructions="Report.", max_steps=2, max_tool_calls=2, intent="check")

    def text(body: str) -> ModelResponse:
        return ModelResponse(Message("assistant", body), FinishReason.STOP)

    worker = ScriptedClient([
        _calls(ToolCall("c1", "report_finding", {})), text("done"),
        _calls(ToolCall("c2", "report_finding", {})), text("done"),
    ])
    planner = ScriptedClient([
        text(json.dumps(dict(action="continue", summary="s", intents=[intent("xss_proof")]))),
        text(json.dumps(dict(action="continue", summary="s", intents=[intent("general")]))),
        text(json.dumps(dict(action="complete", summary="s", intents=[],
                             proposed_outcome="achieved"))),
    ])
    harness = Harness(HarnessConfig(log_dir=tmp_path), model=worker, tools=[report])
    result = harness.run_iterative("probe", planner_model=planner)

    assert result.assurance_policy is not None
    assert "xss" in result.assurance_policy.reserved_families
    by_intent = {v.intent_id: v for v in result.vulnerabilities}
    assert set(by_intent) == {"xss_proof", "general"}
    # Renamed specialist finding under the xss_proof intent: the family comes from the
    # dispatched profile, so the reserved-family rule applies despite the ordinary name.
    specialist = by_intent["xss_proof"]
    assert specialist.finding.verdict is Verdict.REVIEW
    assert (specialist.assessment.assurance_tier, specialist.assessment.reason_code) == (
        "unassessed", VERIFIER_REQUIRED)
    # The same evidence-free claim from a general worker is not published as FAIL either.
    general = by_intent["general"]
    assert (general.finding.verdict, general.assessment.reason_code) == (
        Verdict.REVIEW, EVIDENCE_NOT_LINKED)
    assert all(v.assessment.proposed_verdict == "FAIL" for v in result.vulnerabilities)
    # No public copy still carries the proposal, and the report is not legacy-looking.
    assert {f.verdict for f in result.state.findings} == {Verdict.REVIEW}
    assert {f.verdict for s in result.state.summaries for f in s.findings} == {Verdict.REVIEW}
    assert {f.verdict for a in result.worker_artifacts.values()
            for f in a.result.findings} == {Verdict.REVIEW}
    doc = json.loads(render_report_json(result))
    assert doc["assurance_policy"]["policy_version"] == "assurance-1"
    assert doc["summary"]["by_assurance"]["unassessed"] == {"PASS": 0, "FAIL": 0, "REVIEW": 2}
    assert doc["summary"]["confirmed_findings"] == 0


def test_application_engine_cannot_be_built_without_a_policy() -> None:
    from base_harness.app import _ResourceScopedEngine

    with pytest.raises(TypeError):
        _ResourceScopedEngine(
            planner=None, worker=None, planner_executor=None, revalidator=None, exporter=None,
            permission_gate=None, on_open_resources=lambda: (lambda: None),
            assurance_policy=None,
        )


# --------------------------------------------------------------------------- archive binding


def _tamper(doc: dict, change) -> dict:
    copy = json.loads(json.dumps(doc))
    change(copy)
    return copy


DECISION = {"id": "d-1", "assessment": "complete", "objective_outcome": "achieved"}


def _validated(doc: dict) -> None:
    from base_harness.types import ObjectiveOutcome

    _validate_json_verdict(doc, DECISION, ObjectiveOutcome.ACHIEVED)


@pytest.mark.parametrize("owner_key", [None, "worker_run_id", "worker_id"])
def test_published_confirmation_counts_both_transaction_owners(owner_key) -> None:
    doc = json.loads(render_report_json(_engine_result()))
    snap = doc["evidence_snapshots"][0]
    tx = snap["masked_transaction"]
    assert snap["run_id"] != snap["worker_run_id"]
    if owner_key:
        tx.update(run_id=snap["run_id"], intent_id=snap["intent_id"])
        tx[owner_key] = snap["worker_run_id"]
    assert doc["summary"]["verifier_confirmed_findings"] == 2
    bind_public_assurance(doc)
    validate_public_assurance(doc)

    # An explicit contradictory owner cannot fall back to the legacy run field.
    tx[owner_key or "worker_run_id"] = "another-worker"
    with pytest.raises(ValueError, match="tier summary"):
        bind_public_assurance(doc)
    doc["summary"]["verifier_confirmed_findings"] = 1
    bind_public_assurance(doc)


@pytest.mark.parametrize("changes", [
    {"run_id": "foreign"}, {"intent_id": "foreign"}, {"worker_id": "foreign"},
    {"transaction_id": "foreign"}, {"response": {}},
])
def test_published_confirmation_rejects_inconsistent_explicit_owner(changes) -> None:
    doc = json.loads(render_report_json(_engine_result()))
    snap = doc["evidence_snapshots"][0]
    tx = snap["masked_transaction"]
    tx.update(run_id=snap["run_id"], intent_id=snap["intent_id"], worker_run_id=WORKER)
    tx.update(changes)
    with pytest.raises(ValueError, match="tier summary"):
        bind_public_assurance(doc)


def test_publication_binds_assessments_and_policy_and_rejects_impossible_pairs() -> None:
    doc = json.loads(render_report_json(_engine_result()))
    for key in ("completed", "objective_outcome", "exit_code", "settlement"):
        doc.pop(key, None)  # this unit checks the assurance data, not the settlement fields
    doc = _tamper(doc, lambda d: None)
    bind_public_assurance(doc)
    _validated(doc)
    validate_public_assurance(doc)
    assert doc["assurance_binding"]["algorithm"] == "sha256"

    def review_as_llm(d):  # the reviewed case: only a REVIEW row's tier is changed
        d["vulnerabilities"][6]["assessment"]["assurance_tier"] = "llm_assessed"

    def fail_as_unassessed(d):
        d["vulnerabilities"][4]["assessment"]["assurance_tier"] = "unassessed"

    def to_host_contract(d):
        d["vulnerabilities"][0]["assessment"]["assurance_tier"] = "host_contract"

    def to_not_recorded(d):
        d["vulnerabilities"][0]["assessment"]["assurance_tier"] = "not_recorded"

    def drop_assessment(d):
        del d["vulnerabilities"][0]["assessment"]

    def upgrade_consistently(d):  # a valid pair and a matching summary, but not what was bound
        d["vulnerabilities"][4]["assessment"]["assurance_tier"] = "specialist_verifier"
        d["summary"]["by_assurance"]["llm_assessed"]["FAIL"] -= 1
        d["summary"]["by_assurance"]["specialist_verifier"]["FAIL"] += 1
        d["summary"]["llm_assessed_failures"] -= 1

    def flip_verdict(d):
        d["vulnerabilities"][5]["finding"]["verdict"] = "FAIL"

    def change_policy(d):
        d["assurance_policy"]["reserved_families"] = []
        d["summary"]["assurance_policy"]["reserved_families"] = []

    def drop_policy(d):
        del d["assurance_policy"]

    def summary_only(d):
        d["summary"]["by_assurance"]["specialist_verifier"]["FAIL"] = 9

    def inflate_confirmed(d):
        d["summary"]["verifier_confirmed_findings"] = 5

    def drop_binding(d):
        del d["assurance_binding"]

    def state_only(d):  # the reviewed case: state says PASS, the row still says REVIEW
        d["state"]["findings"][6]["verdict"] = "PASS"

    def state_extra(d):
        d["state"]["findings"].append(dict(d["state"]["findings"][0]))

    def state_dropped(d):
        d["state"]["findings"].pop()

    def confirmed_to_zero(d):  # the reviewed case: only the confirmed specialist count
        d["summary"]["verifier_confirmed_findings"] = 0

    def confirmed_to_zero_rebound(d):  # the same edit with a freshly computed digest
        d["summary"]["verifier_confirmed_findings"] = 0
        d["assurance_binding"]["digest"] = _binding_digest(d)

    def unlinked_but_counted(d):  # the count kept while the linked evidence is removed
        d["evidence_snapshots"] = []
        d["assurance_binding"]["digest"] = _binding_digest(d)

    def state_target(d):  # the reviewed case: only the target of a state copy
        d["state"]["findings"][0]["target"] = f"{ORIGIN}/elsewhere"

    def disputed_to_zero(d):
        d["summary"]["verifier_disputed_findings"] = 0

    def other_revision(d):
        d["revision"] = 3

    def other_run(d):
        d["run_id"] = "run-2"

    for change in (review_as_llm, fail_as_unassessed, to_host_contract, to_not_recorded,
                   drop_assessment, upgrade_consistently, flip_verdict, change_policy,
                   drop_policy, summary_only, inflate_confirmed, drop_binding, state_only,
                   state_extra, state_dropped, confirmed_to_zero, disputed_to_zero,
                   other_revision, confirmed_to_zero_rebound, unlinked_but_counted,
                   state_target):
        tampered = _tamper(doc, change)
        with pytest.raises(ValueError):
            _validated(tampered)
    assert doc["summary"]["verifier_confirmed_findings"] == 2
    # A summary copy is bound by the same identity (check, target, verdict, reason code).
    published, _ = _published_engine_result()
    with_summaries = json.loads(render_report_json(published))
    validate_public_assurance(with_summaries)
    moved = _tamper(with_summaries, lambda d: d["state"]["summaries"][0]["findings"][0].update(
        target=f"{ORIGIN}/elsewhere"))
    with pytest.raises(ValueError, match="summary findings"):
        validate_public_assurance(moved)
    with pytest.raises(ValueError, match="summary findings"):
        _decode_public_run_result(moved, "run-1", Path("x"))
    # The initial publication is revision 0 and no other; a later revision states its number.
    validate_public_assurance(doc, revision=0)
    with pytest.raises(ValueError):
        validate_public_assurance(doc, revision=1)
    later = _tamper(doc, lambda d: d.update(revision=2))
    bind_public_assurance(later)
    validate_public_assurance(later, revision=2)
    with pytest.raises(ValueError):
        validate_public_assurance(later, revision=0)
    assert later["assurance_binding"] != doc["assurance_binding"]
    with pytest.raises(ValueError):
        validate_public_assurance(_tamper(doc, other_run))
    # An operator correction republishes the same rows under a new decision: still bound.
    validate_public_assurance(_tamper(doc, lambda d: d.update(settlement={"id": "d-2"})))
    # The decoder refuses the impossible pairs too; it does not rebuild rows independently.
    for change in (review_as_llm, fail_as_unassessed, to_host_contract, drop_assessment,
                   drop_policy, summary_only, state_only, state_extra, state_dropped,
                   disputed_to_zero, confirmed_to_zero, state_target):
        with pytest.raises(ValueError):
            _decode_public_run_result(_tamper(doc, change), "run-1", Path("x"))


def test_historical_publication_without_tiers_still_validates_and_decodes() -> None:
    legacy = json.loads(render_report_json(_engine_result(tiered=False)))
    assert "assurance_binding" not in legacy and "assurance_policy" not in legacy
    validate_public_assurance(legacy)
    restored = _decode_public_run_result(legacy, "run-1", Path("x"))
    assert restored.assurance_policy is None
    assert [read_assurance_tier(v) for v in restored.vulnerabilities] == ["not_recorded"] * 7
    # Tier data smuggled into a document that declares no policy is refused.
    assessed = json.loads(render_report_json(_engine_result()))
    for key in ("assurance_policy",):
        assessed.pop(key)
    with pytest.raises(ValueError):
        validate_public_assurance(assessed)


def _archive(tmp_path: Path, name: str) -> RunDB:
    path = tmp_path / name / "run.sqlite3"
    path.parent.mkdir()
    store = SettlementStore(path)
    database = RunDB(path)
    database.initialize("run-1")
    store.start("run-1", Criteria(()))
    return database


def test_abbreviated_publication_keeps_the_policy_and_marks_missing_detail(
    tmp_path: Path,
) -> None:
    """The terminal-summary fallback, read back from a separated copy of the closed archive."""
    result = _engine_result()
    database = _archive(tmp_path, "tiered")
    database.publish_summary(result)
    copy = tmp_path / "copy" / "run.sqlite3"
    copy.parent.mkdir()
    database.backup(copy)
    shutil.rmtree(tmp_path / "tiered")
    with sqlite3.connect(f"file:{copy}?mode=ro", uri=True) as db:
        meta, body = db.execute("SELECT meta, json FROM public_reports").fetchone()
    doc = json.loads(body)
    assert doc["assurance_policy"] == {
        "policy_version": "assurance-1", "contract_mode": False, "judge_mode": "disabled",
        "reserved_families": ["bola", "file_download", "sqli", "xss"],
    }
    assert doc["finding_detail"] == {
        "available": False, "reason": "terminal_accounting_summary",
        "recorded_vulnerabilities": 7, "recorded_evidence_snapshots": 6,
    }
    assert doc["vulnerabilities"] == [] and json.loads(meta)["finding_detail"] == "unavailable"
    validate_public_assurance(doc)

    # Rehydration keeps the marker, so a re-export does not state the omitted rows as zero.
    restored = _decode_public_run_result(json.loads(body), "run-1", copy)
    assert dict(restored.finding_detail) == doc["finding_detail"]
    assert restored.vulnerabilities == () and restored.assurance_policy == ALL_RESERVED
    again = json.loads(render_report_json(restored))
    assert again["finding_detail"] == doc["finding_detail"]
    assert again["assurance_policy"] == doc["assurance_policy"]
    assert again["summary"]["confirmed_findings"] is None
    assert again["summary"]["review_findings"] is None
    assert not {"verdicts", "by_assurance", "verifier_confirmed_findings",
                "llm_assessed_failures"} & set(again["summary"])
    validate_public_assurance(again)
    markdown = render_report_markdown(restored)
    assert "기록된 취약점 7건" in markdown and "Finding 상세가 이 게시본에 없습니다" in markdown
    assert "기록된 취약점이 없습니다" not in markdown
    assert "- **기록된 취약점:** 미게시" in markdown and "- **기록된 취약점:** 0" not in markdown
    assert _serialize_result(restored)["finding_detail"] == doc["finding_detail"]
    # A result with its detail states its counts as before and carries no marker.
    full = json.loads(render_report_json(result))
    assert "finding_detail" not in full and full["summary"]["verdicts"]["FAIL"] == 5
    assert "finding_detail" not in _serialize_result(result)

    with pytest.raises(ValueError):  # detail cannot be re-added under the unavailable marker
        validate_public_assurance(_tamper(doc, lambda d: d["finding_detail"].update(
            recorded_vulnerabilities=0)))

    legacy_db = _archive(tmp_path, "legacy")
    legacy_db.publish_summary(_engine_result(tiered=False))
    with sqlite3.connect(f"file:{legacy_db.path}?mode=ro", uri=True) as db:
        meta, body = db.execute("SELECT meta, json FROM public_reports").fetchone()
    legacy = json.loads(body)
    assert not {"assurance_policy", "finding_detail", "assurance_binding"} & set(legacy)
    assert "finding_detail" not in json.loads(meta)


def test_archive_refuses_conflicting_copies_and_a_second_policy(tmp_path: Path) -> None:
    """RunDB.publish with real SQLite: one finalized verdict per revision, one policy per run."""
    database = _archive(tmp_path, "run")
    doc = json.loads(render_report_json(_engine_result()))

    def publish(document: dict, revision: int, previous) -> None:
        database.publish(
            "run-1", revision, {"run_id": "run-1", "revision": revision},
            json.dumps(document).encode(), b"# r\n", previous=previous,
        )

    def read(revision: int) -> dict:
        return json.loads(database.report("run-1", "json", revision))

    # The reviewed case: only a state finding is changed, the original binding is kept.
    conflicting = _tamper(doc, lambda d: d["state"]["findings"][6].update(verdict="PASS"))
    with pytest.raises(ValueError, match="state findings"):
        publish(conflicting, 0, None)
    lowered = _tamper(doc, lambda d: d["summary"].update(verifier_confirmed_findings=0))
    with pytest.raises(ValueError, match="tier summary"):
        publish(lowered, 0, None)
    # The reviewed case: the writer itself cannot bind 0 confirmed for the fixture's two
    # linked, undisputed specialist FAIL rows.
    with pytest.raises(ValueError, match="tier summary"):
        bind_public_assurance(lowered)
    # The reviewed case: only the target of a state copy is changed, the binding is kept.
    retargeted = _tamper(
        doc, lambda d: d["state"]["findings"][0].update(target=f"{ORIGIN}/elsewhere"))
    with pytest.raises(ValueError, match="state findings"):
        publish(retargeted, 0, None)
    assert database.history("run-1") == []

    publish(doc, 0, None)
    assert read(0)["state"]["findings"][6]["verdict"] == "REVIEW"

    def revision_one(change=lambda d: None) -> dict:
        document = _tamper(doc, lambda d: d.update(revision=1))
        change(document)
        bind_public_assurance(document)  # internally consistent and correctly bound
        return document

    def other_policy(d):  # the reviewed case: reserved families changed for the same run
        d["assurance_policy"]["reserved_families"] = []
        d["summary"]["assurance_policy"]["reserved_families"] = []

    with pytest.raises(ValueError, match="policy"):
        publish(revision_one(other_policy), 1, 0)
    # A revision stored under another number than it states, and the initial document again.
    with pytest.raises(ValueError, match="revision"):
        publish(_tamper(revision_one(), lambda d: None) | {"revision": 2}, 1, 0)
    with pytest.raises(ValueError, match="revision"):
        publish(doc, 1, 0)
    assert [row["revision"] for row in database.history("run-1")] == [0]
    # The same policy under the next revision number is published.
    publish(revision_one(), 1, 0)
    assert [row["revision"] for row in database.history("run-1")] == [0, 1]
    assert read(1)["assurance_policy"] == read(0)["assurance_policy"]
    # A run published without a policy cannot gain one in a later revision either.
    legacy_db = _archive(tmp_path, "legacy")
    legacy = json.loads(render_report_json(_engine_result(tiered=False)))
    legacy_db.publish("run-1", 0, {"run_id": "run-1", "revision": 0},
                      json.dumps(legacy).encode(), b"# r\n", previous=None)
    with pytest.raises(ValueError, match="policy"):
        legacy_db.publish("run-1", 1, {"run_id": "run-1", "revision": 1},
                          json.dumps(revision_one()).encode(), b"# r\n", previous=0)
    legacy_db.publish("run-1", 1, {"run_id": "run-1", "revision": 1},
                      json.dumps(legacy).encode(), b"# r\n", previous=0)


def _detailed(tmp_path: Path, name: str):
    """A TrafficReporter writing detailed revisions into a fresh output directory."""
    out = tmp_path / name
    out.mkdir()
    traffic = TrafficStore(tmp_path / f"{name}-traffic.sqlite3")

    def publish(result: EngineRunResult):
        return TrafficReporter(traffic)(result, out_dir=out, auto_discover=False)

    def read(revision: int, fmt: str = "json"):
        body = RunDB(out / RUN_DB_NAME).report("run-1", fmt, revision)
        return json.loads(body) if fmt == "json" else body.decode("utf-8")

    return traffic, publish, read


def test_detailed_reporter_keeps_one_policy_from_its_first_revision(tmp_path: Path) -> None:
    """The reviewed failure: this writer starts at revision 1, where no revision 0 exists."""
    traffic, publish, read = _detailed(tmp_path, "fresh")
    with traffic:
        general = replace(_engine_result(), assurance_policy=GENERAL)
        first = publish(general)
        assert first.revision == 1 and read(1)["assurance_policy"]["reserved_families"] == []
        for other in (ALL_RESERVED, None):  # another policy, and the policy dropped
            changed = replace(first.result, assurance_policy=other)
            if other is None:
                changed = replace(changed, vulnerabilities=tuple(
                    replace(v, assessment=None) for v in changed.vulnerabilities))
            with pytest.raises(ValueError, match="policy differs"):
                publish(changed)
        assert [row["revision"] for row in RunDB(tmp_path / "fresh" / RUN_DB_NAME
                                                 ).history("run-1")] == [1]
        # Paired allow case: the same policy publishes the next revision.
        second = publish(first.result)
        assert second.revision == 2
        assert read(2)["assurance_policy"] == read(1)["assurance_policy"]


def test_detailed_reporter_applies_the_public_projection_to_finding_rows(
    tmp_path: Path,
) -> None:
    """The reviewed failure: a private key under decisive_evidence_refs reached the revision."""
    result = _engine_result()
    row = result.vulnerabilities[4]
    smuggled = replace(row, assessment=replace(
        row.assessment,
        decisive_evidence_refs=({"call_id": "h5", "role": "witness", "field": "/response/status",
                                 "observation_form": "status_observation",
                                 "private_note": "secret-proof"},),
        derived_scope={**row.assessment.derived_scope, "private_proof": "secret-proof"},
    ))
    subject = replace(result, vulnerabilities=(
        *result.vulnerabilities[:4], smuggled, *result.vulnerabilities[5:]))
    traffic, publish, read = _detailed(tmp_path, "rows")
    with traffic:
        revision = publish(subject).revision
    with sqlite3.connect(f"file:{tmp_path / 'rows' / RUN_DB_NAME}?mode=ro", uri=True) as db:
        (stored,) = db.execute("SELECT json FROM public_reports").fetchone()
    assert b"private_note" not in stored and b"secret-proof" not in stored
    assert b"private_proof" not in stored
    doc = read(revision)
    public = doc["vulnerabilities"][4]
    assert public["assessment"]["decisive_evidence_refs"] == [{
        "call_id": "h5", "field": "/response/status",
        "observation_form": "status_observation", "role": "witness",
    }]
    assert set(public["assessment"]["derived_scope"]) == {"anchors", "claim_scope"}
    # The same projection as the API and the initial export, key for key.
    api_row = _serialize_result(subject)["vulnerabilities"][4]
    export_row = json.loads(render_report_json(subject))["vulnerabilities"][4]
    assert public["assessment"] == api_row["assessment"] == export_row["assessment"]
    assert set(public) == set(api_row) == set(export_row)
    validate_public_assurance(doc, revision=revision)


def test_detailed_reporter_states_no_counts_for_unavailable_detail(tmp_path: Path) -> None:
    """The reviewed failure: 0 vulnerabilities and 0 snapshots beside the marker's 7 and 6."""
    database = _archive(tmp_path, "abbreviated")
    database.publish_summary(_engine_result())
    restored = _decode_public_run_result(
        json.loads(database.report("run-1", "json", 0)), "run-1", database.path)
    assert restored.finding_detail["recorded_vulnerabilities"] == 7
    traffic, publish, read = _detailed(tmp_path, "detail")
    with traffic:
        revision = publish(restored).revision
    doc, markdown = read(revision), read(revision, "markdown")
    assert doc["finding_detail"] == {
        "available": False, "reason": "terminal_accounting_summary",
        "recorded_vulnerabilities": 7, "recorded_evidence_snapshots": 6,
    }
    for key in ("vulnerabilities_total", "confirmed_findings", "review_findings", "verdicts",
                "evidence_snapshots_total", "vulnerability_statuses",
                "revalidation_statuses"):
        assert doc["summary"][key] is None, key
    assert "by_assurance" not in doc["summary"]
    validate_public_assurance(doc, revision=revision)
    assert "기록된 취약점 7건" in markdown and "기록된 증거 스냅샷 6건" in markdown
    assert "Finding 상세가 이 게시본에 없습니다" in markdown
    assert "기록된 취약점이 없습니다" not in markdown
    for label in ("취약점", "추가 확인 필요 (REVIEW)", "증거 스냅샷"):
        assert f"| {label} | 미게시 |" in markdown
        assert f"| {label} | 0 |" not in markdown
    for verdict in ("PASS", "FAIL", "REVIEW"):
        assert f"| 판정 | {verdict} | 미게시 |" in markdown
        assert f"| 판정 | {verdict} | 0 |" not in markdown
    assert "| 재검증 | not_run | 미게시 |" in markdown
    # The reviewed failure: the revision history stated 0 and 0 for this revision. All three
    # history views state what the run recorded (the marker's counts).
    (registered,) = RunDB(tmp_path / "detail" / RUN_DB_NAME).history("run-1")
    assert (registered["revision"], registered["vulnerabilities_count"],
            registered["evidence_snapshots_count"]) == (revision, 7, 6)
    (entry,) = doc["revision_history"]
    assert (entry["vulnerabilities_count"], entry["evidence_snapshots_count"]) == (7, 6)
    (history_row,) = [line for line in markdown.splitlines()
                      if line.startswith(f"| {revision} | ")]
    assert history_row.split(" | ")[2:4] == ["7", "6"]
    # The abbreviated publication itself registers the recorded counts, not zeros, and a
    # restored result published again as a summary keeps them.
    (summary_row,) = database.history("run-1")
    assert (summary_row["vulnerabilities_count"], summary_row["evidence_snapshots_count"],
            summary_row["finding_detail"]) == (7, 6, "unavailable")
    again = _archive(tmp_path, "again")
    again.publish_summary(restored)
    (again_row,) = again.history("run-1")
    assert (again_row["vulnerabilities_count"], again_row["evidence_snapshots_count"]) == (7, 6)
    assert json.loads(again.report("run-1", "json", 0))["finding_detail"] == doc[
        "finding_detail"]
    legacy_db = _archive(tmp_path, "legacy-summary")
    legacy_db.publish_summary(_engine_result(tiered=False))
    (legacy_row,) = legacy_db.history("run-1")
    assert (legacy_row["vulnerabilities_count"], legacy_row["evidence_snapshots_count"]) == (0, 0)
    assert "finding_detail" not in legacy_row

    # Paired case: a result with its detail still states its real counts.
    traffic, publish, read = _detailed(tmp_path, "complete")
    with traffic:
        revision = publish(_engine_result()).revision
    doc, markdown = read(revision), read(revision, "markdown")
    assert "finding_detail" not in doc
    assert (doc["summary"]["vulnerabilities_total"], doc["summary"]["evidence_snapshots_total"]
            ) == (7, 6)
    assert "| 취약점 | 7 |" in markdown and "| 판정 | FAIL | 5 |" in markdown
    assert "미게시" not in markdown
    (entry,) = doc["revision_history"]
    assert (entry["vulnerabilities_count"], entry["evidence_snapshots_count"]) == (7, 6)


def test_archive_refuses_to_publish_an_impossible_pair(tmp_path: Path) -> None:
    database = _archive(tmp_path, "run")
    doc = json.loads(render_report_json(_engine_result()))
    doc["vulnerabilities"][6]["assessment"]["assurance_tier"] = "llm_assessed"
    meta = {"run_id": "run-1", "revision": 0}
    with pytest.raises(ValueError):
        database.publish("run-1", 0, meta, json.dumps(doc).encode(), b"# r\n", previous=None)
    assert database.history("run-1") == []


# --------------------------------------------------------------------------- real archive


@pytest.mark.parametrize(("mode", "json_hash", "revision_json_hash"), [
    ("legacy", "f6134092fcbb9dd5f59a1ff1da0e0f13fa83c69038e4ecd4b3cdfe03a3109e12",
     "5887f7d21794bb158d768202a8137dd000124cb5fded49d9bab7b113f677d082"),
    ("intent_lineage", "288831956b08c46b8d09d41660cf02c22e28bc90a23da533b7a875cb15e0ca0d",
     "877e4d106b6a07d70620424f5268e747c967bc4c23e73b5067dc5a63ddd5d5e7"),
])
def test_no_supersession_preserves_historical_report_bytes_and_binding(
    mode, json_hash, revision_json_hash,
) -> None:
    from base_harness.report.reporter import (
        ReportHistory,
        _render_revision_json,
        _render_revision_markdown,
    )

    # SHA-256 of the four UTF-8 renderings from an isolated f11462a source tree.
    result = _engine_result()
    result = replace(result, objective=replace(
        result.objective, constraints=replace(result.objective.constraints, context_mode=mode)))
    kwargs = dict(result=result, revision=1, created_at="fixed", note="", binding_outcomes=(),
                  revalidation_entries=(), history=ReportHistory(), issues=(),
                  original_evidence={"ids": []})
    initial = render_report_json(result)
    documents = (initial, render_report_markdown(result), _render_revision_json(**kwargs),
                 _render_revision_markdown(**kwargs))
    assert [hashlib.sha256(body.encode()).hexdigest() for body in documents] == [
        json_hash,
        "7c44b756aaa2a169ffc488c5a77d3e283164016a9f05cd009e0e7077e7e51e15",
        revision_json_hash,
        "a8730ebcb1bfee1750dac2dc3fcd984e818d4f18a1dfe003ab8a77b267dae180",
    ]
    assert json.loads(initial)["assurance_binding"]["digest"] == (
        "3cb79cd60f9da35d6b5c0a5db2252384b0684eec6765323e3b44d546d3edd088")


def _report_only_engine(host, policy):
    review = _finding(Verdict.REVIEW, evidence=())
    later = _finding()
    repeat = _finding(Verdict.REVIEW, target=f"{ORIGIN}/docs", evidence=())
    rows = (review, later, repeat, repeat)
    candidates = [replace(_assess(row), finding_index=i) for i, row in enumerate(rows)]
    artifact = _artifact(rows, candidates,
                         activities=[("h1", "http_request"), ("find-1", "report_finding")])

    class Planner:
        def decide(self, spec, state, **kwargs):
            task = replace(INTENT, tools=(), profile_id="general")
            if not state.round_index:
                return PlannerDecision(1, PlannerAction.CONTINUE, "read stored findings", (task,))
            return PlannerDecision(2, PlannerAction.COMPLETE, "done")

    class Worker:
        def execute_intent(self, *args, **kwargs):
            return artifact

    return ExplorationEngine(Planner(), Worker(), lineage_host=host, assurance_policy=policy)


@pytest.mark.parametrize(("mode", "policy", "excluded"), [
    ("legacy", GENERAL, ()), ("intent_lineage", None, ()), ("intent_lineage", GENERAL, (WORKER,)),
])
def test_supersession_gate_and_tombstones_leave_raw_rows(mode, policy, excluded):
    from lineage_fakes import FakeLineageHost

    from base_harness.types import RunConstraints

    host = FakeLineageHost("report42", secrets=excluded)
    events = []
    result = _report_only_engine(host, policy).run(
        ObjectiveSpec("report", constraints=RunConstraints(context_mode=mode)),
        run_id="report42", on_event=events.append,
    )
    assert len(result.vulnerabilities) == 4
    assert result.supersession == ()
    assert "supersession" not in to_jsonable(result)
    assert all(event.event != "finding_superseded" for event in events)
    doc = json.loads(render_report_json(result))
    assert "supersession" not in doc["summary"] and "open_review_findings" not in doc["summary"]
    assert all("supersession" not in row for row in doc["vulnerabilities"])


def test_supersession_report_and_audit_survive_detached_archive(tmp_path: Path, caplog) -> None:
    from lineage_fakes import FakeLineageHost

    from base_harness.types import RunConstraints, SupersessionLink

    run = "report42"
    original = tmp_path / "original"
    original.mkdir()
    archive = RunDB(original / "run.sqlite3")
    archive.initialize(run)
    event_digests = {}
    expected_bytes = {}

    def store_event(event):
        entry = to_jsonable(event)
        expected = entry
        if entry["event"] == "worker_event":
            body = entry["data"]["worker_event"]
            expected = {**entry, "data": {"worker_event": {
                k: body[k] for k in ("seq", "event", "ts", "run_id") if k in body}}}
        event_digests[entry["seq"]] = hashlib.sha256(
            json.dumps(expected, ensure_ascii=False).encode()
        ).digest()
        archive.append_events([entry])

    def publish(result):
        expected_bytes["json"] = render_report_json(result).encode()
        expected_bytes["markdown"] = render_report_markdown(result).encode()
        archive.publish(run, 0, {"revision": 0, "run_id": run},
                        expected_bytes["json"], expected_bytes["markdown"], previous=None)

    result = _report_only_engine(FakeLineageHost(run), GENERAL).run(
        ObjectiveSpec("report", constraints=RunConstraints(context_mode="intent_lineage")),
        run_id=run, settlement_store=SettlementStore(archive.path),
        on_event=store_event, publish_result=publish,
    )
    v1, v2, v3, v4 = (f"vuln-report42-{i}" for i in range(1, 5))
    assert result.supersession == (
        SupersessionLink(v1, v2, "settled", "host_subject"),
        SupersessionLink(v3, v4, "restated", "exact_claim"),
    )
    detached = tmp_path / "detached" / "run.sqlite3"
    detached.parent.mkdir()
    archive.backup(detached)
    shutil.rmtree(original)
    reader = RunDB(detached)
    assert reader.result(run, revision=0).supersession == result.supersession
    for fmt, expected in expected_bytes.items():
        assert reader.report(run, fmt, 0) == expected
    events = reader.events(run)
    with reader.connect() as db:
        assert {seq: hashlib.sha256(body.encode()).digest()
                for seq, body in db.execute("SELECT seq, body FROM public_events")} == event_digests
    assert [e["data"] for e in events if e["event"] == "finding_superseded"] == [
        {"superseded": v1, "by": v2, "relation": "settled", "match": "host_subject",
         "rule": "supersession-1"}]
    doc = json.loads(expected_bytes["json"])
    assert doc["vulnerabilities"][1]["snapshot_ids"] == ["snap-worker-1-1"]
    assert doc["summary"]["verdicts"] == {"PASS": 0, "FAIL": 1, "REVIEW": 3}
    assert doc["summary"]["review_findings"] == 3
    assert doc["summary"]["supersession"] == {
        "rule": "supersession-1", "superseded_review_findings": 1,
        "restated_review_findings": 1, "open_review_findings": 2}
    assert "후속 판정으로 대체 1 · 미해결 2" in expected_bytes["markdown"].decode()
    assert "<summary>이전 시도 1건</summary>" in expected_bytes["markdown"].decode()
    assert f"후속 판정: `{v2}`" in expected_bytes["markdown"].decode()

    disputed_rows = tuple(replace(r, revalidation_status=RevalidationStatus.REFUTED)
                          if r.vulnerability_id == v2 else r for r in result.vulnerabilities)
    disputed = json.loads(render_report_json(replace(result, vulnerabilities=disputed_rows)))
    assert "supersession" not in disputed["vulnerabilities"][0]
    assert disputed["summary"]["open_review_findings"] == 3
    assert disputed["vulnerabilities"][2]["supersession"]["relation"] == "restated"

    for field, value in (("by", v3), ("by", v1), ("by", "missing"), ("match", "exact_claim")):
        modified = json.loads(expected_bytes["json"])
        modified["vulnerabilities"][0]["supersession"][field] = value
        with pytest.raises(ValueError):
            validate_public_assurance(modified)

    # A previously published, structurally valid link can disagree with a recomputation
    # from the surviving public rows. Restore its recorded value and surface the discrepancy.
    bind_public_assurance(modified)
    recovered = _decode_public_run_result(modified, run, detached)
    assert recovered.supersession[0].match == "exact_claim"
    assert "using the published revision" in caplog.text

    for change in (
        lambda d: d["summary"].update(open_review_findings=3),
        lambda d: d["summary"]["supersession"].update(restated_review_findings=True),
        lambda d: d["vulnerabilities"][1].update(revalidation_status="inconclusive"),
        lambda d: d["objective"]["constraints"].update(context_mode="legacy"),
    ):
        with pytest.raises(ValueError, match="supersession"):
            validate_public_assurance(_tamper(doc, change), check_binding=False)

    with TrafficStore(tmp_path / "empty-traffic.sqlite3") as traffic:
        revised = TrafficReporter(traffic)(reader.result(run), out_dir=detached.parent,
                                           auto_discover=False)
    assert revised.revision == 1
    revision = json.loads(reader.report(run, "json", 1))
    assert revision["summary"]["supersession"] == doc["summary"]["supersession"]
    assert revision["summary"]["by_assurance"] == doc["summary"]["by_assurance"]
    assert "이전 시도 1건" in reader.report(run, "markdown", 1).decode()


def test_closed_archive_keeps_tiers_across_published_revisions(tmp_path: Path) -> None:
    """Offline engine run through the real app wiring and SQLite archive.

    The archive is copied by SQLite's backup API to a separate folder before reading."""
    out = tmp_path / "run"
    done = subprocess.run(
        [sys.executable, "tests/support/backend_acceptance.py", "--out-dir", str(out)],
        cwd=ROOT, capture_output=True, text=True, timeout=60, check=True,
    )
    summary = json.loads(done.stdout)
    (run_dir,) = [p for p in out.iterdir() if p.is_dir()]
    copy = tmp_path / "copy" / "run.sqlite3"
    copy.parent.mkdir()
    with (
        sqlite3.connect(f"file:{run_dir / 'run.sqlite3'}?mode=ro", uri=True) as source,
        sqlite3.connect(copy) as target,
    ):
        source.backup(target)
    shutil.rmtree(run_dir)
    with sqlite3.connect(f"file:{copy}?mode=ro", uri=True) as db:
        rows = db.execute(
            "SELECT revision, json, markdown FROM public_reports ORDER BY revision"
        ).fetchall()
    assert len(rows) >= 2
    documents = [json.loads(body) for _, body, _ in rows]
    initial = documents[0]
    assert initial["schema_version"] == "base-harness-export-1"
    assert initial["assurance_policy"]["reserved_families"] == [
        "bola", "file_download", "sqli", "xss",
    ]
    tiers = {v["finding"]["check"]: v["assessment"] for v in initial["vulnerabilities"]}
    assert tiers["security-headers"]["assurance_tier"] == "llm_assessed"
    assert tiers["security-headers"]["derived_scope"]["anchors"][0]["path"] == "/api/items"
    assert tiers["custom-workflow"]["assurance_tier"] == "unassessed"
    # The FAIL count keeps its legacy meaning; the tier breakdown is beside it.
    assert initial["summary"]["confirmed_findings"] == 1
    assert initial["summary"]["llm_assessed_failures"] == 1
    by_check = {item["check"]: item for item in summary["vulnerabilities"]}
    assert by_check["security-headers"]["verdict"] == "FAIL"
    for revision in documents[1:]:
        assert revision["schema_version"] == "base-harness-report-rev-1"
        assert revision["assurance_policy"] == initial["assurance_policy"]
        assert {v["finding"]["check"]: v["assessment"]
                for v in revision["vulnerabilities"]} == tiers
        assert revision["summary"]["by_assurance"] == initial["summary"]["by_assurance"]
    for _, _, body in rows:
        markdown = body.decode("utf-8") if isinstance(body, bytes) else body
        assert "[FAIL · llm_assessed]" in markdown
        assert "[REVIEW · unassessed]" in markdown
    # The missing-headers claim is admitted on the headers collection it cites, and says so.
    assert tiers["security-headers"]["observation_form"] == ABSENCE_CONTAINER
    for document in documents:
        # Every public finding path of every revision states the same finalized verdict.
        published = sorted(
            (v["finding"]["check"], v["finding"]["verdict"]) for v in document["vulnerabilities"]
        )
        assert sorted((f["check"], f["verdict"]) for f in document["state"]["findings"]
                      ) == published
        assert sorted(
            (f["check"], f["verdict"])
            for summary in document["state"]["summaries"] for f in summary["findings"]
        ) == published
        assert document["summary"]["verdicts"] == {
            verdict: sum(1 for _check, v in published if v == verdict)
            for verdict in ("PASS", "FAIL", "REVIEW")
        }
        assert "sqli_review_records" not in json.dumps(document)
        validate_public_assurance(document)  # pairs, summary and binding of each revision

    # Read side, on the separated copy: the binding is checked with the selected verdict.
    run_id = initial["run_id"]
    restored = RunDB(copy).result(run_id)
    assert restored.assurance_policy.reserved_families == ("bola", "file_download", "sqli", "xss")
    assert {v.finding.check: v.assessment.assurance_tier for v in restored.vulnerabilities} == {
        check: assessment["assurance_tier"] for check, assessment in tiers.items()
    }
    head = documents[-1]
    review_index = next(i for i, v in enumerate(head["vulnerabilities"])
                        if v["finding"]["verdict"] == "REVIEW")
    fail_index = next(i for i, v in enumerate(head["vulnerabilities"])
                      if v["finding"]["verdict"] == "FAIL")

    def impossible_pair(doc):  # only a REVIEW row's tier is changed
        doc["vulnerabilities"][review_index]["assessment"]["assurance_tier"] = "llm_assessed"

    def consistent_upgrade(doc):  # valid pair, matching summary, no longer what was bound
        doc["vulnerabilities"][fail_index]["assessment"]["assurance_tier"] = "specialist_verifier"
        doc["summary"]["by_assurance"]["llm_assessed"]["FAIL"] -= 1
        doc["summary"]["by_assurance"]["specialist_verifier"]["FAIL"] += 1
        doc["summary"]["llm_assessed_failures"] -= 1

    def state_only(doc):  # state copy contradicts its vulnerability row
        target = doc["vulnerabilities"][review_index]["finding"]["check"]
        for finding in doc["state"]["findings"]:
            if finding["check"] == target:
                finding["verdict"] = "PASS"

    def summary_copy(doc):  # a summary copy holds a finding the rows do not
        doc["state"]["summaries"][0]["findings"].append(
            {"check": "invented", "verdict": "FAIL", "reason_code": "X"})

    def other_policy(doc):  # a correctly bound document under another policy than revision 0
        families = [] if doc["assurance_policy"]["reserved_families"] else ["sqli"]
        doc["assurance_policy"]["reserved_families"] = families
        doc["summary"]["assurance_policy"]["reserved_families"] = list(families)
        bind_public_assurance(doc)

    def other_revision(doc):  # a correctly bound document stored under another number
        doc["revision"] = doc["revision"] + 1
        bind_public_assurance(doc)

    assert head["revision"] > 0 and documents[0].get("revision", 0) == 0
    for number, (change, refusal) in enumerate((
        (impossible_pair, "invalid verdict/tier pair"),
        (consistent_upgrade, "binding|tier summary"),
        (state_only, "state findings"),
        (summary_copy, "summary findings"),
        (other_policy, "policy differs"),
        (other_revision, "revision it is stored as"),
    )):
        tampered = tmp_path / f"tampered-{number}" / "run.sqlite3"
        tampered.parent.mkdir()
        with sqlite3.connect(f"file:{copy}?mode=ro", uri=True) as source, \
                sqlite3.connect(tampered) as target:
            source.backup(target)
        with sqlite3.connect(tampered) as db:
            (revision, body) = db.execute(
                "SELECT revision, json FROM public_reports ORDER BY revision DESC LIMIT 1"
            ).fetchone()
            doc = json.loads(body)
            change(doc)
            db.execute("UPDATE public_reports SET json=? WHERE revision=?",
                       (json.dumps(doc).encode(), revision))
        with pytest.raises(ValueError, match=refusal):
            RunDB(tampered).result(run_id)


# --------------------------------------------------------------------------- Coverage Unlock


COVERAGE_BINDINGS = (PASSIVE_HTTP_VERIFY_TOOL, AUTH_TOKEN_TAMPER_TOOL)


@pytest.mark.parametrize("tool", COVERAGE_BINDINGS)
def test_coverage_unlock_bindings_reserve_no_family(tool: str) -> None:
    """Coverage Unlock RFC D1 / N6: the ENH-09 and ENH-10 bindings are host verifier producers
    and reserve nothing. No check string belongs to a family, neither tool is a gate tool, and
    the reserved families of a fully gated run are exactly those of the gates."""
    binding = HOST_VERIFIER_TOOLS[tool]
    assert binding.tool == tool and tool in VERIFIER_TOOLS
    assert binding.checks and all(families_of(check) == frozenset() for check in binding.checks)
    assert all(tool not in tools for _, tools in VERIFIER_GATES.values())
    assert set(ALL_RESERVED.reserved_families) == set(VERIFIER_GATES)


@pytest.mark.parametrize("tool", COVERAGE_BINDINGS)
def test_model_reports_of_coverage_checks_stay_llm_assessed(tool: str) -> None:
    """Model-authored header, CORS or tamper findings are admitted as today (D1): the new
    bindings reserve no family, so a fully gated run decides them exactly as a run with no
    reserved family, and never as VERIFIER_REQUIRED."""
    for check in sorted(HOST_VERIFIER_TOOLS[tool].checks):
        gated = _assess(_finding(check=check), policy=ALL_RESERVED)
        ungated = _assess(_finding(check=check), policy=GENERAL)
        assert (gated.assurance_tier, gated.reason_code) == (
            ungated.assurance_tier, ungated.reason_code), check
        assert gated.reason_code != VERIFIER_REQUIRED
