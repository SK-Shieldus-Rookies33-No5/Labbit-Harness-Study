"""Verdict tier redesign, Phase 1 (assurance-1): host-issued tiers beside PASS/FAIL/REVIEW.

Contracts protected here and who owns them:
- verdict_tiers.assess_finding: default-deny admission order (Round 2 lock). A wrong tier would
  publish a model claim as verifier-confirmed, or a failed proof as an LLM assessment.
- AgentLoop: assessments are host-computed per finding while the worker's own findings (the
  settlement input) stay unchanged, so settlement bytes do not depend on tiers.
- Engine/report: the published record carries the effective verdict and assessment; legacy
  archives read as not_recorded; confirmed_findings keeps its FAIL-count meaning on ...-1.
- json_reporter / server.api: explicit public allowlists; no private attestation leaks.
"""

from __future__ import annotations

import hashlib
import json
import shutil
import sqlite3
import subprocess
import sys
from dataclasses import asdict, replace
from pathlib import Path

import pytest
from jsonschema import Draft202012Validator

from base_harness.config import LoopLimits
from base_harness.engine.run_state import _RunAccumulator
from base_harness.loop import AgentLoop
from base_harness.model import ScriptedClient
from base_harness.publication_fields import _rendered_field, decision_header_lines
from base_harness.report.exporter import render_report_json, render_report_markdown
from base_harness.report.json_reporter import JsonReporter
from base_harness.report.summary import assurance_tally, summarize_findings
from base_harness.run_db import _decode_public_run_result
from base_harness.server.api import _serialize_result
from base_harness.tools.builtin.sqli import bind_sqli_verifier
from base_harness.tools.transactions import TransactionStore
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
    IntentTask,
    Message,
    ModelResponse,
    ObjectiveSpec,
    RevalidationStatus,
    RunLifecycleStatus,
    RunResult,
    StopReason,
    ToolCall,
    ToolResult,
    ToolStatus,
    Verdict,
    VerifiedSqliExecution,
    VulnerabilityRecord,
    VulnerabilityStatus,
    WorkerExecutionArtifact,
)
from base_harness.verdict_tiers import (
    ABSENCE_CONTAINER,
    ABSENCE_PASS_NOT_ADMISSIBLE,
    EVIDENCE_ADMITTED,
    EVIDENCE_NOT_LINKED,
    FAMILY_AMBIGUOUS,
    LIMITATION_CITED_SAMPLES,
    LIMITATION_PRINCIPAL,
    LIMITATION_SCOPED_DISCLOSURE,
    MISSING_EVIDENCE_DECLARED,
    PASS_NOT_ADMISSIBLE_FOR_FAMILY,
    PRODUCER_NOT_ADMITTED,
    SUBJECT_MISMATCH,
    VERIFIER_ATTESTED,
    VERIFIER_OUTCOME_UNATTESTED,
    VERIFIER_REQUIRED,
    assess_finding,
    claim_digest,
    effective_finding,
    is_valid_pair,
    policy_from_requirements,
    public_assessment,
    read_assurance_tier,
)
from base_harness.worker_profiles import VerifierRequirements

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
            "body": {"state": "captured", "text": body, "truncated": truncated},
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
    successful: dict | None = None,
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
        verifier_attested=attested,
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

    failing = _assess(_finding(check=check, target=f"{ORIGIN}/claimed/elsewhere"))
    assert failing.assurance_tier == "llm_assessed"
    # Scope comes from the decisive anchor, not from the model's target prose.
    assert [dict(anchor) for anchor in failing.derived_scope["anchors"]] == [
        {"context_ref": "", "method": "GET", "origin": ORIGIN, "path": "/items"}
    ]


def test_bola_fail_scope_follows_the_principals_in_evidence() -> None:
    single = _assess(_finding(check="bola"), records={"h1": _record("h1", context_ref="ctx-a")})
    assert single.derived_scope["claim_scope"] == "scoped_disclosure"
    assert LIMITATION_SCOPED_DISCLOSURE in effective_finding(_finding(check="bola"),
                                                             single).limitations
    pair = _assess(
        _finding(check="bola", evidence=(
            EvidenceRef("h1", field="/response/status"),
            EvidenceRef("h2", field="/response/status"),
        )),
        records={"h1": _record("h1", context_ref="ctx-a"),
                 "h2": _record("h2", context_ref="ctx-b")},
    )
    assert pair.derived_scope["claim_scope"] == "cross_principal_comparison"
    assert LIMITATION_PRINCIPAL in effective_finding(_finding(check="bola"), pair).limitations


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
        (EvidenceRef("h1"), _record("h1"), False, EVIDENCE_NOT_LINKED),
        (EvidenceRef("h1", field="/response/body/text", quote="not in body"), _record("h1"),
         False, EVIDENCE_NOT_LINKED),
        (EvidenceRef("h1", field="/response/body/text", quote='"owner": "alice"'),
         _record("h1", truncated=True), False, EVIDENCE_NOT_LINKED),
        (EvidenceRef("h1", field="/request/url", quote="items"), _record("h1"), False,
         EVIDENCE_NOT_LINKED),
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
    assert truncated.reason_code == EVIDENCE_NOT_LINKED


# --------------------------------------------------------------------------- claim digest


def test_claim_digest_is_canonical_and_detects_tampering() -> None:
    finding = _finding(evidence=(EvidenceRef("h1", "note", "/response/status", ""),
                                 EvidenceRef("h2", "", "/response/body/text", "q")))
    canonical = json.dumps(
        ["sensitive-data-exposure", f"{ORIGIN}/items?id=1", "FAIL", "DATA_EXPOSED",
         [["h1", "/response/status", ""], ["h2", "/response/body/text", "q"]]],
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
    # The worker's findings are the settlement input and stay as produced.
    assert result.findings == (fail, sqli_pass)
    assert sink.findings == [fail, sqli_pass]
    tiers = [(a.assurance_tier, a.reason_code, a.finding_index, a.producer_call_id)
             for a in result.assessments]
    assert tiers == [
        ("llm_assessed", EVIDENCE_ADMITTED, 0, "f1"),
        ("unassessed", PASS_NOT_ADMISSIBLE_FOR_FAMILY, 1, "f2"),
    ]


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


def test_engine_publishes_the_effective_finding_and_keeps_the_proposal_for_planning() -> None:
    proposed = _finding(Verdict.PASS, check="sqli",
                        evidence=(EvidenceRef("h1", field="/response/status"),))
    assessment = _assess(proposed)
    worker = RunResult(
        run_id=WORKER, task="t", stop_reason=StopReason.COMPLETED, final_text="",
        findings=(proposed,), steps=1, tool_calls=1, started_at="a", ended_at="b",
        assessments=(assessment,),
    )
    artifact = WorkerExecutionArtifact(
        intent_id="i1", worker_run_id=WORKER, result=worker, log_path="", transactions_path="",
        masked_transactions={"h1": _record("h1")},
    )
    acc = _RunAccumulator("run-1", ObjectiveSpec("objective"))
    intent = IntentTask("i1", "probe", "task", "", ("http_request",), 3, 3)
    (vuln,) = acc.record_findings_and_snapshots(intent, artifact, revalidator=None)
    assert vuln.finding.verdict is Verdict.REVIEW
    assert vuln.finding.reason_code == PASS_NOT_ADMISSIBLE_FOR_FAMILY
    assert vuln.status is VulnerabilityStatus.REVIEW
    assert vuln.assessment == assessment and vuln.assessment.proposed_verdict == "PASS"
    assert acc.findings == [proposed]  # planner/settlement-facing state is unchanged

    legacy = replace(artifact, result=replace(worker, assessments=()))
    (old,) = _RunAccumulator("run-2", ObjectiveSpec("objective")).record_findings_and_snapshots(
        intent, legacy, revalidator=None
    )
    assert old.assessment is None and old.finding == proposed


# --------------------------------------------------------------------------- reporting


def _assessed(verdict: Verdict, tier: str, *, reason="R", proposed=None) -> FindingAssessment:
    return FindingAssessment(
        assurance_tier=tier, reason_code=reason,
        producer_kind="verifier" if tier == "specialist_verifier" else "model",
        producer_tool="sqli_verify" if tier == "specialist_verifier" else "report_finding",
        producer_call_id="c", worker_run_id=WORKER, finding_index=0,
        claim_digest="ab" * 32, proposed_verdict=proposed,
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
        (Verdict.FAIL, "specialist_verifier", RevalidationStatus.NOT_RUN, False, ""),
        (Verdict.FAIL, "llm_assessed", RevalidationStatus.NOT_RUN, True, "read card"),
        (Verdict.PASS, "llm_assessed", RevalidationStatus.NOT_RUN, True, ""),
        (Verdict.REVIEW, "unassessed", RevalidationStatus.NOT_RUN, False, ""),
        (Verdict.FAIL, None, RevalidationStatus.NOT_RUN, True, ""),  # legacy row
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
            assessment=None if tier is None or not tiered else _assessed(verdict, tier),
        ))
    return EngineRunResult(
        run_id="run-1", objective=ObjectiveSpec("objective"),
        status=RunLifecycleStatus.COMPLETED, stop_reason=EngineStopReason.PLANNER_COMPLETED,
        state=ExplorationState(run_id="run-1"), vulnerabilities=tuple(vulns),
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
    assert legacy.confirmed_findings == 7  # legacy alias: every FAIL verdict
    assert tally["verifier_confirmed_findings"] == 2  # not_run/confirmed with linked evidence
    assert tally["verifier_disputed_findings"] == 2  # refuted + inconclusive
    assert tally["llm_assessed_failures"] == 1
    matrix = tally["by_assurance"]
    assert matrix["specialist_verifier"] == {"PASS": 0, "FAIL": 5, "REVIEW": 0}
    assert matrix["llm_assessed"] == {"PASS": 1, "FAIL": 1, "REVIEW": 0}
    assert matrix["unassessed"] == {"PASS": 0, "FAIL": 0, "REVIEW": 1}
    assert matrix["not_recorded"] == {"PASS": 0, "FAIL": 1, "REVIEW": 0}
    # Contract items are not finding rows.
    assert matrix["host_contract"] == {"PASS": 0, "FAIL": 0, "REVIEW": 0}
    assert sum(sum(row.values()) for row in matrix.values()) == len(result.vulnerabilities)
    assert tally["assurance_policy"] == {
        "policy_version": "assurance-1", "contract_mode": False, "judge_mode": "disabled",
        "reserved_families": ["bola", "file_download", "sqli", "xss"],
    }

    doc = json.loads(render_report_json(result))
    assert doc["schema_version"] == "base-harness-export-1"
    assert doc["summary"]["confirmed_findings"] == 7
    assert doc["summary"]["by_assurance"] == matrix
    assert doc["summary"]["contract"] == {"FAIL": 1, "REVIEW": 1}  # separate denominator
    assert doc["impact_scope"]["confirmed"][0]["vulnerability_id"] == "vuln-1"
    assert [i["vulnerability_id"] for i in doc["impact_scope"]["assessed"]] == ["vuln-6"]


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
    assert "[FAIL · not_recorded]" in markdown
    assert "판정 등급 미기록" in markdown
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


def test_api_result_allowlists_worker_results_and_publishes_assessments() -> None:
    result = replace(_engine_result(), worker_artifacts={"i1": WorkerExecutionArtifact(
        intent_id="i1", worker_run_id=WORKER, result=_private_run_result(), log_path="",
        transactions_path="",
    )})
    payload = _serialize_result(result)
    worker = payload["worker_artifacts"]["i1"]["result"]
    assert set(worker) <= {
        "run_id", "task", "stop_reason", "final_text", "findings", "steps", "tool_calls",
        "started_at", "ended_at", "model", "usage", "error", "log_path",
    }
    assert {"run_id", "findings", "stop_reason"} <= set(worker)
    dumped = json.dumps(payload["worker_artifacts"])
    for key in PRIVATE_KEYS:
        assert key not in dumped
    assert payload["vulnerabilities"][0]["assessment"]["assurance_tier"] == "specialist_verifier"
    assert "assessment" not in payload["vulnerabilities"][-1]  # legacy row
    assert payload["assurance_policy"]["policy_version"] == "assurance-1"
    legacy = _serialize_result(_engine_result(tiered=False))
    assert "assurance_policy" not in legacy
    assert all("assessment" not in vuln for vuln in legacy["vulnerabilities"])


# --------------------------------------------------------------------------- real archive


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
