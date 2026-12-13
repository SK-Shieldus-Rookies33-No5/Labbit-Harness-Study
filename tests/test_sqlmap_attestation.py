"""Host attestation and verdict-tier finalization of the private `sqlmap_sqli_scan` tool.

Contracts protected here and who owns them:
- loop.AgentLoop._attest_host_verifier: a PASS/FAIL of the trusted, executor-dispatched scan spec
  is recorded as a private `HostVerifierAttestation` (bound to the engine run and to the digest
  of the call's artifact manifest) only when its evidence is a direct capture that
  same call stored in this worker's TransactionStore. Anything else leaves no record.
- verdict_tiers.host_attestation_accepted / engine _RunAccumulator: finalization keeps the
  `specialist_verifier` tier only under that exact record (worker, ordinal, claim, call,
  verdict, ordered evidence, built snapshots). A wrong tier would publish an unverified scan
  outcome as verifier-confirmed; a user would see FAIL/PASS where REVIEW belongs.
- Public outputs: `host_attestations` is in no report, export or API payload.
- Settlement: the scan feeds no settlement proof predicate (`settlement.py` is unchanged).

Everything here is offline: the scan handler replays a fixed HAR through the wrapper's own
import and verdict code into a real TransactionStore. No scanner process, no network.
"""

from __future__ import annotations

import base64
import hashlib
import json
import socket
import sqlite3
from dataclasses import replace
from functools import partial
from pathlib import Path

import pytest

from base_harness import app_worker
from base_harness.app import _mask_worker_result
from base_harness.config import LoopLimits, PolicyConfig, ToolLimits
from base_harness.engine.run_state import _RunAccumulator
from base_harness.loop import AgentLoop
from base_harness.model import ScriptedClient
from base_harness.policy import DefaultPolicyGuard
from base_harness.report.exporter import render_report_json, render_report_markdown
from base_harness.report.json_reporter import JsonReporter
from base_harness.report.markdown_reporter import MarkdownReporter
from base_harness.report.reporter import TrafficReporter
from base_harness.report.summary import assurance_tally
from base_harness.run_db import NAME as RUN_DB_NAME
from base_harness.run_db import RunDB
from base_harness.run_plan import load_experiment, run_experiment
from base_harness.server.api import _serialize_result
from base_harness.settlement import specialist_proof_accepted
from base_harness.tools import DefaultToolExecutor, ToolRegistry
from base_harness.tools.builtin.sqli import sqlmap as sqlmap_module
from base_harness.tools.builtin.sqli.sqlmap import (
    _attest_raw_har,
    _attestable_entry,
    _import_har,
    _ScanResult,
    sqlmap_scan_tool,
)
from base_harness.tools.builtin.sqli.sqlmap import _finding as sqlmap_finding
from base_harness.tools.transactions import TransactionStore
from base_harness.traffic import TrafficStore
from base_harness.types import (
    EngineRunResult,
    EngineStopReason,
    EvidenceRef,
    Finding,
    FinishReason,
    HostVerifierAttestation,
    IntentExecutionSummary,
    IntentTask,
    Message,
    ModelResponse,
    ObjectiveSpec,
    RunLifecycleStatus,
    RunResult,
    StopReason,
    ToolActivitySummary,
    ToolCall,
    ToolContext,
    ToolOutput,
    ToolSpec,
    ToolStatus,
    Verdict,
    WorkerExecutionArtifact,
    to_jsonable,
)
from base_harness.verdict_tiers import (
    ASSESSMENT_BINDING_MISMATCH,
    PRODUCER_OUTPUT_UNSUCCESSFUL,
    VERIFIER_ATTESTED,
    VERIFIER_OUTCOME_UNATTESTED,
    VERIFIER_TOOLS,
    assess_finding,
    claim_digest,
    host_attestation_accepted,
    policy_from_requirements,
    producer_kind_for,
    rebind_host_attestations,
)
from base_harness.worker_profiles import (
    VERIFIER_GATES,
    VerifierRequirements,
    verifier_requirements,
)
from tests.test_experiment import mutated, write

TOOL = "sqlmap_sqli_scan"
WORKER = "worker-1"
SCAN = "s1"  # the scan call; the wrapper stores its primary exchange under the same ID
URL = "http://127.0.0.1:9/items?id=1"
ARGS = {"url": URL, "method": "GET", "parameter": "id", "technique": "boolean",
        "level": 1, "max_requests": 10}
RUN = "run-1"  # the engine run the worker belongs to
DIGEST = hashlib.sha256(b"manifest of s1").hexdigest()  # the scan's manifest.json digest
ALL_RESERVED = policy_from_requirements(VerifierRequirements())
LIMITS = LoopLimits(max_steps=6, max_tool_calls=40, repeat_call_limit=50)
INTENT = IntentTask("i1", "proof", "task", "", (), 3, 3, profile_id="sqli_proof")
PAYLOAD = "id=1 AND 7=7"
CONFIRMED = [{"parameter": "id", "technique": "boolean", "title": "AND boolean-based blind",
              "payload": PAYLOAD}]
NEGATIVE = {"success": True, "meta": {"sqlmap_version": "fake/1"},
            "error": ["all tested parameters do not appear to be injectable"]}


def _har() -> dict:
    def entry(url: str, body: str) -> dict:
        return {
            "startedDateTime": "2026-12-05T00:00:00Z", "time": 3,
            "request": {"method": "GET", "url": url, "headers": []},
            "response": {"status": 200, "statusText": "OK", "httpVersion": "HTTP/1.1",
                         "headers": [], "content": {"text": body}},
        }

    return {"log": {"entries": [
        entry(URL, "one row"),
        entry("http://127.0.0.1:9/items?id=1%20AND%207%3D7", "one row"),
    ]}}


def _scan(outcome: str, tmp_path: Path) -> _ScanResult:
    return _ScanResult(
        report=NEGATIVE if outcome != "FAIL" else {"success": True, "error": []},
        console="might be SQL injectable" if outcome == "REVIEW" else "clean",
        har=_har(), request_count=2, return_code=0, timed_out=False, budget_exceeded=False,
        scope_violation="", transport_mismatch=False,
        techniques=CONFIRMED if outcome == "FAIL" else [], version="fake/1",
        directory=tmp_path,
    )


def _scan_spec(store: TransactionStore, outcome: str, tmp_path: Path, *, mode: str = "ok"):
    """A scan spec that replays a fixed scanner result through the wrapper's own code."""

    def handler(arguments: dict, context: ToolContext) -> ToolOutput:
        result = _scan(outcome, tmp_path)
        if mode == "foreign_run":  # captures stored under another worker's run
            records = _import_har(result.har, store, replace(context, run_id="worker-2"),
                                  result.techniques)
        elif mode == "unrecorded":  # verdict over records that never reached the store
            records = _import_har(result.har, TransactionStore(), context, result.techniques)
        else:
            records = _import_har(result.har, store, context, result.techniques)
        finding = sqlmap_finding(arguments, result, records)
        if mode == "no_evidence":
            finding = replace(finding, evidence=())
        if mode == "other_capture":  # cites a capture of this worker the scan did not make
            finding = replace(finding, evidence=(EvidenceRef("h1"),))
        if mode == "other_check":  # a check this tool is not bound to decide
            finding = replace(finding, check="ssti")
        digest = {"no_digest": "", "bad_digest": DIGEST[:63] + "Z"}.get(mode, DIGEST)
        return ToolOutput(json.dumps({"verdict": finding.verdict}), findings=(finding,),
                          is_error=mode == "is_error", verifier_artifact_sha256=digest)

    return ToolSpec(TOOL, "scan", {"type": "object"}, handler)


class _Sink:
    def __init__(self) -> None:
        self.findings: list[Finding] = []

    def emit(self, event, **data) -> None:
        if event == "finding":
            self.findings.append(data["finding"])


def _calls(*calls: ToolCall) -> ModelResponse:
    return ModelResponse(Message("assistant", tool_calls=calls), FinishReason.TOOL_CALLS)


def _run_loop(tmp_path: Path, outcome: str = "FAIL", *, mode: str = "ok",
              trust: str = "same", lookup: bool = True, policy=ALL_RESERVED,
              host_run: str = RUN):
    """One worker run through the real registry and executor over a real TransactionStore."""
    store = TransactionStore()
    # An ordinary capture of this worker that the scan did not produce.
    store.add(WORKER, {
        "transaction_id": "h1", "run_id": WORKER,
        "request": {"method": "GET", "url": URL, "headers": []},
        "response": {"status": 200, "headers": [],
                     "body": {"state": "captured", "text": "one row", "truncated": False}},
        "execution": {"error": None, "timeout": False},
    })
    spec = _scan_spec(store, outcome, tmp_path, mode=mode)
    registry = ToolRegistry()
    registry.register(spec)
    executor = DefaultToolExecutor(
        registry, DefaultPolicyGuard(PolicyConfig()), ToolLimits(timeout_s=5.0)
    )
    trusted = {
        "same": {TOOL: spec},
        "none": None,
        "other": {TOOL: _scan_spec(store, outcome, tmp_path)},
        # The dispatched object, trusted only under another host verifier's name.
        "other_name": {"pentest_oracle": spec},
    }[trust]
    sink = _Sink()
    loop = AgentLoop(
        ScriptedClient([
            _calls(ToolCall(SCAN, TOOL, dict(ARGS))),
            ModelResponse(Message("assistant", "done"), FinishReason.STOP),
        ]),
        registry, executor, sink, LIMITS,
        assurance_policy=policy,
        evidence_lookup=(lambda call_id: store.record(WORKER, call_id)) if lookup else None,
        trusted_host_verifiers=trusted,
        host_run_id=host_run,
    )
    return loop.run("task", run_id=WORKER, host_family="sqli"), sink, store


def _artifact(result: RunResult, store: TransactionStore, *,
              activities=((SCAN, TOOL, ToolStatus.OK),),
              with_summary: bool = True) -> WorkerExecutionArtifact:
    """The worker artifact as the engine receives it: the store's masked captures and the
    host's activity record."""
    summary = None
    if with_summary:
        summary = IntentExecutionSummary(
            intent_id="i1", worker_run_id=WORKER, round_index=1, intent="proof", target="",
            stop_reason=StopReason.COMPLETED, final_text="", steps=1, tool_calls=1,
            tool_activities=tuple(
                ToolActivitySummary(call_id=c, tool_name=t, status=s) for c, t, s in activities
            ),
            findings=result.findings,
        )
    return WorkerExecutionArtifact(
        intent_id="i1", worker_run_id=WORKER, result=result, log_path="",
        transactions_path="", summary=summary, masked_transactions=store.records(WORKER),
    )


def _finalized(artifact: WorkerExecutionArtifact, *, policy=ALL_RESERVED, run_id: str = RUN):
    acc = _RunAccumulator(run_id, ObjectiveSpec("objective"), policy)
    return acc, acc.record_findings_and_snapshots(INTENT, artifact, revalidator=None)


def _engine_result(acc: _RunAccumulator, artifact, rows) -> EngineRunResult:
    acc.summaries.append(artifact.summary)
    acc.worker_artifacts["i1"] = artifact
    return EngineRunResult(
        run_id="run-1", objective=ObjectiveSpec("objective"),
        status=RunLifecycleStatus.COMPLETED, stop_reason=EngineStopReason.PLANNER_COMPLETED,
        state=acc.build_public_state(), vulnerabilities=tuple(rows),
        evidence_snapshots=tuple(acc.snapshots), worker_artifacts=acc.public_worker_artifacts(),
        assurance_policy=acc.assurance_policy,
    )


# --------------------------------------------------------------------------- registration


def test_scan_is_a_verifier_producer_without_becoming_a_gate_tool() -> None:
    assert TOOL in VERIFIER_TOOLS and producer_kind_for(TOOL) == "verifier"
    # It never decides whether report_finding is restricted: the gates are as they were.
    assert all(TOOL not in tools for _profile, tools in VERIFIER_GATES.values())
    assert verifier_requirements({}) == VerifierRequirements(
        sqli=False, bola=False, xss=False, file_download=False
    )


@pytest.mark.parametrize("verdict", [Verdict.PASS, Verdict.FAIL])
@pytest.mark.parametrize("reserved", [("sqli",), ()])
def test_tool_name_alone_is_unattested_and_never_llm_assessed(verdict, reserved) -> None:
    """A PASS/FAIL carrying the scan's name and a real linked capture, without attestation."""
    record = {
        "transaction_id": "h1", "run_id": WORKER,
        "request": {"method": "GET", "url": URL, "headers": []},
        "response": {"status": 200, "headers": [],
                     "body": {"state": "captured", "text": "one row", "truncated": False}},
        "execution": {"error": None, "timeout": False},
    }
    finding = Finding(
        check="sqli", verdict=verdict, title="t", target=URL, rationale="r",
        evidence=(EvidenceRef("h1", field="/response/body/text", quote="one row"),),
        reason_code="SQLMAP_CONFIRMED_SQLI",
    )
    assessment = assess_finding(
        finding, policy=replace(ALL_RESERVED, reserved_families=reserved),
        producer_tool=TOOL, producer_call_id=SCAN, worker_run_id=WORKER, finding_index=0,
        successful_calls={"h1": "http_request"}, evidence_lookup={"h1": record}.get,
    )
    assert (assessment.assurance_tier, assessment.reason_code, assessment.producer_kind) == (
        "unassessed", VERIFIER_OUTCOME_UNATTESTED, "verifier")
    assert assessment.proposed_verdict == verdict.value


# --------------------------------------------------------------------------- loop attestation


@pytest.mark.parametrize(
    ("outcome", "verdict", "code", "confirmed"),
    [("FAIL", Verdict.FAIL, "SQLMAP_CONFIRMED_SQLI", 1),
     ("PASS", Verdict.PASS, "NO_SQLI_OBSERVED_IN_SCOPE", 0)],
)
def test_attested_scan_outcome_is_specialist_through_finalization(
    tmp_path, outcome, verdict, code, confirmed
) -> None:
    result, sink, store = _run_loop(tmp_path, outcome)
    (finding,) = result.findings
    assert (finding.verdict, finding.reason_code) == (verdict, code)
    # The wrapper stored the cited exchange under the scan's own call ID, for this worker.
    assert [ref.call_id for ref in finding.evidence] == [SCAN]
    assert SCAN in store.ids(WORKER) and len(store.ids(WORKER)) == 3  # h1 + two exchanges
    assert result.host_attestations == (
        HostVerifierAttestation(
            producer_tool=TOOL, run_id=RUN, worker_run_id=WORKER, verifier_call_id=SCAN,
            finding_index=0, claim_digest=claim_digest(finding), verdict=verdict,
            evidence_call_ids=(SCAN,), artifact_sha256=DIGEST, check="sqli", oracle_kind="",
            attestation_version="host-verifier-1",
        ),
    )
    (candidate,) = result.assessments
    assert (candidate.assurance_tier, candidate.reason_code, candidate.producer_tool,
            candidate.producer_call_id) == ("specialist_verifier", VERIFIER_ATTESTED, TOOL, SCAN)
    assert [f.verdict for f in sink.findings] == [verdict]

    artifact = _artifact(result, store)
    acc, (row,) = _finalized(artifact)
    assert (row.finding.verdict, row.finding.reason_code) == (verdict, code)
    assert (row.assessment.assurance_tier, row.assessment.reason_code,
            row.assessment.producer_kind, row.assessment.proposed_verdict) == (
        "specialist_verifier", VERIFIER_ATTESTED, "verifier", None)
    assert row.assessment.decisive_evidence_refs == (
        {"call_id": SCAN, "role": "verifier_evidence"},
    )
    # The snapshot the proof rests on is the stored capture of that call.
    (snap,) = acc.snapshots
    assert (snap.call_id, snap.transaction_id, snap.worker_run_id) == (SCAN, SCAN, WORKER)
    assert snap.masked_transaction["response"]["status"] == 200
    tally = assurance_tally(_engine_result(acc, artifact, (row,)))
    assert tally["by_assurance"]["specialist_verifier"][verdict.value] == 1
    assert tally["verifier_confirmed_findings"] == confirmed
    assert tally["llm_assessed_failures"] == 0


def test_scan_review_stays_unassessed_and_keeps_the_verifier_producer(tmp_path) -> None:
    result, sink, store = _run_loop(tmp_path, "REVIEW")
    (finding,) = result.findings
    assert (finding.verdict, finding.reason_code) == (Verdict.REVIEW, "SQLMAP_INCONCLUSIVE")
    assert result.host_attestations == ()
    (candidate,) = result.assessments
    assert (candidate.assurance_tier, candidate.reason_code, candidate.producer_kind,
            candidate.proposed_verdict, candidate.observation_form) == (
        "unassessed", "SQLMAP_INCONCLUSIVE", "verifier", None, "")
    _, (row,) = _finalized(_artifact(result, store))
    assert (row.finding.verdict, row.finding.reason_code) == (Verdict.REVIEW,
                                                              "SQLMAP_INCONCLUSIVE")
    assert (row.assessment.assurance_tier, row.assessment.producer_kind,
            row.assessment.producer_tool) == ("unassessed", "verifier", TOOL)
    assert sink.findings == [finding]


@pytest.mark.parametrize(
    ("kwargs", "reason"),
    [
        ({"trust": "none"}, VERIFIER_OUTCOME_UNATTESTED),  # no trusted spec for this run
        ({"trust": "other"}, VERIFIER_OUTCOME_UNATTESTED),  # same name, another spec object
        ({"mode": "is_error"}, PRODUCER_OUTPUT_UNSUCCESSFUL),  # ToolOutput(is_error=True)
        ({"mode": "no_evidence"}, VERIFIER_OUTCOME_UNATTESTED),
        ({"mode": "unrecorded"}, VERIFIER_OUTCOME_UNATTESTED),  # not in this run's store
        ({"mode": "foreign_run"}, VERIFIER_OUTCOME_UNATTESTED),  # stored for another worker
        ({"mode": "other_capture"}, VERIFIER_OUTCOME_UNATTESTED),  # not produced by the scan
        ({"lookup": False}, VERIFIER_OUTCOME_UNATTESTED),  # the host cannot read the store
        ({"trust": "other_name"}, VERIFIER_OUTCOME_UNATTESTED),  # trusted under another name
        ({"mode": "other_check"}, VERIFIER_OUTCOME_UNATTESTED),  # not in the tool's checks
        ({"mode": "no_digest"}, VERIFIER_OUTCOME_UNATTESTED),  # no artifact manifest digest
        ({"mode": "bad_digest"}, VERIFIER_OUTCOME_UNATTESTED),  # not a hex SHA-256
        ({"host_run": ""}, VERIFIER_OUTCOME_UNATTESTED),  # the loop was not told its run
    ],
    ids=["no_trusted_spec", "forged_same_name_spec", "is_error", "no_evidence",
         "unrecorded_evidence", "foreign_worker_evidence", "capture_of_another_call",
         "no_store_lookup", "trusted_under_another_name", "check_outside_the_binding",
         "no_artifact_digest", "malformed_artifact_digest", "no_host_run_id"],
)
@pytest.mark.parametrize("outcome", ["FAIL", "PASS"])
def test_loop_leaves_no_attestation_and_the_outcome_is_review(
    tmp_path, kwargs, reason, outcome
) -> None:
    result, sink, store = _run_loop(tmp_path, outcome, **kwargs)
    (finding,) = result.findings
    assert finding.verdict.value == outcome  # the worker's own finding is kept as produced
    assert result.host_attestations == ()
    (candidate,) = result.assessments
    assert (candidate.assurance_tier, candidate.reason_code, candidate.producer_kind,
            candidate.proposed_verdict) == ("unassessed", reason, "verifier", outcome)
    assert [f.verdict for f in sink.findings] == [Verdict.REVIEW]
    status = ToolStatus.ERROR if kwargs.get("mode") == "is_error" else ToolStatus.OK
    _, (row,) = _finalized(_artifact(result, store, activities=((SCAN, TOOL, status),)))
    assert row.finding.verdict is Verdict.REVIEW
    assert row.assessment.assurance_tier == "unassessed"
    assert row.assessment.proposed_verdict == outcome


def test_forged_specialist_candidate_without_the_host_record_is_review(tmp_path) -> None:
    """The worker result of an unattested same-name tool, handed in with a specialist tier."""
    result, _, store = _run_loop(tmp_path, "FAIL", trust="other")
    attested, _, _ = _run_loop(tmp_path, "FAIL")
    forged = replace(result, assessments=attested.assessments)
    assert forged.assessments[0].assurance_tier == "specialist_verifier"
    assert forged.host_attestations == ()
    _, (row,) = _finalized(_artifact(forged, store))
    assert (row.finding.verdict, row.assessment.assurance_tier, row.assessment.reason_code) == (
        Verdict.REVIEW, "unassessed", VERIFIER_OUTCOME_UNATTESTED)


# --------------------------------------------------------------------------- engine finalization


def _proofs(*changes: dict):
    """The loop's own proof, changed once per given mapping (none: no proof at all)."""
    return lambda proof: tuple(replace(proof, **change) for change in changes)


def _without_scan_capture(artifact):
    return replace(artifact, masked_transactions={
        key: value for key, value in artifact.masked_transactions.items() if key != SCAN
    })


def _foreign_capture(artifact):
    return replace(artifact, masked_transactions={
        **artifact.masked_transactions,
        SCAN: {**artifact.masked_transactions[SCAN], "run_id": "worker-2"},
    })


def _producer(value):
    """Every stored capture names `value` as its producing call (None: names none)."""

    def change(artifact):
        return replace(artifact, masked_transactions={
            key: (
                {k: v for k, v in record.items() if k != "producer_call_id"}
                if value is None else {**record, "producer_call_id": value}
            )
            for key, record in artifact.masked_transactions.items()
        })

    return change


def _no_response(artifact):
    return replace(artifact, masked_transactions={
        **artifact.masked_transactions,
        SCAN: {**artifact.masked_transactions[SCAN], "response": None},
    })


ENGINE_REJECTIONS = {
    "missing_attestation": {"proofs": _proofs()},
    "verdict_mismatch_pass_proof": {"proofs": _proofs({"verdict": Verdict.PASS})},
    "swapped_finding_index": {"proofs": _proofs({"finding_index": 1})},
    "another_verifier_call": {"proofs": _proofs({"verifier_call_id": "s2"})},
    "forged_proof_tool_name": {"proofs": _proofs({"producer_tool": "sqli_verify"})},
    # Another host verifier's name: the activity record and the candidate name the scan.
    "proof_of_another_host_verifier": {"proofs": _proofs({"producer_tool": "pentest_oracle"})},
    "proof_of_another_run": {"proofs": _proofs({"run_id": "run-2"})},
    "proof_without_a_run": {"proofs": _proofs({"run_id": ""})},
    "proof_of_another_check": {"proofs": _proofs({"check": "ssti"})},
    "proof_without_an_artifact_digest": {"proofs": _proofs({"artifact_sha256": ""})},
    "proof_with_a_malformed_digest": {"proofs": _proofs({"artifact_sha256": "0" * 63})},
    # The same worker result handed to the engine of another run.
    "engine_of_another_run": {"engine_run": "run-2"},
    "empty_proof_evidence": {"proofs": _proofs({"evidence_call_ids": ()})},
    "other_proof_evidence": {"proofs": _proofs({"evidence_call_ids": ("h1",)})},
    "extra_proof_evidence": {"proofs": _proofs({"evidence_call_ids": (SCAN, "h1")})},
    "two_proofs_for_one_finding": {"proofs": _proofs({}, {})},
    "call_reused_by_another_proof": {"proofs": _proofs({}, {"finding_index": 1})},
    "proof_of_another_worker": {"proofs": _proofs({"worker_run_id": "worker-2"})},
    "proof_without_a_worker": {"proofs": _proofs({"worker_run_id": ""})},
    "proof_of_another_claim": {"proofs": _proofs({"claim_digest": "0" * 64})},
    "proof_without_a_claim": {"proofs": _proofs({"claim_digest": ""})},
    # The stored capture must name the attested scan call as its producer.
    "capture_names_no_producer": {"change": _producer(None)},
    "capture_names_another_producer": {"change": _producer("s2")},
    "capture_names_an_empty_producer": {"change": _producer("")},
    "missing_snapshot_transaction": {"change": _without_scan_capture},
    "snapshot_of_another_worker": {"change": _foreign_capture},
    "snapshot_without_response": {"change": _no_response},
    "no_activity_record": {"with_summary": False},
    # The host activity record does not hold the scan as a successful call: the candidate's
    # producer is not bound at all (the older, more specific code of that check).
    "scan_activity_is_an_error": {"activities": ((SCAN, TOOL, ToolStatus.ERROR),),
                                  "reason": ASSESSMENT_BINDING_MISMATCH},
    "scan_activity_absent": {"activities": (("h1", "http_request", ToolStatus.OK),),
                             "reason": ASSESSMENT_BINDING_MISMATCH},
    "scan_activity_names_another_tool": {"activities": ((SCAN, "sqli_verify", ToolStatus.OK),),
                                         "reason": ASSESSMENT_BINDING_MISMATCH},
}


@pytest.mark.parametrize("case", sorted(ENGINE_REJECTIONS))
def test_finalization_rejects_a_proof_that_does_not_match_this_occurrence(
    tmp_path, case
) -> None:
    result, _, store = _run_loop(tmp_path, "FAIL")
    # The control: this very worker result finalizes as a verifier FAIL.
    _, (control,) = _finalized(_artifact(result, store))
    assert (control.finding.verdict, control.assessment.assurance_tier) == (
        Verdict.FAIL, "specialist_verifier")

    spec = ENGINE_REJECTIONS[case]
    if "proofs" in spec:
        (proof,) = result.host_attestations
        result = replace(result, host_attestations=spec["proofs"](proof))
    artifact = _artifact(
        result, store,
        **{key: spec[key] for key in ("activities", "with_summary") if key in spec},
    )
    artifact = spec.get("change", lambda value: value)(artifact)
    reason = spec.get("reason", VERIFIER_OUTCOME_UNATTESTED)
    acc, (row,) = _finalized(artifact, run_id=spec.get("engine_run", RUN))
    assert row.finding.verdict is Verdict.REVIEW
    assert row.finding.reason_code == reason
    assert (row.assessment.assurance_tier, row.assessment.reason_code,
            row.assessment.proposed_verdict) == ("unassessed", reason, "FAIL")
    assert "Proposed FAIL" in row.finding.limitations[-1]
    # The private settlement input is still the worker's own finding.
    assert acc.findings == list(result.findings)
    if artifact.summary is None:
        return
    tally = assurance_tally(_engine_result(acc, artifact, (row,)))
    assert tally["verifier_confirmed_findings"] == 0 and tally["llm_assessed_failures"] == 0
    assert tally["by_assurance"]["unassessed"]["REVIEW"] == 1


@pytest.mark.parametrize("change", [
    {"target": "http://127.0.0.1:9/admin?id=1"},
    {"confirmed_impact": "dumped the users table"},
    {"evidence": (EvidenceRef(SCAN, "note", "/response/body/text", "another quote"),)},
], ids=["target", "confirmed_impact", "evidence_quote"])
def test_claim_changed_together_with_its_candidate_digest_is_review(tmp_path, change) -> None:
    """The reviewed failure (Astra, df082a5): the finding's target was changed after the scan
    and the candidate digest updated to match; proof, activity and captures were the scan's
    own, and the new target was published as FAIL / specialist_verifier."""
    result, _, store = _run_loop(tmp_path, "FAIL")
    (finding,), (candidate,), (proof,) = (
        result.findings, result.assessments, result.host_attestations)
    changed = replace(finding, **change)
    assert claim_digest(changed) != claim_digest(finding) == proof.claim_digest
    forged = replace(
        result, findings=(changed,),
        assessments=(replace(candidate, claim_digest=claim_digest(changed)),),
    )
    assert forged.host_attestations == (proof,)  # the loop's record, untouched
    acc, (row,) = _finalized(_artifact(forged, store))
    assert row.finding.verdict is Verdict.REVIEW
    assert (row.assessment.assurance_tier, row.assessment.reason_code,
            row.assessment.proposed_verdict) == ("unassessed", VERIFIER_OUTCOME_UNATTESTED,
                                                 "FAIL")
    # Every other part of the proof still matched: the snapshot is this worker's scan capture.
    (snap,) = acc.snapshots
    assert (snap.transaction_id, snap.finding_target) == (SCAN, changed.target)
    assert snap.masked_transaction["producer_call_id"] == proof.verifier_call_id
    # Paired allow case: the unchanged claim of the same run keeps its tier.
    _, (kept,) = _finalized(_artifact(result, store))
    assert (kept.finding.verdict, kept.assessment.assurance_tier) == (
        Verdict.FAIL, "specialist_verifier")


def test_secret_masking_carries_the_proof_binding_and_nothing_else_does(tmp_path) -> None:
    """The host's own masking rewrites the stored claim; the loop's proof follows it."""
    result, _, store = _run_loop(tmp_path, "FAIL")
    (finding,), (proof,) = result.findings, result.host_attestations
    masked = _mask_worker_result(result, ("one row",))  # the cited quote holds the secret
    (stored,), (rebound,) = masked.findings, masked.host_attestations
    assert "one row" not in stored.evidence[0].quote
    assert claim_digest(stored) != claim_digest(finding)
    assert rebound == replace(proof, claim_digest=claim_digest(stored))
    _, (row,) = _finalized(_artifact(masked, store))
    assert (row.finding.verdict, row.assessment.assurance_tier) == (
        Verdict.FAIL, "specialist_verifier")

    # A proof that was not bound to the original finding is not rebound by masking.
    unbound = replace(result, host_attestations=(replace(proof, claim_digest="0" * 64),))
    assert _mask_worker_result(unbound, ("one row",)).host_attestations == (
        replace(proof, claim_digest="0" * 64),
    )
    assert rebind_host_attestations(
        (finding,), (stored,), (replace(proof, finding_index=1),)
    ) == (replace(proof, finding_index=1),)
    _, (row,) = _finalized(_artifact(_mask_worker_result(unbound, ("one row",)), store))
    assert (row.finding.verdict, row.assessment.reason_code) == (
        Verdict.REVIEW, VERIFIER_OUTCOME_UNATTESTED)


def test_proof_is_bound_to_the_claim_and_to_the_candidate(tmp_path) -> None:
    result, _, store = _run_loop(tmp_path, "FAIL")
    (finding,), (candidate,) = result.findings, result.assessments
    artifact = _artifact(result, store)
    acc, _ = _finalized(artifact)
    calls = {SCAN: TOOL}
    accepted = partial(host_attestation_accepted, run_id=RUN)
    assert accepted(artifact, 0, candidate, acc.snapshots, calls)
    # A PASS proof never accepts the FAIL finding, and a changed claim loses its proof.
    flipped = replace(artifact, result=replace(
        result, findings=(replace(finding, verdict=Verdict.PASS),)))
    assert not accepted(flipped, 0, candidate, acc.snapshots, calls)
    reworded = replace(artifact, result=replace(
        result, findings=(replace(finding, confirmed_impact="dumped the users table"),)))
    assert not accepted(reworded, 0, candidate, acc.snapshots, calls)
    for other in (
        replace(candidate, producer_call_id="s2"),
        replace(candidate, producer_tool="sqli_verify"),
        replace(candidate, worker_run_id="worker-2"),
        replace(candidate, finding_index=1),
        None,
    ):
        assert not accepted(artifact, 0, other, acc.snapshots, calls)
    assert not accepted(artifact, 1, candidate, acc.snapshots, calls)
    assert not accepted(artifact, 0, candidate, (), calls)
    assert not accepted(artifact, 0, candidate, acc.snapshots, {SCAN: "sqli_verify"})
    assert not accepted(artifact, 0, candidate, acc.snapshots, None)
    # The proof is of the engine run the loop was told; another run, or none, does not accept it.
    for other_run in ("run-2", ""):
        assert not host_attestation_accepted(
            artifact, 0, candidate, acc.snapshots, calls, run_id=other_run)
    # A capture that names another producing call, or none, does not back the verdict.
    for producer in ({"producer_call_id": "s2"}, {}):
        renamed = tuple(replace(snap, masked_transaction={
            **{k: v for k, v in snap.masked_transaction.items() if k != "producer_call_id"},
            **producer,
        }) for snap in acc.snapshots)
        assert not accepted(artifact, 0, candidate, renamed, calls)
    # A snapshot of another finding (check or target) does not back this one.
    foreign = tuple(replace(snap, finding_target="http://other.test/") for snap in acc.snapshots)
    assert not accepted(artifact, 0, candidate, foreign, calls)


def test_scan_proof_is_not_a_settlement_proof(tmp_path) -> None:
    """The scan closes nothing in settlement: its predicates do not accept the occurrence."""
    result, _, store = _run_loop(tmp_path, "FAIL")
    artifact = _artifact(result, store)
    acc, (row,) = _finalized(artifact)
    assert row.assessment.assurance_tier == "specialist_verifier"
    assert not specialist_proof_accepted("run-1", artifact, 0, SCAN, acc.snapshots)
    assert (result.verified_sqli_executions, result.attested_sqli_reviews) == ((), ())


# --------------------------------------------------------------------------- public allowlists


PRIVATE_MARKERS = ("host_attestations", "HostVerifierAttestation", "verifier_call_id",
                   "artifact_sha256", "attestation_version", "host-verifier-1", DIGEST)


def test_attestation_reaches_no_public_report_export_or_api_payload(tmp_path) -> None:
    result, _, store = _run_loop(tmp_path, "FAIL")
    assert result.host_attestations  # populated on the private value
    artifact = _artifact(result, store)
    acc, (row,) = _finalized(artifact)
    engine_result = _engine_result(acc, artifact, (row,))
    assert engine_result.worker_artifacts["i1"].result.host_attestations

    api = _serialize_result(engine_result)
    payloads = {
        "json_reporter": JsonReporter().render(result),
        "markdown_reporter": MarkdownReporter().render(result),
        "exporter.json": render_report_json(engine_result),
        "exporter.markdown": render_report_markdown(engine_result),
        "server.api": json.dumps(api),
        "to_jsonable(run result)": json.dumps(to_jsonable(result)),
        "to_jsonable(engine result)": json.dumps(to_jsonable(engine_result)),
    }
    for name, text in payloads.items():
        for marker in PRIVATE_MARKERS:
            assert marker not in text, (name, marker)
    assert "host_attestations" not in json.loads(payloads["json_reporter"])["run"]
    assert "host_attestations" not in api["worker_artifacts"]["i1"]["result"]

    # reporter.py: a detailed revision published into a real archive, then read back from the
    # closed database file through a separate read-only connection.
    out = tmp_path / "published"
    out.mkdir()
    with TrafficStore(tmp_path / "traffic.sqlite3") as traffic:
        revision = TrafficReporter(traffic)(
            engine_result, out_dir=out, auto_discover=False
        ).revision
    database = out / RUN_DB_NAME
    with sqlite3.connect(f"file:{database}?mode=ro", uri=True) as db:
        tables = [name for (name,) in db.execute(
            "SELECT name FROM sqlite_schema WHERE type='table' AND name NOT LIKE 'sqlite_%'"
        )]
        cells = [
            value if isinstance(value, bytes) else str(value).encode()
            for table in tables
            for row in db.execute(f'SELECT * FROM "{table}"')
            for value in row if value is not None
        ]
    assert cells
    for marker in PRIVATE_MARKERS:
        assert all(marker.encode() not in cell for cell in cells), marker
    stored = json.loads(RunDB(database).report("run-1", "json", revision))

    # The finalized outcome itself is public: API, export and the stored revision agree.
    for doc in (api, json.loads(payloads["exporter.json"]), stored):
        (public,) = doc["vulnerabilities"]
        assert (public["finding"]["verdict"], public["assessment"]["assurance_tier"],
                public["assessment"]["producer_tool"]) == ("FAIL", "specialist_verifier", TOOL)


# --------------------------------------------------------------------------- composition root


def test_engine_worker_trusts_exactly_the_private_scan_spec_it_dispatches(
    tmp_path, monkeypatch
) -> None:
    """The loop of a sqli_proof worker is handed the same spec object its catalog serves."""
    seen: list[tuple[object, object]] = []

    class RecordingLoop(AgentLoop):
        def __init__(self, model, catalog, *args, **kwargs):
            seen.append((kwargs.get("trusted_host_verifiers"), kwargs.get("host_run_id"),
                         catalog.get(TOOL)))
            super().__init__(model, catalog, *args, **kwargs)

    monkeypatch.setattr(app_worker, "AgentLoop", RecordingLoop)
    (tmp_path / "sqlmap.py").write_text("# fixture\n")
    data = mutated(private_tools={TOOL: {
        "executable": "sqlmap.py", "approval_url": "http://127.0.0.1:9/*", "methods": ["GET"],
    }})

    class Model:
        def complete(self, messages, tools):
            try:
                state = json.loads(messages[-1].content)
            except ValueError:
                state = None
            if isinstance(state, dict) and state.get("mode") == "finalize":
                answer = {"summary": "No scan performed", "objective_outcome": "incomplete"}
            elif isinstance(state, dict) and state.get("round_index") == 1:
                answer = {"action": "continue", "summary": "proof", "intents": [{
                    "id": "proof", "profile_id": "sqli_proof", "intent": "proof",
                    "task": "inspect available tools", "instructions": "no scan",
                    "max_steps": 2, "max_tool_calls": 1,
                }]}
            elif isinstance(state, dict) and "round_index" in state:
                answer = {"action": "complete", "proposed_outcome": "achieved",
                          "summary": "done", "intents": []}
            else:
                answer = "done"
            return ModelResponse(
                Message("assistant", json.dumps(answer) if isinstance(answer, dict) else answer),
                FinishReason.STOP,
            )

    outcome = run_experiment(load_experiment(write(tmp_path, data)), model=Model(),
                             auto_approve_in_scope=True, capture_model_exchanges=False)
    workers = [entry for entry in seen if entry[2] is not None]
    assert len(workers) == 1
    trusted, host_run, served = workers[0]
    assert set(trusted) == {TOOL} and trusted[TOOL] is served and served.name == TOOL
    # The attestation is bound to the engine run that accepts it.
    assert host_run == outcome.run_id != ""



# ------------------------------------------------------------ raw HAR run-secret attestation
#
# Contract (design §2.2(b), acceptance P0-8 / P0-9), owned by sqlmap.py's handler: a scan whose
# raw (unsanitized) HAR accounts for every request the gateway forwarded registers the secrets
# harvested from that raw HAR and imports its sanitized records as "pre_attested", so the
# run-secret index stays complete. Any other path that could have sent traffic (HAR missing or
# unparsable, a timeout, fewer entries than forwarded requests, an exception) marks the run's
# coverage incomplete exactly once. A call refused before anything is launched sends nothing
# and marks nothing. Observable failure: an incomplete index makes every later lineage ID
# unadmissible (the planner stalls); a wrongly complete one lets a raw cookie value leak
# into a planner-visible identifier.

RAW_RUN = "raw-har-run"
RAW_COOKIE = "raw-cookie-value-5678"
RAW_BEARER = "raw-bearer-token-1234"
RESPONSE_COOKIE = "response-cookie-array-9012"
FORM_PASSWORD = "form-params-password-3456"
RAW_ARGS = {
    "url": "http://127.0.0.1:9/login",
    "method": "POST",
    "headers": {"Content-Type": "application/x-www-form-urlencoded"},
    "body": "user=foo&password=bar",
    "parameter": "password",
    "technique": "boolean",
    "level": 1,
    "max_requests": 10,
}
_RAW_SCANNER = r'''
import json, socket, sys, time
from urllib.parse import urlsplit
MODE = __MODE__
PAYLOAD = "example-prefix-__FORM_PASSWORD__-suffix"
def option(prefix):
    return next(value.split("=", 1)[1] for value in sys.argv if value.startswith(prefix))
request = open(sys.argv[sys.argv.index("-r") + 1]).read()
authority = next(line.split(":", 1)[1].strip()
                 for line in request.splitlines() if line.lower().startswith("host:"))
gateway = urlsplit("//" + authority)
for _ in range(3):
    with socket.create_connection((gateway.hostname, gateway.port)) as connection:
        connection.sendall(b"POST /login HTTP/1.1\r\nHost: " + authority.encode()
                           + b"\r\nConnection: close\r\nContent-Length: 0\r\n\r\n")
        connection.recv(1024)
entries = [{
    "startedDateTime": f"2026-01-01T00:00:0{index}Z", "time": 2,
    "request": {"method": "POST", "url": "http://127.0.0.1:9/login", "httpVersion": "HTTP/1.1",
                "headers": [{"name": "Authorization", "value": "Bearer __BEARER__"}],
                "postData": {"text": "user=foo&password=bar"}},
    "response": {"status": 200, "statusText": "OK", "httpVersion": "HTTP/1.1",
                 "headers": [{"name": "Set-Cookie", "value": "session=__COOKIE__; Secure"}],
                 "content": {"text": "welcome"}},
} for index in range(2 if MODE == "short" else 3)]
if MODE == "empty":
    entries[1] = {}
elif MODE == "truncated":
    entries[1]["response"]["content"]["truncated"] = True
elif MODE.startswith("structured"):
    entries[1]["response"]["cookies"] = [{"name": "sid", "value": "__RESPONSE_COOKIE__"}]
    entries[1]["request"]["postData"] = {
        "text": "", "params": [{"name": "password", "value": "__FORM_PASSWORD__"}]}
    if MODE == "structured_truncated":  # another entry keeps the HAR from attesting
        entries[2]["response"]["content"]["truncated"] = True
elif MODE.startswith("base64_body"):
    import base64
    for index, form in ((1, b"user=foo&password=__FORM_PASSWORD__"), (2, b"user=foo&password=bar")):
        entries[index]["request"]["postData"] = {
            "encoding": "base64", "text": base64.b64encode(form).decode()}
    if MODE.startswith("base64_body_truncated"):  # another entry keeps the HAR from attesting
        entries[0]["response"]["content"]["truncated"] = True
    if MODE == "base64_body_truncated_payload":  # the confirmed probe carries the password
        entries[2]["request"]["postData"]["text"] = base64.b64encode(
            b"user=foo&password=" + PAYLOAD.encode()).decode()
    elif MODE.startswith("base64_body_truncated_echo"):  # the response echoes the body
        variant = MODE.rpartition("_")[2]
        form = b"user=foo&password=__FORM_PASSWORD__"
        echo = {"binary": b"\xff\xfe" + form,
                "utf16": b"\xff\xfe" + form.decode().encode("utf-16-le")}.get(variant, form)
        echoed = base64.b64encode(echo).decode()
        entries[1]["response"]["content"] = {
            "encoding": "base64", "text": "!" + echoed if variant == "invalid" else echoed}
        if variant == "utf16":
            entries[1]["response"]["content"]["mimeType"] = "text/plain; charset=utf-16"
    elif MODE in ("base64_body_utf16_plain_echo", "base64_body_nbsp_plain_echo"):
        # A request the masking decoder cannot read, echoed as plain UTF-8 in the response.
        form = "user=foo&password=__FORM_PASSWORD__"
        if MODE == "base64_body_utf16_plain_echo":  # valid base64 of UTF-16 bytes
            entries[1]["request"]["postData"]["text"] = base64.b64encode(
                b"\xff\xfe" + form.encode("utf-16-le")).decode()
        else:  # valid base64 split by U+00A0, which is not ASCII whitespace
            sent = entries[1]["request"]["postData"]["text"]
            entries[1]["request"]["postData"]["text"] = sent[:16] + "\u00a0" + sent[16:]
        entries[1]["response"]["content"] = {"text": "echo: __FORM_PASSWORD__"}
    elif MODE == "base64_body_newline_echo":  # MIME-wrapped request, echoed in the response
        sent = entries[1]["request"]["postData"]["text"]
        entries[1]["request"]["postData"]["text"] = sent[:16] + "\n" + sent[16:]
        entries[1]["response"]["content"] = {
            "encoding": "base64", "text": base64.b64encode(b"echo: __FORM_PASSWORD__").decode()}
if MODE == "unparsable":
    with open(option("--har="), "w") as output:
        output.write('{"log": {"entries": [')
elif MODE != "missing":
    with open(option("--har="), "w") as output:
        json.dump({"log": {"entries": entries}}, output)
data = [{"type_name": "TECHNIQUES", "value": [{"place": "POST", "parameter": "password",
          "data": [{"technique": "boolean", "title": "AND boolean-based blind",
                    "payload": PAYLOAD}]}]}] if MODE.endswith("_payload") else []
with open(option("--report-json="), "w") as output:
    json.dump({"success": True, "error": [], "meta": {"sqlmap_version": "fake/1"}, "data": data},
              output)
if MODE == "timeout":
    time.sleep(30)
'''


def _raw_scanner(path: Path, mode: str) -> Path:
    script = path / f"fake_sqlmap_{mode}.py"
    script.write_text(
        _RAW_SCANNER.replace("__MODE__", repr(mode))
        .replace("__BEARER__", RAW_BEARER).replace("__COOKIE__", RAW_COOKIE)
        .replace("__RESPONSE_COOKIE__", RESPONSE_COOKIE)
        .replace("__FORM_PASSWORD__", FORM_PASSWORD)
    )
    return script


class _RecordingStore(TransactionStore):
    """The real store, recording each provenance it was given and each coverage mark."""

    def __init__(self) -> None:
        super().__init__()
        self.provenances: list[str] = []
        self.marks: list[str] = []

    def add(self, run_id, record, *, secret_capture_provenance="raw", **kwargs):
        self.provenances.append(secret_capture_provenance)
        super().add(run_id, record, secret_capture_provenance=secret_capture_provenance, **kwargs)

    def mark_run_secret_coverage_incomplete(self, worker_run_id, *args, **kwargs):
        self.marks.append(worker_run_id)
        super().mark_run_secret_coverage_incomplete(worker_run_id, *args, **kwargs)


class _FakeStore:
    """Only what the handler calls on a direct (non-baseline) request; records the order."""

    def __init__(self) -> None:
        self.calls: list[tuple] = []

    def register_run_secrets(self, run_id, *secrets):
        self.calls.append(("register", run_id, secrets))

    def add(self, run_id, record, *, secret_capture_provenance="raw", **_kwargs):
        self.calls.append(("add", record["transaction_id"], secret_capture_provenance))

    def mark_run_secret_coverage_incomplete(self, run_id, *_args, **_kwargs):
        self.calls.append(("mark", run_id))


def _raw_har(count: int = 3) -> dict:
    return {"log": {"entries": [{
        "request": {"method": "POST", "url": "http://127.0.0.1:9/login",
                    "headers": [{"name": "Authorization", "value": f"Bearer {RAW_BEARER}"}]},
        "response": {"status": 200, "headers": [
            {"name": "Set-Cookie", "value": f"session={RAW_COOKIE}; Secure"}],
            "content": {"text": "ok"}},
    } for _ in range(count)]}}


def _sanitized_har(count: int = 3) -> dict:
    har = _raw_har(count)
    for entry in har["log"]["entries"]:
        entry["request"]["headers"][0]["value"] = "[MASKED]"
        entry["response"]["headers"][0]["value"] = "session=[MASKED]; Secure"
    return har


def _scan_result(tmp_path: Path, *, raw_secrets, count: int = 3) -> _ScanResult:
    return _ScanResult(
        report={}, console="", har=_sanitized_har(count), request_count=count, return_code=0,
        timed_out=False, budget_exceeded=False, scope_violation="", transport_mismatch=False,
        techniques=[], version="fake/1", directory=tmp_path, raw_secrets=raw_secrets,
    )


def test_raw_har_attests_only_a_whole_har_covering_every_forwarded_request() -> None:
    context = ToolContext(RAW_RUN, "scan")
    secrets = _attest_raw_har(_raw_har(3), context, 3, False)
    assert secrets is not None and RAW_COOKIE in secrets and RAW_BEARER in secrets
    # A HAR with more entries than forwarded requests still accounts for every request.
    assert _attest_raw_har(_raw_har(3), context, 2, False) == secrets
    assert _attest_raw_har(_raw_har(0), context, 0, False) == ()
    for har, count, timed_out in (
        (None, 1, False),                                   # HAR missing or unparsable
        (_raw_har(3), 3, True),                             # timeout
        (_raw_har(2), 3, False),                            # request_count > entries
        ({"log": {"entries": "x"}}, 0, False),              # malformed entry list
        ({"log": None}, 0, False),
        ({"log": {"entries": [None]}}, 0, False),           # malformed entry
        ({"log": {"entries": [{"request": None}]}}, 1, False),
    ):
        assert _attest_raw_har(har, context, count, timed_out) is None


def test_attested_scan_registers_raw_secrets_before_importing_pre_attested(
    tmp_path, monkeypatch
) -> None:
    raw = (RAW_COOKIE, f"Bearer {RAW_BEARER}", RAW_BEARER)
    monkeypatch.setattr(sqlmap_module, "_run_scan",
                        lambda *_a, **_k: _scan_result(tmp_path, raw_secrets=raw))
    store = _FakeStore()
    sqlmap_scan_tool(store, executable=tmp_path / "sqlmap.py",
                     artifact_root=tmp_path / "artifacts").handler(
        RAW_ARGS, ToolContext(RAW_RUN, "scan"))
    assert store.calls[0] == ("register", RAW_RUN, raw)
    assert [call[2] for call in store.calls[1:]] == ["pre_attested"] * 3
    assert not any(call[0] == "mark" for call in store.calls)


def test_attested_scan_without_secrets_registers_nothing_and_opens_no_gap(
    tmp_path, monkeypatch
) -> None:
    monkeypatch.setattr(sqlmap_module, "_run_scan",
                        lambda *_a, **_k: _scan_result(tmp_path, raw_secrets=()))
    store = _FakeStore()
    sqlmap_scan_tool(store, executable=tmp_path / "sqlmap.py",
                     artifact_root=tmp_path / "artifacts").handler(
        RAW_ARGS, ToolContext(RAW_RUN, "scan"))
    assert store.calls == [("add", tid, "pre_attested")
                           for tid in ("scan", "scan.http.0002", "scan.http.0003")]


def test_unattested_scan_marks_once_and_imports_sanitized(tmp_path, monkeypatch) -> None:
    monkeypatch.setattr(sqlmap_module, "_run_scan",
                        lambda *_a, **_k: _scan_result(tmp_path, raw_secrets=None))
    store = _FakeStore()
    sqlmap_scan_tool(store, executable=tmp_path / "sqlmap.py",
                     artifact_root=tmp_path / "artifacts").handler(
        RAW_ARGS, ToolContext(RAW_RUN, "scan"))
    assert [call[2] for call in store.calls if call[0] == "add"] == ["sanitized"] * 3
    assert [call for call in store.calls if call[0] != "add"] == [("mark", RAW_RUN)]


def test_scan_exception_after_launch_marks_coverage_incomplete(tmp_path, monkeypatch) -> None:
    def boom(*_args, on_launch, **_kwargs):
        on_launch()  # the gateway opened: traffic became possible
        raise RuntimeError("scanner crashed mid-flight")

    monkeypatch.setattr(sqlmap_module, "_run_scan", boom)
    store = _RecordingStore()
    with pytest.raises(RuntimeError):
        sqlmap_scan_tool(store, executable=tmp_path / "sqlmap.py",
                         artifact_root=tmp_path / "artifacts").handler(
            RAW_ARGS, ToolContext(RAW_RUN, "scan"))
    assert store.marks == [RAW_RUN]
    assert store.run_secret_index_state(RAW_RUN)[0] is False


def test_call_refused_before_launch_sends_nothing_and_marks_nothing(
    tmp_path, monkeypatch
) -> None:
    def never(*_args, **_kwargs):
        raise AssertionError("the scan must not start")

    monkeypatch.setattr(sqlmap_module, "_run_scan", never)
    store = _RecordingStore()
    with pytest.raises(ValueError, match="technique must be one of"):
        sqlmap_scan_tool(store, executable=tmp_path / "sqlmap.py",
                         artifact_root=tmp_path / "artifacts").handler(
            dict(RAW_ARGS, technique="time"), ToolContext(RAW_RUN, "scan"))
    assert store.marks == []
    assert store.run_secret_index_state(RAW_RUN) == (True, 0)


def test_p0_8_valid_raw_har_keeps_coverage_complete_and_excludes_the_cookie(tmp_path) -> None:
    store = _RecordingStore()
    output = sqlmap_scan_tool(
        store, executable=_raw_scanner(tmp_path, "ok"), artifact_root=tmp_path / "artifacts",
    ).handler(RAW_ARGS, ToolContext(RAW_RUN, "scan", timeout_s=5))
    assert not output.is_error
    assert store.marks == []
    assert store.provenances == ["pre_attested"] * 3
    assert store.run_secret_index_state(RAW_RUN)[0] is True
    # The Set-Cookie value seen only in the raw HAR is a run secret; a fresh ID is still free.
    assert store.run_text_contains_secret(RAW_RUN, f"intent-{RAW_COOKIE}-x") is True
    assert store.run_text_contains_secret(RAW_RUN, f"intent-{RAW_BEARER}") is True
    assert store.run_text_contains_secret(RAW_RUN, "intent-fresh-0001") is False
    # What was stored and written is the sanitized HAR.
    ids = store.ids(RAW_RUN)
    assert len(ids) == 3
    stored = json.dumps([store.get(RAW_RUN, tid) for tid in ids])
    assert RAW_COOKIE not in stored and RAW_BEARER not in stored
    assert RAW_COOKIE not in (tmp_path / f"artifacts/{RAW_RUN}/scan/traffic.har").read_text()


@pytest.mark.parametrize("mode", ["missing", "unparsable", "timeout", "short"])
@pytest.mark.parametrize("gateway_log", [True, False])
def test_p0_9_unattested_raw_har_is_attested_only_by_a_whole_gateway_log(
    tmp_path, monkeypatch, mode, gateway_log
) -> None:
    # BUG-14: the gateway's exchange log attests a scan that left no readable HAR (here every
    # forwarded request got the gateway's own 502: nothing listens on 127.0.0.1:9). A log
    # with no room for an exchange cannot, and neither can it vouch for the records of a HAR
    # that was read but does not attest (timeout, short): their gap stays.
    if not gateway_log:
        monkeypatch.setattr(sqlmap_module, "_GATEWAY_LOG_MAX_BYTES", 0)
    store = _RecordingStore()
    tool = sqlmap_scan_tool(
        store, executable=_raw_scanner(tmp_path, mode), artifact_root=tmp_path / "artifacts",
        timeout_s=2 if mode == "timeout" else 600,
    )
    tool.handler(RAW_ARGS, ToolContext(RAW_RUN, "scan", timeout_s=5))
    directory = tmp_path / f"artifacts/{RAW_RUN}/scan"
    manifest = json.loads((directory / "manifest.json").read_text())
    # The fixture reached the failure it names, and only that one.
    assert manifest["request_count"] == 3
    assert manifest["timed_out"] is (mode == "timeout")
    har_entries = {"missing": None, "unparsable": None, "timeout": 3, "short": 2}[mode]
    if har_entries is None:
        assert not (directory / "traffic.har").exists()
        assert (directory / "traffic.har.invalid.txt").exists() is (mode == "unparsable")
    else:
        har = json.loads((directory / "traffic.har").read_text())
        assert len(har["log"]["entries"]) == har_entries
    assert len(store.provenances) == (har_entries or 0)
    if not gateway_log or har_entries is not None:
        assert "secret_attestation" not in manifest
        assert store.marks == [RAW_RUN]
        assert store.run_secret_index_state(RAW_RUN)[0] is False
        assert set(store.provenances) <= {"sanitized"}
        assert store.run_text_contains_secret(RAW_RUN, "intent-fresh-0001") is None
        return
    assert manifest["secret_attestation"] == "gateway_log"
    assert store.marks == []
    assert store.run_secret_index_state(RAW_RUN)[0] is True
    assert store.provenances == []
    assert store.run_text_contains_secret(RAW_RUN, "intent-fresh-0001") is False


def _entry(**changes) -> dict:
    """One complete raw HAR exchange; each change replaces a (dotted) field."""
    entry = _raw_har(1)["log"]["entries"][0]
    for path, value in changes.items():
        *parents, leaf = path.split("__")
        target = entry
        for key in parents:
            target = target.setdefault(key, {})
        if value is _DROP:
            target.pop(leaf, None)
        else:
            target[leaf] = value
    return entry


_DROP = object()


@pytest.mark.parametrize("entry", [
    {},                                                    # empty exchange
    _entry(response=_DROP),                                # no response
    _entry(response={}),                                   # empty response
    _entry(request={}),                                    # empty request
    _entry(request__method=""),
    _entry(request__url=_DROP),
    _entry(response__status="200"),                        # status not an int
    _entry(response__status=True),
    _entry(response__status=0),                            # no response was read
    _entry(response__content=_DROP),
    _entry(response__content__truncated=True),             # truncated response body
    _entry(request__postData={"text": "a=b", "truncated": True}),
    _entry(response__content__text="caf\ufffd"),          # lossy text decode
    _entry(request__postData={"text": "p=\ufffd"}),
    _entry(response__content={"text": "@@not-base64@@", "encoding": "base64"}),
    _entry(response__headers="Set-Cookie: x"),             # malformed header list
    _entry(response__cookies=[None]),
    _entry(request__postData={"params": "password=x"}),
    # U+FFFD in a structured credential field: the harvested value is not the one sent.
    _entry(request__postData={"text": "", "params": [
        {"name": "password", "value": "form-pass\ufffdword"}]}),
    _entry(request__cookies=[{"name": "sid", "value": "cookie-\ufffd-value"}]),
    # A base64 request body whose bytes are not UTF-8 cannot be harvested as sent.
    _entry(request__postData={"encoding": "base64", "text": base64.b64encode(
        b"password=pass\xff\xfeword").decode()}),
])
def test_incomplete_exchange_cannot_certify_absence(entry) -> None:
    context = ToolContext(RAW_RUN, "scan")
    complete = _raw_har(2)["log"]["entries"]
    # The paired complete HAR attests; one incomplete exchange among them, counted or not
    # by the gateway, leaves the HAR unattested.
    assert _attest_raw_har({"log": {"entries": complete}}, context, 2, False) is not None
    for count in (2, 3):
        har = {"log": {"entries": [*complete, entry]}}
        assert _attest_raw_har(har, context, count, False) is None


def test_lossless_base64_body_still_attests() -> None:
    context = ToolContext(RAW_RUN, "scan")
    body = base64.b64encode(b"\xff\xfe binary " + RAW_COOKIE.encode()).decode()
    har = {"log": {"entries": [_entry(response__content={"text": body, "encoding": "base64"})]}}
    secrets = _attest_raw_har(har, context, 1, False)
    assert secrets is not None and RAW_BEARER in secrets


def test_base64_request_body_harvests_the_same_password_as_plain_text() -> None:
    """The same form bytes, plain or base64 in the raw HAR, attest the same password.

    No credential header or cookie is present, so only the request body can supply it."""
    context = ToolContext(RAW_RUN, "scan")
    form = f"user=foo&password={FORM_PASSWORD}"
    plain = {"text": form}
    encoded = {"text": base64.b64encode(form.encode()).decode(), "encoding": "base64"}
    harvested = []
    for post in (plain, encoded):
        entry = _entry(request__headers=[], response__headers=[], request__postData=post)
        secrets = _attest_raw_har({"log": {"entries": [entry]}}, context, 1, False)
        assert secrets is not None and FORM_PASSWORD in secrets
        harvested.append(secrets)
    assert harvested[0] == harvested[1]


def test_empty_base64_request_body_attests_like_an_empty_plain_body() -> None:
    """A valid base64 encoding of zero bytes is an empty body, not a failed decode."""
    context = ToolContext(RAW_RUN, "scan")
    harvested = []
    for post in ({"text": ""}, {"text": "", "encoding": "base64"}):
        entry = _entry(request__postData=post)
        assert _attestable_entry(entry) is True
        secrets = _attest_raw_har({"log": {"entries": [entry]}}, context, 1, False)
        assert secrets is not None and RAW_BEARER in secrets
        harvested.append(secrets)
    assert harvested[0] == harvested[1]
    # Paired: a base64 body that does not decode still leaves the HAR unattested.
    broken = _entry(request__postData={"text": "@@", "encoding": "base64"})
    assert _attest_raw_har({"log": {"entries": [broken]}}, context, 1, False) is None


def test_structured_har_credentials_are_harvested() -> None:
    context = ToolContext(RAW_RUN, "scan")
    entry = _entry(
        response__cookies=[{"name": "sid", "value": RESPONSE_COOKIE}],
        request__cookies=[{"name": "sid", "value": "request-cookie-array-7788"}],
        request__postData={"text": "", "params": [
            {"name": "password", "value": FORM_PASSWORD},
            {"name": "user", "value": "ordinary-user-name"},
        ]},
    )
    secrets = _attest_raw_har({"log": {"entries": [entry]}}, context, 1, False)
    assert secrets is not None
    assert {RESPONSE_COOKIE, "request-cookie-array-7788", FORM_PASSWORD} <= set(secrets)
    # Only sensitive form names are credentials.
    assert "ordinary-user-name" not in secrets


@pytest.mark.parametrize("mode", ["empty", "truncated"])
def test_incomplete_raw_exchange_opens_the_producer_unattested_gap(tmp_path, mode) -> None:
    store = _RecordingStore()
    sqlmap_scan_tool(
        store, executable=_raw_scanner(tmp_path, mode), artifact_root=tmp_path / "artifacts",
    ).handler(RAW_ARGS, ToolContext(RAW_RUN, "scan", timeout_s=5))
    manifest = json.loads((tmp_path / f"artifacts/{RAW_RUN}/scan/manifest.json").read_text())
    assert manifest["request_count"] == 3 and manifest["timed_out"] is False
    assert store.marks == [RAW_RUN]
    # Every exchange is imported as sanitized, never pre_attested.
    assert store.provenances == ["sanitized"] * 3
    assert store.run_secret_coverage_gaps(RAW_RUN) == {
        "producer_unattested": 1, "capture_sanitized": 3,
    }
    assert store.run_secret_index_state(RAW_RUN)[0] is False
    # Not a certified miss: a fresh identifier is undecidable under the gap.
    assert store.run_text_contains_secret(RAW_RUN, "intent-fresh-0001") is None


def test_structured_credentials_of_the_raw_har_are_excluded(tmp_path) -> None:
    store = _RecordingStore()
    output = sqlmap_scan_tool(
        store, executable=_raw_scanner(tmp_path, "structured"),
        artifact_root=tmp_path / "artifacts",
    ).handler(RAW_ARGS, ToolContext(RAW_RUN, "scan", timeout_s=5))
    assert not output.is_error
    assert store.marks == []
    assert store.provenances == ["pre_attested"] * 3
    assert store.run_secret_index_state(RAW_RUN)[0] is True
    assert store.run_text_contains_secret(RAW_RUN, f"intent-{RESPONSE_COOKIE}") is True
    assert store.run_text_contains_secret(RAW_RUN, f"intent-{FORM_PASSWORD}") is True
    assert store.run_text_contains_secret(RAW_RUN, "intent-fresh-0001") is False
    har = (tmp_path / f"artifacts/{RAW_RUN}/scan/traffic.har").read_text()
    assert RESPONSE_COOKIE not in har
    assert FORM_PASSWORD not in har
    params = json.loads(har)["log"]["entries"][1]["request"]["postData"]["params"]
    assert params == [{"name": "password", "value": "[masked]"}]


def test_form_password_is_masked_in_traffic_har_when_another_entry_is_unattested(
    tmp_path,
) -> None:
    store = _RecordingStore()
    sqlmap_scan_tool(
        store, executable=_raw_scanner(tmp_path, "structured_truncated"),
        artifact_root=tmp_path / "artifacts",
    ).handler(RAW_ARGS, ToolContext(RAW_RUN, "scan", timeout_s=5))
    # The fixture reached the failure it names: the truncated entry keeps the HAR unattested.
    assert store.marks == [RAW_RUN]
    assert store.provenances == ["sanitized"] * 3
    directory = tmp_path / f"artifacts/{RAW_RUN}/scan"
    har = (directory / "traffic.har").read_text()
    assert json.loads(har)["log"]["entries"][2]["response"]["content"]["truncated"] is True
    for secret in (FORM_PASSWORD, RESPONSE_COOKIE, RAW_COOKIE, RAW_BEARER):
        assert secret not in har, secret
        for name in ("console.log", "traffic.txt", "report.json", "manifest.json"):
            assert secret not in (directory / name).read_text(), (secret, name)
    stored = json.dumps([store.get(RAW_RUN, tid) for tid in store.ids(RAW_RUN)])
    assert FORM_PASSWORD not in stored


def test_base64_request_body_password_is_indexed_and_masked_in_the_artifact(tmp_path) -> None:
    store = _RecordingStore()
    output = sqlmap_scan_tool(
        store, executable=_raw_scanner(tmp_path, "base64_body"),
        artifact_root=tmp_path / "artifacts",
    ).handler(RAW_ARGS, ToolContext(RAW_RUN, "scan", timeout_s=5))
    assert not output.is_error
    assert store.marks == []
    assert store.provenances == ["pre_attested"] * 3
    assert store.run_text_contains_secret(RAW_RUN, f"intent-{FORM_PASSWORD}") is True
    assert store.run_text_contains_secret(RAW_RUN, "intent-fresh-0001") is False
    # The artifact keeps the body as the text sqlmap sent, so the masking of the scanned
    # request's own credential (RAW_ARGS password "bar") reaches it; base64 hid it before.
    har = json.loads((tmp_path / f"artifacts/{RAW_RUN}/scan/traffic.har").read_text())
    post = har["log"]["entries"][2]["request"]["postData"]
    assert post == {"text": "user=foo&password=[masked]"}
    assert base64.b64encode(b"user=foo&password=bar").decode() not in json.dumps(har)
    # Entry 1's password is given only in its body text: the complete saved HAR masks it too.
    saved = (tmp_path / f"artifacts/{RAW_RUN}/scan/traffic.har").read_text()
    assert har["log"]["entries"][1]["request"]["postData"] == {
        "text": "user=foo&password=[masked]"}
    assert FORM_PASSWORD not in saved
    assert base64.b64encode(f"user=foo&password={FORM_PASSWORD}".encode()).decode() not in saved


def test_body_only_password_is_masked_in_traffic_har_when_another_entry_is_unattested(
    tmp_path,
) -> None:
    store = _RecordingStore()
    sqlmap_scan_tool(
        store, executable=_raw_scanner(tmp_path, "base64_body_truncated"),
        artifact_root=tmp_path / "artifacts",
    ).handler(RAW_ARGS, ToolContext(RAW_RUN, "scan", timeout_s=5))
    # The fixture reached the failure it names: the truncated entry keeps the HAR unattested.
    assert store.marks == [RAW_RUN]
    assert store.provenances == ["sanitized"] * 3
    directory = tmp_path / f"artifacts/{RAW_RUN}/scan"
    saved = (directory / "traffic.har").read_text()
    entries = json.loads(saved)["log"]["entries"]
    assert entries[0]["response"]["content"]["truncated"] is True
    assert entries[1]["request"]["postData"] == {"text": "user=foo&password=[masked]"}
    assert FORM_PASSWORD not in saved
    assert base64.b64encode(f"user=foo&password={FORM_PASSWORD}".encode()).decode() not in saved
    for name in ("console.log", "traffic.txt", "report.json", "manifest.json"):
        assert FORM_PASSWORD not in (directory / name).read_text(), name


def test_password_inside_a_technique_payload_stays_masked_in_traffic_har(tmp_path) -> None:
    store = _RecordingStore()
    output = sqlmap_scan_tool(
        store, executable=_raw_scanner(tmp_path, "base64_body_truncated_payload"),
        artifact_root=tmp_path / "artifacts",
    ).handler(RAW_ARGS, ToolContext(RAW_RUN, "scan", timeout_s=5))
    assert not output.is_error
    # The fixture reached the failure it names: the truncated entry keeps the HAR unattested.
    assert store.marks == [RAW_RUN]
    assert json.loads(output.content)["techniques"][0]["parameter"] == "password"
    assert output.findings[0].evidence[0].call_id == "scan"
    # The report payload still names its HAR entry (matched on the raw HAR, before masking):
    # the probe in the third entry, not the first, is stored under the scan's own call ID.
    assert store.ids(RAW_RUN) == ["scan.http.0001", "scan.http.0002", "scan"]
    directory = tmp_path / f"artifacts/{RAW_RUN}/scan"
    saved = (directory / "traffic.har").read_text()
    assert json.loads(saved)["log"]["entries"][1]["request"]["postData"] == {
        "text": "user=foo&password=[masked]"}
    assert FORM_PASSWORD not in saved
    assert base64.b64encode(f"user=foo&password={FORM_PASSWORD}".encode()).decode() not in saved
    for name in ("console.log", "traffic.txt", "report.json", "manifest.json"):
        assert FORM_PASSWORD not in (directory / name).read_text(), name
    stored = json.dumps([store.get(RAW_RUN, tid) for tid in store.ids(RAW_RUN)])
    assert FORM_PASSWORD not in stored


@pytest.mark.parametrize("variant", ["utf8", "binary", "utf16", "invalid"])
def test_base64_response_echo_of_the_password_is_masked_in_traffic_har(tmp_path, variant) -> None:
    store = _RecordingStore()
    sqlmap_scan_tool(
        store, executable=_raw_scanner(tmp_path, f"base64_body_truncated_echo_{variant}"),
        artifact_root=tmp_path / "artifacts",
    ).handler(RAW_ARGS, ToolContext(RAW_RUN, "scan", timeout_s=5))
    assert store.marks == [RAW_RUN]
    form = f"user=foo&password={FORM_PASSWORD}".encode()
    raw_forms = {
        "utf8": base64.b64encode(form).decode(),
        "binary": base64.b64encode(b"\xff\xfe" + form).decode(),
        "utf16": base64.b64encode(b"\xff\xfe" + form.decode().encode("utf-16-le")).decode(),
        "invalid": "!" + base64.b64encode(form).decode(),
    }
    saved = (tmp_path / f"artifacts/{RAW_RUN}/scan/traffic.har").read_text()
    assert FORM_PASSWORD not in saved
    for encoded in raw_forms.values():
        assert encoded not in saved
        assert encoded.lstrip("!") not in saved
    content = json.loads(saved)["log"]["entries"][1]["response"]["content"]
    if variant == "utf8":
        assert content == {"text": "user=foo&password=[masked]"}
    elif variant == "utf16":
        # Bytes that are not UTF-8 are withheld whole: masking the password's UTF-8 bytes
        # inside them would leave its UTF-16 form (or any other encoding) recoverable.
        assert content == {
            "text": "[masked]", "truncated": True, "mimeType": "text/plain; charset=utf-16"}
        assert FORM_PASSWORD.encode("utf-16-le") not in saved.encode()
        assert json.dumps(FORM_PASSWORD.encode("utf-16-le").decode("latin-1"))[1:-1] not in saved
    else:
        # Not UTF-8 (binary), or not valid base64 (a lenient decoder could still recover
        # it): no byte of the body is kept.
        assert content == {"text": "[masked]", "truncated": True}
    stored = json.dumps([store.get(RAW_RUN, tid) for tid in store.ids(RAW_RUN)])
    assert FORM_PASSWORD not in stored


def test_newline_base64_request_stays_unattested_and_masks_its_response_echo(tmp_path) -> None:
    """A MIME-wrapped base64 request body is not whole base64, so it attests nothing, yet
    its password is still harvested for masking: the response echo is redacted too."""
    store = _RecordingStore()
    sqlmap_scan_tool(
        store, executable=_raw_scanner(tmp_path, "base64_body_newline_echo"),
        artifact_root=tmp_path / "artifacts",
    ).handler(RAW_ARGS, ToolContext(RAW_RUN, "scan", timeout_s=5))
    # The newline alone keeps the HAR from attesting: no other entry is incomplete.
    assert store.marks == [RAW_RUN]
    assert store.provenances == ["sanitized"] * 3
    assert store.run_secret_coverage_gaps(RAW_RUN)["producer_unattested"] == 1
    saved = (tmp_path / f"artifacts/{RAW_RUN}/scan/traffic.har").read_text()
    entry = json.loads(saved)["log"]["entries"][1]
    assert entry["request"]["postData"] == {"text": "[masked]", "truncated": True}
    # The echo is no form: only the request's tolerantly decoded body names the password.
    assert entry["response"]["content"] == {"text": "echo: [masked]"}
    encoded = base64.b64encode(f"user=foo&password={FORM_PASSWORD}".encode()).decode()
    assert FORM_PASSWORD not in saved
    assert encoded not in saved and encoded[16:] not in saved
    assert base64.b64encode(f"echo: {FORM_PASSWORD}".encode()).decode() not in saved
    stored = json.dumps([store.get(RAW_RUN, tid) for tid in store.ids(RAW_RUN)])
    assert FORM_PASSWORD not in stored


@pytest.mark.parametrize("variant", ["utf16", "nbsp"])
def test_unreadable_base64_request_withholds_its_plain_response_echo(tmp_path, variant) -> None:
    """A base64 request body the masking decoder cannot read as UTF-8 text (UTF-16 bytes, or
    base64 split by the non-ASCII space U+00A0) names no password to mask, so the plain UTF-8
    echo of it in the response is withheld with the request, and the HAR stays unattested."""
    store = _RecordingStore()
    sqlmap_scan_tool(
        store, executable=_raw_scanner(tmp_path, f"base64_body_{variant}_plain_echo"),
        artifact_root=tmp_path / "artifacts",
    ).handler(RAW_ARGS, ToolContext(RAW_RUN, "scan", timeout_s=5))
    assert store.marks == [RAW_RUN]
    assert store.provenances == ["sanitized"] * 3
    assert store.run_secret_coverage_gaps(RAW_RUN)["producer_unattested"] == 1
    saved = (tmp_path / f"artifacts/{RAW_RUN}/scan/traffic.har").read_text()
    entry = json.loads(saved)["log"]["entries"][1]
    assert entry["request"]["postData"] == {"text": "[masked]", "truncated": True}
    assert entry["response"]["content"] == {"text": "[masked]", "truncated": True}
    form = f"user=foo&password={FORM_PASSWORD}"
    assert FORM_PASSWORD not in saved
    assert base64.b64encode(b"\xff\xfe" + form.encode("utf-16-le")).decode() not in saved
    assert base64.b64encode(form.encode()).decode()[16:] not in saved
    stored = json.dumps([store.get(RAW_RUN, tid) for tid in store.ids(RAW_RUN)])
    assert FORM_PASSWORD not in stored


@pytest.mark.parametrize("request_text, withheld", [
    ("@@" + base64.b64encode(f"password={FORM_PASSWORD}".encode()).decode(), True),
    (base64.b64encode(b"password=other-value").decode(), False),
])
def test_undecodable_base64_request_withholds_its_response_echo(request_text, withheld) -> None:
    """A request body that no tolerant decode can read yields no secret to mask, so its
    entry's response is withheld whatever its encoding; a readable request keeps it."""
    echo = f"you sent password={FORM_PASSWORD}"
    har = {"log": {"entries": [_entry(
        request__postData={"encoding": "base64", "text": request_text},
        response__content={"text": echo},
    )]}}
    entry = sqlmap_module._sanitize_har(har, [])["log"]["entries"][0]
    assert entry["request"]["postData"]["text"] != request_text
    if withheld:
        assert entry["response"]["content"] == {"text": "[masked]", "truncated": True}
    else:
        assert entry["response"]["content"] == {"text": echo}


@pytest.mark.parametrize("failing", ["traffic.har", "manifest.json"])
def test_artifact_write_failure_after_harvest_keeps_the_credential_excluded(
    tmp_path, monkeypatch, failing
) -> None:
    atomic_json = sqlmap_module._atomic_json

    def failing_write(path, value):
        if Path(path).name == failing:
            raise OSError(f"disk full writing {failing}")
        atomic_json(path, value)

    monkeypatch.setattr(sqlmap_module, "_atomic_json", failing_write)
    store = _RecordingStore()
    with pytest.raises(OSError, match="disk full"):
        sqlmap_scan_tool(
            store, executable=_raw_scanner(tmp_path, "structured"),
            artifact_root=tmp_path / "artifacts",
        ).handler(RAW_ARGS, ToolContext(RAW_RUN, "scan", timeout_s=5))
    assert store.marks == [RAW_RUN]
    assert store.run_secret_coverage_gaps(RAW_RUN) == {"producer_unattested": 1}
    assert store.provenances == []
    # Registered before the failing write: the known hits survive the gap.
    for secret in (RAW_COOKIE, RAW_BEARER, RESPONSE_COOKIE, FORM_PASSWORD):
        assert store.run_text_contains_secret(RAW_RUN, f"intent-{secret}") is True
    assert store.run_text_contains_secret(RAW_RUN, "intent-fresh-0001") is None


def test_missing_executable_before_launch_keeps_coverage_complete(tmp_path, monkeypatch) -> None:
    store = _RecordingStore()
    with pytest.raises(FileNotFoundError, match="sqlmap executable not found"):
        sqlmap_scan_tool(
            store, executable=tmp_path / "absent_sqlmap.py",
            artifact_root=tmp_path / "artifacts",
        ).handler(RAW_ARGS, ToolContext(RAW_RUN, "scan", timeout_s=5))
    assert store.marks == []
    assert store.run_secret_index_state(RAW_RUN) == (True, 0)
    assert store.run_secret_coverage_gaps(RAW_RUN) == {}
    assert store.run_text_contains_secret(RAW_RUN, "intent-fresh-0001") is False
    # A gateway that fails to construct (its socket never bound) sent nothing either.
    def cannot_bind(*_args, **_kwargs):
        raise OSError("cannot bind the gateway socket")

    with monkeypatch.context() as patch:
        patch.setattr(sqlmap_module, "_GatewayServer", cannot_bind)
        with pytest.raises(OSError, match="cannot bind"):
            sqlmap_scan_tool(
                store, executable=_raw_scanner(tmp_path, "ok"),
                artifact_root=tmp_path / "artifacts1",
            ).handler(RAW_ARGS, ToolContext(RAW_RUN, "scan", timeout_s=5))
    assert store.marks == []
    assert store.run_secret_index_state(RAW_RUN) == (True, 0)
    assert store.run_secret_coverage_gaps(RAW_RUN) == {}
    # Paired post-open failure on the same store: the gateway opened, then the scan died.
    def dies_after_open(arguments, *, authority):
        host, _, port = authority.rpartition(":")
        socket.create_connection((host, int(port)), timeout=2).close()  # it is listening
        raise RuntimeError("scanner died after the gateway opened")

    monkeypatch.setattr(sqlmap_module, "_raw_request", dies_after_open)
    with pytest.raises(RuntimeError, match="after the gateway opened"):
        sqlmap_scan_tool(
            store, executable=_raw_scanner(tmp_path, "ok"),
            artifact_root=tmp_path / "artifacts2",
        ).handler(RAW_ARGS, ToolContext(RAW_RUN, "scan", timeout_s=5))
    assert store.marks == [RAW_RUN]
    assert store.run_secret_index_state(RAW_RUN)[0] is False
    assert store.run_secret_coverage_gaps(RAW_RUN) == {"producer_unattested": 1}
