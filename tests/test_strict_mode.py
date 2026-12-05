"""Strict admission and the versioned public report policy."""

import hashlib
import json
import shutil
import sqlite3
from dataclasses import replace
from pathlib import Path

import pytest
from test_verdict_tiers import WORKER, _archive, _assess, _engine_result, _finding, _record

from base_harness.report.exporter import render_report_json
from base_harness.run_db import RunDB, _decode_public_run_result
from base_harness.server.api import _serialize_result
from base_harness.types import (
    ASSURANCE_POLICY_VERSION,
    POLICY_VERSION_BY_ADMISSION,
    STRICT_ASSURANCE_POLICY_VERSION,
    EngineRunResult,
    Verdict,
    VulnerabilityStatus,
)
from base_harness.verdict_tiers import (
    POLICY_VERSION,
    bind_public_assurance,
    effective_finding,
    finalize_assessment,
    policy_from_requirements,
    validate_public_assurance,
)
from base_harness.worker_profiles import VerifierRequirements


@pytest.mark.parametrize("producer", ["report_finding", "api_verify_field_rule"])
@pytest.mark.parametrize("proposal", [Verdict.PASS, Verdict.FAIL])
def test_strict_mode_retains_proposal_for_review(producer, proposal):
    finding = _finding(proposal)
    admitted = _assess(finding, tool=producer)
    assert admitted.assurance_tier == "llm_assessed"
    assert effective_finding(finding, admitted).verdict == proposal

    strict = policy_from_requirements(VerifierRequirements(), llm_admission="review_only")
    reviewed = _assess(finding, tool=producer, policy=strict)
    published = effective_finding(finding, reviewed)
    assert reviewed.assurance_tier == "unassessed"
    assert reviewed.proposed_verdict == proposal.value
    assert published.verdict == Verdict.REVIEW
    assert published.reason_code == "LLM_VERDICT_NOT_ADMITTED"


@pytest.mark.parametrize("mode", ["admit", "review_only"])
def test_priority_of_existing_decisions(mode):
    policy = policy_from_requirements(VerifierRequirements(), llm_admission=mode)
    finding = _finding(check="bola")
    verified = _assess(finding, tool="bola_verify_case", policy=policy, attested=True)
    assert verified.assurance_tier == "specialist_verifier"
    assert _assess(finding, policy=policy).reason_code == "VERIFIER_REQUIRED"
    assert _assess(finding, host_check="sqli", policy=policy).reason_code == "FAMILY_AMBIGUOUS"
    contract = replace(policy, contract_mode=True)
    assert _assess(_finding(), policy=contract).reason_code == "PRODUCER_NOT_ADMITTED"
    review = _assess(_finding(Verdict.REVIEW, reason_code="SOURCE_REVIEW"), policy=policy)
    assert (review.reason_code, review.proposed_verdict) == ("SOURCE_REVIEW", None)


def test_default_publication_bytes_match_pre_strict_mode_report():
    # Captured from _engine_result() on 70f56db, before adding the policy field.
    result = _engine_result()
    report = render_report_json(result).encode()
    assert hashlib.sha256(report).hexdigest() == (
        "f6134092fcbb9dd5f59a1ff1da0e0f13fa83c69038e4ecd4b3cdfe03a3109e12"
    )
    expected = {"policy_version", "reserved_families", "contract_mode", "judge_mode"}
    assert set(_serialize_result(result)["assurance_policy"]) == expected
    validate_public_assurance(json.loads(report))
    validate_public_assurance({})


def test_strict_publication_and_summary():
    strict = policy_from_requirements(VerifierRequirements(), llm_admission="review_only")
    base = _engine_result()
    rows = tuple(
        row for row in base.vulnerabilities if row.assessment.assurance_tier != "llm_assessed"
    )
    result = replace(base, assurance_policy=strict, vulnerabilities=rows,
                     state=replace(base.state, findings=tuple(row.finding for row in rows)))
    doc = json.loads(render_report_json(result))
    validate_public_assurance(doc)
    policy = doc["assurance_policy"]
    assert set(policy) == {"policy_version", "reserved_families", "contract_mode",
                           "judge_mode", "llm_admission"}
    assert (policy["policy_version"], policy["llm_admission"]) == ("assurance-2", "review_only")
    assert _serialize_result(result)["assurance_policy"] == policy
    assert doc["summary"]["llm_assessed_failures"] == 0

    # Even a producer that recomputes the binding cannot admit model rows under Strict Mode.
    invalid = json.loads(render_report_json(base))
    invalid["assurance_policy"] = invalid["summary"]["assurance_policy"] = policy
    with pytest.raises(ValueError, match="llm_assessed"):
        bind_public_assurance(invalid)


@pytest.mark.parametrize("changes", [
    {"policy_version": "future"}, {"llm_admission": "admit"},
    {"policy_version": "assurance-2"}, {"policy_version": "assurance-2", "llm_admission": "admit"},
    {"policy_version": "assurance-2", "llm_admission": "invalid"},
])
def test_invalid_public_policy_rejected(changes):
    doc = json.loads(render_report_json(_engine_result()))
    policy = doc["assurance_policy"] | changes
    doc["assurance_policy"] = doc["summary"]["assurance_policy"] = policy
    with pytest.raises(ValueError, match="assurance policy|LLM admission|policy version"):
        bind_public_assurance(doc)


# --------------------------------------------------------------------------- converted rows


def _strict_result() -> tuple[EngineRunResult, list[str]]:
    """The fixture run as a Strict Mode run publishes it.

    Each row the default policy admits as `llm_assessed` is assessed again under the strict
    policy and stored as `effective_finding` rewrites it; no row is dropped. Returns the result
    and the verdicts the model proposed for the rewritten rows, in row order."""
    strict = policy_from_requirements(VerifierRequirements(), llm_admission="review_only")
    base = _engine_result()
    rows, proposals = [], []
    for row in base.vulnerabilities:
        if row.assessment.assurance_tier == "llm_assessed":
            proposals.append(row.finding.verdict.value)
            assessment = _assess(row.finding, tool="report_finding", policy=strict)
            row = replace(row, finding=effective_finding(row.finding, assessment),
                          assessment=assessment, status=VulnerabilityStatus.REVIEW)
        rows.append(row)
    result = replace(base, assurance_policy=strict, vulnerabilities=tuple(rows),
                     state=replace(base.state, findings=tuple(row.finding for row in rows)))
    return result, proposals


def test_strict_rows_rewritten_to_review_pass_public_validation():
    """P2-1: the REVIEW rows Strict Mode really publishes, not the fixture without them."""
    result, proposals = _strict_result()
    assert proposals == ["FAIL", "PASS"]
    doc = json.loads(render_report_json(result))
    validate_public_assurance(doc)
    bind_public_assurance(json.loads(render_report_json(result)))  # the writer binds it again

    assert len(doc["vulnerabilities"]) == len(_engine_result().vulnerabilities) == 7
    rewritten = [
        row for row in doc["vulnerabilities"]
        if row["assessment"]["reason_code"] == "LLM_VERDICT_NOT_ADMITTED"
    ]
    assert [row["assessment"]["proposed_verdict"] for row in rewritten] == proposals
    for row in rewritten:
        assert row["finding"]["verdict"] == "REVIEW"
        assert row["finding"]["reason_code"] == "LLM_VERDICT_NOT_ADMITTED"
        assert row["assessment"]["assurance_tier"] == "unassessed"
        assert row["assessment"]["worker_run_id"] == WORKER
    summary = doc["summary"]
    assert summary["llm_assessed_failures"] == 0
    tally = summary["by_assurance"]
    assert tally["llm_assessed"] == {"PASS": 0, "FAIL": 0, "REVIEW": 0}
    # The fixture's own REVIEW row plus the two rewritten ones; verifier rows are untouched.
    assert tally["unassessed"] == {"PASS": 0, "FAIL": 0, "REVIEW": 3}
    assert tally["specialist_verifier"] == {"PASS": 0, "FAIL": 4, "REVIEW": 0}
    assert [f["verdict"] for f in doc["state"]["findings"]].count("REVIEW") == 3

    # Paired: the same rows under the default policy are published as the model proposed them.
    admitted = json.loads(render_report_json(_engine_result()))
    assert admitted["summary"]["llm_assessed_failures"] == 1
    assert admitted["summary"]["by_assurance"]["llm_assessed"] == {
        "PASS": 1, "FAIL": 1, "REVIEW": 0}
    assert admitted["summary"]["by_assurance"]["unassessed"]["REVIEW"] == 1


@pytest.mark.parametrize("proposal", [Verdict.PASS, Verdict.FAIL])
def test_finalization_keeps_admit_and_lowers_review_only(proposal):
    """P2-2: a stale or forged `llm_assessed` candidate does not survive a strict run policy."""
    finding = _finding(proposal)
    candidate = _assess(finding)
    assert candidate.assurance_tier == "llm_assessed"

    def finalized(mode: str):
        return finalize_assessment(
            finding, candidate,
            policy=policy_from_requirements(VerifierRequirements(), llm_admission=mode),
            worker_run_id=WORKER, finding_index=0, records={"h1": _record("h1")},
        )

    kept = finalized("admit")
    assert (kept.assurance_tier, kept.proposed_verdict) == ("llm_assessed", None)
    assert effective_finding(finding, kept).verdict == proposal

    lowered = finalized("review_only")
    assert (lowered.assurance_tier, lowered.reason_code, lowered.proposed_verdict) == (
        "unassessed", "LLM_VERDICT_NOT_ADMITTED", proposal.value)
    assert effective_finding(finding, lowered).verdict == Verdict.REVIEW
    # A candidate the loop already lowered under the strict policy is kept as it is.
    strict = policy_from_requirements(VerifierRequirements(), llm_admission="review_only")
    loop_candidate = _assess(finding, policy=strict)
    again = finalize_assessment(finding, loop_candidate, policy=strict, worker_run_id=WORKER,
                                finding_index=0, records={"h1": _record("h1")})
    assert (again.assurance_tier, again.reason_code) == ("unassessed", "LLM_VERDICT_NOT_ADMITTED")


def test_strict_publication_survives_a_detached_read_only_archive(tmp_path: Path):
    """P2-3: RunDB.publish with real SQLite, read back from a separated copy of the archive."""
    result, proposals = _strict_result()
    published = render_report_json(result).encode()  # the expectation, kept before storage
    expected = json.loads(published)
    expected_refs = [row["assessment"]["decisive_evidence_refs"]
                     for row in expected["vulnerabilities"]]

    database = _archive(tmp_path, "strict")
    database.publish("run-1", 0, {"run_id": "run-1", "revision": 0}, published, b"# r\n",
                     previous=None)
    copy = tmp_path / "copy" / "run.sqlite3"
    copy.parent.mkdir()
    database.backup(copy)
    shutil.rmtree(tmp_path / "strict")
    with sqlite3.connect(f"file:{copy}?mode=ro", uri=True) as db:
        (stored,) = db.execute(
            "SELECT json FROM public_reports WHERE revision = 0").fetchone()
    stored = stored.encode() if isinstance(stored, str) else bytes(stored)
    assert stored == published

    doc = json.loads(stored)
    validate_public_assurance(doc, revision=0)
    assert doc["assurance_policy"] == {
        "policy_version": "assurance-2", "contract_mode": False, "judge_mode": "disabled",
        "reserved_families": ["bola", "file_download", "sqli", "xss"],
        "llm_admission": "review_only",
    }
    assert [row["assessment"]["decisive_evidence_refs"]
            for row in doc["vulnerabilities"]] == expected_refs
    restored = _decode_public_run_result(doc, "run-1", copy)
    assert restored.assurance_policy == result.assurance_policy
    assert restored.assurance_policy.llm_admission == "review_only"
    again = json.loads(render_report_json(restored))
    assert again["assurance_policy"] == doc["assurance_policy"]
    assert [row["assessment"].get("proposed_verdict") for row in again["vulnerabilities"]
            if row["assessment"]["reason_code"] == "LLM_VERDICT_NOT_ADMITTED"] == proposals
    validate_public_assurance(again)

    # One policy per run: the detached archive refuses a later revision under assurance-1 and
    # accepts the same strict policy under the next revision number.
    reopened = RunDB(copy)

    def revision_one(source: EngineRunResult) -> bytes:
        document = json.loads(render_report_json(source))
        document["revision"] = 1
        bind_public_assurance(document)
        return json.dumps(document).encode()

    with pytest.raises(ValueError, match="policy"):
        reopened.publish("run-1", 1, {"run_id": "run-1", "revision": 1},
                         revision_one(_engine_result()), b"# r\n", previous=0)
    assert [row["revision"] for row in reopened.history("run-1")] == [0]
    reopened.publish("run-1", 1, {"run_id": "run-1", "revision": 1}, revision_one(result),
                     b"# r\n", previous=0)
    assert [row["revision"] for row in reopened.history("run-1")] == [0, 1]
    assert json.loads(reopened.report("run-1", "json", 1))["assurance_policy"] == (
        doc["assurance_policy"])


def test_policy_version_has_one_source():
    """P2-5: every writer and reader takes the version of a mode from the same table."""
    assert dict(POLICY_VERSION_BY_ADMISSION) == {
        "admit": "assurance-1", "review_only": "assurance-2"}
    assert POLICY_VERSION == ASSURANCE_POLICY_VERSION == "assurance-1"
    assert STRICT_ASSURANCE_POLICY_VERSION == "assurance-2"
    for mode, version in POLICY_VERSION_BY_ADMISSION.items():
        policy = policy_from_requirements(VerifierRequirements(), llm_admission=mode)
        assert (policy.policy_version, policy.llm_admission) == (version, mode)
        assert ("llm_admission" in policy.public_fields()) == (mode == "review_only")
    with pytest.raises(ValueError, match="LLM admission"):
        policy_from_requirements(VerifierRequirements(), llm_admission="strict")
