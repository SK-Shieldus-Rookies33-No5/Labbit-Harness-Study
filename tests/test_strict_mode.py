"""Strict admission and the versioned public report policy."""

import hashlib
import json
from dataclasses import replace

import pytest
from test_verdict_tiers import _assess, _engine_result, _finding

from base_harness.report.exporter import render_report_json
from base_harness.server.api import _serialize_result
from base_harness.types import Verdict
from base_harness.verdict_tiers import (
    bind_public_assurance,
    effective_finding,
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
