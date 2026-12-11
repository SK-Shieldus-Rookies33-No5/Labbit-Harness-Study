"""Report-only rules for chronological finding occurrences (Iter42 RFC §1)."""

from dataclasses import replace

import pytest

from base_harness.supersession import (
    Occurrence,
    SubjectKey,
    SupersessionLink,
    build_links,
    occurrence,
    subject_key,
)
from base_harness.types import (
    Finding,
    FindingAssessment,
    Verdict,
    VulnerabilityRecord,
    VulnerabilityStatus,
)

SUBJECT = SubjectKey("headers", "https://example.test", "/profile", frozenset({"tab"}), None)
REVIEW = Occurrence(
    0,
    "v1",
    "i1",
    "worker",
    "REVIEW",
    "unassessed",
    "model",
    None,
    False,
    SUBJECT,
    ("https://example.test/profile?tab=1", "headers"),
    (),
)
PASS = replace(
    REVIEW,
    index=1,
    vulnerability_id="v2",
    intent_id="i2",
    verdict="PASS",
    assurance_tier="specialist_verifier",
    producer_kind="verifier",
)


@pytest.mark.parametrize(
    ("changes", "linked"),
    [
        ({}, True),
        ({"disputed": True}, False),
        ({"assurance_tier": "llm_assessed"}, False),
        ({"verdict": "FAIL", "assurance_tier": "llm_assessed"}, True),
        ({"index": 0}, False),
        ({"subject": replace(SUBJECT, authenticated=False)}, False),
        ({"subject": replace(SUBJECT, parameters=frozenset({"other"}))}, False),
        ({"subject": replace(SUBJECT, family="cors")}, False),
    ],
)
def test_settled_review(changes, linked):
    expected = (SupersessionLink("v1", "v2", "settled", "host_subject"),) if linked else ()
    assert build_links((REVIEW, replace(PASS, **changes))) == expected


def test_demoted_failure_requires_a_later_failure_and_keeps_first_link():
    first = replace(REVIEW, proposed_verdict="FAIL")
    failure = replace(PASS, index=2, vulnerability_id="v3", verdict="FAIL")
    expected = (SupersessionLink("v1", "v3", "settled", "host_subject"),)
    assert build_links((first, PASS)) == ()
    assert build_links((first, PASS, failure)) == expected
    assert (
        build_links((first, PASS, failure, replace(failure, index=3, vulnerability_id="v4")))
        == expected
    )


def test_unknown_parameters_need_an_answered_retry_or_exact_claim():
    source = replace(REVIEW, subject=replace(SUBJECT, parameters=None))
    later = replace(PASS, claim_key=None)
    assert build_links((source, later)) == ()
    assert build_links((source, replace(later, retry_chain=("i1",)))) == (
        SupersessionLink("v1", "v2", "settled", "answered_retry"),
    )
    assert build_links((source, PASS)) == (SupersessionLink("v1", "v2", "settled", "exact_claim"),)


def test_open_restatements_point_to_newest_and_do_not_preempt_a_later_settlement():
    second = replace(REVIEW, index=1, vulnerability_id="v2")
    third = replace(REVIEW, index=2, vulnerability_id="v3")
    assert build_links((REVIEW, second, third)) == (
        SupersessionLink("v1", "v3", "restated", "host_subject"),
        SupersessionLink("v2", "v3", "restated", "host_subject"),
    )
    settled = replace(PASS, index=2, vulnerability_id="v3")
    assert build_links((REVIEW, second, settled)) == (
        SupersessionLink("v1", "v3", "settled", "host_subject"),
        SupersessionLink("v2", "v3", "settled", "host_subject"),
    )


def _record(target, *, check="sqli", producer="model", tool="report_finding", subject=None):
    finding = Finding(check, Verdict.REVIEW, "", target, "", collection={"subject": subject})
    assessment = FindingAssessment("unassessed", "R", producer, tool, "call", "worker", 0, "")
    return VulnerabilityRecord(
        "v", "run", "i", "worker", finding, VulnerabilityStatus.REVIEW, assessment=assessment
    )


def test_stamp_requires_both_host_producer_fields_and_a_well_formed_subject():
    stamp = {
        "origin": "https://EXAMPLE.test",
        "route": "/account/",
        "parameters": [],
        "authenticated": True,
    }
    row = _record(
        "https://other.test/log?x=", producer="verifier", tool="pentest_oracle", subject=stamp
    )
    assert subject_key(row, host_family="sqli") == SubjectKey(
        "sqli", "https://example.test", "/account", frozenset(), True
    )
    fallback = SubjectKey("sqli", "https://other.test", "/log", frozenset({"x"}), None)
    for fields in ({"producer_kind": "model"}, {"producer_tool": "report_finding"}):
        altered = replace(row, assessment=replace(row.assessment, **fields))
        assert subject_key(altered, host_family="sqli") == fallback
    assert (
        subject_key(replace(row, finding=replace(row.finding, collection=None)), host_family="sqli")
        == fallback
    )
    for change in (
        {"parameters": "x"},
        {"authenticated": 1},
        {"route": "//x?y"},
        {"origin": "https://example.test/route"},
    ):
        altered = replace(row, finding=replace(row.finding, collection={"subject": stamp | change}))
        assert subject_key(altered, host_family="sqli") is None


@pytest.mark.parametrize(
    "target",
    [
        "BOLA case",
        "https://example.test/a extra",
        "/relative",
        "http://[",
        "https://a:bad/",
    ],
)
def test_unusable_targets_have_no_subject_or_exact_claim(target):
    item = occurrence(0, _record(target), host_family="", retry_chain=())
    assert item.subject is None and item.claim_key is None


def test_legacy_or_ambiguous_occurrence_and_later_doubt():
    row = _record("https://EXAMPLE.test/doc/")
    assert occurrence(0, replace(row, assessment=None), host_family="", retry_chain=()) is None
    assert subject_key(row, host_family="bola") is None
    assert build_links((PASS, replace(REVIEW, index=2))) == ()


def test_exact_claim_may_span_model_and_verifier_check_namespaces():
    source = replace(REVIEW, subject=replace(SUBJECT, family="check:headers"))
    assert build_links((source, PASS)) == (SupersessionLink("v1", "v2", "settled", "exact_claim"),)
