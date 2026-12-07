"""Checklist rows failed by browser XSS, file download and passive host contract FAILs.

Contract owner: report/checklist_matrix.py (`verifier_attributions`, `_GATE_FAIL_ATTRIBUTION`,
`_CONTRACT_FAIL_ATTRIBUTION`). The acceptance table, with the item ids of the operator PDF:

  | producer                                   | check / rule kind | item | row decision   |
  | browser XSS verifier, specialist_verifier  | xss               | I-44 | FAIL only      |
  | pentest_oracle                             | unescaped_reflection | I-44 | none (related) |
  | file_download_verify, specialist_verifier  | file download     | I-17 | FAIL only      |
  | host contract rule                         | sensitive_value   | I-26 | FAIL only      |
  | host contract rule                         | directory_listing | I-32 | FAIL only      |
  | host contract rule                         | debug_disclosure  | I-34 | FAIL only      |
  | host contract rule                         | cors_credentials  | I-34 | FAIL only      |
  | host contract rule                         | cookie_attributes | I-19 | never          |
  | host contract rule                         | identifier_sequence | -  | never          |

If this breaks, a reader sees a confirmed XSS, file download or passive-rule violation beside
a checklist row that still says REVIEW, or a row failed by evidence that does not prove it (a
reflection, a missing cookie flag, a PASS of one request). The synthetic catalog uses the
operator PDF's own titles, so its ids are I-1..I-9; the last test binds the real PDF.
"""

from __future__ import annotations

import json
import shutil
from dataclasses import replace
from pathlib import Path

import pytest
from test_oracle_checklist import attested, bound, by_item

from base_harness import checklist_pdf as cp
from base_harness.contracts import ContractSample, evaluate_catalog
from base_harness.report.checklist_matrix import (
    _row_index,
    checklist_binding,
    checklist_matrix,
    verifier_attributions,
)
from base_harness.report.exporter import render_report_json, render_report_markdown
from base_harness.report.reporter import _render_revision_json, _render_revision_markdown
from base_harness.run_db import _decode_public_run_result
from base_harness.types import RevalidationStatus, Verdict
from tests.test_checklist_pdf_wiring import SAMPLE, SCOPE, _revision_kwargs, catalog, decision
from tests.test_vuln_lab_passive import FOREIGN, RUN, TRACE, capture
from tests.test_vuln_lab_passive import catalog as contract_catalog

TITLES = (
    "SQL Injection",                                # I-1
    "파일 다운로드",                                  # I-2 (PDF I-17)
    "쿠키변조",                                      # I-3 (PDF I-19)
    "화면 내 중요정보평문노출 방지",                     # I-4 (PDF I-26)
    "디렉토리 목록 노출 방지",                          # I-5 (PDF I-32)
    "시스템 운영정보노출 방지",                         # I-6 (PDF I-34)
    "크로스 사이트 스크립팅 (XSS)",                     # I-7 (PDF I-44)
    "외부사이트에 의한 시스템 운영정보 노출 여부",          # I-8 (PDF II-2)
    "불필요한 파일 노출 여부",                          # I-9 (PDF I-43)
)
XSS, DOWNLOAD, COOKIE = "I-7", "I-2", "I-3"
REVIEW = ("REVIEW", "unassessed")
FILE_CHECK = "file-download-path-traversal"
BROWSER_XSS = [
    ("xss_verify_reflected", "xss"), ("xss_verify_dom", "xss"), ("xss_verify_stored", "xss"),
    ("xss_verify_stored_generic", "xss"), ("xss_verify_admin_stored", "xss"),
    ("xss_api_spa_verify", "xss"), ("xss_verify_stored_flow", "xss"),
    ("xss_verify_stored_flow", "stored_xss"),
]


def _only_failed(matrix, item, tier="specialist_verifier") -> dict:
    rows = by_item(matrix)
    assert decision(rows[item]) == ("FAIL", tier)
    assert rows[item]["reason_code"] == "CHECKLIST_ITEM_FAILED"
    assert {decision(row) for key, row in rows.items() if key != item} == {REVIEW}
    assert all(not row["supporting_evidence"] for key, row in rows.items() if key != item)
    assert matrix["summary"] == {"PASS": 0, "FAIL": 1, "REVIEW": 8, "NOT_APPLICABLE": 0}
    assert matrix["unattributed_finding_count"] == 0
    return rows[item]


def _same_in_every_rendering(result, matrix, line) -> None:
    """The export, the detailed revision and a result decoded from the public export agree."""
    export = json.loads(render_report_json(result))
    revision = json.loads(_render_revision_json(**_revision_kwargs(result)))
    restored = _decode_public_run_result(json.loads(json.dumps(export)), "run", "archive")
    assert export["checklist_matrix"] == revision["checklist_matrix"] == matrix
    assert checklist_matrix(restored) == matrix
    for text in (render_report_markdown(result), render_report_markdown(restored),
                 _render_revision_markdown(**_revision_kwargs(result))):
        assert line in text


# --------------------------------------------------------------------------- browser XSS


@pytest.mark.parametrize(("tool", "check"), BROWSER_XSS)
def test_browser_xss_verifier_fail_fails_the_xss_item(tool, check) -> None:
    result = bound(attested("v1", check, tool=tool), titles=TITLES)
    assert verifier_attributions(result, catalog(TITLES)) == {"v1": (XSS,)}
    matrix = checklist_matrix(result)
    row = _only_failed(matrix, XSS)
    assert row["supporting_evidence"] == [{
        "finding_id": "v1", "check": check, "verdict": "FAIL",
        "assurance_tier": "specialist_verifier", "scope_summary": SCOPE,
        "evidence_refs": ["snap-1"], "attribution": "host_item",
    }]
    _same_in_every_rendering(
        result, matrix,
        f"| {XSS} | I | {TITLES[6]} | FAIL | specialist_verifier | "
        f"`v1` {check} · FAIL · specialist_verifier · {SCOPE} |",
    )


@pytest.mark.parametrize("verdict", [Verdict.FAIL, Verdict.PASS, Verdict.REVIEW])
@pytest.mark.parametrize("tool", ["pentest_oracle", "xss_verify_reflected"])
def test_reflection_stays_supporting_evidence_of_the_xss_item(verdict, tool) -> None:
    result = bound(attested("v1", "unescaped_reflection", verdict, tool=tool), titles=TITLES)
    assert verifier_attributions(result, catalog(TITLES)) == {}
    matrix = checklist_matrix(result)
    rows = by_item(matrix)
    assert {decision(row) for row in rows.values()} == {REVIEW}
    (shown,) = rows[XSS]["supporting_evidence"]
    assert (shown["check"], shown["verdict"], shown["attribution"]) == (
        "unescaped_reflection", verdict.value, "check_family")
    assert matrix["summary"]["FAIL"] == 0


def test_reflection_beside_a_browser_proof_is_listed_but_only_the_proof_decides() -> None:
    result = bound(
        attested("r1", "unescaped_reflection"),
        attested("x1", "xss", tool="xss_verify_stored_flow"),
        titles=TITLES,
    )
    assert verifier_attributions(result, catalog(TITLES)) == {"x1": (XSS,)}
    row = by_item(checklist_matrix(result))[XSS]
    assert decision(row) == ("FAIL", "specialist_verifier")
    assert [(item["finding_id"], item["attribution"]) for item in row["supporting_evidence"]] == [
        ("x1", "host_item"), ("r1", "check_family")]


# --------------------------------------------------------------------------- file download


def test_file_download_verifier_fail_fails_the_file_download_item() -> None:
    result = bound(attested("v1", FILE_CHECK, tool="file_download_verify"), titles=TITLES)
    assert verifier_attributions(result, catalog(TITLES)) == {"v1": (DOWNLOAD,)}
    matrix = checklist_matrix(result)
    row = _only_failed(matrix, DOWNLOAD)
    (shown,) = row["supporting_evidence"]
    assert (shown["check"], shown["verdict"], shown["attribution"]) == (
        FILE_CHECK, "FAIL", "host_item")
    _same_in_every_rendering(
        result, matrix,
        f"| {DOWNLOAD} | I | {TITLES[1]} | FAIL | specialist_verifier | "
        f"`v1` {FILE_CHECK} · FAIL · specialist_verifier · {SCOPE} |",
    )


# --------------------------------------------------------------------------- refusals

_XSS = dict(tool="xss_verify_reflected")
_FILE = dict(tool="file_download_verify")


@pytest.mark.parametrize(("record", "family_row"), [
    # One request's PASS, or a REVIEW, is not the item's result.
    (attested("v1", "xss", Verdict.PASS, **_XSS), XSS),
    (attested("v1", "xss", Verdict.REVIEW, **_XSS), XSS),
    (attested("v1", FILE_CHECK, Verdict.PASS, **_FILE), DOWNLOAD),
    (attested("v1", FILE_CHECK, Verdict.REVIEW, **_FILE), DOWNLOAD),
    # A FAIL outside the verifier tier.
    (attested("v1", "xss", tier="llm_assessed", **_XSS), XSS),
    (attested("v1", FILE_CHECK, tier="llm_assessed", **_FILE), DOWNLOAD),
    # Not a verifier of that family.
    (attested("v1", "xss", tool="report_finding"), XSS),
    (attested("v1", "xss", tool="pentest_oracle"), XSS),
    (attested("v1", "xss", tool="file_download_verify"), XSS),
    (attested("v1", FILE_CHECK, tool="xss_verify_reflected"), DOWNLOAD),
    (attested("v1", FILE_CHECK, tool="pentest_oracle"), DOWNLOAD),
    # No stored snapshot, or disputed after the fact.
    (attested("v1", "xss", snapshots=(), **_XSS), XSS),
    (attested("v1", "xss", revalidation_status=RevalidationStatus.REFUTED, **_XSS), XSS),
    (attested("v1", FILE_CHECK, revalidation_status=RevalidationStatus.INCONCLUSIVE, **_FILE),
     DOWNLOAD),
])
def test_a_finding_missing_any_condition_decides_no_item(record, family_row) -> None:
    matrix = checklist_matrix(bound(record, titles=TITLES))
    rows = by_item(matrix)
    assert {decision(row) for row in rows.values()} == {REVIEW}
    assert matrix["summary"]["FAIL"] == 0
    # It is still visible under its family's row, with its own verdict.
    (shown,) = rows[family_row]["supporting_evidence"]
    assert (shown["verdict"], shown["attribution"]) == (
        record.finding.verdict.value, "check_family")


def test_ambiguous_check_or_title_attributes_nothing() -> None:
    # A check naming two families decides neither.
    mixed = bound(attested("v1", "sqli xss", tool="xss_verify_reflected"), titles=TITLES)
    assert verifier_attributions(mixed, catalog(TITLES)) == {}
    # Two controls that the title pattern names bind neither.
    for check, tool, titles in (
        ("xss", "xss_verify_dom",
         ("크로스 사이트 스크립팅 (XSS)", "저장형 크로스 사이트 스크립팅")),
        (FILE_CHECK, "file_download_verify", ("파일 다운로드", "파일 다운로드 경로 검증")),
        (FILE_CHECK, "file_download_verify", ("SQL Injection", "세션 관리")),
    ):
        result = bound(attested("v1", check, tool=tool), titles=titles)
        assert verifier_attributions(result, catalog(titles)) == {}
        assert {decision(row) for row in checklist_matrix(result)["rows"]} == {REVIEW}


# --------------------------------------------------------------------------- host contract

ECHO = [("Access-Control-Allow-Origin", FOREIGN), ("Access-Control-Allow-Credentials", "true")]
# rule kind -> the capture each verdict is graded from (tests/test_vuln_lab_passive.py inputs).
CAPTURES = {
    "sensitive_value": {"FAIL": dict(body={"cardNumber": "4111 1111 1111 1111"}),
                        "REVIEW": dict(body={"cardNumber": "***"})},
    "directory_listing": {"FAIL": dict(body=[{"path": "terms.pdf", "size": 1024}]),
                          "PASS": dict(body=[]),
                          "REVIEW": dict(body=[{"name": "product"}])},
    "debug_disclosure": {"FAIL": dict(body={"error": TRACE}),
                         "REVIEW": dict(body={"error": "generic error"})},
    "cors_credentials": {"FAIL": dict(body=[], req=[("Origin", FOREIGN)], headers=ECHO),
                         "PASS": dict(body=[], req=[("Origin", FOREIGN)]),
                         "REVIEW": dict(body=[], headers=ECHO)},
    "cookie_attributes": {"FAIL": dict(body={}, headers=[("Set-Cookie", "prefs=[masked]; Path=/")]),
                          "PASS": dict(body={}, headers=[
                              ("Set-Cookie", "prefs=[masked]; Secure; HttpOnly")])},
}
CONTRACT_ITEM = {"sensitive_value": "I-4", "directory_listing": "I-5",
                 "debug_disclosure": "I-6", "cors_credentials": "I-6"}


def contract_payload(kind, verdict="FAIL"):
    """(public contract payload, record hash of the graded capture) from the real evaluator."""
    options = dict(CAPTURES[kind][verdict])
    row = capture(options.pop("body"), **options)
    sample = ContractSample.from_row(row)
    evaluation = evaluate_catalog(contract_catalog(kind), [sample], run_id=RUN)
    # The fixture is only usable when the evaluator itself reaches the verdict it is named for.
    assert evaluation.items[0].verdict == verdict
    return evaluation.public(), sample.record_sha256


def with_contract(payload, *records, titles=TITLES):
    return replace(bound(*records, titles=titles), contract=payload)


@pytest.mark.parametrize("kind", sorted(CONTRACT_ITEM))
def test_passive_contract_fail_fails_its_one_item(kind) -> None:
    payload, record_sha256 = contract_payload(kind)
    result = with_contract(payload)
    item = CONTRACT_ITEM[kind]
    assert verifier_attributions(result, catalog(TITLES)) == {"contract:check": (item,)}
    matrix = checklist_matrix(result)
    row = _only_failed(matrix, item, tier="host_contract")
    assert row["supporting_evidence"] == [{
        "finding_id": "contract:check", "check": kind, "verdict": "FAIL",
        "assurance_tier": "host_contract", "scope_summary": "contract",
        # The public record hash of the capture the evaluator graded `fail`.
        "evidence_refs": [record_sha256], "attribution": "host_item",
    }]
    title = TITLES[int(item[2:]) - 1]
    _same_in_every_rendering(
        result, matrix,
        f"| {item} | I | {title} | FAIL | host_contract | "
        f"`contract:check` {kind} · FAIL · host_contract · contract |",
    )


@pytest.mark.parametrize(("kind", "verdict"), [
    (kind, verdict) for kind in sorted(CONTRACT_ITEM)
    for verdict in CAPTURES[kind] if verdict != "FAIL"
])
def test_contract_pass_and_review_attribute_nothing(kind, verdict) -> None:
    payload, _ = contract_payload(kind, verdict)
    result = with_contract(payload)
    assert verifier_attributions(result, catalog(TITLES)) == {}
    matrix = checklist_matrix(result)
    assert {decision(row) for row in matrix["rows"]} == {REVIEW}
    assert all(not row["supporting_evidence"] for row in matrix["rows"])
    assert matrix["unattributed_finding_count"] == 0
    # Paired: the same rule's FAIL does decide the row.
    failed = checklist_matrix(with_contract(contract_payload(kind)[0]))
    assert decision(by_item(failed)[CONTRACT_ITEM[kind]]) == ("FAIL", "host_contract")


@pytest.mark.parametrize("verdict", ["FAIL", "PASS"])
def test_cookie_attributes_never_decides_the_cookie_tampering_item(verdict) -> None:
    payload, _ = contract_payload("cookie_attributes", verdict)
    result = with_contract(payload)
    assert verifier_attributions(result, catalog(TITLES)) == {}
    matrix = checklist_matrix(result)
    rows = by_item(matrix)
    assert decision(rows[COOKIE]) == REVIEW and rows[COOKIE]["supporting_evidence"] == []
    assert {decision(row) for row in rows.values()} == {REVIEW}
    # A contract item is not a finding: an unattributed one is not counted as one either.
    assert matrix["unattributed_finding_count"] == 0
    assert "contract:check" not in json.dumps(matrix)


def test_identifier_sequence_is_advisory_and_attributes_nothing() -> None:
    samples = [
        ContractSample.from_row(capture({"id": value}, seq=seq))
        for seq, value in enumerate((101, 102, 103), 1)
    ]
    payload = evaluate_catalog(
        contract_catalog("identifier_sequence"), samples, run_id=RUN
    ).public()
    assert payload["items"][0]["verdict"] != "FAIL"  # the evaluator never fails this rule
    result = with_contract(payload)
    assert verifier_attributions(result, catalog(TITLES)) == {}
    # Even a payload that claimed a FAIL for it would have no item to fail.
    forged = json.loads(json.dumps(contract_payload("debug_disclosure")[0]))
    forged["items"][0]["kind"] = "identifier_sequence"
    assert verifier_attributions(with_contract(forged), catalog(TITLES)) == {}


def test_contract_fail_missing_any_condition_decides_no_item() -> None:
    payload, _ = contract_payload("directory_listing")

    def changed(change):
        doc = json.loads(json.dumps(payload))
        change(doc)
        return doc

    def drop_failing_citation(doc):
        doc["items"][0]["citations"] = [
            cite for cite in doc["items"][0]["citations"] if cite["outcome"] != "fail"]

    refused = [
        changed(lambda doc: doc.update(error="contract evaluation failed")),
        changed(drop_failing_citation),  # a FAIL that cites no failing record
        changed(lambda doc: doc["items"][0].update(verdict="REVIEW")),
        changed(lambda doc: doc["items"][0].update(kind="status")),  # not a passive rule
    ]
    for doc in refused:
        result = with_contract(doc)
        assert verifier_attributions(result, catalog(TITLES)) == {}
        assert {decision(row) for row in checklist_matrix(result)["rows"]} == {REVIEW}
    # A title the pattern names twice, or not at all, binds nothing.
    twice = ("디렉토리 목록 노출 방지", "디렉토리 목록 노출 방지 (관리자)")
    for titles in (twice, ("SQL Injection",)):
        assert verifier_attributions(with_contract(payload, titles=titles), catalog(titles)) == {}
    # An explicit caller attribution replaces the host's, as for findings.
    result = with_contract(payload)
    assert {decision(row) for row in checklist_matrix(result, {})["rows"]} == {REVIEW}
    # A run without a contract payload is unchanged.
    assert verifier_attributions(bound(titles=TITLES), catalog(TITLES)) == {}


def test_contract_and_verifier_fails_decide_their_own_rows_together() -> None:
    payload, _ = contract_payload("cors_credentials")
    result = with_contract(
        payload,
        attested("x1", "xss", tool="xss_verify_dom"),
        attested("f1", FILE_CHECK, tool="file_download_verify"),
        attested("r1", "unescaped_reflection"),
    )
    assert verifier_attributions(result, catalog(TITLES)) == {
        "x1": (XSS,), "f1": (DOWNLOAD,), "contract:check": ("I-6",)}
    rows = by_item(checklist_matrix(result))
    assert decision(rows[XSS]) == decision(rows[DOWNLOAD]) == ("FAIL", "specialist_verifier")
    assert decision(rows["I-6"]) == ("FAIL", "host_contract")
    # The other operations-information control (PDF II-2) is a different item.
    assert decision(rows["I-8"]) == decision(rows[COOKIE]) == REVIEW


# --------------------------------------------------------------------------- operator PDF


@pytest.mark.skipif(
    not SAMPLE.exists()
    or not all(Path("/usr/bin", name).exists() for name in ("pdfinfo", "pdftotext", "prlimit")),
    reason="operator-provided Labbit PDF or Poppler unavailable",
)
def test_operator_pdf_rows_named_by_the_acceptance_table(tmp_path) -> None:
    shutil.copyfile(SAMPLE, tmp_path / "criteria.pdf")
    binding = checklist_binding(cp.parse_checklist_pdf("criteria.pdf", tmp_path))
    pdf = _row_index(binding)
    expected = {
        "sensitive_value": "I-26", "directory_listing": "I-32",
        "debug_disclosure": "I-34", "cors_credentials": "I-34",
    }
    for kind, item in expected.items():
        result = replace(bound(), checklist=binding, contract=contract_payload(kind)[0])
        assert verifier_attributions(result, pdf) == {"contract:check": (item,)}
    cookie = replace(bound(), checklist=binding,
                     contract=contract_payload("cookie_attributes")[0])
    assert verifier_attributions(cookie, pdf) == {}
    findings = replace(
        bound(
            attested("x1", "xss", tool="xss_verify_stored_flow"),
            attested("f1", FILE_CHECK, tool="file_download_verify"),
            attested("r1", "unescaped_reflection"),
        ),
        checklist=binding,
    )
    assert verifier_attributions(findings, pdf) == {"x1": ("I-44",), "f1": ("I-17",)}
    rows = by_item(checklist_matrix(findings))
    assert rows["I-44"]["verdict"] == rows["I-17"]["verdict"] == "FAIL"
    assert rows["I-19"]["verdict"] == "REVIEW"
