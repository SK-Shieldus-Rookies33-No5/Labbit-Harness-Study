"""Public Markdown presents finding assurance without changing published verdicts."""

import json
from dataclasses import replace

import pytest
from test_oracle_checklist import attested, bound

from base_harness.report.exporter import render_report_json, render_report_markdown
from base_harness.report.reporter import _render_revision_json, _render_revision_markdown
from base_harness.types import Verdict
from tests.test_checklist_pdf_wiring import _revision_kwargs

HEADING = "## 점검 대상별 결과 요약"
CANDIDATE = "AI_CANDIDATE (AI 추정·미검증)"
HEADER = "| 점검 대상 | 점검 항목 | 결과 | 검증 등급 | 사유/근거 |"


@pytest.fixture(params=["export", "revision"])
def render(request):
    if request.param == "revision":
        return lambda result: _render_revision_markdown(**_revision_kwargs(result))
    return render_report_markdown


def section(markdown):
    return markdown.split(HEADING + "\n\n", 1)[1].split("\n\n", 1)[0]


def test_mixed_sources_order_and_checklist_labels(render):
    candidate = attested("candidate", "sqli", Verdict.REVIEW)
    candidate = replace(
        candidate, finding=replace(candidate.finding, reason_code="LLM_VERDICT_NOT_ADMITTED")
    )
    ordinary = attested("blocked", "sqli", Verdict.REVIEW)
    records = (
        attested("pass", "pass-rule", Verdict.PASS),
        ordinary,
        candidate,
        attested("fail", "fail-rule"),
    )
    contract = {
        "catalog_id": "example-catalog",
        "items": [
            {"id": "p", "title": "Passive pass", "reason": "clean", "verdict": "PASS"},
            {"id": "f", "title": "Passive fail", "reason": "observed", "verdict": "FAIL"},
        ],
    }
    result = replace(bound(*records), contract=contract)
    markdown = render(result)
    before = markdown.split(HEADING, 1)[0]
    assert "\n## " not in before
    assert before.rstrip().splitlines()[-1].startswith(("- **", "| "))
    header, _, *rows = section(markdown).splitlines()
    assert header == HEADER
    assert [tuple(row.split(" | ")[1:4]) for row in rows] == [
        ("Passive fail", "취약 (FAIL)", "host_contract"),
        ("fail-rule", "취약 (FAIL)", "specialist_verifier"),
        ("sqli", CANDIDATE, "unassessed"),
        ("sqli", "미확인 (REVIEW)", "unassessed"),
        ("Passive pass", "양호 (PASS)", "host_contract"),
        ("pass-rule", "양호 (PASS)", "specialist_verifier"),
    ]
    assert section(render(replace(result, vulnerabilities=records[::-1]))) == section(markdown)
    assert f"`candidate` sqli · {CANDIDATE} · unassessed" in markdown
    assert "`blocked` sqli · REVIEW · unassessed" in markdown
    assert f"[{CANDIDATE}]" in markdown and "[REVIEW · unassessed]" in markdown


def test_llm_tier_display_and_safe_bounded_cells(render):
    record = attested("v", "SQL|\r\ncheck", Verdict.REVIEW, tier="llm_assessed")
    record = replace(
        record,
        finding=replace(
            record.finding,
            target="https://user:secret@example.test/path?token=secret",
            rationale="password=secret " + "x" * 300,
        ),
    )
    # Read a record carrying only the tier marker, without issuing a new tier assessment.
    result = replace(bound(record), assurance_policy=None)
    row = section(render(result)).splitlines()[-1]
    assert "SQL\\| check" in row and f"| {CANDIDATE} | llm_assessed |" in row
    assert "secret" not in row and row.endswith("… |")
    assert len(row.split(" | ")[-1][:-2]) == 96


def test_json_and_verdict_remain_machine_readable():
    record = attested("v", "sqli", Verdict.REVIEW)
    record = replace(
        record, finding=replace(record.finding, reason_code="LLM_VERDICT_NOT_ADMITTED")
    )
    result = bound(record)
    assert {v.value for v in Verdict} == {"PASS", "FAIL", "REVIEW"}
    export = json.loads(render_report_json(result))
    revision = json.loads(_render_revision_json(**_revision_kwargs(result)))
    assert export["vulnerabilities"][0]["finding"]["verdict"] == "REVIEW"
    assert revision["vulnerabilities"][0]["finding"]["verdict"] == "REVIEW"
    for document in (export, revision):
        assert "AI_CANDIDATE" not in json.dumps(document)
        assert (
            document["checklist_matrix"]["rows"][0]["supporting_evidence"][0]["verdict"] == "REVIEW"
        )


def test_empty_results(render):
    assert section(render(bound())) == "기록된 점검 결과 없음."
