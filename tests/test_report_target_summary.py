"""Public Markdown presents finding assurance without changing published verdicts."""

import json
from dataclasses import replace

import pytest
from test_oracle_checklist import attested, bound

from base_harness.publication_fields import decision_anchor, decision_header_lines
from base_harness.report.exporter import render_report_json, render_report_markdown
from base_harness.report.publication_markdown import validate_approval_markdown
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


DECISION = {
    "id": "d" * 64, "assessment": "achieved", "reason": "closed", "objective_outcome": "achieved",
}
TALLY = "- **취약점 판정 요약:** "


def test_report_opens_with_decision_header_verdict_counts_then_full_table():
    records = (
        attested("f1", "fail-rule"),
        attested("f2", "sqli"),
        attested("r1", "sqli", Verdict.REVIEW),
        attested("p1", "pass-rule", Verdict.PASS),
    )
    contract = {
        "catalog_id": "example-catalog",
        "summary": {"total": 3, "pass": 1, "fail": 1, "review": 1, "sampled": 2, "untested": 1},
        "items": [
            {"id": "p", "title": "Passive pass", "reason": "clean", "verdict": "PASS"},
            {"id": "f", "title": "Passive fail", "reason": "observed", "verdict": "FAIL"},
            {"id": "r", "title": "Passive review", "reason": "partial", "verdict": "REVIEW"},
        ],
    }
    result = replace(bound(*records), contract=contract, settlement=DECISION)
    markdown = render_report_markdown(result)
    lines = markdown.splitlines()
    outcome = result.objective_outcome.value
    assert lines[:9] == [
        "# 반복 탐색 보고서",
        "",
        f"- **실행 ID:** `{result.run_id}`",
        f"- **실행 상태:** `{result.status.value}`",
        f"- **종료 사유:** `{result.stop_reason.value}`",
        f"- **목표 결과:** `{outcome}`",
        f"- **판정:** `{'d' * 64}` · `achieved` · closed",
        # Findings only, as summary.verdicts; contract items keep their own tally.
        TALLY + "FAIL 2건 · REVIEW 1건 · PASS 1건 (총 4건)",
        "- **계약 점검 판정 요약:** FAIL 1건 · REVIEW 1건 · PASS 1건 (총 3건)",
    ]
    assert lines[9:12] == ["", HEADING, ""]
    summary = json.loads(render_report_json(result))["summary"]
    assert summary["verdicts"] == {"FAIL": 2, "REVIEW": 1, "PASS": 1}
    # The full table, contract rows included, comes before any run metadata.
    rows = section(markdown).splitlines()[2:]
    assert len(rows) == len(records) + len(contract["items"])
    after_table = markdown.split(HEADING, 1)[1].split("\n## ", 2)
    metadata = after_table[1]
    assert metadata.startswith("실행 정보\n\n- **계획기 종료 결정:** ")
    assert "계획기 종료" not in markdown.split(HEADING, 1)[0]
    for label in ("목표", "탐색 라운드", "기록된 취약점", "추가 확인 필요 (REVIEW)", "증거 스냅샷"):
        assert f"\n- **{label}:** " in metadata
    order = [markdown.index(f"\n## {name}") for name in ("실행 정보", "최종 요약", "취약점")]
    assert order == sorted(order)
    # The approval check still finds exactly one outcome row and one decision row.
    validate_approval_markdown(markdown.encode(), DECISION, 0)
    errored = render_report_markdown(replace(result, contract={**contract, "error": "x"}))
    assert "- **계약 점검 판정 요약:** 채점 불가" in errored
    assert "\n- **계약 점검 판정 요약:**" not in render_report_markdown(bound(*records))


def test_tally_rows_are_not_read_as_decision_rows():
    result = replace(bound(attested("f1", "fail-rule")), settlement=DECISION)
    markdown = render_report_markdown(result)
    header = [line for _, line in decision_header_lines(markdown.splitlines())]
    tallies = [line for line in header if "판정 요약" in line]
    assert tallies and all(decision_anchor(line) is None for line in tallies)
    assert [decision_anchor(line)[0] for line in header if decision_anchor(line)] == [
        "outcome", "decision"]
    # Why the label is not "판정 요약": the header reader takes such a row as the decision.
    assert decision_anchor("- **판정 요약:** FAIL 1건")[0] == "decision"


def test_abbreviated_publication_states_no_counts_or_empty_table(render):
    detail = {"available": False, "reason": "terminal_accounting_summary",
              "recorded_vulnerabilities": 3, "recorded_evidence_snapshots": 2}
    result = replace(bound(), finding_detail=detail)
    markdown = render_report_markdown(result)
    assert TALLY + "미게시" in markdown and "FAIL 0건" not in markdown
    assert section(render(result)) == "Finding 상세가 이 게시본에 없습니다 (미게시)."
    assert "기록된 점검 결과 없음." not in render(result)
    contract = {"catalog_id": "c", "items": [{"id": "f", "title": "T", "verdict": "FAIL"}]}
    with_contract = render(replace(result, contract=contract))
    assert "Finding 행은 이 게시본에 없습니다 (미게시)" in with_contract
    assert section(with_contract).splitlines()[-1].startswith("| c | T | 취약 (FAIL) |")
