"""Finding.collection 마크다운 렌더링: 단계 요약 형식 검증과 방어적 출력."""

from dataclasses import replace

import httpx
import pytest

from base_harness.config import ToolLimits
from base_harness.report import MarkdownReporter
from base_harness.tools.builtin import default_tools
from base_harness.tools.builtin.sqli import probe_urls
from base_harness.tools.transactions import TransactionStore
from base_harness.types import EvidenceRef, Finding, RunResult, StopReason, Verdict

BASE = "http://localhost/items?id=alpha"


def sqli_finding(pre_plan: bool = False) -> Finding:
    def respond(request):
        if request.url.params["id"].endswith("'"):
            doc = {"engine": "sqlite3", "error": 'unrecognized token: "\'"'}
            return httpx.Response(500, json=doc)
        return httpx.Response(200, json={"rows": [[1, "alpha"]]})

    from base_harness.types import ToolContext

    store = TransactionStore()
    specs = {
        s.name: s
        for s in default_tools(store, ToolLimits(), transport=httpx.MockTransport(respond))
    }
    if pre_plan:
        out = specs["http_request"].handler({"url": BASE}, ToolContext("run", "early"))
        assert not out.is_error
    planned = specs["sqli_plan"].handler({"url": BASE, "parameter": "id"}, ToolContext("run", "p"))
    assert not planned.is_error
    ids = [f"h{i}" for i in range(9)]
    for cid, url in zip(ids, probe_urls(BASE, "id"), strict=True):
        assert not specs["http_request"].handler({"url": url}, ToolContext("run", cid)).is_error
    out = specs["sqli_verify"].handler(
        {"parameter": "id", "transaction_ids": ids},
        ToolContext("run", "verify", frozenset(ids)),
    )
    assert not out.is_error
    return out.findings[0]


def plain(title="t", verdict=Verdict.PASS, collection=None) -> Finding:
    return Finding(
        check="x",
        verdict=verdict,
        title=title,
        target="https://example.test",
        rationale="r",
        evidence=(EvidenceRef("call-1", "n"),),
        remediation="fix",
        collection=collection,
    )


def run(*findings: Finding) -> RunResult:
    return RunResult(
        run_id="run-1",
        task="t",
        stop_reason=StopReason.COMPLETED,
        final_text="done",
        findings=tuple(findings),
        steps=1,
        tool_calls=1,
        started_at="2026-11-13T00:00:00+00:00",
        ended_at="2026-11-13T00:01:00+00:00",
        model="m",
        usage={},
        log_path="runs/run-1.jsonl",
    )


def render(*findings: Finding) -> str:
    return MarkdownReporter().render(run(*findings))


def test_absent_collection():
    for value in (None, {}):
        assert "계획 수집" not in render(plain(collection=value))


def test_bola_marker_only():
    text = render(plain(collection={"chain_evaluation": "BOLA_CASE_READ_CONFIRMED"}))
    assert "계획 수집" not in text
    text = render(plain(collection={"operator_policy_review": "x", "family_read_claim": {}}))
    assert "계획 수집" not in text


def test_valid_summary():
    finding = sqli_finding()
    assert finding.collection
    text = render(finding)
    assert "- 계획 수집:" in text and "형식 불일치" not in text
    assert "계획 9" in text
    assert "후보 비교:" in text
    assert "계획 이전 시도" not in text


def test_valid_summary_with_pre_plan():
    finding = sqli_finding(pre_plan=True)
    assert finding.collection["pre_plan_transactions"]["count"] == 1
    text = render(finding)
    assert "  - 계획 이전 시도: 전체 1건 (worker run run): early" in text
    assert "미리보기" not in text


def test_malformed_missing_stages():
    collection = dict(sqli_finding().collection)
    del collection["stages"]
    text = render(plain(collection=collection))
    assert "- 계획 수집: 형식 불일치로 표시하지 않음" in text
    assert "계획 이전" not in text


def test_malformed_non_reconciling():
    collection = dict(sqli_finding().collection)
    collection["total"] = collection["total"] + 1
    text = render(plain(collection=collection))
    assert text.count("- 계획 수집: 형식 불일치로 표시하지 않음") == 1
    bad = dict(sqli_finding().collection)
    bad["planned"] = 9
    assert "형식 불일치" in render(plain(collection=bad))


def test_capped_preview_list():
    collection = dict(sqli_finding().collection)
    collection["pre_plan_transactions"] = {
        "worker_run_id": "run",
        "count": 35,
        "transaction_ids": [f"t{i}" for i in range(30)],
        "preview": True,
    }
    collection["accounting"] = {
        "failed_transactions": {"worker_run_id": "run", "count": 0, "transaction_ids": []},
        "recorded_after_plan": "bad",
        "planned_requests_without_matching_transaction": 2,
    }
    text = render(plain(collection=collection))
    assert "계획 이전 시도: 전체 35건 중 미리보기 30건 (worker run run): t0, t1" in text
    assert "실패 거래(증거" not in text
    assert "거래 기록 없는 계획 요청: 2건" in text


def test_mixed_report():
    findings = (
        plain("a", Verdict.PASS),
        plain("b", Verdict.FAIL, {"chain_evaluation": "BOLA_CASE_READ_CONFIRMED"}),
        replace(sqli_finding(), title="c"),
        replace(sqli_finding(pre_plan=True), title="d"),
        plain("e", Verdict.REVIEW, {"status": "complete", "planned": 1}),
        # Review case: claims complete 9/9 while its only stage collected nothing and
        # reports 900 excess attempts that outside_plan does not account for.
        plain("f", Verdict.REVIEW, {
            "status": "complete", "planned": "9/9", "outside_plan": 0, "unclassified": 0,
            "total": 9,
            "stages": {"baseline": {"collected": 0, "expected": 1, "missing": 1, "excess": 900}},
        }),
    )
    text = render(*findings)
    expected = sum(1 for f in findings if f.verdict is Verdict.FAIL)
    assert f"FAIL 판정 수 (Finding verdict 집계) | {expected}" in text
    assert "양호 PASS | 1" in text
    assert text.count("- 계획 수집: 형식 불일치") == 2
    assert "초과 900" not in text


def _summary(**overrides):
    stage = {"collected": 3, "expected": 3, "missing": 0, "excess": 0}
    base = {
        "status": "complete", "planned": "9/9", "outside_plan": 1, "unclassified": 0,
        "total": 10, "stages": {n: dict(stage) for n in ("baseline", "mutation", "restoration")},
    }
    base.update(overrides)
    return base


@pytest.mark.parametrize("change", [
    "stage_sum_below_planned", "excess_beyond_outside_plan", "complete_with_missing",
    "incomplete_but_full", "collected_above_expected",
])
def test_stage_totals_reconcile_with_producer_convention(change):
    summary = _summary()
    if change == "stage_sum_below_planned":
        summary["stages"]["baseline"] = {"collected": 0, "expected": 3, "missing": 3, "excess": 0}
    elif change == "excess_beyond_outside_plan":
        summary["stages"]["mutation"]["excess"] = 2
    elif change == "complete_with_missing":
        summary.update(planned="8/9", unclassified=1)
        summary["stages"]["baseline"] = {"collected": 2, "expected": 3, "missing": 1, "excess": 0}
    elif change == "incomplete_but_full":
        summary["status"] = "incomplete"
    else:
        summary["stages"]["baseline"] = {"collected": 4, "expected": 3, "missing": 0, "excess": 0}
    assert "- 계획 수집: 형식 불일치" in render(plain("x", Verdict.REVIEW, summary))


def test_reconciled_excess_within_outside_plan_renders():
    summary = _summary()
    summary["stages"]["mutation"]["excess"] = 1
    assert "mutation: 3/3 (누락 0, 초과 1)" in render(plain("x", Verdict.REVIEW, summary))


def test_unparseable_planned_count_is_malformed_and_rendering_continues():
    huge = "9" * 5000  # beyond Python's default int_max_str_digits
    bad = _summary(planned=f"{huge}/9")
    text = render(plain("x", Verdict.REVIEW, bad), plain("y", Verdict.PASS))
    assert "- 계획 수집: 형식 불일치" in text
    assert "### y" in text
