"""A failed login remains visible after an otherwise useful worker intent."""

import json
from dataclasses import replace

import pytest

from base_harness.engine.runtime import _RunAccumulator
from base_harness.report import FindingsSummary, summarize_findings
from base_harness.report.exporter import ExportError, render_report_json, render_report_markdown
from base_harness.report.reporter import (
    ReportHistory,
    _render_revision_json,
    _render_revision_markdown,
)
from base_harness.types import (
    EngineRunResult,
    EngineStopReason,
    EvidenceRef,
    EvidenceSnapshot,
    ExplorationState,
    Finding,
    IncompleteWork,
    IntentExecutionSummary,
    IntentTask,
    ObjectiveSpec,
    PlannerAction,
    PlannerDecision,
    RevalidationStatus,
    RunLifecycleStatus,
    StopReason,
    ToolActivitySummary,
    ToolStatus,
    Verdict,
    VulnerabilityRecord,
    VulnerabilityStatus,
)


def _vuln(vid: str, verdict: Verdict) -> VulnerabilityRecord:
    return VulnerabilityRecord(
        vulnerability_id=vid,
        run_id="run",
        intent_id="inspect",
        worker_run_id="worker",
        finding=Finding(
            check="file-download",
            verdict=verdict,
            title=f"Title {vid}",
            target="https://example.test/download",
            rationale="Observed behavior",
        ),
        status=VulnerabilityStatus.OPEN,
    )


def test_failed_login_is_incomplete_even_when_other_tool_succeeds() -> None:
    objective = ObjectiveSpec("Inspect authenticated downloads")
    accumulator = _RunAccumulator("run", objective)
    intent = IntentTask(
        "inspect", "Inspect board", "Inspect board", "Inspect public and private boards",
        ("http_request", "browser_login"), 2, 2, target="https://example.test",
    )
    summary = IntentExecutionSummary(
        intent_id="inspect",
        worker_run_id="worker",
        round_index=1,
        intent="Inspect board",
        target="https://example.test",
        stop_reason=StopReason.COMPLETED,
        final_text="Public board inspected",
        steps=1,
        tool_calls=2,
        tool_activities=(
            ToolActivitySummary("public", "http_request", ToolStatus.OK),
            ToolActivitySummary(
                "login", "browser_login", ToolStatus.ERROR,
                preview="Browser login failed at dependency: Playwright is not installed",
            ),
        ),
        tool_error_count=1,
    )
    accumulator.record_summary(intent, summary)
    result = EngineRunResult(
        run_id="run",
        objective=objective,
        status=RunLifecycleStatus.COMPLETED,
        stop_reason=EngineStopReason.PLANNER_COMPLETED,
        state=accumulator.build_state(),
    )
    assert result.objective_outcome.value == "incomplete"
    assert result.exit_code == 2
    assert any(work.reason == "authentication_failed" for work in result.incomplete_work)
    assert summarize_findings(result) == FindingsSummary(
        total_vulnerabilities=0,
        verdict_counts={"PASS": 0, "FAIL": 0, "REVIEW": 0},
        confirmed_findings=0,
        review_findings=0,
        authenticated_exploration_incomplete=True,
    )
    assert "인증 탐색:** 미완료" in render_report_markdown(result)
    assert '"authenticated_exploration_incomplete": true' in render_report_json(result)


def test_summarize_findings_separates_verdicts_and_auth_completeness() -> None:
    objective = ObjectiveSpec("Inspect authenticated downloads")
    acc = _RunAccumulator("run", objective)
    acc.add_incomplete("inspect", 1, "tool_errors", "non-auth error")
    result = EngineRunResult(
        run_id="run",
        objective=objective,
        status=RunLifecycleStatus.COMPLETED,
        stop_reason=EngineStopReason.PLANNER_COMPLETED,
        state=acc.build_state(),
        vulnerabilities=(
            _vuln("v1", Verdict.FAIL),
            _vuln("v2", Verdict.REVIEW),
            _vuln("v3", Verdict.REVIEW),
            _vuln("v4", Verdict.PASS),
        ),
    )
    assert summarize_findings(result) == FindingsSummary(
        total_vulnerabilities=4,
        verdict_counts={"PASS": 1, "FAIL": 1, "REVIEW": 2},
        confirmed_findings=1,
        review_findings=2,
        authenticated_exploration_incomplete=False,
    )


def test_all_four_renderers_share_findings_summary() -> None:
    objective = ObjectiveSpec("Inspect authenticated downloads")
    acc = _RunAccumulator("run", objective)
    acc.incomplete_work.append(
        IncompleteWork(
            "inspect", 1, "authentication_failed", "Browser login failed at origin_check"
        )
    )
    result = EngineRunResult(
        run_id="run",
        objective=objective,
        status=RunLifecycleStatus.COMPLETED,
        stop_reason=EngineStopReason.PLANNER_COMPLETED,
        state=acc.build_state(),
        vulnerabilities=(
            _vuln("v1", Verdict.FAIL),
            _vuln("v2", Verdict.REVIEW),
            _vuln("v3", Verdict.REVIEW),
            _vuln("v4", Verdict.PASS),
        ),
    )
    summary = summarize_findings(result)
    first, *others = result.vulnerabilities
    result = replace(result, vulnerabilities=(replace(first, finding=replace(
        first.finding, confirmed_impact="파일 한 건 열람", potential_impact="다른 파일 노출 가능",
        evidence=(EvidenceRef("http-1"),),
    )), *others))

    export_json = json.loads(render_report_json(result))
    export_md = render_report_markdown(result)
    rev_json = json.loads(
        _render_revision_json(
            result=result,
            revision=1,
            created_at="2026-11-20T00:00:00+00:00",
            note="check",
            binding_outcomes=(),
            vulnerability_outcomes=(),
            revalidation_entries=(),
            history=ReportHistory(run_id=result.run_id),
            issues=(),
            original_evidence={"ids": []},
        )
    )
    rev_md = _render_revision_markdown(
        result=result,
        revision=1,
        created_at="2026-11-20T00:00:00+00:00",
        note="check",
        binding_outcomes=(),
        vulnerability_outcomes=(),
        revalidation_entries=(),
        history=ReportHistory(run_id=result.run_id),
        issues=(),
        original_evidence={"ids": []},
    )

    for payload in (export_json, rev_json):
        assert [e["impact"] for e in payload["impact_scope"]["confirmed"]] == ["파일 한 건 열람"]
        assert [e["impact"] for e in payload["impact_scope"]["potential"]] == [
            "다른 파일 노출 가능"
        ]
        assert payload["summary"]["confirmed_findings"] == summary.confirmed_findings == 1
        assert payload["summary"]["review_findings"] == summary.review_findings == 2
        assert (
            payload["summary"]["authenticated_exploration_incomplete"]
            is summary.authenticated_exploration_incomplete
            is True
        )
    assert rev_json["summary"]["vulnerabilities_total"] == summary.total_vulnerabilities == 4
    assert rev_json["summary"]["verdicts"] == dict(summary.verdict_counts)

    assert "- **기록된 취약점:** 4" in export_md
    for md in (export_md, rev_md):
        assert "검증기 FAIL" not in md
        assert "귀속·노출 확인" not in md
        confirmed, possible = md.split("## 확인된 영향 범위")[1].split("## 그 외 가능성 (미확인)")
        assert "파일 한 건 열람" in confirmed and "http-1" in confirmed
        assert "다른 파일 노출 가능" not in confirmed and "다른 파일 노출 가능" in possible
    assert "- **FAIL 판정 수 (Finding verdict 집계):** 1" in export_md
    assert "- **FAIL 재검증 상태:** not_run=1" in export_md
    assert "- **추가 확인 필요 (REVIEW):** 2" in export_md
    assert "- **인증 탐색:** 미완료 (브라우저 로그인 실패)" in export_md

    assert "| 취약점 | 4 |" in rev_md
    assert "| FAIL 판정 수 (Finding verdict 집계) | 1 |" in rev_md
    assert "| FAIL 재검증 상태 | not_run=1 |" in rev_md
    assert "| 추가 확인 필요 (REVIEW) | 2 |" in rev_md
    assert "| 인증 탐색 | 미완료 (브라우저 로그인 실패) |" in rev_md
    assert "| 판정 | FAIL | 1 |" in rev_md
    assert "| 판정 | REVIEW | 2 |" in rev_md
    assert "| 판정 | PASS | 1 |" in rev_md


def _render_revision_pair(result: EngineRunResult) -> tuple[dict, str]:
    kwargs = dict(
        result=result,
        revision=1,
        created_at="2026-11-28T00:00:00+00:00",
        note="sqli-reporting-check",
        binding_outcomes=(),
        vulnerability_outcomes=(),
        revalidation_entries=(),
        history=ReportHistory(run_id=result.run_id),
        issues=(),
        original_evidence={"ids": []},
    )
    return json.loads(_render_revision_json(**kwargs)), _render_revision_markdown(**kwargs)


def test_sqli_evidence_basis_and_recorded_revalidation() -> None:
    finding = Finding(
        check="sqli", verdict=Verdict.FAIL, title="Boolean differential",
        target="https://example.test/items", rationale="Recorded differential",
        evidence=(EvidenceRef("call"),),
        reason_code="BOOLEAN_BLIND_SQLI_STABLE_TRUE_FALSE_DIFFERENTIAL",
        confirmed_impact="recorded effect",
    )
    vuln = replace(_vuln("v1", Verdict.FAIL), finding=finding, snapshot_ids=("snap",))
    snap = EvidenceSnapshot(
        "snap", "run", "inspect", "worker", "call", "tx", "sqli", finding.target,
        masked_transaction={"request": {"method": "GET"}, "response": {"status": 200}},
    )
    result = EngineRunResult(
        run_id="run", objective=ObjectiveSpec("checks"),
        status=RunLifecycleStatus.COMPLETED, stop_reason=EngineStopReason.PLANNER_COMPLETED,
        state=ExplorationState(run_id="run"), evidence_snapshots=(snap,),
        vulnerabilities=(
            replace(vuln, revalidation_status=RevalidationStatus.REFUTED),
            replace(vuln, vulnerability_id="v2",
                    revalidation_status=RevalidationStatus.INCONCLUSIVE),
        ),
    )
    exported = json.loads(render_report_json(result))
    revision, revision_md = _render_revision_pair(result)
    for payload in (exported, revision):
        assert payload["summary"]["confirmed_findings"] == 2
        assert payload["impact_scope"] == {"confirmed": [], "potential": []}
        assert [v["revalidation_status"] for v in payload["vulnerabilities"]] == [
            "refuted", "inconclusive",
        ]
        assert payload["vulnerabilities"][0]["finding"]["confirmed_impact"] == "recorded effect"
    for text in (render_report_markdown(result), revision_md):
        assert "FAIL 판정 수 (Finding verdict 집계)" in text
        assert "inconclusive=1, refuted=1" in text
        assert "연결된 저장 HTTP 응답 (기록된 판정 사유: 불리언 참·거짓 응답 차이)" in text
        assert "FAIL 판정만으로 소스 결함 귀속이나 직접 정보 노출을 확정하지 않습니다." in text
        assert "recorded effect" not in text

    confirmed = replace(result, vulnerabilities=(vuln,))
    for text in (render_report_markdown(confirmed), _render_revision_pair(confirmed)[1]):
        assert text.count("recorded effect") == 1  # Existing impact contract only.

    bad_snapshots = [(), (replace(snap, masked_transaction={}),),
                     (replace(snap, masked_transaction={"request": {"method": "GET"}}),)]
    for key in ("run_id", "transaction_id"):
        bad_snapshots.append((replace(snap, masked_transaction={
            **snap.masked_transaction, key: "unrelated",
        }),))
    for field in ("intent_id", "worker_run_id", "call_id",
                  "finding_check", "finding_target", "snapshot_id"):
        bad_snapshots.append((replace(snap, **{field: "unrelated"}),))
    for snapshots in bad_snapshots:
        negative = replace(result, evidence_snapshots=snapshots)
        for text in (render_report_markdown(negative), _render_revision_pair(negative)[1]):
            assert "기록된 판정 사유: 불리언" not in text
            assert "증거 참조 있음 (HTTP 여부 미확인)" in text
    with pytest.raises(ExportError, match="cross-run evidence"):
        render_report_markdown(replace(result, evidence_snapshots=(
            replace(snap, run_id="other"),)))

    for check, verdict in (("xss", Verdict.FAIL), ("SQL-Injection", Verdict.FAIL),
                           ("sqli", Verdict.REVIEW), ("sqli", Verdict.PASS)):
        negative = replace(result, vulnerabilities=(replace(
            vuln, finding=replace(finding, check=check, verdict=verdict),
        ),))
        for text in (render_report_markdown(negative), _render_revision_pair(negative)[1]):
            assert "귀속·노출 확인" not in text
            assert "기록된 판정 사유: 불리언" not in text


def test_denied_sqli_requires_unambiguous_structured_proof_intent() -> None:
    task = IntentTask("denied", "SQLi", "SQLi", "", ("sqli_plan",), 1, 1,
                      target="/items?token=secret", profile_id="sqli_proof")
    decision = PlannerDecision(1, PlannerAction.CONTINUE, "", intents=(task,))
    work = IncompleteWork("denied", 1, "permission_denied", "token=secret")
    result = EngineRunResult(
        run_id="run", objective=ObjectiveSpec("checks"),
        status=RunLifecycleStatus.COMPLETED, stop_reason=EngineStopReason.PERMISSION_DENIED,
        state=ExplorationState(run_id="run", decisions=(decision,), incomplete_work=(work,)),
    )
    for variant, expected in (
        (result, True),
        (replace(result, state=replace(result.state, decisions=())), False),
        (replace(result, state=replace(result.state, decisions=(
            replace(decision, intents=(replace(task, profile_id="sqli_exposure"),)),))), False),
        (replace(result, state=replace(result.state, decisions=(
            replace(decision, intents=(replace(task, profile_id="general"),)),))), False),
        (replace(result, state=replace(result.state, decisions=(
            replace(decision, round_index=2),))), False),
        (replace(result, state=replace(result.state, decisions=(decision, decision))), False),
        (replace(result, state=replace(result.state, incomplete_work=(
            replace(work, reason="tool_errors"),))), False),
        (replace(result, vulnerabilities=(replace(
            _vuln("existing", Verdict.PASS), intent_id="denied",
            finding=replace(_vuln("existing", Verdict.PASS).finding, check="sqli"),
        ),)), False),
    ):
        for text in (render_report_markdown(variant), _render_revision_pair(variant)[1]):
            assert ("SQLi 증명 작업 권한 거부" in text) is expected
            assert text.count("## 미완료 작업") == 1
            assert "## Finding 없는" not in text
            assert "secret" not in text
            assert "/items" not in text

    unlinked = replace(result, state=replace(
        result.state, decisions=(), incomplete_work=(),
    ), skipped_intent_ids=("sqli_named_only",))
    for text in (render_report_markdown(unlinked), _render_revision_pair(unlinked)[1]):
        assert "## 미완료 작업" not in text
        assert "SQLi 증명 작업 권한 거부" not in text
