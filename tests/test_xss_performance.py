"""Operational XSS metrics require saved artifacts and linked runtime evidence."""

from __future__ import annotations

import json

from base_harness.report import xss_performance
from base_harness.report.json_reporter import JsonReporter
from base_harness.types import EvidenceRef, Finding, RunResult, StopReason, Verdict, to_jsonable
from examples.summarize_xss_performance import _run_result


def _write_jsonl(path, rows):
    path.write_text("".join(json.dumps(row) + "\n" for row in rows), encoding="utf-8")
    return path


def _result(tmp_path, findings):
    return RunResult(
        run_id="run-1",
        task="XSS check",
        stop_reason=StopReason.COMPLETED,
        final_text="done",
        findings=tuple(findings),
        steps=3,
        tool_calls=3,
        started_at="2026-01-01T00:00:00+00:00",
        ended_at="2026-01-01T00:00:02+00:00",
        usage={"total_tokens": 120},
        log_path=str(tmp_path / "events.jsonl"),
    )


def _finding(verdict, reason="XSS_BROWSER_EXECUTION"):
    return Finding(
        check="stored_xss",
        verdict=verdict,
        title="XSS",
        target="https://site.test/page",
        rationale="observed",
        evidence=(EvidenceRef("http1"), EvidenceRef("browser")),
        reason_code=reason,
    )


def test_counts_browser_failures_requests_and_linked_fails(tmp_path, monkeypatch):
    result = _result(
        tmp_path, [_finding(Verdict.FAIL), _finding(Verdict.REVIEW, "XSS_BROWSER_BLOCKED_REQUESTS")]
    )
    _write_jsonl(
        tmp_path / "events.jsonl",
        [
            {"run_id": "run-1", "event": "run_start", "data": {}},
            {
                "run_id": "run-1",
                "event": "tool_call",
                "data": {"call_id": "browser", "name": "xss_browser_observe_stored_generic"},
            },
            {
                "run_id": "run-1",
                "event": "tool_result",
                "data": {
                    "call_id": "browser",
                    "name": "xss_browser_observe_stored_generic",
                    "status": "ok",
                    "content": "{}",
                },
            },
            {
                "run_id": "run-1",
                "event": "tool_call",
                "data": {
                    "call_id": "browser-blocked",
                    "name": "xss_browser_observe_stored_generic",
                },
            },
            {
                "run_id": "run-1",
                "event": "tool_result",
                "data": {
                    "call_id": "browser-blocked",
                    "name": "xss_browser_observe_stored_generic",
                    "status": "error",
                    "content": json.dumps({"reason_code": "XSS_BROWSER_BLOCKED_REQUESTS"}),
                },
            },
            {
                "run_id": "run-1",
                "event": "tool_result",
                "data": {
                    "call_id": "map",
                    "name": "xss_surface_map",
                    "status": "ok",
                    "content": json.dumps(
                        {"candidates": [{"candidate_id": "input-1"}, {"candidate_id": "input-1"}]}
                    ),
                },
            },
        ],
    )
    tx_path = _write_jsonl(
        tmp_path / "transactions.jsonl",
        [
            {"run_id": "run-1", "transaction_id": "http1", "request": {"method": "GET"}},
            {"run_id": "run-1", "transaction_id": "http2", "request": {"method": "POST"}},
            {"run_id": "other", "transaction_id": "foreign", "request": {"method": "POST"}},
        ],
    )
    # The report integration tests validate evidence_links itself. This test checks
    # how an already validated link changes operational metrics.
    monkeypatch.setattr(
        xss_performance,
        "evidence_links",
        lambda _result, _tx: (
            [
                {
                    "finding_index": 0,
                    "call_id": "http1",
                    "status": "linked",
                    "transactions_path": str(tx_path),
                },
                {
                    "finding_index": 0,
                    "call_id": "browser",
                    "status": "linked",
                    "transactions_path": str(tmp_path / "run-1.browser-observations.jsonl"),
                },
            ],
            [],
        ),
    )
    data = xss_performance.summarize_xss_run(result, tx_path, variant="v2")
    assert data["variant"] == "v2"
    assert data["analysis_status"] == "completed"
    assert data["http_transactions"] == 2
    assert data["non_read_method_transactions"] == 1
    assert data["browser_attempts"] == 2 and data["browser_failures"] == 1
    assert data["browser_blocked_request_failures"] == 1
    assert data["browser_failure_rate"] == 0.5
    assert data["surface_candidates_returned"] == 1
    assert data["evidence_linked_fail_count"] == 1
    assert data["evidence_linked_fail_per_100_http_transactions"] == 50.0
    assert data["review_reason_codes"] == {"XSS_BROWSER_BLOCKED_REQUESTS": 1}
    assert data["elapsed_ms"] == 2000 and data["total_tokens"] == 120
    assert "true positive" in data["limitations"][0]


def test_unlinked_definite_is_counted_as_review_not_validated(tmp_path, monkeypatch):
    result = _result(
        tmp_path, [_finding(Verdict.FAIL), _finding(Verdict.PASS, "XSS_BROWSER_SAFE_RENDER")]
    )
    _write_jsonl(tmp_path / "events.jsonl", [{"run_id": "run-1", "event": "run_start", "data": {}}])
    tx_path = _write_jsonl(tmp_path / "transactions.jsonl", [])
    monkeypatch.setattr(xss_performance, "evidence_links", lambda _r, _t: ([], ["unlinked"]))
    data = xss_performance.summarize_xss_run(result, tx_path)
    assert data["evidence_linked_fail_count"] == 0
    assert data["evidence_linked_pass_count"] == 0
    assert data["unlinked_pass_fail_count"] == data["effective_review_count"] == 2
    assert data["review_reason_codes"] == {"XSS_REPORT_LINK_UNAVAILABLE": 2}
    assert data["analysis_status"] == "partial"


def test_missing_artifacts_do_not_turn_unknown_counts_into_zero(tmp_path):
    result = _result(tmp_path, [_finding(Verdict.REVIEW, "XSS_EVIDENCE_INCOMPLETE")])
    data = xss_performance.summarize_xss_run(result, tmp_path / "missing.jsonl")
    assert data["analysis_status"] == "partial"
    assert data["http_transactions"] is None
    assert data["browser_attempts"] is None
    assert data["browser_failure_rate"] is None
    assert data["evidence_linked_fail_per_100_http_transactions"] is None
    assert data["review_reason_codes"] == {"XSS_EVIDENCE_INCOMPLETE": 1}


def test_aggregate_deduplicates_findings_by_variant():
    first = {
        "schema_version": "xss-performance-1",
        "variant": "v2",
        "analysis_status": "completed",
        "http_transactions": 4,
        "browser_attempts": 2,
        "browser_failures": 1,
        "evidence_linked_fail_fingerprints": ["same"],
        "review_reason_codes": {"XSS_EVIDENCE_INCOMPLETE": 1},
        "total_tokens": 10,
        "elapsed_ms": 1000,
    }
    second = {
        **first,
        "browser_failures": 0,
        "evidence_linked_fail_fingerprints": ["same", "other"],
        "review_reason_codes": {},
    }
    report = xss_performance.aggregate_xss_runs([first, second])
    variant = report["variants"]["v2"]
    assert variant["runs"] == 2
    assert variant["unique_evidence_linked_fails"] == 2
    assert variant["http_transactions"] == 8
    assert variant["evidence_linked_fail_per_100_http_transactions"] == 25.0
    assert variant["browser_failure_rate"] == 0.25
    assert variant["review_reason_codes"] == {"XSS_EVIDENCE_INCOMPLETE": 1}
    assert variant["total_tokens"] == 20


def test_cli_report_loader_preserves_finding_evidence_contract(tmp_path):
    original = _result(
        tmp_path,
        [
            Finding(
                check="stored_xss",
                verdict=Verdict.FAIL,
                title="XSS",
                target="https://site.test/page",
                rationale="observed",
                evidence=(EvidenceRef("http1", note="write", field="/request/url", quote="site"),),
                remediation="escape HTML",
                reason_code="XSS_BROWSER_EXECUTION",
                limitations=("one path",),
                next_checks=("retest",),
            )
        ],
    )
    report_path = tmp_path / "run.json"
    report_path.write_text(JsonReporter().render(original), encoding="utf-8")
    restored = _run_result(report_path)
    assert to_jsonable(restored.findings[0]) == to_jsonable(original.findings[0])
    assert restored.run_id == original.run_id
