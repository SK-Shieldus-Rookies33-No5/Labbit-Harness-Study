"""A passive SPA input/link lead is published as REVIEW, never as a Finding."""

from __future__ import annotations

import json
from dataclasses import replace
from pathlib import Path

import pytest

from base_harness.app import _ForwardingEventSink, _summarize_worker, _write_engine_reports
from base_harness.report.exporter import render_report_json, render_report_markdown
from base_harness.report.xss_document_link_leads import (
    project_document_link_input_leads,
    public_document_link_review_candidates,
)
from base_harness.run_db import NAME, RunDB, _decode_public_run_result
from base_harness.traffic import TrafficStore
from base_harness.types import (
    EngineRunResult,
    EngineStopReason,
    EventType,
    ExplorationState,
    IntentTask,
    ObjectiveSpec,
    RunLifecycleStatus,
    RunResult,
    StopReason,
    ToolResult,
    ToolStatus,
)

CALL = "call_" + "a" * 32
WORKER = "b" * 32
URL = "https://bank.example.test/api/notices/public-1/print"
DISPLAY = "https://bank.example.test/#/support/notices/public-1"
SECRET = "top-secret-query-value"


def observation() -> dict:
    return {
        "surface_call_id": CALL,
        "display_url": DISPLAY,
        "surface_status": "OBSERVED",
        "status": "OBSERVED",
        "document_links": [{
            "anchor_index": 11,
            "document_url": URL,
            "query_keys": ["accent"],
            "exact_href_sha256": "1" * 64,
            "requires_repeat_safe_approval": True,
            "raw_href": URL + "?accent=" + SECRET,
        }],
        "document_link_input_changes": [{
            "input_index": 0,
            "input_signature": "2" * 64,
            "anchor_index": 11,
            "document_url": URL,
            "query_keys": ["caption", "accent"],
            "changed_query_key": "caption",
            "before_href_sha256": "1" * 64,
            "after_href_sha256": "3" * 64,
            "requires_repeat_safe_approval": True,
            "raw_href": URL + "?caption=" + SECRET,
        }],
    }


def tool_result(document: dict | None = None, **overrides) -> ToolResult:
    return ToolResult(
        call_id=CALL,
        name=overrides.get("name", "xss_spa_inspect"),
        status=overrides.get("status", ToolStatus.OK),
        content=json.dumps(document or observation()),
        synthetic=overrides.get("synthetic", False),
        truncated=overrides.get("truncated", False),
    )


def test_public_projection_keeps_only_verified_link_input_fields() -> None:
    leads = project_document_link_input_leads(tool_result())
    assert len(leads) == 1
    assert leads[0].surface_call_id == CALL
    assert leads[0].document_url == URL
    assert leads[0].changed_query_key == "caption"
    assert leads[0].input_index == 0
    assert leads[0].requires_repeat_safe_approval is True
    assert SECRET not in repr(leads)
    assert "raw_href" not in repr(leads)


@pytest.mark.parametrize("mutation", [
    lambda d: d.update(surface_call_id="call_" + "f" * 32),
    lambda d: d["document_links"][0].update(document_url=URL + "?token=" + SECRET),
    lambda d: d["document_links"][0].update(
        document_url="https://other.example.test/api/notices/public-1/print"
    ),
    lambda d: d["document_links"][0].update(
        document_url="https://bank.example.test/api/notices/123456789012/print"
    ),
    lambda d: d["document_link_input_changes"][0].update(before_href_sha256="4" * 64),
    lambda d: d["document_link_input_changes"][0].update(changed_query_key="access_token"),
    lambda d: d["document_link_input_changes"][0].update(
        requires_repeat_safe_approval=False
    ),
])
def test_rejects_unbound_or_sensitive_leads(mutation) -> None:
    document = observation()
    mutation(document)
    assert project_document_link_input_leads(tool_result(document)) == ()


@pytest.mark.parametrize("overrides", [
    {"name": "http_request"},
    {"status": ToolStatus.ERROR},
    {"synthetic": True},
    {"truncated": True},
])
def test_rejects_other_failed_or_synthetic_tool_results(overrides: dict) -> None:
    assert project_document_link_input_leads(tool_result(**overrides)) == ()


def _run_with_worker_lead() -> EngineRunResult:
    sink = _ForwardingEventSink(None, WORKER, None)
    sink.capture_tool_result(tool_result(), None, None)
    intent = IntentTask(
        id="notice-detail", intent="Observe detail", task="Observe detail",
        instructions="", tools=("xss_spa_inspect",), max_steps=2, max_tool_calls=1,
        profile_id="xss_proof",
    )
    worker = RunResult(
        run_id=WORKER, task=intent.task, stop_reason=StopReason.COMPLETED,
        final_text="", findings=(), steps=2, tool_calls=1,
        started_at="2026-12-04T00:00:00+00:00",
        ended_at="2026-12-04T00:00:01+00:00",
    )
    records = [
        {"run_id": WORKER, "event": EventType.TOOL_CALL.value, "data": {
            "call_id": CALL, "name": "xss_spa_inspect", "arguments": {},
        }},
        {"run_id": WORKER, "event": EventType.TOOL_RESULT.value, "data": {
            "call_id": CALL, "name": "xss_spa_inspect", "status": "ok",
            "synthetic": False, "preview": "{... [truncated]",
        }},
    ]
    summary = _summarize_worker(
        intent=intent, worker_run_id=WORKER, round_index=1, result=worker,
        records=records, masked_transactions={},
        document_link_input_leads=sink.document_link_input_leads,
    )
    assert summary.evidence_ids == (CALL,)
    assert len(summary.document_link_input_leads) == 1
    return EngineRunResult(
        run_id="run-document-lead", objective=ObjectiveSpec("Inspect XSS"),
        status=RunLifecycleStatus.COMPLETED,
        stop_reason=EngineStopReason.PLANNER_COMPLETED,
        state=ExplorationState(run_id="run-document-lead", summaries=(summary,)),
    )


def test_published_json_and_markdown_show_review_lead_without_finding() -> None:
    result = _run_with_worker_lead()
    json_bytes = render_report_json(result)
    markdown = render_report_markdown(result)
    published = json.loads(json_bytes)
    assert published["summary"]["confirmed_findings"] == 0
    assert published["summary"]["review_findings"] == 0
    assert published["vulnerabilities"] == []
    assert published["xss_document_link_review_candidates"] == [{
        "status": "REVIEW",
        "reason_code": "XSS_DOCUMENT_LINK_INPUT_UNVERIFIED",
        "intent_id": "notice-detail", "worker_run_id": WORKER,
        "surface_call_id": CALL, "evidence_call_id": CALL,
        "document_url": URL, "changed_query_key": "caption",
        "input_index": 0, "requires_repeat_safe_approval": True,
    }]
    assert published["state"]["summaries"][0]["document_link_input_leads"] == [{
        "surface_call_id": CALL,
        "document_url": URL,
        "changed_query_key": "caption",
        "input_index": 0,
        "requires_repeat_safe_approval": True,
    }]
    assert "취약점 판정 아님" in markdown
    assert "정확한 반복 안전 GET 별도 승인 필요" in markdown
    assert "추가 확인 필요 (REVIEW):** 0" in markdown
    assert render_report_json(result) == json_bytes
    assert render_report_markdown(result) == markdown
    for public in (json_bytes, markdown):
        assert SECRET not in public
        assert "raw_href" not in public
        assert "?caption=" not in public


def test_manual_unbound_summary_lead_cannot_leak_to_reports() -> None:
    result = _run_with_worker_lead()
    summary = result.state.summaries[0]
    bad = replace(
        summary.document_link_input_leads[0],
        document_url=URL + "?token=" + SECRET,
    )
    unsafe = replace(
        result,
        state=replace(result.state, summaries=(replace(
            summary, document_link_input_leads=(bad,),
        ),)),
    )
    json_bytes = render_report_json(unsafe)
    markdown = render_report_markdown(unsafe)
    assert "xss_document_link_review_candidates" not in json_bytes
    assert "XSS 문서 링크 입력 후보" not in markdown
    assert SECRET not in json_bytes + markdown


def test_lead_requires_the_same_successful_surface_call() -> None:
    result = _run_with_worker_lead()
    summary = result.state.summaries[0]
    unbound = replace(summary, evidence_ids=())
    altered = replace(result, state=replace(result.state, summaries=(unbound,)))
    assert "xss_document_link_review_candidates" not in render_report_json(altered)
    assert "XSS 문서 링크 입력 후보" not in render_report_markdown(altered)


def test_before_without_projected_lead_and_after_with_lead_are_distinct() -> None:
    after = _run_with_worker_lead()
    summary = after.state.summaries[0]
    before = replace(after, state=replace(
        after.state,
        summaries=(replace(summary, document_link_input_leads=()),),
    ))
    old = json.loads(render_report_json(before))
    new = json.loads(render_report_json(after))
    assert "xss_document_link_review_candidates" not in old
    assert new["xss_document_link_review_candidates"][0]["changed_query_key"] == "caption"
    assert old["summary"] == new["summary"]
    assert old["vulnerabilities"] == new["vulnerabilities"] == []


def test_closed_sqlite_publication_preserves_review_lead(tmp_path: Path) -> None:
    result = _run_with_worker_lead()
    original_dir = tmp_path / "original" / result.run_id
    original_dir.mkdir(parents=True)
    source_db = original_dir / NAME
    with TrafficStore(source_db):
        pass
    _write_engine_reports(result, original_dir)
    original = RunDB(source_db)
    expected_json = original.report(result.run_id, "json", 0)
    expected_markdown = original.report(result.run_id, "markdown", 0)
    expected = json.loads(expected_json)
    assert expected["xss_document_link_review_candidates"][0]["changed_query_key"] == "caption"

    detached_dir = tmp_path / "detached"
    detached_dir.mkdir()
    detached_db = detached_dir / NAME
    original.backup(detached_db)
    restored = RunDB(detached_db)
    assert restored.report(result.run_id, "json", 0) == expected_json
    assert restored.report(result.run_id, "markdown", 0) == expected_markdown
    restored_result = _decode_public_run_result(
        json.loads(restored.report(result.run_id, "json", 0)), result.run_id, detached_db
    )
    assert public_document_link_review_candidates(restored_result) == (
        expected["xss_document_link_review_candidates"]
    )
    assert (
        json.loads(render_report_json(restored_result))["xss_document_link_review_candidates"]
        == expected["xss_document_link_review_candidates"]
    )
