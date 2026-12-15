"""Tests for the standalone HTML report generator with bidirectional evidence anchors."""

from __future__ import annotations

import json
import sqlite3
from pathlib import Path

from base_harness.report.html_report import (
    RUN_REPORT_HTML_NAME,
    export_run_dir_html,
    main,
    render_report_html_from_payload,
)


def _sample_report_payload() -> dict:
    return {
        "schema_version": "base-harness-export-1",
        "run_id": "run-html-demo-01",
        "status": "completed",
        "stop_reason": "planner_completed",
        "objective_outcome": "achieved",
        "started_at": "2026-12-15T00:00:00Z",
        "ended_at": "2026-12-15T00:10:00Z",
        "objective": {"objective": "Verify web/API security controls"},
        "final_synthesis": "Found 1 verified SQLi and 1 LLM-assessed header issue.",
        "state": {
            "round_index": 3,
            "intents_executed": 5,
            "steps_used": 24,
            "planner_steps_used": 4,
            "tool_calls_used": 30,
            "planner_tool_calls_used": 0,
        },
        "token_usage": {
            "total": {
                "prompt_tokens": 10000,
                "completion_tokens": 1500,
                "total_tokens": 11500,
                "cached_tokens": 7000,
                "cache_creation_tokens": 1000,
            },
            "planner": {
                "prompt_tokens": 3000,
                "completion_tokens": 500,
                "total_tokens": 3500,
                "cached_tokens": 2000,
                "cache_creation_tokens": 500,
            },
            "workers": {
                "prompt_tokens": 7000,
                "completion_tokens": 1000,
                "total_tokens": 8000,
                "cached_tokens": 5000,
                "cache_creation_tokens": 500,
            },
        },
        "token_usage_by_round": {
            "1": {
                "total": {
                    "prompt_tokens": 4000,
                    "completion_tokens": 600,
                    "total_tokens": 4600,
                    "cached_tokens": 2000,
                },
                "planner": {
                    "prompt_tokens": 1000,
                    "completion_tokens": 200,
                    "total_tokens": 1200,
                    "cached_tokens": 500,
                },
                "workers": {
                    "prompt_tokens": 3000,
                    "completion_tokens": 400,
                    "total_tokens": 3400,
                    "cached_tokens": 1500,
                },
            }
        },
        "vulnerabilities": [
            {
                "vulnerability_id": "v-pass-1",
                "run_id": "run-html-demo-01",
                "intent_id": "intent_pass",
                "status": "open",
                "revalidation_status": "not_run",
                "snapshot_ids": [],
                "assessment": {"assurance_tier": "specialist_verifier"},
                "finding": {
                    "check": "file_download",
                    "verdict": "PASS",
                    "title": "Download path traversal blocked",
                    "target": "https://example.test/api/download",
                    "reason_code": "PATH_TRAVERSAL_BLOCKED",
                    "rationale": "Rejected .. traversal",
                },
            },
            {
                "vulnerability_id": "v-llm-fail-1",
                "run_id": "run-html-demo-01",
                "intent_id": "intent_headers",
                "status": "open",
                "revalidation_status": "not_run",
                "snapshot_ids": ["snap-shared-1"],
                "assessment": {"assurance_tier": "llm_assessed"},
                "finding": {
                    "check": "security_headers",
                    "verdict": "FAIL",
                    "title": "Missing CSP <script>alert(1)</script>",
                    "target": "https://example.test/",
                    "reason_code": "MISSING_CSP",
                    "rationale": "No Content-Security-Policy header observed.",
                    "remediation": "Add strict CSP header.",
                },
            },
            {
                "vulnerability_id": "v-sqli-1",
                "run_id": "run-html-demo-01",
                "intent_id": "intent_sqli",
                "status": "open",
                "revalidation_status": "confirmed",
                "snapshot_ids": ["snap-shared-1", "snap-sqli-2"],
                "assessment": {"assurance_tier": "specialist_verifier"},
                "finding": {
                    "check": "sqli",
                    "verdict": "FAIL",
                    "title": "SQL Injection on search",
                    "target": "https://example.test/api/search?q=1",
                    "reason_code": "BOOLEAN_BLIND_SQLI",
                    "rationale": "Boolean true/false differential confirmed.",
                    "remediation": "Use parameterized queries.",
                },
            },
        ],
        "evidence_snapshots": [
            {
                "snapshot_id": "snap-shared-1",
                "call_id": "call-1",
                "transaction_id": "tx-100",
                "field": "/response/headers",
                "quote": "Server: nginx",
                "masked_transaction": {
                    "request": {
                        "method": "GET",
                        "url": "https://example.test/",
                        "headers": {"Authorization": "Bearer super-secret-token-1234567890"},
                    },
                    "response": {
                        "status": 200,
                        "reason": "OK",
                        "headers": {"Content-Type": "text/html"},
                        "body": {
                            "text": "<html><script>alert('xss')</script></html>",
                            "truncated": False,
                        },
                    },
                },
            },
            {
                "snapshot_id": "snap-sqli-2",
                "call_id": "call-2",
                "transaction_id": "tx-200",
                "field": "/response/body/text",
                "quote": "rows: 5",
                "masked_transaction": {
                    "request": {
                        "method": "GET",
                        "url": "https://example.test/api/search?q=1%27%20OR%201=1--",
                    },
                    "response": {
                        "status": 200,
                        "reason": "OK",
                        "body": {"text": "{\"rows\": 5}", "truncated": False},
                    },
                },
            },
        ],
    }


def _sample_judge_doc() -> dict:
    return {
        "schema_version": "judge-assessment-2",
        "run_id": "run-html-demo-01",
        "summary": {
            "eligible_items": 1,
            "verdicts": {"FAIL": 1, "REVIEW": 0, "PASS": 0},
        },
        "assessments": [
            {
                "item_id": "security_headers_root",
                "check": "security_headers",
                "verdict": "FAIL",
                "confidence": "high",
                "reason_code": "MISSING_HSTS",
                "rationale": "HSTS header absent on root response.",
                "transaction_ids": ["tx-100"],
            }
        ],
    }


def test_bidirectional_evidence_anchors_and_sorting() -> None:
    html_out = render_report_html_from_payload(
        _sample_report_payload(), judge_doc=_sample_judge_doc()
    )

    # Verified FAIL is V-001, LLM FAIL is V-002, PASS is V-003
    pos_v1 = html_out.index('id="vuln-V-001"')
    pos_v2 = html_out.index('id="vuln-V-002"')
    pos_v3 = html_out.index('id="vuln-V-003"')
    assert pos_v1 < pos_v2 < pos_v3
    assert "SQL Injection on search" in html_out[pos_v1:pos_v2]
    assert "Missing CSP" in html_out[pos_v2:pos_v3]

    # Forward anchors from vulnerability table & detail cards -> evidence appendix
    assert 'href="#evidence-E-001" data-from="row-V-001"' in html_out
    assert 'href="#evidence-E-002" data-from="row-V-001"' in html_out
    assert 'href="#evidence-E-001" data-from="vuln-V-001"' in html_out
    assert 'href="#evidence-E-001" data-from="vuln-V-002"' in html_out

    # Evidence cards exist with static back-anchors to ALL referencing vulnerabilities + Judge
    ev1_start = html_out.index('id="evidence-E-001"')
    ev2_start = html_out.index('id="evidence-E-002"')
    ev1_block = html_out[ev1_start:ev2_start]
    assert 'href="#vuln-V-001"' in ev1_block
    assert 'href="#vuln-V-002"' in ev1_block
    assert 'href="#judge-J-001"' in ev1_block
    assert "data-return-btn" in ev1_block

    ev2_block = html_out[ev2_start:]
    assert 'href="#vuln-V-001"' in ev2_block
    assert 'href="#vuln-V-002"' not in ev2_block


def test_xss_escaping_and_secret_masking() -> None:
    html_out = render_report_html_from_payload(_sample_report_payload())

    # Untrusted HTML/JS payloads must be escaped
    assert "<script>alert(1)</script>" not in html_out
    assert "&lt;script&gt;alert(1)&lt;/script&gt;" in html_out
    assert "<script>alert('xss')</script>" not in html_out
    assert "&lt;script&gt;alert(&#x27;xss&#x27;)&lt;/script&gt;" in html_out

    # Bearer secret must never appear in HTML output
    assert "super-secret-token-1234567890" not in html_out


def test_token_usage_section_present() -> None:
    html_out = render_report_html_from_payload(_sample_report_payload())
    assert "LLM 토큰 사용 통계" in html_out
    assert "11,500" in html_out
    assert "R1" in html_out


def test_export_run_dir_html_reads_sqlite_and_judge(tmp_path: Path) -> None:
    run_dir = tmp_path / "run-html-demo-01"
    run_dir.mkdir()
    db_path = run_dir / "run.sqlite3"
    con = sqlite3.connect(db_path)
    try:
        con.execute("CREATE TABLE public_reports (revision INTEGER PRIMARY KEY, json BLOB)")
        con.execute(
            "INSERT INTO public_reports (revision, json) VALUES (?, ?)",
            (0, json.dumps(_sample_report_payload()).encode("utf-8")),
        )
        con.commit()
    finally:
        con.close()

    judge_dir = run_dir / "judge"
    judge_dir.mkdir()
    (judge_dir / "judge_assessment.json").write_text(
        json.dumps(_sample_judge_doc()), encoding="utf-8"
    )

    written = export_run_dir_html(run_dir)
    assert written == run_dir / RUN_REPORT_HTML_NAME
    text = written.read_text(encoding="utf-8")
    assert 'id="evidence-E-001"' in text
    assert 'id="judge-J-001"' in text
    assert 'href="#vuln-V-001"' in text

    # CLI entrypoint works with --run-dir and --out
    custom_out = tmp_path / "custom.html"
    rc = main(["--run-dir", str(run_dir), "--out", str(custom_out)])
    assert rc == 0
    assert custom_out.is_file()
    assert 'id="vuln-V-001"' in custom_out.read_text(encoding="utf-8")
