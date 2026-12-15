"""Tests for the zero-dependency monochrome OOXML (.docx) report generator."""

from __future__ import annotations

import io
import json
import sqlite3
import xml.etree.ElementTree as ET
import zipfile
from pathlib import Path

from base_harness.report.docx_report import (
    RUN_REPORT_DOCX_NAME,
    export_run_dir_docx,
    main,
    render_report_docx_from_payload,
)


def _sample_payload() -> dict:
    return {
        "run_id": "run-docx-demo-01",
        "status": "completed",
        "stop_reason": "planner_completed",
        "objective_outcome": "achieved",
        "started_at": "2026-12-15T00:00:00Z",
        "ended_at": "2026-12-15T00:10:00Z",
        "objective": {"objective": "Verify security controls & headers\x00\x07"},
        "final_synthesis": "Confirmed 1 SQLi finding.",
        "state": {
            "round_index": 2,
            "intents_executed": 3,
            "steps_used": 10,
            "planner_steps_used": 2,
            "tool_calls_used": 12,
            "planner_tool_calls_used": 0,
        },
        "token_usage": {
            "total": {
                "prompt_tokens": 5000,
                "completion_tokens": 800,
                "total_tokens": 5800,
                "cached_tokens": 3000,
            },
            "planner": {
                "prompt_tokens": 1500,
                "completion_tokens": 200,
                "total_tokens": 1700,
                "cached_tokens": 1000,
            },
            "workers": {
                "prompt_tokens": 3500,
                "completion_tokens": 600,
                "total_tokens": 4100,
                "cached_tokens": 2000,
            },
        },
        "vulnerabilities": [
            {
                "vulnerability_id": "v-sqli-1",
                "intent_id": "intent_sqli",
                "status": "open",
                "revalidation_status": "confirmed",
                "snapshot_ids": ["snap-1"],
                "assessment": {"assurance_tier": "specialist_verifier"},
                "finding": {
                    "check": "sqli",
                    "verdict": "FAIL",
                    "title": "SQLi on /api/search <tag>&\"'",
                    "target": "https://example.test/api/search?q=1",
                    "reason_code": "BOOLEAN_BLIND_SQLI",
                    "rationale": "True/false differential confirmed.",
                    "remediation": "Use parameterized queries.",
                },
            }
        ],
        "evidence_snapshots": [
            {
                "snapshot_id": "snap-1",
                "call_id": "call-1",
                "transaction_id": "tx-1",
                "field": "/response/body/text",
                "quote": "rows: 5",
                "masked_transaction": {
                    "request": {
                        "method": "GET",
                        "url": "https://example.test/api/search?q=1",
                        "headers": {"Authorization": "Bearer secret-docx-token-9876543210"},
                    },
                    "response": {
                        "status": 200,
                        "reason": "OK",
                        "body": {"text": "ok\x00\x0b<b>html</b>", "truncated": False},
                    },
                },
            }
        ],
    }


def _sample_judge() -> dict:
    return {
        "schema_version": "judge-assessment-2",
        "run_id": "run-docx-demo-01",
        "summary": {"eligible_items": 1, "verdicts": {"FAIL": 1, "REVIEW": 0, "PASS": 0}},
        "assessments": [
            {
                "item_id": "security_headers_root",
                "check": "security_headers",
                "verdict": "FAIL",
                "confidence": "high",
                "reason_code": "MISSING_HSTS",
                "rationale": "HSTS missing.",
                "transaction_ids": ["tx-1"],
            }
        ],
    }


def test_docx_valid_ooxml_xml_and_masking() -> None:
    raw = render_report_docx_from_payload(_sample_payload(), judge_doc=_sample_judge())
    with zipfile.ZipFile(io.BytesIO(raw), "r") as zf:
        names = set(zf.namelist())
        assert {
            "[Content_Types].xml",
            "_rels/.rels",
            "word/_rels/document.xml.rels",
            "word/styles.xml",
            "word/document.xml",
        } <= names
        for name in names:
            ET.fromstring(zf.read(name))
        doc_xml = zf.read("word/document.xml").decode("utf-8")

    assert "run-docx-demo-01" in doc_xml
    assert "V-001" in doc_xml
    assert "[E-001]" in doc_xml
    assert "J-001" in doc_xml
    assert "5,800" in doc_xml
    assert "secret-docx-token-9876543210" not in doc_xml
    # Long rows such as 점검 목표 must allow page splitting (no <w:cantSplit/> on that row).
    root = ET.fromstring(doc_xml)
    ns = {"w": "http://schemas.openxmlformats.org/wordprocessingml/2006/main"}
    obj_rows = [
        tr for tr in root.findall(".//w:tr", ns)
        if "점검 목표" in "".join(tr.itertext())
    ]
    assert len(obj_rows) == 1
    assert obj_rows[0].find("w:trPr/w:cantSplit", ns) is None


def test_export_run_dir_docx_and_cli(tmp_path: Path) -> None:
    run_dir = tmp_path / "run-docx-demo-01"
    run_dir.mkdir()
    con = sqlite3.connect(run_dir / "run.sqlite3")
    try:
        con.execute("CREATE TABLE public_reports (revision INTEGER PRIMARY KEY, json BLOB)")
        con.execute(
            "INSERT INTO public_reports (revision, json) VALUES (?, ?)",
            (0, json.dumps(_sample_payload()).encode("utf-8")),
        )
        con.commit()
    finally:
        con.close()

    judge_dir = run_dir / "judge"
    judge_dir.mkdir()
    (judge_dir / "judge_assessment.json").write_text(
        json.dumps(_sample_judge()), encoding="utf-8"
    )

    written = export_run_dir_docx(run_dir)
    assert written == run_dir / RUN_REPORT_DOCX_NAME
    with zipfile.ZipFile(written, "r") as zf:
        ET.fromstring(zf.read("word/document.xml"))

    custom = tmp_path / "out.docx"
    assert main(["--run-dir", str(run_dir), "--out", str(custom)]) == 0
    assert custom.is_file()
