"""Tests for `DefaultRunExporter`: CSV/Evidence ZIP exports, redaction, path safety, and seams."""

from __future__ import annotations

import csv
import hashlib
import io
import json
import zipfile
from dataclasses import dataclass, replace
from pathlib import Path

import pytest

from base_harness.app import Harness
from base_harness.config import HarnessConfig
from base_harness.engine import RunManager
from base_harness.model import ScriptedClient
from base_harness.protocols import RunExporter
from base_harness.report.exporter import (
    CSV_COLUMNS,
    EXPORT_SCHEMA_VERSION,
    MASK,
    DefaultRunExporter,
    ExportError,
    ExportOperationResult,
    atomic_write_bytes,
    build_evidence_zip_bytes,
    render_http_evidence_lines,
    render_report_markdown,
    render_vulnerabilities_csv,
    sanitize_csv_cell,
    sanitize_zip_token,
    validate_zip_member_name,
)
from base_harness.types import (
    EngineRunResult,
    EngineStopReason,
    EvidenceRef,
    EvidenceSnapshot,
    ExplorationState,
    ExportArtifact,
    ExportFormat,
    Finding,
    FinishReason,
    IntentExecutionSummary,
    Message,
    ModelResponse,
    ObjectiveSpec,
    RevalidationStatus,
    RunConstraints,
    RunLifecycleStatus,
    RunResult,
    ScopeSpec,
    StopReason,
    Verdict,
    VulnerabilityRecord,
    VulnerabilityStatus,
    WorkerExecutionArtifact,
)


def _sample_result(
    tmp_path: Path,
    *,
    vuln_id: str = "vuln-1",
    snap_id: str = "snap-1",
    title: str = "Reflected secret & missing header",
    rationale: str = "Observed Authorization: Bearer super-secret-jwt and token=abc123",
    quote: str = '{"access_token": "jwt-payload-secret", "ok": true}',
) -> EngineRunResult:
    secret_raw_log = tmp_path / "raw-events-secret.jsonl"
    secret_raw_log.write_text('{"raw_secret":"DO_NOT_EXPORT_RAW_LOG"}\n', encoding="utf-8")
    secret_tx_log = tmp_path / "raw-tx-secret.jsonl"
    secret_tx_log.write_text('{"raw_tx":"DO_NOT_EXPORT_RAW_TX"}\n', encoding="utf-8")

    finding = Finding(
        check="security-headers",
        verdict=Verdict.FAIL,
        title=title,
        target="https://user:topsecret@127.0.0.1:8080/items?api_key=leakkey99&page=2",
        rationale=rationale,
        evidence=(
            EvidenceRef(
                call_id="call-1",
                note="Cookie: session=cookie-secret-val",
                field="/response/body/text",
                quote=quote,
            ),
        ),
        remediation="Set Secure and HttpOnly; never echo tokens",
        reason_code="HDR_MISSING",
        missing_evidence=("CSP header check",),
        limitations=("Single endpoint",),
        next_checks=("Verify /admin",),
    )
    vuln = VulnerabilityRecord(
        vulnerability_id=vuln_id,
        run_id="run-exp-1",
        intent_id="intent-1",
        worker_run_id="worker-1",
        finding=finding,
        status=VulnerabilityStatus.OPEN,
        revalidation_status=RevalidationStatus.NOT_RUN,
        snapshot_ids=(snap_id,),
    )
    snapshot = EvidenceSnapshot(
        snapshot_id=snap_id,
        run_id="run-exp-1",
        intent_id="intent-1",
        worker_run_id="worker-1",
        call_id="call-1",
        transaction_id="tx-1",
        finding_check="security-headers",
        finding_target="https://user:topsecret@127.0.0.1:8080/items?token=leak99",
        note="Authorization: Bearer raw-snapshot-bearer",
        field="/response/body/text",
        quote='{"password": "pw-secret-value"}',
        masked_transaction={
            "transaction_id": "tx-1",
            "request": {
                "method": "GET",
                "url": "https://user:pw@127.0.0.1:8080/items?access_token=tok123&safe=1",
                "headers": [
                    {"name": "Authorization", "value": "Bearer header-secret-123"},
                    {"name": "X-API-Key", "value": "api-secret-456"},
                ],
            },
            "response": {
                "status_code": 200,
                "headers": [
                    {"name": "Set-Cookie", "value": "sid=cookie-secret-789; HttpOnly; Path=/"},
                ],
                "body": {"text": '{"client_secret": "body-secret-000", "status": "ok"}'},
            },
        },
    )
    worker_res = RunResult(
        run_id="worker-1",
        task="Inspect items",
        stop_reason=StopReason.COMPLETED,
        final_text="Checked with Authorization: Bearer worker-secret",
        findings=(finding,),
        steps=1,
        tool_calls=1,
        started_at="2026-11-17T00:00:00+00:00",
        ended_at="2026-11-17T00:00:01+00:00",
        log_path=str(secret_raw_log),
    )
    summary = IntentExecutionSummary(
        intent_id="intent-1",
        worker_run_id="worker-1",
        round_index=1,
        intent="Inspect headers",
        target="http://127.0.0.1:8080/items",
        stop_reason=StopReason.COMPLETED,
        final_text="Found missing header",
        steps=1,
        tool_calls=1,
        findings=(finding,),
        progressed=True,
    )
    worker_art = WorkerExecutionArtifact(
        intent_id="intent-1",
        worker_run_id="worker-1",
        result=worker_res,
        log_path=str(secret_raw_log),
        transactions_path=str(secret_tx_log),
        reports={"json": str(tmp_path / "worker.json")},
        summary=summary,
    )
    state = ExplorationState(
        run_id="run-exp-1",
        round_index=1,
        steps_used=2,
        tool_calls_used=1,
        intents_executed=1,
        summaries=(summary,),
        findings=(finding,),
    )
    return EngineRunResult(
        run_id="run-exp-1",
        objective=ObjectiveSpec(
            "Inspect API with token=obj-secret",
            scope=ScopeSpec(allowed_hosts=("127.0.0.1:8080",)),
            constraints=RunConstraints(max_rounds=2),
        ),
        status=RunLifecycleStatus.COMPLETED,
        stop_reason=EngineStopReason.PLANNER_COMPLETED,
        state=state,
        vulnerabilities=(vuln,),
        evidence_snapshots=(snapshot,),
        worker_artifacts={"intent-1": worker_art},
        events_path=str(secret_raw_log),
        reports={"json": str(tmp_path / "run.report.json")},
        started_at="2026-11-17T00:00:00+00:00",
        ended_at="2026-11-17T00:00:02+00:00",
    )


def test_initial_engine_markdown_shows_bound_http_below_verdict(tmp_path: Path) -> None:
    result = _sample_result(tmp_path)
    snapshot = replace(
        result.evidence_snapshots[0], finding_target=result.vulnerabilities[0].finding.target
    )
    result = replace(result, evidence_snapshots=(snapshot,))
    markdown = render_report_markdown(result)
    assert markdown.index("[FAIL]") < markdown.index("저장된 HTTP 증거:")
    assert r"snap-1: GET https://\[masked\]@127.0.0.1:8080/items" in markdown
    assert "→ 200" in markdown
    assert "근거 필드 /response/body/text: 확인 불가" in markdown
    assert "응답 본문:" not in markdown
    assert "client" not in markdown
    for secret in ("topsecret", "tok123", "body-secret-000", "pw-secret-value"):
        assert secret not in markdown

    missing = replace(result, evidence_snapshots=())
    assert "snap-1: 저장된 HTTP 기록 없음" in render_report_markdown(missing)


def test_engine_markdown_escapes_binary_controls_in_http_evidence(tmp_path: Path) -> None:
    result = _sample_result(tmp_path)
    snapshot = replace(
        result.evidence_snapshots[0],
        finding_target=result.vulnerabilities[0].finding.target,
        field="",
        quote="",
        masked_transaction={
            "request": {"method": "GET", "url": "https://example.test/report"},
            "response": {"status": 200, "body": {"text": "PK\x03\x04\x00\x7f"}},
        },
    )
    markdown = render_report_markdown(replace(result, evidence_snapshots=(snapshot,)))
    assert r"응답 본문: PK\x03\x04\x00\x7f" in markdown
    assert not any(ch in markdown for ch in "\x00\x03\x04\x7f")


@pytest.mark.parametrize(
    ("field", "quote", "body", "expected"),
    [
        ("/response/body/text", "<가>\x03", "LEFT <가>\x03 RIGHT", "공개 기록에서 확인 · &lt;가&gt;\\x03"),
        ("/response/body/text", "MATCH", "LEFT MATCH MATCH RIGHT", "확인 불가"),
        ("/response/body/text", "[masked]", "LEFT [masked] RIGHT", "확인 불가"),
        ("/response/status", "", "LEFT RIGHT", "201"),
        ("/response/body/text", "", "LEFT RIGHT", "공개 필드 관측됨 (수집 중 잘림)"),
        ("/response/body", "", "LEFT RIGHT", "공개 필드 관측됨"),
        ("/response/absent", "", "LEFT RIGHT", "확인 불가"),
        ("/response/other~2field", "", "LEFT RIGHT", "확인 불가"),
        ("", "NO-FIELD", "LEFT RIGHT", "확인 불가"),
    ],
)
def test_engine_markdown_only_displays_selected_public_evidence(
    tmp_path, field, quote, body, expected
):
    result = _sample_result(tmp_path)
    snapshot = replace(
        result.evidence_snapshots[0],
        finding_target=result.vulnerabilities[0].finding.target,
        field=field,
        quote=quote,
        masked_transaction={
            "request": {"method": "POST", "url": "https://example.test/",
                        "body": {"text": "OTHER-BODY"}},
            "response": {"status": 201, "other~2field": "OTHER-FIELD",
                         "body": {"text": body, "truncated": not quote}},
        },
    )
    markdown = render_report_markdown(replace(result, evidence_snapshots=(snapshot,)))
    assert "POST https://example.test/ → 201" in markdown
    assert f"근거 필드 {field or '미지정'}: {expected}\n" in markdown
    for marker in ("LEFT", "RIGHT", "OTHER-BODY", "OTHER-FIELD", "NO-FIELD", "\x03"):
        assert marker not in markdown


def test_markdown_does_not_use_another_occurrence_when_explicit_span_mismatches():
    tx = {
        "request": {"method": "GET", "url": "https://example.test/"},
        "response": {"status": 200, "body": {"text": "LEFT MATCH RIGHT"}},
    }
    lines = render_http_evidence_lines(
        "citation",
        tx,
        field="/response/body/text",
        quote="MATCH",
        quote_span={"unit": "codepoint", "source": "explicit", "start": 0, "end": 5},
    )
    assert lines == [
        "  - citation: GET https://example.test/ → 200",
        "    - 근거 필드 /response/body/text: 확인 불가",
    ]


def test_exporter_protocol_formats_and_structured_result(tmp_path: Path):
    exporter = DefaultRunExporter()
    assert isinstance(exporter, RunExporter)
    assert exporter.supported_formats() == (
        ExportFormat.CSV,
        ExportFormat.EVIDENCE_ZIP,
        ExportFormat.JSON,
        ExportFormat.MARKDOWN,
    )

    result = _sample_result(tmp_path)
    out_dir = tmp_path / "exports"

    csv_op = exporter.export_detailed(result, ExportFormat.CSV, out_dir)
    assert isinstance(csv_op, ExportOperationResult)
    assert isinstance(csv_op.artifact, ExportArtifact)
    assert csv_op.artifact.format is ExportFormat.CSV
    assert Path(csv_op.artifact.path).exists()
    assert csv_op.vulnerability_count == 1
    assert csv_op.snapshot_count == 1
    assert csv_op.sha256 == hashlib.sha256(Path(csv_op.artifact.path).read_bytes()).hexdigest()

    json_op = exporter.export_detailed(result, ExportFormat.JSON, out_dir)
    markdown_op = exporter.export_detailed(result, ExportFormat.MARKDOWN, out_dir)
    assert Path(json_op.artifact.path).name == "run-report.json"
    assert Path(markdown_op.artifact.path).name == "run-report.md"
    assert Path(markdown_op.artifact.path).read_text(encoding="utf-8").startswith(
        "# 반복 탐색 보고서\n"
    )
    assert json.loads(Path(json_op.artifact.path).read_text(encoding="utf-8"))["run_id"] == (
        result.run_id
    )

    csv_only = DefaultRunExporter(formats=(ExportFormat.CSV,))
    assert csv_only.supported_formats() == (ExportFormat.CSV,)
    with pytest.raises(NotImplementedError):
        csv_only.export(result, ExportFormat.EVIDENCE_ZIP, out_dir)


def test_csv_formula_injection_defense_and_redaction(tmp_path: Path):
    dangerous = [
        "=cmd|'/C calc'!A0",
        "+SUM(A1:A2)",
        "-1+1",
        "@SUM(1,2)",
        "\t=1+1",
        "\r=1+1",
        "\n=1+1",
        "   =HYPERLINK(\"http://evil\")",
    ]
    for sample in dangerous:
        cleaned = sanitize_csv_cell(sample)
        assert cleaned.startswith("'"), f"expected leading quote for {sample!r}, got {cleaned!r}"

    # Mid-string dashes must remain unmodified.
    assert sanitize_csv_cell("Missing CSP - low risk") == "Missing CSP - low risk"

    result = _sample_result(
        tmp_path,
        title="=HYPERLINK(\"http://evil\",\"click\")",
        rationale="-2+3; Authorization: Bearer top-secret-bearer; api_key=secret_key_val",
    )
    csv_text, rows = render_vulnerabilities_csv(result)
    parsed_rows = list(csv.reader(io.StringIO(csv_text)))
    assert tuple(parsed_rows[0]) == CSV_COLUMNS
    assert len(parsed_rows) == 2
    assert len(rows) == 1
    row_map = dict(zip(CSV_COLUMNS, parsed_rows[1], strict=True))
    assert row_map["title"].startswith("'=")
    assert row_map["rationale"].startswith("'-")

    # No raw secrets in CSV.
    for secret in (
        "super-secret-jwt",
        "top-secret-bearer",
        "secret_key_val",
        "jwt-payload-secret",
        "cookie-secret-val",
        "topsecret",
        "leakkey99",
        "DO_NOT_EXPORT_RAW_LOG",
    ):
        assert secret not in csv_text
    assert MASK in csv_text
    assert "page=2" in row_map["target"]


def test_evidence_zip_deterministic_structure_redaction_and_safe_member_names(tmp_path: Path):
    malicious_res = _sample_result(
        tmp_path,
        vuln_id="../../etc/passwd",
        snap_id="..\\..\\Windows\\system32\\config",
    )
    zip_bytes_1, manifest_1 = build_evidence_zip_bytes(malicious_res)
    zip_bytes_2, manifest_2 = build_evidence_zip_bytes(malicious_res)
    assert zip_bytes_1 == zip_bytes_2
    assert manifest_1 == manifest_2
    assert manifest_1.schema_version == EXPORT_SCHEMA_VERSION

    with zipfile.ZipFile(io.BytesIO(zip_bytes_1), mode="r") as zf:
        names = zf.namelist()
        assert names == [
            "vulnerabilities.csv",
            "vulnerabilities.json",
            "vulnerabilities/0001_etc_passwd.json",
            "evidence/0001_Windows_system32_config.json",
            "manifest.json",
        ]
        for name in names:
            validate_zip_member_name(name)
            assert ".." not in name
            assert not name.startswith("/")

        manifest_doc = json.loads(zf.read("manifest.json").decode("utf-8"))
        assert manifest_doc["run_id"] == "run-exp-1"
        assert manifest_doc["vulnerability_count"] == 1
        assert manifest_doc["snapshot_count"] == 1
        assert manifest_doc["objective_outcome"] == manifest_1.objective_outcome
        assert manifest_1.objective_outcome == malicious_res.objective_outcome.value
        assert "obj-secret" not in manifest_doc["objective"]
        for member_meta in manifest_doc["members"]:
            member_bytes = zf.read(member_meta["arcname"])
            assert len(member_bytes) == member_meta["size_bytes"]
            assert hashlib.sha256(member_bytes).hexdigest() == member_meta["sha256"]

        vulnerabilities = json.loads(zf.read("vulnerabilities.json"))
        member_vulnerability = json.loads(zf.read("vulnerabilities/0001_etc_passwd.json"))
        csv_rows = list(csv.DictReader(io.StringIO(zf.read("vulnerabilities.csv").decode("utf-8"))))
        assert vulnerabilities == [member_vulnerability]
        assert len(csv_rows) == 1
        assert {row["run_id"] for row in csv_rows} == {manifest_doc["run_id"]}
        assert csv_rows[0]["vulnerability_id"] == member_vulnerability["vulnerability_id"]
        assert member_vulnerability["vulnerability_id"] == "../../etc/passwd"
        assert csv_rows[0]["evidence_call_ids"] == "call-1"

        evidence_doc = json.loads(
            zf.read("evidence/0001_Windows_system32_config.json").decode("utf-8")
        )
        assert member_vulnerability["snapshot_ids"] == [evidence_doc["snapshot_id"]]
        assert csv_rows[0]["snapshot_ids"] == evidence_doc["snapshot_id"] == r"..\..\Windows\system32\config"
        assert evidence_doc["transaction_id"] == "tx-1"
        assert member_vulnerability["run_id"] == evidence_doc["run_id"] == "run-exp-1"
        assert evidence_doc["call_id"] == "call-1"
        evidence_raw = json.dumps(evidence_doc)
        for secret in (
            "raw-snapshot-bearer",
            "pw-secret-value",
            "header-secret-123",
            "api-secret-456",
            "cookie-secret-789",
            "body-secret-000",
            "tok123",
            "leak99",
            "topsecret",
            "DO_NOT_EXPORT_RAW_LOG",
            "DO_NOT_EXPORT_RAW_TX",
        ):
            assert secret not in evidence_raw
        # Set-Cookie cookie name and attributes preserved while value is masked.
        resp_headers = evidence_doc["masked_transaction"]["response"]["headers"]
        assert resp_headers[0]["value"] == f"sid={MASK}; HttpOnly; Path=/"
        assert "safe=1" in evidence_doc["masked_transaction"]["request"]["url"]


def test_path_defense_cross_run_isolation_and_atomic_write(tmp_path: Path):
    assert sanitize_zip_token("../../../etc/shadow", "fallback") == "etc_shadow"
    assert sanitize_zip_token("...", "fallback") == "fallback"
    for bad in ("", "/etc/passwd", "C:\\temp\\a", "a\\b", "a/../b", "a/./b", "bad\x00name"):
        with pytest.raises(ExportError):
            validate_zip_member_name(bad)

    base = _sample_result(tmp_path)
    bad_vuln = replace(base.vulnerabilities[0], run_id="other-run")
    with pytest.raises(ExportError, match="cross-run"):
        render_vulnerabilities_csv(replace(base, vulnerabilities=(bad_vuln,)))

    bad_snap = replace(base.evidence_snapshots[0], run_id="other-run")
    with pytest.raises(ExportError, match="cross-run"):
        build_evidence_zip_bytes(replace(base, evidence_snapshots=(bad_snap,)))

    # Reject symlink export directory and symlink export target.
    real_dir = tmp_path / "real_out"
    real_dir.mkdir()
    link_dir = tmp_path / "link_out"
    link_dir.symlink_to(real_dir)
    with pytest.raises(ExportError, match="symlink"):
        atomic_write_bytes(link_dir, "out.csv", b"a,b\n")

    target_link = real_dir / "out.csv"
    secret_target = tmp_path / "secret.txt"
    secret_target.write_text("sensitive", encoding="utf-8")
    target_link.symlink_to(secret_target)
    with pytest.raises(ExportError, match="symlink"):
        atomic_write_bytes(real_dir, "out.csv", b"a,b\n")
    assert secret_target.read_text(encoding="utf-8") == "sensitive"

    with pytest.raises(ExportError, match="unsafe export filename"):
        atomic_write_bytes(real_dir, "../escape.csv", b"a,b\n")

    # Verify JSON and Markdown exports strip raw host paths and secrets.
    exporter = DefaultRunExporter()
    json_art = exporter.export(base, ExportFormat.JSON, real_dir)
    md_art = exporter.export(base, ExportFormat.MARKDOWN, real_dir)
    json_text = Path(json_art.path).read_text(encoding="utf-8")
    md_text = Path(md_art.path).read_text(encoding="utf-8")
    for forbidden in (
        "raw-events-secret.jsonl",
        "raw-tx-secret.jsonl",
        "DO_NOT_EXPORT_RAW_LOG",
        "DO_NOT_EXPORT_RAW_TX",
        "super-secret-jwt",
        "worker-secret",
    ):
        assert forbidden not in json_text
        assert forbidden not in md_text


def test_revision_seam_and_run_manager_integration(tmp_path: Path):
    @dataclass(frozen=True)
    class _RevisionWrapper:
        result: EngineRunResult
        revision: int = 2

    base = _sample_result(tmp_path)
    revised_vuln = replace(
        base.vulnerabilities[0], revalidation_status=RevalidationStatus.CONFIRMED
    )
    revised = replace(base, vulnerabilities=(revised_vuln,))

    exporter = DefaultRunExporter(
        result_resolver=lambda r: replace(r, vulnerabilities=(revised_vuln,))
    )
    out_dir = tmp_path / "seam"
    csv_art = exporter.export(base, ExportFormat.CSV, out_dir)
    assert "confirmed" in Path(csv_art.path).read_text(encoding="utf-8")

    plain_exporter = DefaultRunExporter()
    op = plain_exporter.export_detailed(
        _RevisionWrapper(result=revised), ExportFormat.EVIDENCE_ZIP, out_dir
    )
    with zipfile.ZipFile(op.artifact.path, mode="r") as zf:
        vulns = json.loads(zf.read("vulnerabilities.json").decode("utf-8"))
        assert vulns[0]["revalidation_status"] == "confirmed"

    mismatched = replace(revised, run_id="different-run")
    with pytest.raises(ExportError, match="does not match"):
        plain_exporter.export(base, ExportFormat.CSV, out_dir, revised_result=mismatched)

    # Wire DefaultRunExporter into RunManager directly.
    decision = json.dumps({"action": "complete", "proposed_outcome": "achieved",
        "summary": "done", "intents": []})
    harness = Harness(
        HarnessConfig(log_dir=tmp_path / "mgr"),
        model=ScriptedClient([ModelResponse(Message("assistant", decision), FinishReason.STOP)]),
        tools=[],
    )
    base_mgr = harness.create_manager(exporter=DefaultRunExporter())
    try:
        assert isinstance(base_mgr, RunManager)
        snap = base_mgr.start_run("Export check", run_id="mgr_exp_1")
        assert snap.status is RunLifecycleStatus.COMPLETED
        csv_export = base_mgr.export_run("mgr_exp_1", ExportFormat.CSV)
        zip_export = base_mgr.export_run("mgr_exp_1", ExportFormat.EVIDENCE_ZIP)
        assert Path(csv_export.path).is_file()
        assert Path(zip_export.path).is_file()
    finally:
        base_mgr.shutdown()


def test_run_report_markdown_shows_budget_stop_handoff_summary(tmp_path: Path) -> None:
    """A worker stopped by max_tool_calls hands its wrap-up text to run-report.md."""
    result = _sample_result(tmp_path)
    base = result.state.summaries[0]
    handoff = (
        "max_tool_calls 도달. 확인: call-1 번들에서 /board/list 경로 확인.\n"
        "남은 일: /board/view 검색을 offset=8159 부터 계속."
    )
    stopped = replace(
        base, intent_id="bundle_routes", stop_reason=StopReason.MAX_TOOL_CALLS,
        final_text=handoff,
    )
    long_text = replace(base, intent_id="long", final_text="가" * 450)
    empty = replace(base, intent_id="empty", final_text="  ")
    result = replace(
        result,
        state=replace(result.state, summaries=(base, stopped, long_text, empty)),
    )
    markdown = render_report_markdown(result)
    section = markdown.split("## 작업별 요약", 1)[1]
    assert (
        "- 라운드 1 `bundle_routes` (max_tool_calls): max_tool_calls 도달. 확인: call-1 번들에서 "
        "/board/list 경로 확인.<br>남은 일: /board/view 검색을 offset=8159 부터 계속."
    ) in section
    assert "- 라운드 1 `intent-1` (completed): Found missing header" in section
    assert f"`long` (completed): {'가' * 400}…" in section
    assert "`empty` (completed): 요약 없음" in section
    # The worker's free text still passes through output redaction.
    secret = replace(stopped, final_text="token Authorization: Bearer worker-secret-xyz")
    masked = render_report_markdown(
        replace(result, state=replace(result.state, summaries=(secret,)))
    )
    assert "worker-secret-xyz" not in masked
