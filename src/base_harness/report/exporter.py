"""Concrete RunExporter implementation for CSV, Evidence ZIP, JSON, and Markdown exports.

Builds deterministic, formula-safe, secret-masked exports exclusively from immutable
`EngineRunResult`, `VulnerabilityRecord`, and `EvidenceSnapshot` contracts—never reading
arbitrary filesystem paths or raw event/transaction logs.
"""

from __future__ import annotations

import contextlib
import csv
import hashlib
import html
import io
import json
import os
import re
import tempfile
import zipfile
from collections.abc import Callable, Sequence
from dataclasses import asdict, dataclass
from pathlib import Path
from typing import Any
from zipfile import ZipFile, ZipInfo

from base_harness.errors import HarnessError
from base_harness.redaction import (
    MASK,
    sanitize_output,
    sanitize_output_text,
)
from base_harness.types import (
    CSV_COLUMNS,
    CitedObservation,
    EngineRunResult,
    EvidenceSnapshot,
    ExportArtifact,
    ExportFormat,
    Verdict,
    VulnerabilityRecord,
    to_jsonable,
)

from .summary import (
    FAIL_TALLY_LABEL,
    denied_sqli_qualifier,
    fail_revalidation_summary,
    impact_lines,
    impact_scope,
    linked_http_evidence,
    planner_diagnostic_rows,
    sqli_finding_evidence_notes,
    summarize_findings,
)

EXPORT_SCHEMA_VERSION = "base-harness-export-1"
RUN_REPORT_JSON_NAME = "run-report.json"
RUN_REPORT_MARKDOWN_NAME = "run-report.md"
_ZIP_FIXED_DATE_TIME = (2026, 1, 1, 0, 0, 0)

_FORMULA_START_PREFIXES = ("=", "+", "-", "@", "\t", "\r", "\n")
_FORMULA_CHARS = ("=", "+", "-", "@")
_SAFE_ZIP_TOKEN_RE = re.compile(r"[^A-Za-z0-9._-]+")
_WINDOWS_DRIVE_RE = re.compile(r"^[A-Za-z]:")

ResultRevisionResolver = Callable[[EngineRunResult], EngineRunResult]


class ExportError(HarnessError, ValueError):
    """Raised when an export request fails validation or safety checks."""


@dataclass(frozen=True, slots=True)
class CsvVulnerabilityRow:
    """Single formula-safe, secret-masked row in a vulnerability CSV export."""

    run_id: str
    vulnerability_id: str
    intent_id: str
    worker_run_id: str
    status: str
    revalidation_status: str
    check: str
    verdict: str
    title: str
    target: str
    reason_code: str
    rationale: str
    remediation: str
    snapshot_ids: str
    evidence_call_ids: str
    evidence_quotes: str
    missing_evidence: str
    limitations: str
    next_checks: str

    def to_row(self) -> tuple[str, ...]:
        return tuple(getattr(self, col) for col in CSV_COLUMNS)


@dataclass(frozen=True, slots=True)
class EvidenceZipMember:
    """Integrity metadata for one deterministic member inside an evidence ZIP."""

    arcname: str
    kind: str
    record_id: str
    size_bytes: int
    sha256: str


@dataclass(frozen=True, slots=True)
class EvidenceZipManifest:
    """Manifest written to `manifest.json` inside an evidence ZIP archive."""

    schema_version: str
    run_id: str
    status: str
    stop_reason: str
    objective: str
    vulnerability_count: int
    snapshot_count: int
    members: tuple[EvidenceZipMember, ...]
    objective_outcome: str = ""  # achieved | incomplete | failed | cancelled


@dataclass(frozen=True, slots=True)
class ExportOperationResult:
    """Structured export outcome including artifact reference, digest, and member inventory."""

    artifact: ExportArtifact
    run_id: str
    format: ExportFormat
    size_bytes: int
    sha256: str
    vulnerability_count: int
    snapshot_count: int
    members: tuple[str, ...] = ()


def mask_export_text(text: str) -> str:
    """Mask tokens, secret headers, URL credentials, and inline secret pairs using shared rules."""
    return sanitize_output_text(text, redact_paths=False)


def mask_export_mapping(value: Any) -> Any:
    """Recursively mask sensitive keys, HTTP transactions, URLs, and JSON text for export."""
    return sanitize_output(to_jsonable(value))


def escape_markdown_controls(text: str) -> str:
    """Show captured control bytes without making the Markdown look binary."""
    return re.sub(r"[\x00-\x08\x0b\x0c\x0e-\x1f\x7f-\x9f]", lambda m: f"\\x{ord(m[0]):02x}", text)


def _evidence_text(value: Any, *, limit: int = 200) -> str:
    """Keep stored HTTP excerpts short and safe inside Markdown list items."""
    masked = mask_export_text(str(value)).replace("\r", " ").replace("\n", " ")
    if len(masked) > limit:
        masked = masked[:limit] + "…"
    escaped = html.escape(masked, quote=False)
    for mark in ("\\", "`", "*", "_", "[", "]", "|"):
        escaped = escaped.replace(mark, "\\" + mark)
    return escaped


def _evidence_field(transaction: dict[str, Any], pointer: str) -> Any:
    if not pointer.startswith("/"):
        return None
    current: Any = transaction
    for token in pointer[1:].split("/"):
        key = token.replace("~1", "/").replace("~0", "~")
        if isinstance(current, dict):
            current = current.get(key)
        elif isinstance(current, list) and key.isdecimal() and int(key) < len(current):
            current = current[int(key)]
        else:
            return None
    return current


def render_http_evidence_lines(
    label: str,
    transaction: Any,
    *,
    field: str = "",
    quote: str = "",
    indent: str = "  ",
) -> list[str]:
    """Describe one already stored transaction; never fetch or infer HTTP traffic."""
    prefix = f"{indent}- {_evidence_text(label)}"
    if not isinstance(transaction, dict) or not transaction:
        return [prefix + ": 저장된 HTTP 기록 없음"]
    tx = mask_export_mapping(transaction)
    request = tx.get("request")
    response = tx.get("response")
    if not isinstance(request, dict):
        return [prefix + ": 저장된 HTTP 요청 없음"]
    method = _evidence_text(request.get("method") or "메서드 기록 없음")
    url = _evidence_text(request.get("url") or "URL 기록 없음")
    status = (
        _evidence_text(
            f"{response.get('status', response.get('status_code', '상태 기록 없음'))} "
            f"{response.get('reason', '')}".strip()
        )
        if isinstance(response, dict)
        else "응답 기록 없음"
    )
    lines = [f"{prefix}: {method} {url} → {status}"]
    request_body = request.get("body")
    if isinstance(request_body, dict) and request_body.get("text"):
        suffix = " (수집 중 잘림)" if request_body.get("truncated") else ""
        lines.append(f"{indent}  - 요청 본문: {_evidence_text(request_body['text'])}{suffix}")
    if isinstance(response, dict):
        response_body = response.get("body")
        if isinstance(response_body, dict) and response_body.get("text"):
            suffix = " (수집 중 잘림)" if response_body.get("truncated") else ""
            lines.append(
                f"{indent}  - 응답 본문: {_evidence_text(response_body['text'])}{suffix}"
            )
        else:
            lines.append(f"{indent}  - 응답 본문: 기록 없음")
    if field:
        value = _evidence_field(tx, field)
        if isinstance(value, str) and quote:
            needle = mask_export_text(quote)
            at = value.find(needle)
            if at >= 0:
                value = value[max(0, at - 40) : at + len(needle) + 40]
        excerpt = _evidence_text(value) if value not in (None, "") else "기록 없음"
        lines.append(f"{indent}  - 근거 필드 {_evidence_text(field)}: {excerpt}")
    return lines


def sanitize_csv_cell(value: Any, *, redact_paths: bool = True) -> str:
    """Mask secrets and neutralize spreadsheet formula injection for a single CSV cell."""
    if value is None:
        raw = ""
    elif hasattr(value, "value") and isinstance(value.value, str):
        raw = value.value
    else:
        raw = str(value)
    masked = sanitize_output_text(raw, redact_paths=redact_paths)
    masked = masked.replace("\r\n", "\n").replace("\r", "\n")
    if not masked:
        return ""
    if masked.startswith(_FORMULA_START_PREFIXES) or masked.lstrip(" \t\r\n").startswith(
        _FORMULA_CHARS
    ):
        return "'" + masked
    return masked


def sanitize_zip_token(value: str, fallback: str, *, max_len: int = 64) -> str:
    """Convert an arbitrary identifier into a single safe, bounded path segment."""
    cleaned = _SAFE_ZIP_TOKEN_RE.sub("_", value.strip())
    cleaned = re.sub(r"_+", "_", cleaned).strip("._")
    trimmed = cleaned[:max_len].strip("._")
    if not trimmed or trimmed in {".", ".."}:
        return fallback
    return trimmed


def validate_zip_member_name(arcname: str) -> str:
    """Validate that a ZIP archive member path is relative, POSIX-safe, and free of traversal."""
    if not isinstance(arcname, str) or not arcname:
        raise ExportError("ZIP member name must be a nonempty string")
    if "\\" in arcname or "\x00" in arcname or "\r" in arcname or "\n" in arcname:
        raise ExportError(f"unsafe ZIP member name: {arcname!r}")
    if arcname.startswith("/") or _WINDOWS_DRIVE_RE.match(arcname):
        raise ExportError(f"ZIP member name must be relative: {arcname!r}")
    if any(seg in {"", ".", ".."} for seg in arcname.split("/")):
        raise ExportError(f"ZIP member name contains invalid path segment: {arcname!r}")
    return arcname


def resolve_export_result(
    result: Any,
    *,
    resolver: ResultRevisionResolver | None = None,
    revised_result: EngineRunResult | None = None,
) -> EngineRunResult:
    """Resolve an EngineRunResult or concurrent reporter revision wrapper without coupling."""
    base: EngineRunResult | None = result if isinstance(result, EngineRunResult) else None
    if base is None:
        for attr in ("revised_result", "result"):
            candidate = getattr(result, attr, None)
            if isinstance(candidate, EngineRunResult):
                base = candidate
                break
    if base is None:
        raise TypeError("expected an EngineRunResult or revision wrapper exposing .result")

    resolved = revised_result if revised_result is not None else base
    if revised_result is None and resolver is not None:
        resolved = resolver(base)
    if not isinstance(resolved, EngineRunResult):
        raise TypeError("resolved export result must be an EngineRunResult")
    if not isinstance(resolved.run_id, str) or not resolved.run_id.strip():
        raise ExportError("EngineRunResult.run_id must not be blank")
    if resolved.run_id != base.run_id:
        raise ExportError(
            f"revised EngineRunResult run_id {resolved.run_id!r} does not match {base.run_id!r}"
        )
    return resolved


def _validate_run_isolation(result: EngineRunResult) -> None:
    if not isinstance(result.run_id, str) or not result.run_id.strip():
        raise ExportError("EngineRunResult.run_id must not be blank")
    for vuln in result.vulnerabilities:
        if vuln.run_id != result.run_id:
            raise ExportError(
                f"cross-run vulnerability {vuln.vulnerability_id!r} "
                f"belongs to {vuln.run_id!r}, expected {result.run_id!r}"
            )
    for snap in result.evidence_snapshots:
        if snap.run_id != result.run_id:
            raise ExportError(
                f"cross-run evidence snapshot {snap.snapshot_id!r} "
                f"belongs to {snap.run_id!r}, expected {result.run_id!r}"
            )


def _csv_row_for_vulnerability(vuln: VulnerabilityRecord) -> CsvVulnerabilityRow:
    finding = vuln.finding
    call_ids = "; ".join(ref.call_id for ref in finding.evidence if ref.call_id)
    quotes = "; ".join(
        f"{ref.field}: {ref.quote}" if ref.field else ref.quote
        for ref in finding.evidence
        if ref.quote
    )
    return CsvVulnerabilityRow(
        run_id=sanitize_csv_cell(vuln.run_id),
        vulnerability_id=sanitize_csv_cell(vuln.vulnerability_id),
        intent_id=sanitize_csv_cell(vuln.intent_id),
        worker_run_id=sanitize_csv_cell(vuln.worker_run_id),
        status=sanitize_csv_cell(vuln.status),
        revalidation_status=sanitize_csv_cell(vuln.revalidation_status),
        check=sanitize_csv_cell(finding.check),
        verdict=sanitize_csv_cell(finding.verdict),
        title=sanitize_csv_cell(finding.title),
        target=sanitize_csv_cell(finding.target, redact_paths=False),
        reason_code=sanitize_csv_cell(finding.reason_code),
        rationale=sanitize_csv_cell(finding.rationale),
        remediation=sanitize_csv_cell(finding.remediation),
        snapshot_ids=sanitize_csv_cell("; ".join(vuln.snapshot_ids)),
        evidence_call_ids=sanitize_csv_cell(call_ids),
        evidence_quotes=sanitize_csv_cell(quotes, redact_paths=False),
        missing_evidence=sanitize_csv_cell("; ".join(finding.missing_evidence)),
        limitations=sanitize_csv_cell("; ".join(finding.limitations)),
        next_checks=sanitize_csv_cell("; ".join(finding.next_checks)),
    )


def render_vulnerabilities_csv(
    result: EngineRunResult,
) -> tuple[str, tuple[CsvVulnerabilityRow, ...]]:
    """Render formula-safe, secret-masked CSV text and structured rows from an EngineRunResult."""
    _validate_run_isolation(result)
    rows = tuple(_csv_row_for_vulnerability(vuln) for vuln in result.vulnerabilities)
    buf = io.StringIO()
    writer = csv.writer(buf, lineterminator="\n", quoting=csv.QUOTE_MINIMAL)
    writer.writerow(CSV_COLUMNS)
    for row in rows:
        writer.writerow(row.to_row())
    return buf.getvalue(), rows


def _sanitized_vulnerability_payload(vuln: VulnerabilityRecord) -> dict[str, Any]:
    finding = to_jsonable(vuln.finding)
    for key in ("confirmed_impact", "potential_impact"):
        if not finding[key]:
            finding.pop(key)
    return mask_export_mapping(
        {
            "vulnerability_id": vuln.vulnerability_id,
            "run_id": vuln.run_id,
            "intent_id": vuln.intent_id,
            "worker_run_id": vuln.worker_run_id,
            "status": vuln.status.value,
            "revalidation_status": vuln.revalidation_status.value,
            "snapshot_ids": list(vuln.snapshot_ids),
            "finding": finding,
        }
    )


def _sanitized_snapshot_payload(snap: EvidenceSnapshot) -> dict[str, Any]:
    return mask_export_mapping(
        {
            "snapshot_id": snap.snapshot_id,
            "run_id": snap.run_id,
            "intent_id": snap.intent_id,
            "worker_run_id": snap.worker_run_id,
            "call_id": snap.call_id,
            "transaction_id": snap.transaction_id,
            "finding_check": snap.finding_check,
            "finding_target": snap.finding_target,
            "note": snap.note,
            "field": snap.field,
            "quote": snap.quote,
            "masked_transaction": to_jsonable(snap.masked_transaction),
        }
    )


def _citation_payloads(result, citations):
    if type(citations) is not tuple or len(citations) > 256:
        raise ExportError("invalid report citations")
    rows = []
    for citation in citations:
        if type(citation) is not CitedObservation:
            raise ExportError("invalid report citation")
        run, producer, transaction, _ = citation.origin
        if run != result.run_id or any(
            sanitize_output_text(value) != value
            for value in (run, producer, transaction, citation.cited_by)
        ):
            raise ExportError("invalid report citation")
        rows.append({
            "relation": "cited_observation",
            "cited_by": citation.cited_by,
            "origin": {"run": run, "producer_worker": producer, "transaction": transaction},
        })
    return rows


def render_report_json(
    result: EngineRunResult, *, citations: tuple[CitedObservation, ...] = ()
) -> str:
    """Render secret-masked, host-path-free EngineRunResult JSON."""
    _validate_run_isolation(result)
    summary = summarize_findings(result)
    public_state = mask_export_mapping(result.state)
    for item in public_state["summaries"]:
        item.pop("final_text", None)
    payload = {
        "schema_version": EXPORT_SCHEMA_VERSION,
        "run_id": result.run_id,
        "status": result.status.value,
        "stop_reason": result.stop_reason.value,
        **mask_export_mapping(result.planner_diagnostics()),
        "completed": result.completed,
        "objective_outcome": result.objective_outcome.value,
        "settlement": mask_export_mapping(result.settlement),
        "exit_code": result.exit_code,
        "final_synthesis": sanitize_output_text(result.final_synthesis),
        "impact_scope": mask_export_mapping(impact_scope(result)),
        "synthesis_status": result.synthesis_status.value,
        "incomplete_work": mask_export_mapping(result.incomplete_work),
        "summary": {
            "confirmed_findings": summary.confirmed_findings,
            "review_findings": summary.review_findings,
            "authenticated_exploration_incomplete": (
                summary.authenticated_exploration_incomplete
            ),
        },
        "objective": mask_export_mapping(result.objective),
        "started_at": result.started_at,
        "ended_at": result.ended_at,
        "error": sanitize_output_text(result.error),
        "skipped_intent_ids": list(result.skipped_intent_ids),
        "state": public_state,
        "vulnerabilities": [_sanitized_vulnerability_payload(v) for v in result.vulnerabilities],
        "evidence_snapshots": [_sanitized_snapshot_payload(s) for s in result.evidence_snapshots],
        "worker_summaries": {
            intent_id: {
                "intent_id": art.intent_id,
                "worker_run_id": art.worker_run_id,
                "stop_reason": art.result.stop_reason.value,
                "steps": art.result.steps,
                "tool_calls": art.result.tool_calls,
                "summary": next((row for row in public_state["summaries"]
                                 if row["intent_id"] == intent_id), None),
            }
            for intent_id, art in sorted(result.worker_artifacts.items())
        },
        "exports": [
            {"format": exp.format.value, "description": sanitize_output_text(exp.description)}
            for exp in result.exports
        ],
    }
    if projected := _citation_payloads(result, citations):
        payload["citations"] = projected
    return json.dumps(payload, indent=2, ensure_ascii=False) + "\n"


def render_report_markdown(
    result: EngineRunResult, *, citations: tuple[CitedObservation, ...] = ()
) -> str:
    """Render a masked Korean Markdown summary from an EngineRunResult."""
    _validate_run_isolation(result)
    summary = summarize_findings(result)

    def cell(val: Any, *, redact_paths: bool = True) -> str:
        return (
            sanitize_output_text(str(val), redact_paths=redact_paths)
            .replace("\\", "\\\\")
            .replace("|", "\\|")
            .replace("\r\n", "<br>")
            .replace("\r", "<br>")
            .replace("\n", "<br>")
        )

    lines = [
        "# 반복 탐색 보고서",
        "",
        f"- **실행 ID:** `{cell(result.run_id)}`",
        f"- **실행 상태:** `{result.status.value}`",
        f"- **종료 사유:** `{result.stop_reason.value}`",
        f"- **목표 결과:** `{result.objective_outcome.value}`",
        *([f"- **판정:** `{result.settlement['id']}` · `{result.settlement['assessment']}` · "
           f"{cell(str(result.settlement['reason']))}"] if result.settlement else []),
        f"- **목표:** {cell(result.objective.objective)}",
        f"- **탐색 라운드:** {result.state.round_index}",
        *(f"- **{label}:** {value}" for label, value in planner_diagnostic_rows(result)),
        f"- **실행한 작업:** {result.state.intents_executed}",
        f"- **총 단계 수 (계획기 + 워커):** {result.state.steps_used} "
        f"(계획기={result.state.planner_steps_used})",
        f"- **총 도구 호출 수 (계획기 + 워커):** {result.state.tool_calls_used} "
        f"(계획기={result.state.planner_tool_calls_used})",
        f"- **기록된 취약점:** {summary.total_vulnerabilities}",
        f"- **{FAIL_TALLY_LABEL}:** {summary.confirmed_findings}",
        *(
            [f"- **FAIL 재검증 상태:** {reval_summary}"]
            if (reval_summary := fail_revalidation_summary(result))
            else []
        ),
        f"- **추가 확인 필요 (REVIEW):** {summary.review_findings}",
        f"- **증거 스냅샷:** {len(result.evidence_snapshots)}",
    ]
    if summary.authenticated_exploration_incomplete:
        lines.append("- **인증 탐색:** 미완료 (브라우저 로그인 실패)")
    if result.error:
        lines.append(f"- **오류:** {cell(result.error)}")
    if result.skipped_intent_ids:
        lines.append(
            "- **건너뛴 작업:** " + ", ".join(cell(i) for i in result.skipped_intent_ids)
        )
    if result.incomplete_work:
        lines.extend(["", "## 미완료 작업", ""])
        for work in result.incomplete_work:
            lines.append(
                f"- 라운드 {work.round_index} `{cell(work.intent_id)}` "
                f"({cell(work.reason)}): {cell(work.detail)}"
                f"{denied_sqli_qualifier(result, work)}"
            )
    lines.extend(["", f"## 최종 요약 ({result.synthesis_status.value})", ""])
    lines.append(cell(result.final_synthesis) if result.final_synthesis else "기록 없음.")
    lines.extend(impact_lines(result, cell))
    lines.extend(["", "## 취약점", ""])
    if not result.vulnerabilities:
        lines.append("기록된 취약점이 없습니다.")
    else:
        snaps_by_id = {snap.snapshot_id: snap for snap in result.evidence_snapshots}
        for v in result.vulnerabilities:
            lines.append(
                f"- `{cell(v.vulnerability_id)}` [{v.finding.verdict.value}] "
                f"**{cell(v.finding.check)}** on `{cell(v.finding.target, redact_paths=False)}` "
                f"(상태={v.status.value}, 재검증={v.revalidation_status.value}, "
                f"스냅샷={len(v.snapshot_ids)})"
            )
            if v.finding.reason_code:
                lines.append(f"  - 사유 코드: `{cell(v.finding.reason_code)}`")
            if v.finding.check == "sqli" and v.finding.verdict is Verdict.FAIL:
                basis, attr_exp = sqli_finding_evidence_notes(
                    v.finding,
                    has_http=linked_http_evidence(result, v),
                )
                lines.append(f"  - 관측 근거: {cell(basis)}")
                lines.append(f"  - 귀속·노출 확인: {cell(attr_exp)}")
            lines.append("  - 저장된 HTTP 증거:")
            if not v.snapshot_ids:
                lines.append("    - 이 판정에 연결된 저장 HTTP 증거 없음")
            for sid in v.snapshot_ids:
                snap = snaps_by_id.get(sid)
                lines.extend(
                    render_http_evidence_lines(
                        sid,
                        snap.masked_transaction if snap is not None else None,
                        field=snap.field if snap is not None else "",
                        quote=snap.quote if snap is not None else "",
                        indent="    ",
                    )
                )
    if projected := _citation_payloads(result, citations):
        lines.extend(["", "## Cited observations", ""])
        for row in projected:
            origin = row["origin"]
            lines.append(
                f"- `{row['cited_by']}` cites `{origin['producer_worker']}`’s recorded response "
                f"(source run `{origin['run']}`, transaction `{origin['transaction']}`)."
            )
    lines.extend(["", "## 작업별 요약", ""])
    for summary in result.state.summaries:
        lines.append(
            f"- 라운드 {summary.round_index} `{cell(summary.intent_id)}` "
            f"({summary.stop_reason.value})"
        )
    return escape_markdown_controls("\n".join(lines) + "\n")


def _write_zip_member(
    zf: ZipFile, *, arcname: str, kind: str, record_id: str, data: bytes
) -> EvidenceZipMember:
    safe_name = validate_zip_member_name(arcname)
    info = ZipInfo(filename=safe_name, date_time=_ZIP_FIXED_DATE_TIME)
    info.compress_type = zipfile.ZIP_DEFLATED
    info.create_system = 3
    info.external_attr = 0o644 << 16
    zf.writestr(info, data)
    return EvidenceZipMember(
        arcname=safe_name,
        kind=kind,
        record_id=record_id,
        size_bytes=len(data),
        sha256=hashlib.sha256(data).hexdigest(),
    )


def _dump_json_bytes(value: Any) -> bytes:
    return (json.dumps(value, indent=2, ensure_ascii=False) + "\n").encode("utf-8")


def build_evidence_zip_bytes(result: EngineRunResult) -> tuple[bytes, EvidenceZipManifest]:
    """Build deterministic evidence ZIP bytes solely from masked immutable records."""
    _validate_run_isolation(result)
    csv_text, _ = render_vulnerabilities_csv(result)
    vulns_payload = [_sanitized_vulnerability_payload(v) for v in result.vulnerabilities]

    buf = io.BytesIO()
    members: list[EvidenceZipMember] = []
    with ZipFile(buf, mode="w", compression=zipfile.ZIP_DEFLATED) as zf:
        members.append(
            _write_zip_member(
                zf,
                arcname="vulnerabilities.csv",
                kind="vulnerabilities_csv",
                record_id=result.run_id,
                data=csv_text.encode("utf-8"),
            )
        )
        members.append(
            _write_zip_member(
                zf,
                arcname="vulnerabilities.json",
                kind="vulnerabilities_json",
                record_id=result.run_id,
                data=_dump_json_bytes(vulns_payload),
            )
        )
        for idx, (vuln, v_payload) in enumerate(
            zip(result.vulnerabilities, vulns_payload, strict=True), start=1
        ):
            safe_vid = sanitize_zip_token(vuln.vulnerability_id, f"vuln_{idx}")
            members.append(
                _write_zip_member(
                    zf,
                    arcname=f"vulnerabilities/{idx:04d}_{safe_vid}.json",
                    kind="vulnerability",
                    record_id=vuln.vulnerability_id,
                    data=_dump_json_bytes(v_payload),
                )
            )
        for idx, snap in enumerate(result.evidence_snapshots, start=1):
            safe_sid = sanitize_zip_token(snap.snapshot_id, f"snap_{idx}")
            members.append(
                _write_zip_member(
                    zf,
                    arcname=f"evidence/{idx:04d}_{safe_sid}.json",
                    kind="evidence_snapshot",
                    record_id=snap.snapshot_id,
                    data=_dump_json_bytes(_sanitized_snapshot_payload(snap)),
                )
            )
        manifest = EvidenceZipManifest(
            schema_version=EXPORT_SCHEMA_VERSION,
            run_id=result.run_id,
            status=result.status.value,
            stop_reason=result.stop_reason.value,
            objective_outcome=result.objective_outcome.value,
            objective=sanitize_output_text(result.objective.objective),
            vulnerability_count=len(result.vulnerabilities),
            snapshot_count=len(result.evidence_snapshots),
            members=tuple(members),
        )
        _write_zip_member(
            zf,
            arcname="manifest.json",
            kind="manifest",
            record_id=result.run_id,
            data=_dump_json_bytes(asdict(manifest)),
        )
    return buf.getvalue(), manifest


def atomic_write_bytes(out_dir: Path, filename: str, data: bytes) -> Path:
    """Atomically write bytes to `out_dir/filename`, rejecting traversal and symlinks."""
    if (
        not isinstance(filename, str)
        or not filename
        or any(bad in filename for bad in ("/", "\\", "\x00", ".."))
        or filename.startswith(".")
    ):
        raise ExportError(f"unsafe export filename: {filename!r}")
    out_path = Path(out_dir)
    if out_path.is_symlink():
        raise ExportError(f"refusing symlink export directory: {out_path}")
    out_path.mkdir(parents=True, exist_ok=True)
    resolved_dir = out_path.resolve()
    target = resolved_dir / filename
    if target.is_symlink():
        raise ExportError(f"refusing symlink export target: {target}")
    if target.parent.resolve() != resolved_dir:
        raise ExportError(f"export target escapes output directory: {target}")

    tmp_path: str | None = None
    try:
        with tempfile.NamedTemporaryFile(
            mode="wb", dir=resolved_dir, prefix=f".{filename}.", suffix=".tmp", delete=False
        ) as handle:
            tmp_path = handle.name
            handle.write(data)
            handle.flush()
            os.fsync(handle.fileno())
        os.replace(tmp_path, target)
        tmp_path = None
    finally:
        if tmp_path is not None:
            with contextlib.suppress(OSError):
                Path(tmp_path).unlink(missing_ok=True)
    return target


def _coerce_export_format(fmt: ExportFormat | str) -> ExportFormat:
    if isinstance(fmt, ExportFormat):
        return fmt
    if isinstance(fmt, str):
        try:
            return ExportFormat(fmt)
        except ValueError as exc:
            raise ExportError(f"unsupported export format: {fmt!r}") from exc
    raise TypeError(f"expected ExportFormat or str, got {type(fmt).__name__}")


_FORMAT_META: dict[ExportFormat, tuple[str, str]] = {
    ExportFormat.CSV: (
        "run.vulnerabilities.csv",
        "Formula-safe, secret-masked vulnerabilities CSV export",
    ),
    ExportFormat.EVIDENCE_ZIP: (
        "run.evidence.zip",
        "Deterministic masked evidence ZIP archive",
    ),
    ExportFormat.JSON: (
        RUN_REPORT_JSON_NAME,
        "Secret-masked structured engine report JSON",
    ),
    ExportFormat.MARKDOWN: (
        RUN_REPORT_MARKDOWN_NAME,
        "Secret-masked engine report Markdown",
    ),
}


class DefaultRunExporter:
    """Concrete `RunExporter` supporting CSV, Evidence ZIP, and optional JSON/Markdown."""

    DEFAULT_FORMATS: tuple[ExportFormat, ...] = (
        ExportFormat.CSV,
        ExportFormat.EVIDENCE_ZIP,
        ExportFormat.JSON,
        ExportFormat.MARKDOWN,
    )

    def __init__(
        self,
        *,
        formats: Sequence[ExportFormat] | None = None,
        result_resolver: ResultRevisionResolver | None = None,
    ) -> None:
        chosen = tuple(self.DEFAULT_FORMATS if formats is None else formats)
        if not chosen:
            raise ValueError("formats must not be empty")
        self._formats = tuple(dict.fromkeys(_coerce_export_format(fmt) for fmt in chosen))
        self._result_resolver = result_resolver

    def supported_formats(self) -> tuple[ExportFormat, ...]:
        return self._formats

    def export(
        self,
        result: EngineRunResult,
        fmt: ExportFormat,
        out_dir: Any,
        *,
        revised_result: EngineRunResult | None = None,
    ) -> ExportArtifact:
        """Export `result` in `fmt` to `out_dir` atomically and return an `ExportArtifact`."""
        return self.export_detailed(result, fmt, out_dir, revised_result=revised_result).artifact

    def export_detailed(
        self,
        result: Any,
        fmt: ExportFormat | str,
        out_dir: Any,
        *,
        revised_result: EngineRunResult | None = None,
    ) -> ExportOperationResult:
        """Export `result` (or revision wrapper) and return a structured `ExportOperationResult`."""
        target_fmt = _coerce_export_format(fmt)
        if target_fmt not in self._formats:
            raise NotImplementedError(
                f"Export format {target_fmt.value!r} is not enabled on this exporter"
            )
        if out_dir is None or not str(out_dir).strip():
            raise ExportError("out_dir must not be empty")

        resolved = resolve_export_result(
            result, resolver=self._result_resolver, revised_result=revised_result
        )
        _validate_run_isolation(resolved)

        members: tuple[str, ...] = ()
        if target_fmt is ExportFormat.CSV:
            text, _ = render_vulnerabilities_csv(resolved)
            payload_bytes = text.encode("utf-8")
        elif target_fmt is ExportFormat.EVIDENCE_ZIP:
            payload_bytes, manifest = build_evidence_zip_bytes(resolved)
            members = tuple(m.arcname for m in manifest.members) + ("manifest.json",)
        elif resolved.reports.get("run_db"):
            from base_harness.run_db import RunDB
            archive = RunDB(resolved.reports["run_db"])
            payload_bytes = archive.report(resolved.run_id,target_fmt.value)
        elif target_fmt is ExportFormat.JSON:
            payload_bytes = render_report_json(resolved).encode("utf-8")
        else:
            payload_bytes = render_report_markdown(resolved).encode("utf-8")

        filename, description = _FORMAT_META[target_fmt]
        written_path = atomic_write_bytes(Path(out_dir), filename, payload_bytes)
        artifact = ExportArtifact(
            format=target_fmt, path=str(written_path), description=description
        )
        return ExportOperationResult(
            artifact=artifact,
            run_id=resolved.run_id,
            format=target_fmt,
            size_bytes=len(payload_bytes),
            sha256=hashlib.sha256(payload_bytes).hexdigest(),
            vulnerability_count=len(resolved.vulnerabilities),
            snapshot_count=len(resolved.evidence_snapshots),
            members=members,
        )


__all__ = [
    "CSV_COLUMNS",
    "EXPORT_SCHEMA_VERSION",
    "MASK",
    "CsvVulnerabilityRow",
    "DefaultRunExporter",
    "EvidenceZipManifest",
    "EvidenceZipMember",
    "ExportError",
    "ExportOperationResult",
    "ResultRevisionResolver",
    "atomic_write_bytes",
    "build_evidence_zip_bytes",
    "mask_export_mapping",
    "mask_export_text",
    "render_report_json",
    "render_report_markdown",
    "render_vulnerabilities_csv",
    "resolve_export_result",
    "sanitize_csv_cell",
    "sanitize_zip_token",
    "validate_zip_member_name",
]
