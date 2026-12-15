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
from collections.abc import Callable, Iterable, Iterator, Mapping, Sequence
from dataclasses import asdict, dataclass, fields, is_dataclass, replace
from pathlib import Path
from typing import Any, BinaryIO
from zipfile import ZipFile, ZipInfo

from base_harness.errors import HarnessError, RevisionReadError
from base_harness.redaction import (
    MASK,
    sanitize_output,
    sanitize_output_text,
)
from base_harness.retry_requests import PRIVATE_RETRY_FIELDS
from base_harness.types import (
    CSV_COLUMNS,
    CitedObservation,
    EngineRunResult,
    EvidenceSnapshot,
    ExportArtifact,
    ExportFormat,
    ObjectiveOutcome,
    PlannerAction,
    RunOperationResult,
    SynthesisStatus,
    Verdict,
    VulnerabilityRecord,
    to_jsonable,
)
from base_harness.verdict_tiers import (
    FINDING_DETAIL_KEY,
    bind_public_assurance,
    public_assessment,
    public_policy,
    public_state_view,
    without_private_summary_fields,
)

from .checklist_matrix import checklist_lines, checklist_matrix
from .summary import (
    FAIL_TALLY_LABEL,
    assessment_detail_lines,
    assurance_badge,
    assurance_header_rows,
    assurance_tally,
    current_target_summary_lines,
    denied_sqli_qualifier,
    detail_unavailable,
    fail_revalidation_summary,
    impact_lines,
    impact_scope,
    linked_http_evidence,
    markdown_findings,
    owned_snapshot,
    planner_diagnostic_rows,
    public_token_usage,
    public_token_usage_by_round,
    publish_supersession,
    review_count_text,
    sqli_finding_evidence_notes,
    summarize_findings,
    token_usage_rows,
    token_usage_section_lines,
)
from .xss_document_link_leads import public_document_link_review_candidates

EXPORT_SCHEMA_VERSION = "base-harness-export-1"
RUN_REPORT_JSON_NAME = "run-report.json"
RUN_REPORT_MARKDOWN_NAME = "run-report.md"
_MAX_EXPORT_BYTES = 128 << 20
_MAX_ZIP_MEMBERS = 65_535
_CHUNK = 8192
_SUMMARY_EXCERPT_CHARS = 400  # per-intent closing text shown in run-report.md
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


def _cited_http_excerpt(
    tx: dict[str, Any], field: str, quote: str, quote_span: Mapping[str, Any] | None
) -> str:
    from .reporter import PointerError, resolve_revision_pointer
    from .revision_view import _PLACEHOLDERS

    if not field:
        return "확인 불가"
    try:
        value = resolve_revision_pointer(tx, field)
    except PointerError:
        return "확인 불가"
    if value is None or value == "":
        return "확인 불가"

    body_text = field in ("/request/body/text", "/response/body/text")
    suffix = ""
    if body_text and resolve_revision_pointer(tx, field.rsplit("/", 1)[0]).get("truncated"):
        suffix = " (수집 중 잘림)"
    if not quote:
        if not body_text and isinstance(value, (str, int, float, bool)) and len(str(value)) <= 80:
            return _evidence_text(value)
        return "공개 필드 관측됨" + suffix

    if not isinstance(value, str) or not _PLACEHOLDERS.sub("", quote).strip():
        return "확인 불가"
    if quote_span is not None:
        start, end = quote_span.get("start"), quote_span.get("end")
        if not (
            quote_span.get("source") == "explicit"
            and quote_span.get("unit") == "codepoint"
            and type(start) is int
            and type(end) is int
            and 0 <= start < end <= len(value)
            and value[start:end] == quote
        ):
            return "확인 불가"
    else:
        start = value.find(quote)
        if start < 0 or value.find(quote, start + 1) >= 0:
            return "확인 불가"
        end = start + len(quote)
    return "공개 기록에서 확인 · " + _evidence_text(value[start:end]) + suffix


def render_http_evidence_lines(
    label: str,
    transaction: Any,
    *,
    field: str = "",
    quote: str = "",
    quote_span: Mapping[str, Any] | None = None,
    indent: str = "  ",
) -> list[str]:
    """Describe one already stored transaction; never fetch or infer HTTP traffic."""
    prefix = f"{indent}- {_evidence_text(label)}"
    field_line = f"{indent}  - 근거 필드 {_evidence_text(field) if field else '미지정'}: "
    unavailable = [field_line + "확인 불가"] if field or quote else []
    if not isinstance(transaction, dict) or not transaction:
        return [prefix + ": 저장된 HTTP 기록 없음", *unavailable]
    tx = mask_export_mapping(transaction)
    request = tx.get("request")
    response = tx.get("response")
    if not isinstance(request, dict):
        return [prefix + ": 저장된 HTTP 요청 없음", *unavailable]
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
    if field or quote:
        public = sanitize_output({"field": field, "quote": quote})
        excerpt = (
            "확인 불가" if quote and not public["quote"]
            else _cited_http_excerpt(tx, public["field"], public["quote"], quote_span)
        )
        return [*lines, field_line + excerpt]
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


def _base_export_result(result: Any) -> EngineRunResult:
    if isinstance(result, EngineRunResult):
        return result
    for attr in ("revised_result", "result"):
        candidate = getattr(result, attr, None)
        if isinstance(candidate, EngineRunResult):
            return candidate
    raise TypeError("expected an EngineRunResult or revision wrapper exposing .result")


def resolve_export_result(
    result: Any,
    *,
    resolver: ResultRevisionResolver | None = None,
    revised_result: EngineRunResult | None = None,
) -> EngineRunResult:
    """Resolve an EngineRunResult or concurrent reporter revision wrapper without coupling."""
    base = _base_export_result(result)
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


def _require_detail(result: EngineRunResult) -> None:
    if detail_unavailable(result):
        raise ExportError("finding detail unavailable for row export")


def render_vulnerabilities_csv(
    result: EngineRunResult, *, limit: int = _MAX_EXPORT_BYTES
) -> tuple[str, tuple[CsvVulnerabilityRow, ...]]:
    """Render CSV and retain structured rows only for callers of this in-memory API."""
    _validate_run_isolation(result)
    _require_detail(result)
    rows: list[CsvVulnerabilityRow] = []
    with tempfile.TemporaryFile() as stream:
        output = _LimitedOutput(stream, limit)
        for chunk in _result_csv(result, limit, retain=rows):
            output.write(chunk)
        stream.seek(0)
        return stream.read().decode(), tuple(rows)


def _sanitized_vulnerability_payload(vuln: VulnerabilityRecord) -> dict[str, Any]:
    finding = to_jsonable(vuln.finding)
    for key in ("confirmed_impact", "potential_impact"):
        if not finding[key]:
            finding.pop(key)
    # A worker's retry request is planner input, not a public finding field (ENH-01, BLOCK 5).
    for key in PRIVATE_RETRY_FIELDS:
        finding.pop(key, None)
    payload: dict[str, Any] = {
        "vulnerability_id": vuln.vulnerability_id,
        "run_id": vuln.run_id,
        "intent_id": vuln.intent_id,
        "worker_run_id": vuln.worker_run_id,
        "status": vuln.status.value,
        "revalidation_status": vuln.revalidation_status.value,
        "snapshot_ids": list(vuln.snapshot_ids),
        "finding": finding,
    }
    if vuln.assessment is not None:
        # Legacy records keep their bytes; a reader shows them as not_recorded.
        payload["assessment"] = public_assessment(vuln.assessment)
    return mask_export_mapping(payload)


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


def planner_terminal(result: EngineRunResult) -> dict[str, Any] | None:
    """The planner's own terminal decision (complete/abort), if the run ended on one.

    `proposed_outcome` is the planner's claim; the settlement's objective_outcome stays the
    authoritative result (a planner "incomplete" lowers it, an "achieved" cannot raise it).
    """
    decisions = result.state.decisions
    if not decisions or decisions[-1].action not in (PlannerAction.COMPLETE, PlannerAction.ABORT):
        return None
    last = decisions[-1]
    return {
        "round_index": last.round_index,
        "action": last.action.value,
        "proposed_outcome": last.proposed_outcome,
        "stop_reason": sanitize_output_text(last.stop_reason),
        "summary": sanitize_output_text(last.summary),
    }


def render_report_json(
    result: EngineRunResult, *, citations: tuple[CitedObservation, ...] = ()
) -> str:
    """Render secret-masked, host-path-free EngineRunResult JSON."""
    return json.dumps(_report_payload(result, citations), indent=2, ensure_ascii=False) + "\n"


def _report_payload(result: EngineRunResult, citations: tuple[CitedObservation, ...]) -> dict:
    _validate_run_isolation(result)
    summary = summarize_findings(result)
    public_state = mask_export_mapping(result.state)
    if result.assurance_policy is not None:
        # Tier-aware runs publish explicit public fields only: a derived proof record or a
        # field added later stays out.
        public_state = public_state_view(public_state)
    else:
        # Runs written before tiers keep their shape, but the summary allowlist applies to
        # every document: a derived proof record is never published.
        public_state["summaries"] = [
            without_private_summary_fields(item) for item in public_state["summaries"]
        ]
    document_link_candidates = public_document_link_review_candidates(result)
    for item in public_state["summaries"]:
        item.pop("final_text", None)
        item.pop("document_link_input_leads", None)
        safe_leads = [
            {
                key: candidate[key]
                for key in (
                    "surface_call_id", "document_url", "changed_query_key",
                    "input_index", "requires_repeat_safe_approval",
                )
            }
            for candidate in document_link_candidates
            if candidate["intent_id"] == item.get("intent_id")
            and candidate["worker_run_id"] == item.get("worker_run_id")
        ]
        if safe_leads:
            item["document_link_input_leads"] = safe_leads
    payload = {
        "schema_version": EXPORT_SCHEMA_VERSION,
        "run_id": result.run_id,
        "status": result.status.value,
        "stop_reason": result.stop_reason.value,
        **mask_export_mapping(result.planner_diagnostics()),
        "completed": result.completed,
        "objective_outcome": result.objective_outcome.value,
        "settlement": mask_export_mapping(result.settlement),
        "planner_terminal": planner_terminal(result),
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
    if result.contract is not None:
        # Contract runs only, so every other run's export bytes stay as they were. The contract
        # tally is separate from the vulnerability tally (confirmed_findings is unchanged).
        contract = mask_export_mapping(result.contract)
        payload["contract"] = contract
        payload["summary"]["contract"] = contract_tally(contract)
    if result.checklist is not None:
        # Checklist runs only, so every other run's export bytes stay as they were. The binding
        # is what a reader restores; the matrix is derived from this document's findings and
        # is kept apart from the vulnerability tally and the settlement.
        payload["checklist"] = mask_export_mapping(result.checklist)
        payload["checklist_matrix"] = mask_export_mapping(checklist_matrix(result))
    if (token_usage := public_token_usage(result)) is not None:
        # Only a run whose model clients reported token counts, so every other run's export
        # bytes stay as they were. Diagnostic accounting: it settles and decides nothing.
        payload["token_usage"] = token_usage
    if (token_usage_by_round := public_token_usage_by_round(result)) is not None:
        payload["token_usage_by_round"] = token_usage_by_round
    if document_link_candidates:
        payload["xss_document_link_review_candidates"] = document_link_candidates
    if (tally := assurance_tally(result)) is not None:
        # Tier-aware runs only. confirmed_findings stays the legacy FAIL-verdict alias; the
        # tier breakdown is added beside it. The top-level policy is what a reader restores.
        detail = tally.pop("finding_detail", None)
        payload["summary"].update(tally)
        if detail is None:
            # The three verdict totals, as in the detailed revision (summary.verdicts).
            payload["summary"]["verdicts"] = dict(summary.verdict_counts)
        else:
            # Restored from an abbreviated publication: keep its marker and state no count,
            # so the omitted findings are not re-exported as a known-empty result.
            payload[FINDING_DETAIL_KEY] = detail
            payload["summary"]["confirmed_findings"] = None
            payload["summary"]["review_findings"] = None
        payload["assurance_policy"] = public_policy(result.assurance_policy)
        # Binds the policy and every public assessment of this document together; checked on
        # publish and wherever the selected verdict is read.
        publish_supersession(result, payload)
        bind_public_assurance(payload)
    return payload


def contract_tally(contract: Mapping[str, Any]) -> dict[str, Any]:
    """The separate contract tally of `summary.contract` (never mixed into findings counts).

    An unavailable evaluation is reported as such with its frozen item count, not as zeros."""
    tally = dict(contract.get("summary") or {})
    if contract.get("error"):
        tally = {"error": contract["error"], "item_count": contract.get("item_count")}
    return tally


def _contract_lines(result: EngineRunResult, cell: Callable[[Any], str]) -> list[str]:
    """Contract-check section: host verdicts over persisted traffic, apart from findings."""
    contract = result.contract
    if contract is None:
        return []
    tally = contract_tally(contract)
    lines = [
        "", "## 계약 점검 (host contract checks)", "",
        f"- **카탈로그:** `{cell(contract.get('catalog_id', ''))}` "
        f"(sha256 `{cell(contract.get('catalog_sha256', ''))}`, "
        f"planner_claim `{cell(contract.get('planner_claim', ''))}`)",
        f"- **입력 기준:** `{cell(contract.get('input_basis', ''))}` "
        f"(traffic_hwm {cell(contract.get('traffic_hwm', ''))}; 저장된 마스킹 기록 기준이며 "
        "원본 바이트에 대한 주장이 아님)",
    ]
    if "error" in tally:
        lines.append(
            f"- **채점 불가:** `{cell(tally['error'])}` — 카탈로그 항목 "
            f"{cell(tally.get('item_count'))}개에 대한 판정 없음 (영수증 미기록, 미검증으로 정산)"
        )
    else:
        lines.append(
            "- **집계:** total {total} / pass {pass_} / fail {fail} / review {review} / "
            "sampled {sampled} / untested {untested}".format(
                total=tally.get("total"), pass_=tally.get("pass"), fail=tally.get("fail"),
                review=tally.get("review"), sampled=tally.get("sampled"),
                untested=tally.get("untested"),
            )
        )
    settlement = result.settlement or {}
    if settlement.get("planner_claim") == "incomplete_not_applied":
        lines.append(
            "- **계획기 종료 주장:** 계획기는 incomplete를 제안했으나 advisory 카탈로그의 모든 "
            "항목이 닫혀 적용하지 않음 (`incomplete_not_applied`)"
        )
    if result.objective_outcome.value == "achieved" and "error" not in tally and (
        tally.get("fail") or tally.get("review") == tally.get("total")
    ):
        lines.append(
            "- **주의:** 목표 결과 achieved는 카탈로그 항목이 닫혔다는 뜻(목록 수행 범위)이며 "
            "보안 판정이 아니다. FAIL 또는 REVIEW 항목을 확인하라."
        )
    if any(item.get("kind") == "key_omission_status" for item in contract.get("items", ())):
        lines.append(
            "- **재현 주의:** 키 생략 판정은 기록된 요청 쌍의 비교이며, 일회성 서버 상태(소비된 "
            "토큰 등)나 전송 순서에 따라 재전송 결과가 달라질 수 있다."
        )
    for item in contract.get("items", ()):
        pairs = (
            f" · pairs={item.get('pairs', 0)}"
            if item.get("kind") == "key_omission_status" else ""
        )
        lines.append(
            f"- `{cell(item.get('id', ''))}` [{cell(item.get('verdict', ''))}] "
            f"{cell(item.get('title', ''))} · {cell(item.get('kind', ''))} · "
            f"closed={str(bool(item.get('closed'))).lower()} · "
            f"eligible={item.get('eligible', 0)}{pairs} · violating={item.get('violating', 0)}"
        )
        lines.append(f"  - {cell(item.get('claim', ''))}")
    return lines


def _planner_terminal_lines(result: EngineRunResult, cell: Callable[[Any], str]) -> list[str]:
    terminal = planner_terminal(result)
    if terminal is None:
        return []
    return [
        f"- **계획기 종료 결정:** `{terminal['action']}` · 계획기 판단 "
        f"`{terminal['proposed_outcome'] or '미기재'}` (라운드 {terminal['round_index']})",
        f"- **계획기 종료 사유:** {cell(terminal['stop_reason']) or '기록 없음'}",
        f"- **계획기 종료 요약:** {cell(terminal['summary']) or '기록 없음'}",
    ]


def verdict_tally_lines(result: EngineRunResult) -> list[str]:
    """Top-of-report FAIL/REVIEW/PASS counts, findings and contract items stated apart.

    Finding counts are `summary.verdicts` over `result.vulnerabilities` (the rows behind
    `summary.total_vulnerabilities`); contract items keep their own `summary.contract` tally
    and are never added into them. An abbreviated publication states no finding count. The
    labels must not start with `판정` or `목표 결과`: `decision_anchor` reads any header row so
    named as a decision row, which would break approval and correction Markdown checks.
    """
    if detail_unavailable(result):
        lines = ["- **취약점 판정 요약:** 미게시"]
    else:
        counts = summarize_findings(result).verdict_counts
        lines = [
            f"- **취약점 판정 요약:** FAIL {counts[Verdict.FAIL.value]}건 · "
            f"REVIEW {counts[Verdict.REVIEW.value]}건 · PASS {counts[Verdict.PASS.value]}건 "
            f"(총 {len(result.vulnerabilities)}건)"
        ]
    if result.contract is not None:
        if "error" in contract_tally(result.contract):
            lines.append("- **계약 점검 판정 요약:** 채점 불가")
        else:
            # The same items the result table lists (not `summary`, which a reader may lack).
            items = tuple(result.contract.get("items", ()))
            verdicts = [item.get("verdict") for item in items]
            lines.append(
                f"- **계약 점검 판정 요약:** FAIL {verdicts.count('FAIL')}건 · "
                f"REVIEW {verdicts.count('REVIEW')}건 · PASS {verdicts.count('PASS')}건 "
                f"(총 {len(items)}건)"
            )
    return lines


def render_report_markdown(
    result: EngineRunResult, *, citations: tuple[CitedObservation, ...] = ()
) -> str:
    """Render a masked Korean Markdown summary from an EngineRunResult."""
    _validate_run_isolation(result)
    summary = summarize_findings(result)
    document_link_candidates = public_document_link_review_candidates(result)

    def cell(val: Any, *, redact_paths: bool = True) -> str:
        return (
            sanitize_output_text(str(val), redact_paths=redact_paths)
            .replace("\\", "\\\\")
            .replace("|", "\\|")
            .replace("\r\n", "<br>")
            .replace("\r", "<br>")
            .replace("\n", "<br>")
        )

    def shown(count: int) -> str:
        # A result restored from an abbreviated publication states no count of what it omits.
        return "미게시" if detail_unavailable(result) else str(count)

    # Compact decision header (read by the publication/approval checks up to the first H2),
    # the verdict counts, and the full result table come first; run metadata follows.
    lines = [
        "# 반복 탐색 보고서",
        "",
        f"- **실행 ID:** `{cell(result.run_id)}`",
        f"- **실행 상태:** `{result.status.value}`",
        f"- **종료 사유:** `{result.stop_reason.value}`",
        f"- **목표 결과:** `{result.objective_outcome.value}`",
        *([f"- **판정:** `{result.settlement['id']}` · `{result.settlement['assessment']}` · "
           f"{cell(str(result.settlement['reason']))}"] if result.settlement else []),
        *verdict_tally_lines(result),
        *current_target_summary_lines(result),
        "",
        "## 실행 정보",
        "",
        *_planner_terminal_lines(result, cell),
        f"- **목표:** {cell(result.objective.objective)}",
        f"- **탐색 라운드:** {result.state.round_index}",
        *(f"- **{label}:** {value}" for label, value in planner_diagnostic_rows(result)),
        f"- **실행한 작업:** {result.state.intents_executed}",
        f"- **총 단계 수 (계획기 + 워커):** {result.state.steps_used} "
        f"(계획기={result.state.planner_steps_used})",
        f"- **총 도구 호출 수 (계획기 + 워커):** {result.state.tool_calls_used} "
        f"(계획기={result.state.planner_tool_calls_used})",
        *(f"- **{label}:** {value}" for label, value in token_usage_rows(result)),
        f"- **기록된 취약점:** {shown(summary.total_vulnerabilities)}",
        f"- **{FAIL_TALLY_LABEL}:** {shown(summary.confirmed_findings)}",
        *(
            [f"- **FAIL 재검증 상태:** {reval_summary}"]
            if (reval_summary := fail_revalidation_summary(result))
            else []
        ),
        "- **추가 확인 필요 (REVIEW):** "
        + review_count_text(result, summary.review_findings, shown(summary.review_findings)),
        f"- **증거 스냅샷:** {shown(len(result.evidence_snapshots))}",
    ]
    tally = assurance_tally(result)
    if tally is not None:
        lines.extend(f"- **{label}:** {value}" for label, value in assurance_header_rows(tally))
    if summary.authenticated_exploration_incomplete:
        lines.append("- **인증 탐색:** 미완료 (브라우저 로그인 실패)")
    if result.error:
        lines.append(f"- **오류:** {cell(result.error)}")
    if result.skipped_intent_ids:
        lines.append(
            "- **건너뛴 작업:** " + ", ".join(cell(i) for i in result.skipped_intent_ids)
        )
    lines.extend(token_usage_section_lines(result))
    if result.incomplete_work:
        lines.extend(["", "## 미완료 작업", ""])
        for work in result.incomplete_work:
            lines.append(
                f"- 라운드 {work.round_index} `{cell(work.intent_id)}` "
                f"({cell(work.reason)}): {cell(work.detail)}"
                f"{denied_sqli_qualifier(result, work)}"
            )
    lines.extend(["", f"## 최종 요약 ({result.synthesis_status.value})", ""])
    if result.synthesis_status == SynthesisStatus.FAILED:
        lines.append("최종 합성 실패.")
    else:
        lines.append(cell(result.final_synthesis) if result.final_synthesis else "기록 없음.")
    lines.extend(impact_lines(result, cell))
    lines.extend(_contract_lines(result, cell))
    lines.extend(checklist_lines(result, cell))
    if document_link_candidates:
        lines.extend(["", "## XSS 문서 링크 입력 후보 (REVIEW · 취약점 판정 아님)", ""])
        for candidate in document_link_candidates:
            lines.append(
                "- 표시 입력 index " + str(candidate["input_index"])
                + " → `" + cell(candidate["document_url"], redact_paths=False)
                + "`의 query `" + cell(candidate["changed_query_key"])
                + "` (도구 근거 `" + cell(candidate["surface_call_id"])
                + "`, 작업 `" + cell(candidate["intent_id"])
                + "`, 워커 `" + cell(candidate["worker_run_id"])
                + "`; 정확한 반복 안전 GET 별도 승인 필요)."
            )
        lines.extend(["", "링크 변화 관찰만 기록했습니다. "
                          "GET 프로브와 브라우저 실행을 검증한 Finding이 아닙니다."])
    lines.extend(["", "## 취약점", ""])
    if not result.vulnerabilities:
        lines.append(
            "Finding 상세가 이 게시본에 없습니다 (기록은 있으나 게시되지 않음)."
            if detail_unavailable(result) else "기록된 취약점이 없습니다."
        )
    else:
        snaps_by_id = {snap.snapshot_id: snap for snap in result.evidence_snapshots}
        for before, v, after in markdown_findings(result, cell):
            lines.extend(before)
            badge = assurance_badge(v, show_tier=tally is not None)
            lines.append(
                f"- `{cell(v.vulnerability_id)}` [{badge}] "
                f"**{cell(v.finding.check)}** on `{cell(v.finding.target, redact_paths=False)}` "
                f"(상태={v.status.value}, 재검증={v.revalidation_status.value}, "
                f"스냅샷={len(v.snapshot_ids)})"
            )
            if v.finding.reason_code:
                lines.append(f"  - 사유 코드: `{cell(v.finding.reason_code)}`")
            if tally is not None:
                lines.extend(f"  - {line}" for line in assessment_detail_lines(v, cell))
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
                if snap is not None and not owned_snapshot(result, v, snap):
                    snap = None
                lines.extend(
                    render_http_evidence_lines(
                        sid,
                        snap.masked_transaction if snap is not None else None,
                        field=snap.field if snap is not None else "",
                        quote=snap.quote if snap is not None else "",
                        indent="    ",
                    )
                )
            lines.extend(after)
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
        # Worker's own closing text (incl. the tool-less wrap-up after a budget stop), clipped.
        text = summary.final_text.strip()
        excerpt = cell(text[:_SUMMARY_EXCERPT_CHARS])
        if len(text) > _SUMMARY_EXCERPT_CHARS:
            excerpt += "…"
        lines.append(
            f"- 라운드 {summary.round_index} `{cell(summary.intent_id)}` "
            f"({summary.stop_reason.value}): {excerpt or '요약 없음'}"
        )
    return escape_markdown_controls("\n".join(lines) + "\n")


class _ExportTooLarge(ExportError):
    def __init__(self) -> None:
        super().__init__("export too large")


def _check_size(size: int, limit: int) -> None:
    if size > limit:
        raise _ExportTooLarge()


def _check_record(value: Any, limit: int) -> None:
    """Bound raw string inputs before joining fields, masking or quoting a row."""
    def strings(item):
        if isinstance(item, str):
            yield item
        elif isinstance(item, Mapping):
            for part in item.values():
                yield from strings(part)
        elif isinstance(item, (tuple, list)):
            for part in item:
                yield from strings(part)
        elif is_dataclass(item):
            for field in fields(item):
                yield from strings(getattr(item, field.name))

    used = 0
    for part in strings(value):
        _check_size(used + len(part), limit)
        for offset in range(0, len(part), _CHUNK):
            used += len(part[offset:offset + _CHUNK].encode())
            _check_size(used, limit)


class _LimitedOutput:
    """Seekable bound including rewritten ZIP headers and the central directory."""

    def __init__(self, stream: BinaryIO, limit: int):
        self.stream = stream
        self.limit = limit

    def write(self, data: bytes) -> int:
        _check_size(self.tell() + len(data), self.limit)
        return self.stream.write(data)

    def tell(self) -> int:
        return self.stream.tell()

    def seek(self, offset: int, whence: int = 0) -> int:
        return self.stream.seek(offset, whence)

    def flush(self) -> None:
        self.stream.flush()


def _json_chunks(value: Any, *, canonical: bool = False) -> Iterator[bytes]:
    """Match pretty report JSON or compact canonical JSON, splitting large scalars too."""
    def encode(item, level):
        if isinstance(item, str) and len(item) > _CHUNK:
            yield b'"'
            for i in range(0, len(item), _CHUNK):
                escaped = json.dumps(item[i:i + _CHUNK], ensure_ascii=canonical)
                yield escaped[1:-1].encode()
            yield b'"'
        elif isinstance(item, (dict, list, tuple, Iterator)):
            mapping = isinstance(item, dict)
            yield b"{" if mapping else b"["
            newline = b"" if canonical else b"\n" + b"  " * level
            indent = b"" if canonical else newline + b"  "
            first = True
            sequence = sorted(item) if mapping and canonical else item
            for part in sequence:
                if not first:
                    yield b","
                first = False
                yield indent
                if mapping:
                    key = part if isinstance(part, str) else json.dumps(part)
                    yield from encode(key, level + 1)
                    yield b":" if canonical else b": "
                    part = item[part]
                yield from encode(part, level + 1)
            if not first:
                yield newline
            yield b"}" if mapping else b"]"
        else:
            yield json.dumps(item, ensure_ascii=canonical, allow_nan=not canonical).encode()

    buf = bytearray()
    for part in encode(value, 0):
        buf.extend(part)
        if len(buf) >= _CHUNK:
            yield bytes(buf)
            buf.clear()
    if not canonical:
        buf.extend(b"\n")
    if buf:
        yield bytes(buf)


def _csv_chunks(rows: Iterable[Sequence[str]], limit: int) -> Iterator[bytes]:
    buf = io.StringIO()
    writer = csv.writer(buf, lineterminator="\n")
    for row in rows:
        _check_size(sum(map(len, row)), limit)
        writer.writerow(row)
        text = buf.getvalue()
        for start in range(0, len(text), _CHUNK):
            yield text[start:start + _CHUNK].encode()
        buf.seek(0)
        buf.truncate()


def _result_csv(
    result: EngineRunResult, limit: int, *, retain: list[CsvVulnerabilityRow] | None = None
) -> Iterator[bytes]:
    def rows():
        yield CSV_COLUMNS
        for vuln in result.vulnerabilities:
            _check_record(vuln, limit)
            row = _csv_row_for_vulnerability(vuln)
            if retain is not None:
                retain.append(row)
            yield row.to_row()

    yield from _csv_chunks(rows(), limit)


class _ZipMembers:
    def __init__(self, archive: ZipFile, limit: int):
        self.archive = archive
        self.remaining = limit
        self.members: list[EvidenceZipMember] = []

    def add(self, name: str, kind: str, record_id: str, chunks: Iterable[bytes]) -> None:
        _check_size(len(self.members) + 1, _MAX_ZIP_MEMBERS)
        info = ZipInfo(validate_zip_member_name(name), _ZIP_FIXED_DATE_TIME)
        info.compress_type = zipfile.ZIP_DEFLATED
        info.create_system = 3
        info.external_attr = 0o644 << 16
        digest = hashlib.sha256()
        size = 0
        with self.archive.open(info, "w") as target:
            for chunk in chunks:
                _check_size(len(chunk), self.remaining)
                self.remaining -= len(chunk)
                size += len(chunk)
                digest.update(chunk)
                target.write(chunk)
        self.members.append(EvidenceZipMember(name, kind, record_id, size, digest.hexdigest()))


def _write_evidence_zip(result: EngineRunResult, output: _LimitedOutput) -> EvidenceZipManifest:
    _require_detail(result)
    _check_size(3 + len(result.vulnerabilities) + len(result.evidence_snapshots), _MAX_ZIP_MEMBERS)
    with ZipFile(output, "w") as archive:
        writer = _ZipMembers(archive, output.limit)
        writer.add("vulnerabilities.csv", "vulnerabilities_csv", result.run_id,
                   _result_csv(result, output.limit))
        records = (_sanitized_vulnerability_payload(v) for v in result.vulnerabilities)
        writer.add("vulnerabilities.json", "vulnerabilities_json", result.run_id,
                   _json_chunks(records))
        for idx, vuln in enumerate(result.vulnerabilities, start=1):
            safe_vid = sanitize_zip_token(vuln.vulnerability_id, f"vuln_{idx}")
            writer.add(
                f"vulnerabilities/{idx:04d}_{safe_vid}.json", "vulnerability",
                vuln.vulnerability_id, _json_chunks(_sanitized_vulnerability_payload(vuln)),
            )
        for idx, snap in enumerate(result.evidence_snapshots, start=1):
            _check_record(snap, writer.remaining)
            safe_sid = sanitize_zip_token(snap.snapshot_id, f"snap_{idx}")
            writer.add(
                f"evidence/{idx:04d}_{safe_sid}.json", "evidence_snapshot",
                snap.snapshot_id, _json_chunks(_sanitized_snapshot_payload(snap)),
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
            members=tuple(writer.members),
        )
        payload = {f.name: getattr(manifest, f.name) for f in fields(manifest)}
        payload["members"] = (asdict(member) for member in manifest.members)
        writer.add("manifest.json", "manifest", result.run_id, _json_chunks(payload))
    return manifest


def build_evidence_zip_bytes(
    result: EngineRunResult, *, limit: int = _MAX_EXPORT_BYTES
) -> tuple[bytes, EvidenceZipManifest]:
    """Materialize bounded ZIP bytes only after its central directory has been written."""
    _validate_run_isolation(result)
    with tempfile.TemporaryFile() as stream:
        manifest = _write_evidence_zip(result, _LimitedOutput(stream, limit))
        stream.seek(0)
        return stream.read(), manifest


def atomic_write_bytes(out_dir: Path, filename: str, data: bytes) -> Path:
    """Atomically write bytes to `out_dir/filename`, rejecting traversal and symlinks."""
    with _atomic_output(out_dir, filename) as (target, stream):
        stream.write(data)
    return target


@contextlib.contextmanager
def _atomic_output(out_dir: Path, filename: str) -> Iterator[tuple[Path, BinaryIO]]:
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
            mode="w+b", dir=resolved_dir, prefix=f".{filename}.", suffix=".tmp", delete=False
        ) as handle:
            tmp_path = handle.name
            yield target, handle
            handle.flush()
            os.fsync(handle.fileno())
        os.replace(tmp_path, target)
        tmp_path = None
    finally:
        if tmp_path is not None:
            with contextlib.suppress(OSError):
                Path(tmp_path).unlink(missing_ok=True)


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


def _explicit_export_revision(result: Any, base: EngineRunResult) -> int | None:
    if isinstance(result, EngineRunResult):
        return None

    from .reporter import ReportRevisionResult

    wrapper = result.revision if isinstance(result, RunOperationResult) else result
    if not isinstance(wrapper, ReportRevisionResult):
        return None
    database = wrapper.result.reports.get("run_db")
    if not database:
        return None
    source = base.reports.get("run_db")
    if (
        wrapper.result.run_id != base.run_id
        or not source
        or Path(database).absolute() != Path(source).absolute()
    ):
        raise ExportError("published revision does not match the export result")
    if type(wrapper.revision) is not int or not 0 <= wrapper.revision <= 9999:
        raise ExportError("invalid published revision number")
    return wrapper.revision


def _read_published_export(
    base: EngineRunResult,
    revision: int | None,
    fmt: ExportFormat,
    limit: int,
) -> tuple[EngineRunResult, bytes | None]:
    from base_harness.run_db import (
        APPROVAL_WORKFLOW_VERSION,
        MAX_EVENT,
        MAX_REPORT,
        RunDB,
        _decode_public_run_result,
        _validate_json_verdict,
        validate_published_verdict,
        verified_revision_decision,
    )

    from .approval_revision_read import read_verified_approval_revision
    from .publication_markdown import validate_v2_publication_markdown
    from .reporter import REPORT_REVISION_SCHEMA_VERSION
    from .revision_view import (
        _decode_json,
        _json_equal,
        _prepare_owned_records,
        _validate_revision_identity,
        _verified_revision_meta,
    )

    archive = RunDB(base.reports["run_db"])
    run = base.run_id
    with archive.revision_snapshot(run) as (db, ruleset, head):
        selected = head if revision is None else revision
        if head is None or selected is None or selected > head:
            raise RevisionReadError(404, "revision_not_found")
        if fmt in (ExportFormat.JSON, ExportFormat.MARKDOWN):
            size = db.execute(
                f"SELECT length(CAST({fmt.value} AS BLOB)) FROM main.public_reports "
                "WHERE revision=?", (selected,),
            ).fetchone()
            if size and size[0] is not None and size[0] > limit:
                raise RevisionReadError(413, "export_too_large")
        if ruleset == APPROVAL_WORKFLOW_VERSION:
            read_verified_approval_revision(db, run, selected)
            # Work records have their own trace format and no generic finding rows.
            if fmt not in (ExportFormat.JSON, ExportFormat.MARKDOWN):
                raise RevisionReadError(400, "unsupported_approval_report_format")
            (content,) = db.execute(
                f"SELECT {fmt.value} FROM main.public_reports WHERE revision=?",
                (selected,),
            ).fetchone()
            return replace(
                base, vulnerabilities=(), evidence_snapshots=(), finding_detail=None,
                supersession=(),
            ), content

        row = db.execute(
            "SELECT CASE WHEN length(CAST(meta AS BLOB))<=? THEN CAST(meta AS BLOB) END, "
            "CASE WHEN typeof(json)='blob' AND length(json)<=? THEN json END, "
            "CASE WHEN ? AND typeof(markdown)='blob' AND length(markdown)<=? THEN markdown END "
            "FROM main.public_reports WHERE revision=?",
            (MAX_EVENT, MAX_REPORT, fmt is ExportFormat.MARKDOWN, MAX_REPORT, selected),
        ).fetchone()
        if row is None:
            raise RevisionReadError(404, "revision_not_found")
        raw_meta, json_bytes, markdown_bytes = row
        if json_bytes is None or (fmt is ExportFormat.MARKDOWN and markdown_bytes is None):
            raise RevisionReadError(422, "revision_unreadable")
        try:
            _verified_revision_meta(raw_meta, run, selected)
            doc = _decode_json(json_bytes)
            schema = _validate_revision_identity(doc, run, selected)
            # This host copy has no receipt verification key. Leave original evidence
            # references intact in the stored bytes and derive rows from public records.
            _prepare_owned_records(doc, run)
            decision = verified_revision_decision(db, run, selected, head, ruleset, doc)
            if decision is not None:
                outcome = ObjectiveOutcome(decision["objective_outcome"])
                _validate_json_verdict(doc, decision, outcome)
                for key in ("status", "stop_reason"):
                    if key in doc and doc[key] != decision[key]:
                        raise ValueError("published status does not match the settlement")
                    doc[key] = decision[key]
                doc["settlement"] = decision
            public_decision = sanitize_output(decision)
            detailed = schema == REPORT_REVISION_SCHEMA_VERSION
            has_correction = "operator_correction" in doc
            corrected = decision is not None and (has_correction or (not detailed and selected > 0))
            if corrected and (
                not decision.get("parent")
                or (
                    has_correction
                    and not _json_equal(
                        doc["operator_correction"],
                        {"parent": decision["parent"], "reason": public_decision["reason"]},
                    )
                )
            ):
                raise ValueError("invalid publication correction")
            if fmt is ExportFormat.MARKDOWN:
                if (
                    not detailed
                    and f"- **실행 ID:** `{run}`"
                    not in (markdown_bytes.decode("utf-8").splitlines()[1:8])
                ):
                    raise ValueError("publication Markdown run identity mismatch")
                validate_v2_publication_markdown(
                    markdown_bytes,
                    run,
                    selected,
                    detailed=detailed,
                    correction=public_decision if corrected else None,
                )
                if decision is not None:
                    validate_published_verdict("markdown", markdown_bytes, decision)
            parsed = _decode_public_run_result(doc, run, archive.path)
        except (ValueError, TypeError, KeyError, AttributeError, RecursionError) as exc:
            raise RevisionReadError(422, "revision_unreadable") from exc
        return parsed, json_bytes if fmt is ExportFormat.JSON else markdown_bytes


class DefaultRunExporter:
    """Export stored documents when run_db is present, otherwise a memory draft.

    The byte limit bounds individual input records, expanded ZIP data and final
    output separately. Approval archives expose only their paired documents here.
    """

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
        limit: int = _MAX_EXPORT_BYTES,
    ) -> None:
        chosen = tuple(self.DEFAULT_FORMATS if formats is None else formats)
        if not chosen:
            raise ValueError("formats must not be empty")
        self._formats = tuple(dict.fromkeys(_coerce_export_format(fmt) for fmt in chosen))
        self._result_resolver = result_resolver
        self._limit = limit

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

        base = _base_export_result(result)
        revision = _explicit_export_revision(result, base)
        resolved = resolve_export_result(
            base, resolver=self._result_resolver, revised_result=revised_result
        )
        published_bytes = None
        if base.reports.get("run_db"):
            if revised_result is not None or resolved != base:
                raise ExportError("cannot combine a published result with a memory draft")
            try:
                resolved, published_bytes = _read_published_export(
                    base, revision, target_fmt, self._limit
                )
            except RevisionReadError as exc:
                raise ExportError(f"cannot export published report: {exc.code}") from exc
        _validate_run_isolation(resolved)
        detail = resolved.finding_detail if detail_unavailable(resolved) else {}
        if target_fmt in (ExportFormat.CSV, ExportFormat.EVIDENCE_ZIP):
            _require_detail(resolved)

        members: tuple[str, ...] = ()
        filename, description = _FORMAT_META[target_fmt]
        with _atomic_output(Path(out_dir), filename) as (written_path, stream):
            output = _LimitedOutput(stream, self._limit)
            if target_fmt is ExportFormat.CSV:
                for chunk in _result_csv(resolved, self._limit):
                    output.write(chunk)
            elif target_fmt is ExportFormat.EVIDENCE_ZIP:
                manifest = _write_evidence_zip(resolved, output)
                members = tuple(m.arcname for m in manifest.members) + ("manifest.json",)
            elif published_bytes is not None:
                output.write(published_bytes)
            else:
                _check_record(resolved, self._limit)
                if target_fmt is ExportFormat.JSON:
                    for chunk in _json_chunks(_report_payload(resolved, ())):
                        output.write(chunk)
                else:
                    text = render_report_markdown(resolved)
                    for start in range(0, len(text), _CHUNK):
                        output.write(text[start:start + _CHUNK].encode())
            size = stream.tell()
            stream.seek(0)
            digest = hashlib.file_digest(stream, "sha256").hexdigest()
        artifact = ExportArtifact(
            format=target_fmt, path=str(written_path), description=description
        )
        return ExportOperationResult(
            artifact=artifact,
            run_id=resolved.run_id,
            format=target_fmt,
            size_bytes=size,
            sha256=digest,
            vulnerability_count=detail.get(
                "recorded_vulnerabilities", len(resolved.vulnerabilities)
            ),
            snapshot_count=detail.get(
                "recorded_evidence_snapshots", len(resolved.evidence_snapshots)
            ),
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
