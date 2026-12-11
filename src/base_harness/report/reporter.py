"""Callable Reporter: durable traffic search, scoped evidence binding, and atomic revisions."""

from __future__ import annotations

import json
import re
from collections.abc import Callable, Mapping, Sequence
from dataclasses import dataclass, field, replace
from datetime import UTC, datetime
from enum import StrEnum
from pathlib import Path
from typing import Any, Protocol, runtime_checkable
from urllib.parse import urlsplit

from base_harness.errors import HarnessError, TrafficReadWait
from base_harness.original_receipts import reference_record
from base_harness.redaction import (
    mask_record,
    mask_text,
    sanitize_output,
    sanitize_output_markdown,
    sanitize_output_text,
)
from base_harness.types import (
    EngineRunResult,
    EvidenceRef,
    EvidenceSnapshot,
    Finding,
    RevalidationStatus,
    ScopeSpec,
    Verdict,
    VulnerabilityRecord,
    VulnerabilityStatus,
    freeze_mapping,
    to_jsonable,
)
from base_harness.verdict_tiers import (
    bind_public_assurance,
    public_state_view,
    public_vulnerabilities_view,
    without_private_summary_fields,
)

from .checklist_matrix import checklist_lines, checklist_matrix
from .credentials import ReportRedactor
from .exporter import (
    _contract_lines,
    _evidence_text,
    contract_tally,
    escape_markdown_controls,
    mask_export_text,
    render_http_evidence_lines,
)
from .revalidation import (
    RevalidationHistory,
    RevalidationHistoryEntry,
    RunRevalidationReport,
    _get_path_lock,
    _mask_target_or_text,
    _utc_now_iso,
)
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
    owned_snapshot_transaction,
    planner_diagnostic_rows,
    public_token_usage,
    publish_supersession,
    report_links,
    review_count_text,
    sqli_finding_evidence_notes,
    summarize_findings,
    token_usage_rows,
)

REPORT_REVISION_SCHEMA_VERSION = "base-harness-report-rev-1"
REPORT_HISTORY_SCHEMA_VERSION = 1
DEFAULT_QUOTE_FIELD = "/response/body/text"
REFERENCE_SOURCE = "reference"
REFERENCE_KEY = "reference"


class EvidenceBindingError(HarnessError, ValueError):
    """Raised in strict mode when evidence binding verification fails."""


class PointerError(LookupError):
    """RFC 6901 JSON Pointer did not resolve inside the transaction document."""


def resolve_pointer(document: Any, pointer: str) -> Any:
    """Resolve an RFC 6901 JSON Pointer (`""` returns the whole document)."""
    if pointer == "":
        return document
    if not pointer.startswith("/"):
        raise PointerError(f"pointer must start with '/': {pointer!r}")
    current = document
    for raw in pointer[1:].split("/"):
        token = raw.replace("~1", "/").replace("~0", "~")
        if isinstance(current, Mapping) and token in current:
            current = current[token]
        elif isinstance(current, list) and token.isdecimal() and int(token) < len(current):
            current = current[int(token)]
        else:
            raise PointerError(f"no value at {pointer!r} (stopped at {token!r})")
    return current


def resolve_revision_pointer(document: Any, pointer: str) -> Any:
    """Resolve an archived citation using RFC 6901 escape and array-index rules."""
    if not pointer:
        return document
    if not pointer.startswith("/") or re.search(r"~(?![01])", pointer):
        raise PointerError("invalid archived pointer")
    current = document
    for part in pointer[1:].split("/"):
        token = part.replace("~1", "/").replace("~0", "~")
        if isinstance(current, dict) and token in current:
            current = current[token]
        elif (
            isinstance(current, list)
            and re.fullmatch(r"0|[1-9][0-9]*", token)
            and len(token) <= len(str(len(current)))
            and int(token) < len(current)
        ):
            current = current[int(token)]
        else:
            raise PointerError("unresolved archived pointer")
    return current


def _in_json_strings(quote: str, text: str) -> bool:
    try:
        document = json.loads(text)
    except json.JSONDecodeError:
        return False
    pending: list[Any] = [document]
    while pending:
        node = pending.pop()
        if isinstance(node, str):
            if quote in node:
                return True
        elif isinstance(node, Mapping):
            pending.extend(node.keys())
            pending.extend(node.values())
        elif isinstance(node, list):
            pending.extend(node)
    return False


def verify_quote_in_value(value: Any, quote: str) -> bool:
    """Match quote semantics of `report_finding` against a resolved pointer value."""
    if not quote:
        return True
    if isinstance(value, str):
        return quote in value or _in_json_strings(quote, value)
    return quote.strip() == json.dumps(to_jsonable(value), ensure_ascii=False)


@runtime_checkable
class TrafficStoreProtocol(Protocol):
    """Structural contract matching durable `TrafficStore`."""

    def search(
        self,
        *,
        run_id: str,
        intent_id: str | None = None,
        worker_run_id: str | None = None,
        transaction_id: str | None = None,
        limit: int = 100,
        offset: int = 0,
    ) -> Sequence[Any]: ...

    def get(
        self,
        *,
        run_id: str,
        worker_run_id: str,
        transaction_id: str,
    ) -> Any | None: ...


@dataclass(frozen=True, slots=True)
class TrafficEntryView:
    """Normalized, immutable, masked view of a durable traffic entry."""

    run_id: str
    intent_id: str
    worker_run_id: str
    transaction_id: str
    source: str
    masked_record: Mapping[str, Any] = field(default_factory=dict)
    recorded_at: str = ""

    def __post_init__(self) -> None:
        object.__setattr__(
            self,
            "masked_record",
            freeze_mapping(mask_record(self.masked_record)),
        )


@dataclass(frozen=True, slots=True)
class EvidenceBindingSpec:
    """Caller-specified candidate binding from a vulnerability to durable traffic."""

    transaction_id: str
    worker_run_id: str = ""
    intent_id: str = ""
    field: str = ""
    quote: str = ""
    note: str = ""

    quote_start: int | None = None

    def __post_init__(self) -> None:
        if self.quote_start is not None and (
            type(self.quote_start) is not int or self.quote_start < 0 or not self.quote
        ):
            raise ValueError("quote_start requires a nonnegative integer and a quote")


@dataclass(frozen=True, slots=True)
class EvidenceBindingOutcome:
    """Audit outcome for one scoped evidence binding check."""

    vulnerability_id: str
    transaction_id: str
    run_id: str
    worker_run_id: str
    intent_id: str
    field: str
    quote: str
    accepted: bool
    reason_code: str
    detail: str
    snapshot_id: str = ""

    def __post_init__(self) -> None:
        if not self.accepted:
            object.__setattr__(self, "quote", "")
        object.__setattr__(self, "detail", sanitize_output_text(self.detail))


class VulnerabilityEvidenceStatus(StrEnum):
    """Per-vulnerability evidence workflow outcome for one reporter invocation."""

    BOUND = "bound"
    ALREADY_BOUND = "already_bound"
    NO_EVIDENCE = "no_evidence"
    REJECTED = "rejected"
    SKIPPED = "skipped"


@dataclass(frozen=True, slots=True)
class VulnerabilityEvidenceOutcome:
    """Observable evidence-workflow result for exactly one vulnerability."""

    vulnerability_id: str
    status: VulnerabilityEvidenceStatus
    searched: bool = False
    search_filters: Mapping[str, Any] = field(default_factory=dict)
    discovered_count: int = 0
    search_truncated: bool = False
    accepted_count: int = 0
    rejected_count: int = 0
    added_snapshot_ids: tuple[str, ...] = ()
    bound_snapshot_ids: tuple[str, ...] = ()
    reason_codes: tuple[str, ...] = ()
    detail: str = ""

    search: Mapping[str, Any] | None = None

    def __post_init__(self) -> None:
        if self.search is not None:
            object.__setattr__(self, "search", freeze_mapping(dict(self.search)))
        object.__setattr__(self, "status", VulnerabilityEvidenceStatus(self.status))
        object.__setattr__(
            self,
            "search_filters",
            freeze_mapping(mask_record(dict(self.search_filters))),
        )
        object.__setattr__(self, "detail", mask_text(self.detail))


@dataclass(frozen=True, slots=True)
class ReportRevisionMetadata:
    """Metadata describing one persisted report revision."""

    revision: int
    run_id: str
    created_at: str
    note: str
    json_path: str
    markdown_path: str
    vulnerabilities_count: int
    evidence_snapshots_count: int
    added_snapshot_ids: tuple[str, ...] = ()
    binding_outcomes: tuple[EvidenceBindingOutcome, ...] = ()
    revalidation_statuses: Mapping[str, str] = field(default_factory=dict)
    vulnerability_outcomes: tuple[VulnerabilityEvidenceOutcome, ...] = ()

    quote_spans: Mapping[str, Any] = field(default_factory=dict)

    def __post_init__(self) -> None:
        object.__setattr__(self, "quote_spans", freeze_mapping(dict(self.quote_spans)))
        object.__setattr__(
            self,
            "revalidation_statuses",
            freeze_mapping({str(k): str(v) for k, v in self.revalidation_statuses.items()}),
        )


@dataclass(frozen=True, slots=True)
class ReportHistory:
    """Durable revision history manifest for a run's report artifacts."""

    schema_version: int = REPORT_HISTORY_SCHEMA_VERSION
    run_id: str = ""
    revisions: tuple[ReportRevisionMetadata, ...] = ()


@dataclass(frozen=True, slots=True)
class ReportRevisionResult:
    """Return value from callable Reporter execution."""

    result: EngineRunResult
    revision: int
    json_path: str
    markdown_path: str
    revision_json_path: str
    revision_markdown_path: str
    history_path: str
    added_snapshots: tuple[EvidenceSnapshot, ...] = ()
    updated_vulnerabilities: tuple[VulnerabilityRecord, ...] = ()
    binding_outcomes: tuple[EvidenceBindingOutcome, ...] = ()
    history: ReportHistory = field(default_factory=ReportHistory)
    issues: tuple[str, ...] = ()
    vulnerability_outcomes: tuple[VulnerabilityEvidenceOutcome, ...] = ()


def _extract_attr(raw: Any, name: str, default: Any = "") -> Any:
    if isinstance(raw, Mapping):
        return raw.get(name, default)
    return getattr(raw, name, default)


def _normalize_traffic_entry(
    raw: Any,
    *,
    fallback_run_id: str = "",
    fallback_worker_run_id: str = "",
) -> TrafficEntryView:
    record_obj: Any = None
    for attr in ("masked_record", "record", "masked_transaction"):
        candidate = _extract_attr(raw, attr, None)
        if isinstance(candidate, Mapping):
            record_obj = candidate
            break
    if record_obj is None and isinstance(raw, Mapping) and "request" in raw:
        record_obj = raw
    record_dict = mask_record(record_obj or {})

    run_id = str(_extract_attr(raw, "run_id", "") or record_dict.get("run_id") or fallback_run_id)
    intent_id = str(_extract_attr(raw, "intent_id", "") or "")
    worker_run_id = str(
        _extract_attr(raw, "worker_run_id", "") or fallback_worker_run_id
    )
    transaction_id = str(
        _extract_attr(raw, "transaction_id", "")
        or _extract_attr(raw, "call_id", "")
        or record_dict.get("transaction_id", "")
    )
    source = str(_extract_attr(raw, "source", "tool") or "tool")
    recorded_at = str(
        _extract_attr(raw, "recorded_at", "") or _extract_attr(raw, "created_at", "") or ""
    )
    return TrafficEntryView(
        run_id=run_id,
        intent_id=intent_id,
        worker_run_id=worker_run_id,
        transaction_id=transaction_id,
        source=source,
        masked_record=record_dict,
        recorded_at=recorded_at,
    )


def _norm_url_parts(raw_url: str) -> tuple[str, str, int, str] | None:
    try:
        parsed = urlsplit(raw_url.strip())
    except ValueError:
        return None
    scheme = parsed.scheme.lower()
    if scheme not in {"http", "https"} or not parsed.hostname:
        return None
    host = parsed.hostname.lower()
    port = parsed.port if parsed.port is not None else (443 if scheme == "https" else 80)
    path = parsed.path.rstrip("/") or "/"
    return scheme, host, port, path


def _url_in_scope(tx_url: str, scope: ScopeSpec | None) -> tuple[bool, str]:
    if scope is None:
        return True, ""
    parts = _norm_url_parts(tx_url)
    if parts is None:
        return False, f"transaction URL {tx_url!r} is not a valid http/https URL"
    _, host, port, _ = parts

    if scope.allowed_hosts:
        for entry in scope.allowed_hosts:
            allowed = urlsplit(f"//{entry}")
            if (
                allowed.hostname
                and allowed.hostname.lower() == host
                and (allowed.port is None or allowed.port == port)
            ):
                return True, ""
        return False, f"transaction host {host}:{port} is outside ObjectiveSpec.scope.allowed_hosts"

    if scope.target_urls:
        for raw_target in scope.target_urls:
            t_parts = _norm_url_parts(raw_target)
            if t_parts is not None and t_parts[1] == host and t_parts[2] == port:
                return True, ""
        return False, f"transaction host {host}:{port} is outside ObjectiveSpec.scope.target_urls"

    return True, ""


def url_in_scope(url: str, scope: ScopeSpec | None) -> tuple[bool, str]:
    """공개 별칭: 요청 URL이 ObjectiveSpec 범위 안인지 `(허용 여부, 거부 사유)`로 답한다."""
    return _url_in_scope(url, scope)


def _targets_match(
    finding_target: str, tx_url: str, *, scope: ScopeSpec | None = None
) -> tuple[bool, str]:
    in_scope, scope_err = _url_in_scope(tx_url, scope)
    if not in_scope:
        return False, scope_err

    f_clean = finding_target.strip()
    t_clean = tx_url.strip()
    if not f_clean:
        return False, "finding target is blank"

    tx_parts = _norm_url_parts(t_clean)
    finding_parts = _norm_url_parts(f_clean)
    if finding_parts is not None and tx_parts is not None:
        if finding_parts == tx_parts:
            return True, ""
        return (
            False,
            f"transaction target {t_clean!r} does not match finding target {f_clean!r}",
        )

    # Allow path-only finding targets such as "/items" to bind against matching HTTP URL path.
    if f_clean.startswith("/") and tx_parts is not None:
        norm_f_path = urlsplit(f_clean).path.rstrip("/") or "/"
        if norm_f_path == tx_parts[3]:
            return True, ""
        return (
            False,
            f"transaction path {tx_parts[3]!r} does not match finding target path {norm_f_path!r}",
        )

    if f_clean == t_clean:
        return True, ""
    return False, f"transaction target {t_clean!r} does not match finding target {f_clean!r}"


def _matches_search_filters(
    entry: TrafficEntryView,
    *,
    target: str | None,
    status_code: int | None,
    text_query: str | None,
) -> bool:
    req = entry.masked_record.get("request") or {}
    resp = entry.masked_record.get("response")
    req_url = str(req.get("url", ""))
    if target is not None:
        matched, _ = _targets_match(target, req_url)
        if not matched:
            return False
    if status_code is not None and (
        not isinstance(resp, Mapping) or resp.get("status") != status_code
    ):
        return False
    if text_query is not None and text_query != "":
        needle = text_query.lower()
        haystack_parts = [req_url]
        if isinstance(resp, Mapping):
            body = resp.get("body") or {}
            if isinstance(body, Mapping) and isinstance(body.get("text"), str):
                haystack_parts.append(body["text"])
            for hdr in resp.get("headers") or ():
                if isinstance(hdr, Mapping):
                    haystack_parts.append(f"{hdr.get('name', '')}: {hdr.get('value', '')}")
        if not any(needle in part.lower() for part in haystack_parts):
            return False
    return True


def _deserialize_report_history(payload, *, expected_run_id: str | None = None) -> ReportHistory:
    if not isinstance(payload, Mapping):
        raise EvidenceBindingError("invalid report history payload")
    manifest_run_id = str(payload.get("run_id", ""))
    if expected_run_id is not None and manifest_run_id and manifest_run_id != expected_run_id:
        raise EvidenceBindingError(
            f"report history run_id {manifest_run_id!r} does not match expected "
            f"{expected_run_id!r}"
        )
    revisions: list[ReportRevisionMetadata] = []
    for item in payload.get("revisions") or ():
        if not isinstance(item, Mapping):
            continue
        rev_run_id = str(item.get("run_id", ""))
        if manifest_run_id and rev_run_id != manifest_run_id:
            raise EvidenceBindingError(
                f"report revision {item.get('revision')!r} run_id {rev_run_id!r} "
                f"mismatches manifest run_id {manifest_run_id!r}"
            )
        if expected_run_id is not None and rev_run_id != expected_run_id:
            raise EvidenceBindingError(
                f"report revision {item.get('revision')!r} run_id {rev_run_id!r} "
                f"does not match expected {expected_run_id!r}"
            )
        outcomes = tuple(
            EvidenceBindingOutcome(
                vulnerability_id=str(o.get("vulnerability_id", "")),
                transaction_id=str(o.get("transaction_id", "")),
                run_id=str(o.get("run_id", "")),
                worker_run_id=str(o.get("worker_run_id", "")),
                intent_id=str(o.get("intent_id", "")),
                field=str(o.get("field", "")),
                quote=str(o.get("quote", "")),
                accepted=bool(o.get("accepted", False)),
                reason_code=str(o.get("reason_code", "")),
                detail=mask_text(str(o.get("detail", ""))),
                snapshot_id=str(o.get("snapshot_id", "")),
            )
            for o in (item.get("binding_outcomes") or ())
            if isinstance(o, Mapping)
        )
        vuln_outcomes: list[VulnerabilityEvidenceOutcome] = []
        for vo in item.get("vulnerability_outcomes") or ():
            if not isinstance(vo, Mapping):
                raise EvidenceBindingError(
                    f"invalid vulnerability outcome in report revision {item.get('revision')!r}"
                )
            try:
                vuln_outcomes.append(
                    VulnerabilityEvidenceOutcome(
                        vulnerability_id=str(vo.get("vulnerability_id", "")),
                        status=VulnerabilityEvidenceStatus(str(vo.get("status", ""))),
                        search=vo.get("search"),
                        searched=bool(vo.get("searched", False)),
                        search_filters=sanitize_output(dict(vo.get("search_filters") or {})),
                        discovered_count=int(vo.get("discovered_count", 0)),
                        search_truncated=bool(vo.get("search_truncated", False)),
                        accepted_count=int(vo.get("accepted_count", 0)),
                        rejected_count=int(vo.get("rejected_count", 0)),
                        added_snapshot_ids=tuple(
                            str(x) for x in (vo.get("added_snapshot_ids") or ())
                        ),
                        bound_snapshot_ids=tuple(
                            str(x) for x in (vo.get("bound_snapshot_ids") or ())
                        ),
                        reason_codes=tuple(str(x) for x in (vo.get("reason_codes") or ())),
                        detail=sanitize_output_text(str(vo.get("detail", ""))),
                    )
                )
            except (ValueError, TypeError) as exc:
                raise EvidenceBindingError(
                    f"invalid vulnerability outcome in report revision "
                    f"{item.get('revision')!r}: {exc}"
                ) from exc
        revisions.append(
            ReportRevisionMetadata(
                revision=int(item.get("revision", 0)),
                run_id=rev_run_id,
                created_at=str(item.get("created_at", "")),
                note=sanitize_output_text(str(item.get("note", ""))),
                json_path=str(item.get("json_path", "")),
                markdown_path=str(item.get("markdown_path", "")),
                vulnerabilities_count=int(item.get("vulnerabilities_count", 0)),
                evidence_snapshots_count=int(item.get("evidence_snapshots_count", 0)),
                added_snapshot_ids=tuple(
                    str(s) for s in (item.get("added_snapshot_ids") or ())
                ),
                binding_outcomes=outcomes,
                revalidation_statuses={
                    str(k): str(v)
                    for k, v in (item.get("revalidation_statuses") or {}).items()
                },
                vulnerability_outcomes=tuple(vuln_outcomes),
                quote_spans=item.get("quote_spans", {}),
            )
        )
    return ReportHistory(
        schema_version=int(payload.get("schema_version", REPORT_HISTORY_SCHEMA_VERSION)),
        run_id=expected_run_id or manifest_run_id,
        revisions=tuple(revisions),
    )


def load_report_history(
    out_dir: Path, *, expected_run_id: str | None = None, standalone: bool = False
) -> ReportHistory:
    """Load persisted report history and enforce run_id integrity checks."""
    from base_harness.run_db import NAME, RunDB
    location = Path(out_dir)
    archive = RunDB(location if location.is_file() else location / NAME, standalone=standalone)
    if not archive.path.exists():
        return ReportHistory(run_id=expected_run_id or "")
    run = expected_run_id or archive.run_id()
    return _deserialize_report_history({"run_id":run, "revisions":archive.history(run)},
                                       expected_run_id=run)


def _cell(value: object) -> str:
    return (
        sanitize_output_text(str(value))
        .replace("\\", "\\\\")
        .replace("|", "\\|")
        .replace("\r\n", "<br>")
        .replace("\r", "<br>")
        .replace("\n", "<br>")
    )


def _finding_owner(vuln: VulnerabilityRecord) -> tuple[str, str, str, str]:
    return vuln.run_id, vuln.vulnerability_id, vuln.worker_run_id, vuln.intent_id


def _revalidation_owner(entry: RevalidationHistoryEntry) -> tuple[str, str, str, str]:
    return entry.run_id, entry.vulnerability_id, entry.original_worker_run_id, entry.intent_id


def _render_revision_json(
    *,
    result: EngineRunResult,
    revision: int,
    created_at: str,
    note: str,
    binding_outcomes: tuple[EvidenceBindingOutcome, ...],
    vulnerability_outcomes: tuple[VulnerabilityEvidenceOutcome, ...] = (),
    revalidation_entries: tuple[RevalidationHistoryEntry, ...],
    history: ReportHistory,
    issues: tuple[str, ...],
    original_evidence: dict,
) -> str:
    base_payload = to_jsonable(result)
    for key in ("worker_artifacts", "reports", "exports", "events_path", "supersession"):
        base_payload.pop(key, None)
    if base_payload.get("contract", None) is None:
        # Legacy and non-contract runs keep their revision bytes: no "contract": null line.
        base_payload.pop("contract", None)
    if base_payload.get("assurance_policy", None) is None:
        # Runs written before verdict tiers keep their revision bytes too. Their summaries
        # still never publish a derived proof record.
        base_payload.pop("assurance_policy", None)
        base_payload["state"]["summaries"] = [
            without_private_summary_fields(item) for item in base_payload["state"]["summaries"]
        ]
    if base_payload.get("finding_detail", None) is None:
        base_payload.pop("finding_detail", None)
    if base_payload.get("checklist", None) is None:
        # Runs without a checklist PDF keep their revision bytes: no "checklist": null line.
        base_payload.pop("checklist", None)
    # Same object as the initial export; absent (no "token_usage": null line) when the run
    # counted no token, so those revisions keep their bytes.
    base_payload.pop("token_usage", None)
    if (token_usage := public_token_usage(result)) is not None:
        base_payload["token_usage"] = token_usage
    for vuln_payload in base_payload["vulnerabilities"]:
        if vuln_payload.get("assessment", None) is None:
            vuln_payload.pop("assessment", None)
    for summary in base_payload["state"]["summaries"]:
        summary.pop("final_text", None)
    recorded_spans = {
        sid: span for meta in history.revisions for sid, span in meta.quote_spans.items()
    }
    for snapshot in base_payload["evidence_snapshots"]:
        if snapshot["snapshot_id"] in recorded_spans:
            snapshot["quote_span"] = to_jsonable(recorded_spans[snapshot["snapshot_id"]])
    findings_summary = summarize_findings(result)
    status_counts = {
        s.value: sum(1 for vuln in result.vulnerabilities if vuln.status is s)
        for s in VulnerabilityStatus
    }
    reval_counts = {
        r.value: sum(1 for vuln in result.vulnerabilities if vuln.revalidation_status is r)
        for r in RevalidationStatus
    }
    masked_synthesis = mask_text(result.final_synthesis)
    if isinstance(base_payload.get("state"), dict):
        base_payload["state"]["final_synthesis"] = masked_synthesis
    payload = {
        "schema_version": REPORT_REVISION_SCHEMA_VERSION,
        "revision": revision,
        "generated_at": created_at,
        "note": note,
        **base_payload,
        "original_evidence": original_evidence,
        # Lifecycle `status` COMPLETED only means the engine settled; objective_outcome says
        # whether the objective was met (same semantics as the initial exporter report).
        "objective_outcome": result.objective_outcome.value,
        "exit_code": result.exit_code,
        "synthesis_status": result.synthesis_status.value,
        "final_synthesis": masked_synthesis,
        "impact_scope": impact_scope(result),
        "incomplete_work": to_jsonable(result.incomplete_work),
        "summary": {
            "objective_outcome": result.objective_outcome.value,
            "synthesis_status": result.synthesis_status.value,
            "incomplete_work_total": len(result.incomplete_work),
            "vulnerabilities_total": findings_summary.total_vulnerabilities,
            "confirmed_findings": findings_summary.confirmed_findings,
            "review_findings": findings_summary.review_findings,
            "authenticated_exploration_incomplete": (
                findings_summary.authenticated_exploration_incomplete
            ),
            "evidence_snapshots_total": len(result.evidence_snapshots),
            "verdicts": dict(findings_summary.verdict_counts),
            "vulnerability_statuses": status_counts,
            "revalidation_statuses": reval_counts,
            "binding_accepted": sum(1 for o in binding_outcomes if o.accepted),
            "binding_rejected": sum(1 for o in binding_outcomes if not o.accepted),
            "evidence_workflow_statuses": {
                st.value: sum(1 for o in vulnerability_outcomes if o.status is st)
                for st in VulnerabilityEvidenceStatus
            },
        },
        "binding_outcomes": to_jsonable(binding_outcomes),
        "vulnerability_outcomes": to_jsonable(vulnerability_outcomes),
        "revalidation_history": to_jsonable(revalidation_entries),
        "revision_history": to_jsonable(history.revisions),
        "issues": list(issues),
    }
    if payload.get("contract") is not None:
        # Contract runs only: the separate contract tally, as in the initial export.
        payload["summary"]["contract"] = contract_tally(payload["contract"])
    if payload.get("checklist") is not None:
        # Checklist runs only: the matrix over this revision's effective findings.
        payload["checklist_matrix"] = checklist_matrix(result)
    tally = assurance_tally(result)
    if tally is not None:
        # Tier-aware runs only; confirmed_findings keeps its legacy FAIL-verdict meaning.
        if tally.pop("finding_detail", None) is not None:
            # Restored from an abbreviated publication: no count is stated for rows that
            # are not in this document (the top-level marker says how many were recorded).
            for key in ("vulnerabilities_total", "confirmed_findings", "review_findings",
                        "verdicts", "evidence_snapshots_total", "vulnerability_statuses",
                        "revalidation_statuses"):
                payload["summary"][key] = None
        payload["summary"].update(tally)
    payload = sanitize_output(payload)
    if tally is not None:
        # Same public projection and binding as the initial export and the result API: state,
        # summaries, finding rows and the nested keys of each assessment are allowlisted.
        payload["state"] = public_state_view(payload["state"])
        payload["vulnerabilities"] = public_vulnerabilities_view(payload["vulnerabilities"])
        publish_supersession(result, payload)
        bind_public_assurance(payload)
    return json.dumps(payload, indent=2, ensure_ascii=False) + "\n"


def _render_workflow_lines(outcome: VulnerabilityEvidenceOutcome) -> list[str]:
    parts = [
        f"상태 `{outcome.status.value}`",
        f"검색={'예' if outcome.searched else '아니요'}",
        f"발견={outcome.discovered_count}",
        f"검색 제한={'예' if outcome.search_truncated else '아니요'}",
        f"수락={outcome.accepted_count}",
        f"거부={outcome.rejected_count}",
    ]
    if outcome.reason_codes:
        parts.append("사유 코드 " + ", ".join(f"`{c}`" for c in outcome.reason_codes))
    lines = [f"- **증거 처리:** {_cell('; '.join(parts))}"]
    if outcome.search is not None:
        search = outcome.search
        lines.append(
            f"  - 저장소: {search['storage']}, 검색 범위: {search['coverage']}, "
            f"검사 행: {search['scanned']}/{search['scan_limit']}, "
            f"응답 없는 거래: {search['no_response_count']}, "
            f"후보 수 제한: {'예' if search['candidate_limited'] else '아니요'}"
        )
        if search.get("next_action"):
            lines.append(
                f"  - 저장소 대기 사유: {_cell(search['reason'])}, "
                f"후속 조치: {_cell(search['next_action'])}"
            )
    if outcome.search_filters:
        filters = json.dumps(
            to_jsonable(outcome.search_filters), ensure_ascii=False, sort_keys=True
        )
        lines.append(f"  - 검색 조건: `{_cell(mask_text(filters))}`")
    if outcome.added_snapshot_ids:
        lines.append(f"  - 추가된 스냅샷: {', '.join(outcome.added_snapshot_ids)}")
    if outcome.status is VulnerabilityEvidenceStatus.NO_EVIDENCE:
        lines.append("  - 검증된 증거 없음")
    elif outcome.status is VulnerabilityEvidenceStatus.REJECTED:
        lines.append("  - 모든 후보 증거가 거부됨")
    if outcome.detail:
        lines.append(f"  - 세부 내용: {_cell(outcome.detail)}")
    return lines


def _render_revision_markdown(
    *,
    result: EngineRunResult,
    revision: int,
    created_at: str,
    note: str,
    binding_outcomes: tuple[EvidenceBindingOutcome, ...],
    vulnerability_outcomes: tuple[VulnerabilityEvidenceOutcome, ...] = (),
    revalidation_entries: tuple[RevalidationHistoryEntry, ...],
    history: ReportHistory,
    issues: tuple[str, ...],
    original_evidence: dict,
) -> str:
    findings_summary = summarize_findings(result)
    snaps_by_id = {s.snapshot_id: s for s in result.evidence_snapshots}
    recorded_spans = {
        sid: span
        for meta in history.revisions
        if meta.revision <= revision
        for sid, span in meta.quote_spans.items()
    }
    reval_by_owner: dict[tuple[str, str, str, str], list[RevalidationHistoryEntry]] = {}
    for entry in revalidation_entries:
        reval_by_owner.setdefault(_revalidation_owner(entry), []).append(entry)

    def shown(count: int) -> str:
        # A result restored from an abbreviated publication states no count of what it omits.
        return "미게시" if detail_unavailable(result) else str(count)

    lines: list[str] = [
        "# 반복 탐색 상세 보안 보고서",
        "",
        "| 항목 | 값 |",
        "| --- | --- |",
        f"| 실행 ID | `{_cell(result.run_id)}` |",
        f"| 개정 번호 | {revision} |",
        f"| 생성 시각 | {_cell(created_at)} |",
        f"| 실행 상태 | `{_cell(result.status.value)}` |",
        f"| 종료 사유 | `{_cell(result.stop_reason.value)}` |",
        f"| 목표 결과 | `{result.objective_outcome.value}` |",
        *([f"| 판정 | `{result.settlement['id']}` · `{result.settlement['assessment']}` · "
           f"{_cell(str(result.settlement['reason']))} |"] if result.settlement else []),
        f"| 목표 | {_cell(result.objective.objective)} |",
        f"| 탐색 라운드 | {result.state.round_index} |",
        *(f"| {label} | {value} |" for label, value in planner_diagnostic_rows(result)),
        f"| 실행한 작업 | {result.state.intents_executed} |",
        (
            f"| 총 단계 수 (계획기) | {result.state.steps_used} "
            f"({result.state.planner_steps_used}) |"
        ),
        (
            f"| 총 도구 호출 수 (계획기) | {result.state.tool_calls_used} "
            f"({result.state.planner_tool_calls_used}) |"
        ),
        *(f"| {label} | {value} |" for label, value in token_usage_rows(result)),
        f"| 취약점 | {shown(findings_summary.total_vulnerabilities)} |",
        f"| {FAIL_TALLY_LABEL} | {shown(findings_summary.confirmed_findings)} |",
        *(
            [f"| FAIL 재검증 상태 | {_cell(reval_summary)} |"]
            if (reval_summary := fail_revalidation_summary(result))
            else []
        ),
        "| 추가 확인 필요 (REVIEW) | "
        + review_count_text(result, findings_summary.review_findings,
                            shown(findings_summary.review_findings)) + " |",
        f"| 증거 스냅샷 | {shown(len(result.evidence_snapshots))} |",
    ]
    tally = assurance_tally(result)
    if tally is not None:
        lines.extend(
            f"| {label} | {_cell(value)} |" for label, value in assurance_header_rows(tally)
        )
    refs = ", ".join(f"`{value}`" for value in original_evidence["ids"]) or original_evidence.get(
        "reason", "제출 참조 없음"
    )
    lines.append(f"| 별도 보관 원본 참조 | {refs} |")
    if findings_summary.authenticated_exploration_incomplete:
        lines.append("| 인증 탐색 | 미완료 (브라우저 로그인 실패) |")
    if note:
        lines.append(f"| 개정 메모 | {_cell(note)} |")
    if result.error:
        lines.append(f"| 오류 | {_cell(result.error)} |")

    lines.extend(current_target_summary_lines(result))
    lines.extend(["", "## 요약", "", "| 분류 | 항목 | 개수 |", "| --- | --- | --- |"])
    for verdict in Verdict:
        count = findings_summary.verdict_counts[verdict.value]
        lines.append(f"| 판정 | {verdict.value} | {shown(count)} |")
    for rstatus in RevalidationStatus:
        count = sum(1 for v in result.vulnerabilities if v.revalidation_status is rstatus)
        lines.append(f"| 재검증 | {rstatus.value} | {shown(count)} |")
    lines.extend(impact_lines(result, _cell))

    lines.extend(
        [
            "",
            "> 실행 상태 `completed`는 엔진이 정상 종료됐다는 뜻입니다. "
            "목표 달성 여부는 목표 결과를 확인하세요.",
        ]
    )
    if result.incomplete_work:
        lines.extend(["", "## 미완료 작업", ""])
        for work in result.incomplete_work:
            lines.append(
                f"- 라운드 {work.round_index} `{_cell(work.intent_id)}` "
                f"({_cell(work.reason)}): {_cell(mask_text(work.detail))}"
                f"{denied_sqli_qualifier(result, work)}"
            )
    lines.extend(["", f"## 최종 요약 ({result.synthesis_status.value})", ""])
    if result.synthesis_status.value == "failed":
        lines.append("최종 합성 실패.")
    else:
        lines.append(
            _cell(mask_text(result.final_synthesis)) if result.final_synthesis else "기록 없음."
        )

    if issues:
        lines.extend(["", "## 문제 및 경고", ""])
        lines.extend(f"- {_cell(issue)}" for issue in issues)

    outcomes_by_vuln = {o.vulnerability_id: o for o in vulnerability_outcomes}
    lines.extend(_contract_lines(result, _cell))
    lines.extend(checklist_lines(result, _cell))
    lines.extend(["", "## 취약점 및 범위 내 증거", ""])
    if detail_unavailable(result):
        lines.append("Finding 상세가 이 게시본에 없습니다 (기록은 있으나 게시되지 않음).")
    elif not result.vulnerabilities:
        lines.append("기록된 취약점이 없습니다.")
    else:
        for before, vuln, after in markdown_findings(result, _cell):
            lines.extend(before)
            finding = vuln.finding
            badge = assurance_badge(vuln, show_tier=tally is not None)
            lines.extend(
                [
                    f"### `{_cell(vuln.vulnerability_id)}` {_cell(finding.title)} "
                    f"[{badge}]",
                    "",
                    "- **저장된 HTTP 증거:**",
                ]
            )
            if not vuln.snapshot_ids:
                lines.append("  - 이 판정에 연결된 저장 HTTP 증거 없음")
            owned_snaps = {
                sid: snap
                for sid in vuln.snapshot_ids
                if (snap := snaps_by_id.get(sid)) is not None
                and owned_snapshot(result, vuln, snap)
            }
            for sid in vuln.snapshot_ids:
                snap = owned_snaps.get(sid)
                span = recorded_spans.get(sid)
                lines.extend(
                    render_http_evidence_lines(
                        sid,
                        snap.masked_transaction if snap is not None else None,
                        field=snap.field if snap is not None else "",
                        quote=snap.quote if snap is not None else "",
                        quote_span=span
                        if isinstance(span, Mapping) and span.get("source") == "explicit"
                        else None,
                    )
                )
            lines.extend(
                [
                    f"- **점검 항목:** `{finding.check}`",
                    f"- **대상:** `{_mask_target_or_text(finding.target)}`",
                    f"- **상태:** `{vuln.status.value}`",
                    f"- **재검증 상태:** `{vuln.revalidation_status.value}`",
                    f"- **작업 / 워커 실행:** `{vuln.intent_id}` / `{vuln.worker_run_id}`",
                    f"- **판단 근거:** {_cell(finding.rationale)}",
                ]
            )
            if finding.reason_code:
                lines.append(f"- **사유 코드:** `{finding.reason_code}`")
            if tally is not None:
                lines.extend(f"- {line}" for line in assessment_detail_lines(vuln, _cell))
            if finding.check == "sqli" and finding.verdict is Verdict.FAIL:
                basis, attr_exp = sqli_finding_evidence_notes(
                    finding,
                    has_http=linked_http_evidence(result, vuln),
                )
                lines.append(f"- **관측 근거:** {_cell(basis)}")
                lines.append(f"- **귀속·노출 확인:** {_cell(attr_exp)}")
            if finding.remediation:
                lines.append(f"- **개선 방안:** {_cell(finding.remediation)}")
            if finding.missing_evidence:
                lines.append(
                    f"- **부족한 증거:** {_cell(', '.join(finding.missing_evidence))}"
                )
            lines.append(f"- **결합된 스냅샷 ID:** {', '.join(vuln.snapshot_ids) or '없음'}")
            workflow = outcomes_by_vuln.get(vuln.vulnerability_id)
            if workflow is not None:
                lines.extend(_render_workflow_lines(workflow))

            lines.append("- **결합된 증거 스냅샷:**")
            if not vuln.snapshot_ids:
                lines.append("  - 없음")
            else:
                for sid in vuln.snapshot_ids:
                    snap = owned_snaps.get(sid)
                    if snap is None:
                        lines.append(f"  - `{sid}` (스냅샷 세부 정보 없음)")
                        continue
                    tx = snap.masked_transaction
                    req = tx.get("request") if isinstance(tx, Mapping) else {}
                    resp = tx.get("response") if isinstance(tx, Mapping) else None
                    req_line = (
                        f"{req.get('method', '')} {req.get('url', '')}".strip()
                        if isinstance(req, Mapping)
                        else ""
                    )
                    resp_status = (
                        f"{resp.get('status', '')} {resp.get('reason', '')}".strip()
                        if isinstance(resp, Mapping)
                        else "응답 기록 없음"
                    )
                    lines.append(
                        f"  - `{snap.snapshot_id}` (트랜잭션=`{snap.transaction_id}`, "
                        f"워커=`{snap.worker_run_id}`): "
                        f"{_evidence_text(req_line)} -> {_evidence_text(resp_status)}"
                    )
                    ref = tx.get(REFERENCE_KEY) if isinstance(tx, Mapping) else None
                    if isinstance(ref, Mapping):
                        lines.append(
                            "    - **기존 수집 기록 참조 (새 요청 아님):** "
                            f"원본 워커 `{_cell(str(ref.get('source_worker_run_id', '')))}`, "
                            f"작업 `{_cell(str(ref.get('source_intent_id', '')))}`, "
                            f"트랜잭션 `{_cell(str(ref.get('source_transaction_id', '')))}`"
                        )
                    if snap.note:
                        lines.append(f"    - 메모: {_cell(mask_export_text(snap.note))}")
                    if snap.field or snap.quote:
                        lines.append(f"    - 필드 경로 `{_cell(snap.field)}`")
            vuln_revals = reval_by_owner.get(_finding_owner(vuln), [])
            if vuln_revals:
                lines.append(
                    "- **독립 재검증 이력 "
                    "(새 확인 요청, 기존 증거 보존):**"
                )
                for rev_entry in vuln_revals:
                    fresh_id = (
                        rev_entry.fresh_snapshot.snapshot_id
                        if rev_entry.fresh_snapshot is not None
                        else "없음"
                    )
                    lines.append(
                        f"  - `{rev_entry.entry_id}` [{rev_entry.status.value} / "
                        f"{rev_entry.reason_code}] 기록 시각 `{rev_entry.recorded_at}` "
                        f"(새 스냅샷=`{fresh_id}`): {_cell(rev_entry.detail)}"
                    )
            lines.append("")
            lines.extend(after)

    if binding_outcomes:
        lines.extend(
            [
                "## 증거 결합 검증",
                "",
                "| 취약점 | 트랜잭션 | 수락 | 사유 코드 | 스냅샷 | 세부 내용 |",
                "| --- | --- | --- | --- | --- | --- |",
            ]
        )
        for out in binding_outcomes:
            lines.append(
                f"| `{_cell(out.vulnerability_id)}` | `{_cell(out.transaction_id)}` | "
                f"{'예' if out.accepted else '아니요'} | `{_cell(out.reason_code)}` | "
                f"`{_cell(out.snapshot_id or '-')}` | {_cell(out.detail)} |"
            )
        lines.append("")

    lines.extend(["## 작업별 요약", ""])
    if not result.state.summaries:
        lines.append("기록된 작업 요약이 없습니다.")
    else:
        for summary in result.state.summaries:
            lines.append(
                f"- 라운드 {summary.round_index} `{summary.intent_id}` "
                f"(`{summary.worker_run_id}`, {summary.stop_reason.value})"
            )

    if history.revisions:
        lines.extend(
            [
                "",
                "## 개정 이력",
                "",
                "| 개정 번호 | 생성 시각 | 취약점 | 스냅샷 | 메모 |",
                "| --- | --- | --- | --- | --- |",
            ]
        )
        for rev in history.revisions:
            lines.append(
                f"| {rev.revision} | {_cell(rev.created_at)} | {rev.vulnerabilities_count} | "
                f"{rev.evidence_snapshots_count} | {_cell(rev.note)} |"
            )

    return escape_markdown_controls("\n".join(lines).rstrip() + "\n")


_BINDING_MAPPING_KEYS = frozenset(
    {"transaction_id", "worker_run_id", "intent_id", "field", "quote", "note", "quote_start"}
)
MAX_AUTO_CANDIDATES_LIMIT = 50
_AUTO_SEARCH_PAGE = 50
_AUTO_SEARCH_MAX_SCAN = 2000
_UNRESOLVED_CITATION = object()


def _binding_field(field: str, quote: str) -> str:
    return field or (DEFAULT_QUOTE_FIELD if quote else "")


def _citation_value(
    record: Mapping,
    field: str,
    quote: str,
    *,
    resolve=resolve_revision_pointer,
) -> tuple[Any, str]:
    public = sanitize_output(
        {"masked_transaction": to_jsonable(record), "field": field, "quote": quote}
    )
    try:
        value = resolve(public["masked_transaction"], public["field"])
    except PointerError:
        value = _UNRESOLVED_CITATION
    return value, public["quote"]


def _binding_spec_from_mapping(item: Mapping[Any, Any]) -> EvidenceBindingSpec:
    unknown = sorted(str(k) for k in item if k not in _BINDING_MAPPING_KEYS)
    if unknown:
        raise ValueError(f"unsupported binding keys: {unknown}")
    for key, value in item.items():
        if key == "quote_start" and type(value) is int:
            continue
        if not isinstance(value, str):
            raise ValueError(f"binding field {key!r} must be a string")
    return EvidenceBindingSpec(**{str(k): v for k, v in item.items()})


def _normalize_bindings(
    bindings: Mapping[str, Sequence[Any]] | None,
) -> dict[str, list[EvidenceBindingSpec | EvidenceRef]]:
    normalized: dict[str, list[EvidenceBindingSpec | EvidenceRef]] = {}
    for vuln_id, items in (bindings or {}).items():
        if isinstance(items, (str, bytes)) or not isinstance(items, Sequence):
            raise ValueError(f"bindings for {vuln_id!r} must be a sequence")
        out: list[EvidenceBindingSpec | EvidenceRef] = []
        for item in items:
            if isinstance(item, (EvidenceBindingSpec, EvidenceRef)):
                out.append(item)
            elif isinstance(item, Mapping):
                out.append(_binding_spec_from_mapping(item))
            else:
                raise TypeError(f"unsupported binding spec type {type(item).__name__!r}")
        normalized[vuln_id] = out
    return normalized


class TrafficReporter:
    """Callable Reporter for durable traffic search, evidence binding, and atomic revisions."""

    def __init__(
        self,
        traffic_store: TrafficStoreProtocol | Any,
        *,
        storage: str | None = None,
        wait_reason: TrafficReadWait | None = None,
        original_receipt_public_key: bytes | None = None,
        run_credentials: Sequence[str] = (),
        clock: Callable[[], datetime] = lambda: datetime.now(UTC),
    ) -> None:
        self._redactor = ReportRedactor(run_credentials)
        self._original_receipt_public_key = original_receipt_public_key
        self._wait_reason = wait_reason
        self._storage = storage or ("available" if traffic_store is not None else "not_configured")
        self._store = traffic_store
        self._clock = clock

    def __call__(
        self,
        result: EngineRunResult,
        *,
        bindings_by_vulnerability: Mapping[
            str, Sequence[EvidenceBindingSpec | EvidenceRef]
        ]
        | None = None,
        auto_discover: bool = True,
        revalidation: RunRevalidationReport
        | RevalidationHistory
        | Sequence[RevalidationHistoryEntry]
        | None = None,
        out_dir: Path | None = None,
        note: str = "",
        strict: bool = False,
        include_persisted_revalidation: bool = True,
        vulnerability_ids: Sequence[str] | None = None,
        max_auto_candidates: int = 5,
        original_evidence_ids: Sequence[str] = (),
        original_unavailable_reason: str | None = None,
    ) -> ReportRevisionResult:
        return self.verify_and_bind(
            result,
            bindings_by_vulnerability=bindings_by_vulnerability,
            original_evidence_ids=original_evidence_ids,
            original_unavailable_reason=original_unavailable_reason,
            auto_discover=auto_discover,
            revalidation=revalidation,
            out_dir=out_dir,
            note=note,
            strict=strict,
            include_persisted_revalidation=include_persisted_revalidation,
            vulnerability_ids=vulnerability_ids,
            max_auto_candidates=max_auto_candidates,
        )

    def search_traffic(
        self,
        *,
        run_id: str,
        intent_id: str | None = None,
        worker_run_id: str | None = None,
        transaction_id: str | None = None,
        target: str | None = None,
        status_code: int | None = None,
        text_query: str | None = None,
        limit: int = 100,
        offset: int = 0,
    ) -> tuple[TrafficEntryView, ...]:
        """Search masked durable traffic strictly scoped to `run_id`."""
        if not isinstance(run_id, str) or not run_id.strip():
            raise ValueError("run_id must be a non-empty string")
        if limit < 1:
            raise ValueError("limit must be >= 1")
        if offset < 0:
            raise ValueError("offset must be >= 0")

        if self._store is None:
            return ()
        store_max_limit = int(getattr(self._store, "_max_search_limit", 500) or 500)
        has_client_filters = (
            target is not None or status_code is not None or bool(text_query)
        )
        if not has_client_filters:
            effective_limit = min(limit, store_max_limit)
            raw_entries = self._store.search(
                run_id=run_id,
                intent_id=intent_id,
                worker_run_id=worker_run_id,
                transaction_id=transaction_id,
                limit=effective_limit,
                offset=offset,
            )
            results: list[TrafficEntryView] = []
            for raw in raw_entries:
                view = _normalize_traffic_entry(raw, fallback_run_id=run_id)
                if view.run_id != run_id:
                    continue
                results.append(view)
            return tuple(results)

        # Bounded paginated scan when applying target/status_code/text filters.
        matched: list[TrafficEntryView] = []
        batch_offset = 0
        batch_size = min(max(limit, 50), store_max_limit, 500)
        max_scan = 2000
        while batch_offset < max_scan:
            raw_batch = list(
                self._store.search(
                    run_id=run_id,
                    intent_id=intent_id,
                    worker_run_id=worker_run_id,
                    transaction_id=transaction_id,
                    limit=batch_size,
                    offset=batch_offset,
                )
            )
            if not raw_batch:
                break
            for raw in raw_batch:
                view = _normalize_traffic_entry(raw, fallback_run_id=run_id)
                if view.run_id != run_id:
                    continue
                if _matches_search_filters(
                    view,
                    target=target,
                    status_code=status_code,
                    text_query=text_query,
                ):
                    matched.append(view)
                    if len(matched) >= offset + limit:
                        return tuple(matched[offset : offset + limit])
            if len(raw_batch) < batch_size:
                break
            batch_offset += len(raw_batch)
        return tuple(matched[offset : offset + limit])

    def verify_and_bind(
        self,
        result: EngineRunResult,
        *,
        bindings_by_vulnerability: Mapping[str, Sequence[EvidenceBindingSpec | EvidenceRef]]
        | None = None,
        auto_discover: bool = True,
        revalidation: RunRevalidationReport
        | RevalidationHistory
        | Sequence[RevalidationHistoryEntry]
        | None = None,
        out_dir: Path | None = None,
        note: str = "",
        strict: bool = False,
        include_persisted_revalidation: bool = True,
        vulnerability_ids: Sequence[str] | None = None,
        max_auto_candidates: int = 5,
        original_evidence_ids: Sequence[str] = (),
        original_unavailable_reason: str | None = None,
    ) -> ReportRevisionResult:
        """Verify scoped traffic evidence, create new immutable snapshots, and persist revisions."""
        original_evidence = reference_record(
            result.run_id,
            original_evidence_ids,
            original_unavailable_reason,
            self._original_receipt_public_key,
        )
        if (
            isinstance(max_auto_candidates, bool)
            or not isinstance(max_auto_candidates, int)
            or not 1 <= max_auto_candidates <= MAX_AUTO_CANDIDATES_LIMIT
        ):
            raise ValueError(
                f"max_auto_candidates must be an int in 1..{MAX_AUTO_CANDIDATES_LIMIT}"
            )
        selected_ids: frozenset[str] | None = None
        if vulnerability_ids is not None:
            if isinstance(vulnerability_ids, (str, bytes)):
                raise ValueError("vulnerability_ids must be a sequence of strings")
            selected_ids = frozenset(vulnerability_ids)
            known = {v.vulnerability_id for v in result.vulnerabilities}
            unknown_ids = sorted(str(i) for i in selected_ids - known)
            if unknown_ids:
                raise ValueError(f"unknown vulnerability_ids: {unknown_ids}")
        normalized_bindings = _normalize_bindings(bindings_by_vulnerability)
        if selected_ids is not None:
            known_ids = {v.vulnerability_id for v in result.vulnerabilities}
            unselected = sorted(
                str(k) for k in normalized_bindings if k in known_ids and k not in selected_ids
            )
            if unselected:
                raise ValueError(
                    f"bindings_by_vulnerability given for vulnerabilities not selected by "
                    f"vulnerability_ids: {unselected}"
                )
        bindings_by_vulnerability = normalized_bindings

        effective_out_dir = self._resolve_out_dir(result, out_dir)
        if effective_out_dir is not None:
            from base_harness.run_db import NAME, RunDB
            effective_out_dir.mkdir(parents=True, exist_ok=True)
            RunDB(effective_out_dir / NAME).initialize(result.run_id)
        revalidation_entries = self._collect_revalidation_entries(
            result,
            revalidation=revalidation,
            out_dir=effective_out_dir,
            include_persisted=include_persisted_revalidation,
        )
        latest_reval_by_owner = {
            _revalidation_owner(entry): entry for entry in revalidation_entries
        }

        all_snapshots: list[EvidenceSnapshot] = list(result.evidence_snapshots)
        existing_snaps_by_id: dict[str, EvidenceSnapshot] = {
            snap.snapshot_id: snap for snap in all_snapshots
        }
        explicit_starts: dict[str, int] = {}
        if effective_out_dir is not None and any(
            isinstance(spec, EvidenceBindingSpec) and spec.quote_start is not None
            for group in normalized_bindings.values()
            for spec in group
        ):
            prior = load_report_history(effective_out_dir, expected_run_id=result.run_id)
            explicit_starts = {
                sid: span["start"]
                for meta in prior.revisions
                for sid, span in meta.quote_spans.items()
                if isinstance(span, Mapping)
                and span.get("source") == "explicit"
                and type(span.get("start")) is int
            }
        added_snapshots: list[EvidenceSnapshot] = []
        binding_outcomes: list[EvidenceBindingOutcome] = []
        issues: list[str] = []
        updated_vulns: list[VulnerabilityRecord] = []
        vuln_outcomes: list[VulnerabilityEvidenceOutcome] = []

        known_vuln_ids = {v.vulnerability_id for v in result.vulnerabilities}
        if bindings_by_vulnerability:
            for req_vuln_id in bindings_by_vulnerability:
                if req_vuln_id not in known_vuln_ids:
                    msg = f"unknown vulnerability_id in bindings_by_vulnerability: {req_vuln_id!r}"
                    outcome = EvidenceBindingOutcome(
                        vulnerability_id=req_vuln_id,
                        transaction_id="",
                        run_id=result.run_id,
                        worker_run_id="",
                        intent_id="",
                        field="",
                        quote="",
                        accepted=False,
                        reason_code="UNKNOWN_VULNERABILITY",
                        detail=msg,
                    )
                    binding_outcomes.append(outcome)
                    issues.append(msg)
                    if strict:
                        raise EvidenceBindingError(msg)

        last_seq = getattr(self._store, "last_seq", None)
        as_of_seq = last_seq(result.run_id) if callable(last_seq) else None
        for vuln in result.vulnerabilities:
            search = {
                "storage": self._storage,
                "coverage": "not_searched",
                "scanned": 0,
                "scan_limit": _AUTO_SEARCH_MAX_SCAN,
                "as_of_seq": as_of_seq,
                "no_response_count": 0,
                "candidate_limited": False,
            }
            if self._wait_reason is not None:
                search.update(
                    reason=self._wait_reason.value, next_action=self._wait_reason.next_action
                )
            if selected_ids is not None and vuln.vulnerability_id not in selected_ids:
                updated_vulns.append(vuln)
                vuln_outcomes.append(
                    VulnerabilityEvidenceOutcome(
                        vulnerability_id=vuln.vulnerability_id,
                        status=VulnerabilityEvidenceStatus.SKIPPED,
                        search=search,
                        bound_snapshot_ids=tuple(vuln.snapshot_ids),
                        detail="not selected by vulnerability_ids; record unchanged",
                    )
                )
                continue
            outcomes_start = len(binding_outcomes)
            vuln_added_ids: list[str] = []
            vuln_snap_ids = list(vuln.snapshot_ids)
            vuln_evidence = list(vuln.finding.evidence)

            # Index existing populated snapshots already attached to this vulnerability.
            populated_keys: set[tuple[str, str, str, str, int | None]] = set()
            populated_tx_ids: set[str] = set()
            for sid in vuln_snap_ids:
                existing = existing_snaps_by_id.get(sid)
                if (
                    existing is None
                    or not existing.masked_transaction
                    or not owned_snapshot_transaction(result, vuln, existing)
                ):
                    continue
                tx_id = existing.transaction_id or existing.call_id
                populated_tx_ids.add(tx_id)
                if not any(ref.call_id == existing.call_id for ref in vuln.finding.evidence):
                    continue
                field = _binding_field(existing.field, existing.quote)
                if field:
                    value, _ = _citation_value(
                        existing.masked_transaction,
                        field,
                        existing.quote,
                        resolve=resolve_pointer,
                    )
                    if value is _UNRESOLVED_CITATION or not verify_quote_in_value(
                        value,
                        existing.quote,
                    ):
                        continue
                key = (existing.worker_run_id, tx_id, field, existing.quote)
                populated_keys.add((*key, None))
                if (start := explicit_starts.get(sid)) is not None:
                    value, quote = _citation_value(
                        existing.masked_transaction,
                        field,
                        existing.quote,
                    )
                    if (
                        start >= 0
                        and isinstance(value, str)
                        and quote
                        and value.startswith(quote, start)
                    ):
                        populated_keys.add((*key, start))

            candidates: list[EvidenceBindingSpec] = []
            # 1. Reuse an owned observation only at the specificity requested by the ref.
            for ref in vuln.finding.evidence:
                field = _binding_field(ref.field, ref.quote)
                if field:
                    populated = (vuln.worker_run_id, ref.call_id, field, ref.quote, None)
                    if populated in populated_keys:
                        continue
                elif ref.call_id in populated_tx_ids:
                    continue
                candidates.append(
                    EvidenceBindingSpec(
                        transaction_id=ref.call_id,
                        worker_run_id=vuln.worker_run_id,
                        intent_id=vuln.intent_id,
                        field=field,
                        quote=ref.quote,
                        note=ref.note,
                    )
                )

            # 2. Explicit bindings provided by caller for this vulnerability.
            explicit_items = (
                bindings_by_vulnerability.get(vuln.vulnerability_id, ())
                if bindings_by_vulnerability is not None
                else ()
            )
            for item in explicit_items:
                if isinstance(item, EvidenceBindingSpec):
                    candidates.append(item)
                elif isinstance(item, EvidenceRef):
                    candidates.append(
                        EvidenceBindingSpec(
                            transaction_id=item.call_id,
                            worker_run_id=vuln.worker_run_id,
                            intent_id=vuln.intent_id,
                            field=item.field,
                            quote=item.quote,
                            note=item.note,
                        )
                    )
                else:
                    raise TypeError(f"unsupported binding spec type {type(item).__name__!r}")

            had_populated = bool(populated_tx_ids)
            searched = False
            search_filters: dict[str, Any] = {}
            discovered_count = 0
            search_truncated = False

            # 3. Auto-discover scoped traffic if vulnerability has no populated snapshot yet.
            if self._store is not None and auto_discover and not had_populated and not candidates:
                searched = True
                search_filters = {
                    "run_id": result.run_id,
                    "intent_id": vuln.intent_id,
                    "worker_run_id": vuln.worker_run_id,
                    "target": _mask_target_or_text(vuln.finding.target),
                    "limit": max_auto_candidates,
                }
                usable: list[TrafficEntryView] = []
                store_max = int(getattr(self._store, "_max_search_limit", 500) or 500)
                batch_size = max(1, min(_AUTO_SEARCH_PAGE, store_max))
                scope = {
                    "run_id": result.run_id,
                    "intent_id": vuln.intent_id or None,
                    "worker_run_id": vuln.worker_run_id or None,
                }
                if as_of_seq is not None:
                    scope["as_of_seq"] = as_of_seq
                scanned = 0
                search["coverage"] = "complete"
                while scanned < _AUTO_SEARCH_MAX_SCAN:
                    take = min(batch_size, _AUTO_SEARCH_MAX_SCAN - scanned)
                    batch = self._store.search(**scope, limit=take, offset=scanned)
                    consumed = 0
                    for raw in batch:
                        consumed += 1
                        scanned += 1
                        view = _normalize_traffic_entry(raw, fallback_run_id=result.run_id)
                        if view.run_id != result.run_id or not _matches_search_filters(
                            view, target=vuln.finding.target, status_code=None, text_query=None
                        ):
                            continue
                        if not isinstance(view.masked_record.get("response"), Mapping):
                            search["no_response_count"] += 1
                        else:
                            usable.append(view)
                            if len(usable) > max_auto_candidates:
                                search["candidate_limited"] = True
                                break
                    if search["candidate_limited"] or len(batch) < take:
                        break
                search["scanned"] = scanned
                if consumed < len(batch):
                    search["coverage"] = "scan_limited"
                elif scanned == _AUTO_SEARCH_MAX_SCAN or search["candidate_limited"]:
                    has_after = getattr(self._store, "has_after", None)
                    if has_after is not None and batch:
                        remaining = has_after(after_seq=batch[-1].seq, **scope)
                    else:
                        remaining = bool(self._store.search(**scope, limit=1, offset=scanned))
                    if remaining:
                        search["coverage"] = "scan_limited"
                search_truncated = (
                    search["coverage"] == "scan_limited" or search["candidate_limited"]
                )
                usable = usable[:max_auto_candidates]
                discovered_count = len(usable)
                for entry in usable:
                    candidates.append(
                        EvidenceBindingSpec(
                            transaction_id=entry.transaction_id,
                            worker_run_id=vuln.worker_run_id,
                            intent_id=vuln.intent_id,
                            note="Auto-bound from durable traffic store",
                        )
                    )

            for spec in candidates:
                outcome, new_snap = self._verify_single_binding(
                    result=result,
                    vuln=vuln,
                    spec=spec,
                    existing_keys=populated_keys,
                    existing_tx_ids=populated_tx_ids,
                    next_seq=len(all_snapshots) + 1,
                    taken_ids=existing_snaps_by_id,
                )
                binding_outcomes.append(outcome)
                if not outcome.accepted:
                    issues.append(outcome.detail)
                    if strict:
                        raise EvidenceBindingError(outcome.detail)
                    continue
                if new_snap is not None:
                    all_snapshots.append(new_snap)
                    existing_snaps_by_id[new_snap.snapshot_id] = new_snap
                    added_snapshots.append(new_snap)
                    vuln_added_ids.append(new_snap.snapshot_id)
                    populated_tx_ids.add(new_snap.transaction_id)
                    if new_snap.snapshot_id not in vuln_snap_ids:
                        vuln_snap_ids.append(new_snap.snapshot_id)
                    key = (
                        new_snap.worker_run_id,
                        new_snap.transaction_id,
                        new_snap.field,
                        new_snap.quote,
                    )
                    populated_keys.add((*key, None))
                    if spec.quote_start is not None:
                        explicit_starts[new_snap.snapshot_id] = spec.quote_start
                        populated_keys.add((*key, spec.quote_start))
                    new_ref = EvidenceRef(
                        call_id=new_snap.call_id,
                        note=new_snap.note,
                        field=new_snap.field,
                        quote=new_snap.quote,
                    )
                    if not any(
                        r.call_id == new_ref.call_id
                        and r.field == new_ref.field
                        and r.quote == new_ref.quote
                        for r in vuln_evidence
                    ):
                        vuln_evidence.append(new_ref)

            new_reval_status = vuln.revalidation_status
            latest_reval = latest_reval_by_owner.get(_finding_owner(vuln))
            if latest_reval is not None:
                new_reval_status = latest_reval.status

            updated_finding: Finding = vuln.finding
            masked_finding_target = _mask_target_or_text(updated_finding.target)
            if (
                tuple(vuln_evidence) != vuln.finding.evidence
                or masked_finding_target != updated_finding.target
            ):
                updated_finding = replace(
                    vuln.finding,
                    target=masked_finding_target,
                    evidence=tuple(vuln_evidence),
                )

            updated_vuln = replace(
                vuln,
                finding=updated_finding,
                snapshot_ids=tuple(vuln_snap_ids),
                revalidation_status=new_reval_status,
            )
            updated_vulns.append(updated_vuln)

            own = binding_outcomes[outcomes_start:]
            accepted_n = sum(1 for o in own if o.accepted)
            rejected_n = len(own) - accepted_n
            already_accepted = any(o.reason_code == "ALREADY_BOUND" for o in own)
            if vuln_added_ids:
                status = VulnerabilityEvidenceStatus.BOUND
                detail = f"bound {len(vuln_added_ids)} new snapshot(s)"
            elif had_populated or already_accepted:
                status = VulnerabilityEvidenceStatus.ALREADY_BOUND
                detail = "vulnerability already has verified snapshot(s); nothing new bound"
            elif not own:
                status = VulnerabilityEvidenceStatus.NO_EVIDENCE
                if self._storage != "available":
                    detail = "traffic unavailable for verification"
                elif search["no_response_count"]:
                    detail = "matching requests have no recorded response"
                elif search["coverage"] == "scan_limited":
                    detail = "no usable evidence within the inspected range"
                elif searched:
                    detail = "search returned no usable traffic"
                else:
                    detail = "no candidate evidence and auto-discovery disabled"
            else:
                status = VulnerabilityEvidenceStatus.REJECTED
                detail = f"all {len(own)} candidate evidence item(s) rejected"
            if self._storage != "available":
                detail += f"; traffic storage {self._storage}"
            if search["coverage"] == "scan_limited":
                detail += f"; partial search ({search['scanned']} rows examined)"
            if search["candidate_limited"]:
                detail += f"; candidate limit {max_auto_candidates}"
            if search["no_response_count"]:
                detail += f"; {search['no_response_count']} matching transactions without responses"
            vuln_outcomes.append(
                VulnerabilityEvidenceOutcome(
                    vulnerability_id=vuln.vulnerability_id,
                    status=status,
                    searched=searched,
                    search=search,
                    search_filters=search_filters,
                    discovered_count=discovered_count,
                    search_truncated=search_truncated,
                    accepted_count=accepted_n,
                    rejected_count=rejected_n,
                    added_snapshot_ids=tuple(vuln_added_ids),
                    bound_snapshot_ids=tuple(updated_vuln.snapshot_ids),
                    reason_codes=tuple(sorted({o.reason_code for o in own})),
                    detail=detail,
                )
            )

        for rev_entry in revalidation_entries:
            fresh_snap = rev_entry.fresh_snapshot
            if (
                fresh_snap is not None
                and fresh_snap.snapshot_id not in existing_snaps_by_id
            ):
                all_snapshots.append(fresh_snap)
                existing_snaps_by_id[fresh_snap.snapshot_id] = fresh_snap

        updated_result = replace(
            result,
            vulnerabilities=tuple(updated_vulns),
            evidence_snapshots=tuple(all_snapshots),
        )
        if updated_result.supersession:
            updated_result = replace(updated_result, supersession=report_links(updated_result))

        verify_snapshot = getattr(self._store, "verify_snapshot", None)
        if verify_snapshot is not None:
            verify_snapshot()
        created_at = _utc_now_iso(self._clock)
        revision = 1
        json_path_str = ""
        md_path_str = ""
        rev_json_path_str = ""
        rev_md_path_str = ""
        history_path_str = ""
        history = ReportHistory(run_id=result.run_id)

        if effective_out_dir is not None:
            (
                updated_result,
                revision,
                json_path_str,
                md_path_str,
                rev_json_path_str,
                rev_md_path_str,
                history_path_str,
                history,
            ) = self._persist_atomic_revision(
                result=updated_result,
                out_dir=effective_out_dir,
                created_at=created_at,
                note=note or "Traffic verification and report revision",
                original_evidence=original_evidence,
                explicit_starts=explicit_starts,
                added_snapshot_ids=tuple(s.snapshot_id for s in added_snapshots),
                binding_outcomes=tuple(binding_outcomes),
                vulnerability_outcomes=tuple(vuln_outcomes),
                revalidation_entries=revalidation_entries,
                issues=tuple(issues),
            )

        return ReportRevisionResult(
            result=updated_result,
            revision=revision,
            json_path=json_path_str,
            markdown_path=md_path_str,
            revision_json_path=rev_json_path_str,
            revision_markdown_path=rev_md_path_str,
            history_path=history_path_str,
            added_snapshots=tuple(added_snapshots),
            updated_vulnerabilities=updated_result.vulnerabilities,
            binding_outcomes=tuple(binding_outcomes),
            history=history,
            issues=tuple(issues),
            vulnerability_outcomes=tuple(vuln_outcomes),
        )

    def _verify_single_binding(
        self,
        *,
        result: EngineRunResult,
        vuln: VulnerabilityRecord,
        spec: EvidenceBindingSpec,
        existing_keys: set[tuple[str, str, str, str, int | None]],
        existing_tx_ids: set[str],
        next_seq: int,
        taken_ids: Mapping[str, Any] | None = None,
    ) -> tuple[EvidenceBindingOutcome, EvidenceSnapshot | None]:
        effective_field = _binding_field(spec.field, spec.quote)

        def reject(reason_code: str, detail: str) -> tuple[EvidenceBindingOutcome, None]:
            return (
                EvidenceBindingOutcome(
                    vulnerability_id=vuln.vulnerability_id,
                    transaction_id=spec.transaction_id,
                    run_id=result.run_id,
                    worker_run_id=spec.worker_run_id or vuln.worker_run_id,
                    intent_id=spec.intent_id or vuln.intent_id,
                    field=effective_field,
                    quote=spec.quote,
                    accepted=False,
                    reason_code=reason_code,
                    detail=mask_text(detail),
                ),
                None,
            )

        if vuln.run_id != result.run_id:
            return reject(
                "CROSS_RUN_OR_MISSING_TRAFFIC",
                (
                    f"vulnerability {vuln.vulnerability_id!r} run_id "
                    f"{vuln.run_id!r} != {result.run_id!r}"
                ),
            )
        if not spec.transaction_id.strip():
            return reject("MISSING_TRANSACTION_ID", "transaction_id must not be blank")
        if spec.worker_run_id and spec.worker_run_id != vuln.worker_run_id:
            return reject(
                "WORKER_SCOPE_MISMATCH",
                f"requested worker_run_id {spec.worker_run_id!r} does not match "
                f"vulnerability worker_run_id {vuln.worker_run_id!r}",
            )
        if spec.intent_id and spec.intent_id != vuln.intent_id:
            return reject(
                "INTENT_SCOPE_MISMATCH",
                f"requested intent_id {spec.intent_id!r} does not match "
                f"vulnerability intent_id {vuln.intent_id!r}",
            )

        if self._store is None:
            reason = {
                "not_configured": "TRAFFIC_STORE_MISSING",
                "busy": "TRAFFIC_STORE_BUSY",
            }.get(self._storage, "TRAFFIC_STORE_UNREADABLE")
            return reject(reason, f"traffic storage {self._storage}")
        raw_entry = self._store.get(
            run_id=result.run_id,
            worker_run_id=vuln.worker_run_id,
            transaction_id=spec.transaction_id,
        )
        if raw_entry is None:
            same_run_other_worker = list(
                self._store.search(
                    run_id=result.run_id,
                    transaction_id=spec.transaction_id,
                    limit=5,
                    offset=0,
                )
            )
            if same_run_other_worker:
                return reject(
                    "WORKER_SCOPE_MISMATCH",
                    f"transaction {spec.transaction_id!r} exists in run {result.run_id!r} "
                    f"under a different worker_run_id than {vuln.worker_run_id!r}",
                )
            return reject(
                "CROSS_RUN_OR_MISSING_TRAFFIC",
                f"transaction {spec.transaction_id!r} not found in run {result.run_id!r} "
                f"for worker {vuln.worker_run_id!r}",
            )

        entry = _normalize_traffic_entry(
            raw_entry,
            fallback_run_id=result.run_id,
            fallback_worker_run_id=vuln.worker_run_id,
        )
        if entry.run_id != result.run_id:
            return reject(
                "CROSS_RUN_OR_MISSING_TRAFFIC",
                f"traffic entry run_id {entry.run_id!r} != expected {result.run_id!r}",
            )
        if entry.worker_run_id != vuln.worker_run_id:
            return reject(
                "WORKER_SCOPE_MISMATCH",
                f"traffic entry worker_run_id {entry.worker_run_id!r} != {vuln.worker_run_id!r}",
            )
        if entry.intent_id and vuln.intent_id and entry.intent_id != vuln.intent_id:
            return reject(
                "INTENT_SCOPE_MISMATCH",
                f"traffic entry intent_id {entry.intent_id!r} != {vuln.intent_id!r}",
            )

        provenance_error = self._reference_provenance_error(entry, result)
        if provenance_error:
            return reject("REFERENCE_PROVENANCE_INVALID", provenance_error)

        response = entry.masked_record.get("response")
        if not isinstance(response, Mapping):
            return reject(
                "MISSING_RESPONSE",
                f"transaction {spec.transaction_id!r} has no captured HTTP response",
            )

        req = entry.masked_record.get("request")
        tx_url = str(req.get("url", "")) if isinstance(req, Mapping) else ""
        target_ok, target_err = _targets_match(
            vuln.finding.target,
            tx_url,
            scope=result.objective.scope,
        )
        if not target_ok:
            return reject("TARGET_MISMATCH", target_err)

        if effective_field:
            try:
                resolved = resolve_pointer(entry.masked_record, effective_field)
            except PointerError as exc:
                return reject("INVALID_POINTER", str(exc))
            if spec.quote and not verify_quote_in_value(resolved, spec.quote):
                return reject(
                    "QUOTE_MISMATCH",
                    (
                        f"quote not found at {effective_field!r} in "
                        f"transaction {spec.transaction_id!r}"
                    ),
                )
        elif spec.quote:
            return reject(
                "INVALID_POINTER",
                "evidence quote requires a non-empty JSON Pointer field",
            )

        if spec.quote_start is not None:
            value, quote = _citation_value(entry.masked_record, effective_field, spec.quote)
            if (
                not isinstance(value, str)
                or not quote
                or not value.startswith(quote, spec.quote_start)
            ):
                return reject(
                    "QUOTE_POSITION_MISMATCH", "quote does not match the requested position"
                )

        dedup_key = (
            vuln.worker_run_id,
            entry.transaction_id or spec.transaction_id,
            effective_field,
            spec.quote,
            spec.quote_start,
        )
        if dedup_key in existing_keys or (
            not effective_field and dedup_key[1] in existing_tx_ids
        ):
            return (
                EvidenceBindingOutcome(
                    vulnerability_id=vuln.vulnerability_id,
                    transaction_id=spec.transaction_id,
                    run_id=result.run_id,
                    worker_run_id=vuln.worker_run_id,
                    intent_id=vuln.intent_id,
                    field=effective_field,
                    quote=spec.quote,
                    accepted=True,
                    reason_code="ALREADY_BOUND",
                    detail="matching masked EvidenceSnapshot already attached",
                ),
                None,
            )

        seq = next_seq
        snap_id = f"snap-{vuln.worker_run_id[:8]}-{seq}"
        while taken_ids is not None and snap_id in taken_ids:
            seq += 1
            snap_id = f"snap-{vuln.worker_run_id[:8]}-{seq}"
        snapshot = EvidenceSnapshot(
            snapshot_id=snap_id,
            run_id=result.run_id,
            intent_id=vuln.intent_id,
            worker_run_id=vuln.worker_run_id,
            call_id=entry.transaction_id or spec.transaction_id,
            transaction_id=entry.transaction_id or spec.transaction_id,
            finding_check=vuln.finding.check,
            finding_target=_mask_target_or_text(vuln.finding.target),
            note=mask_text(spec.note) or "Verified and bound from durable traffic store",
            field=effective_field,
            quote=spec.quote,
            masked_transaction=entry.masked_record,
        )
        return (
            EvidenceBindingOutcome(
                vulnerability_id=vuln.vulnerability_id,
                transaction_id=snapshot.transaction_id,
                run_id=result.run_id,
                worker_run_id=vuln.worker_run_id,
                intent_id=vuln.intent_id,
                field=effective_field,
                quote=spec.quote,
                accepted=True,
                reason_code="BOUND",
                detail=f"verified and bound snapshot {snap_id}",
                snapshot_id=snap_id,
            ),
            snapshot,
        )

    def _reference_provenance_error(
        self, entry: TrafficEntryView, result: EngineRunResult
    ) -> str:
        """`source='reference'` 항목의 출처를 코드로 검증한다. 문제가 없으면 빈 문자열.

        출처는 같은 실행의 다른 워커가 실제로 캡처한(참조가 아닌) 항목이어야 하고, 원본 요청
        URL이 실행 범위 안이며, 마스킹된 요청·응답이 원본과 동일해야 한다. 출처 표기가 있는데
        source가 'reference'가 아닌 레코드도 위조로 거부한다.
        """
        claimed = entry.masked_record.get(REFERENCE_KEY)
        if entry.source != REFERENCE_SOURCE:
            if claimed is not None:
                return "record claims reference provenance but is not a code-written reference"
            return ""
        if not isinstance(claimed, Mapping):
            return "reference entry has no provenance"
        src_worker = claimed.get("source_worker_run_id")
        src_intent = claimed.get("source_intent_id")
        src_tx = claimed.get("source_transaction_id")
        if not all(isinstance(v, str) and v for v in (src_worker, src_tx)) or not isinstance(
            src_intent, str
        ):
            return "reference provenance is incomplete"
        if src_worker == entry.worker_run_id:
            return "reference provenance points at the reading worker itself"
        try:
            source = self._store.get(
                run_id=result.run_id, worker_run_id=src_worker, transaction_id=src_tx
            )
        except (ValueError, OSError, RuntimeError) as exc:
            return f"reference source lookup failed: {exc}"
        if source is None:
            return "reference source transaction does not exist in this run"
        src_view = _normalize_traffic_entry(source, fallback_run_id=result.run_id)
        if src_view.run_id != result.run_id:
            return "reference source belongs to another run"
        if src_view.source == REFERENCE_SOURCE:
            return "reference source must be an original capture, not another reference"
        if src_view.intent_id != src_intent:
            return "reference source intent_id does not match provenance"
        src_req = src_view.masked_record.get("request")
        src_url = str(src_req.get("url", "")) if isinstance(src_req, Mapping) else ""
        in_scope, scope_err = _url_in_scope(src_url, result.objective.scope)
        if not in_scope:
            return f"reference source is out of scope: {scope_err}"
        for part in ("request", "response"):
            if to_jsonable(src_view.masked_record.get(part)) != to_jsonable(
                entry.masked_record.get(part)
            ):
                return f"reference {part} differs from the original capture"
        return ""

    def _resolve_out_dir(
        self, result: EngineRunResult, out_dir: Path | None
    ) -> Path | None:
        if out_dir is not None:
            return Path(out_dir)
        if result.reports.get("run_db"):
            return Path(result.reports["run_db"]).parent
        json_report = result.reports.get("json", "")
        if json_report:
            return Path(json_report).parent
        if result.events_path:
            return Path(result.events_path).parent
        return None

    def _collect_revalidation_entries(
        self,
        result: EngineRunResult,
        *,
        revalidation: RunRevalidationReport
        | RevalidationHistory
        | Sequence[RevalidationHistoryEntry]
        | None,
        out_dir: Path | None,
        include_persisted: bool,
    ) -> tuple[RevalidationHistoryEntry, ...]:
        by_id: dict[str, RevalidationHistoryEntry] = {}
        owners = {
            _finding_owner(vuln) for vuln in result.vulnerabilities if vuln.run_id == result.run_id
        }

        def add_owned_entry(entry: RevalidationHistoryEntry) -> None:
            # Older rows without an original owner stay in the source archive.
            if not entry.original_worker_run_id or _revalidation_owner(entry) not in owners:
                return
            fresh = entry.fresh_snapshot
            if fresh is not None and (
                fresh.run_id != entry.run_id
                or fresh.intent_id != entry.intent_id
                or not entry.revalidation_worker_run_id
                or fresh.worker_run_id != entry.revalidation_worker_run_id
            ):
                return
            by_id[entry.entry_id] = entry

        if include_persisted and out_dir is not None:
            from base_harness.run_db import NAME, RunDB

            from .revalidation import _deserialize_entry

            for raw in RunDB(out_dir / NAME).revalidation(result.run_id):
                add_owned_entry(_deserialize_entry(raw))

        if isinstance(revalidation, RunRevalidationReport):
            items: Sequence[RevalidationHistoryEntry] = (
                revalidation.history.entries or revalidation.outcomes
            )
        elif isinstance(revalidation, RevalidationHistory):
            items = revalidation.entries
        elif revalidation is not None:
            items = revalidation
        else:
            items = ()

        for entry in items:
            add_owned_entry(entry)
        return tuple(by_id.values())

    def _persist_atomic_revision(
        self,
        *,
        result: EngineRunResult,
        out_dir: Path,
        created_at: str,
        note: str,
        original_evidence: dict,
        explicit_starts: dict[str, int],
        added_snapshot_ids: tuple[str, ...],
        binding_outcomes: tuple[EvidenceBindingOutcome, ...],
        revalidation_entries: tuple[RevalidationHistoryEntry, ...],
        issues: tuple[str, ...],
        vulnerability_outcomes: tuple[VulnerabilityEvidenceOutcome, ...] = (),
    ) -> tuple[
        EngineRunResult,
        int,
        str,
        str,
        str,
        str,
        str,
        ReportHistory,
    ]:
        """Publish both public renderings and metadata in one revision/head transaction."""
        from base_harness.run_db import NAME, RunDB
        if out_dir.is_symlink():
            raise EvidenceBindingError("unsafe report directory")
        out_dir.mkdir(parents=True, exist_ok=True)
        with _get_path_lock(out_dir):
            archive = RunDB(out_dir / NAME)
            archive.initialize(result.run_id)
            prior_history = load_report_history(out_dir, expected_run_id=result.run_id)
            revisions_list = list(prior_history.revisions)

            next_revision = (
                max(item.revision for item in revisions_list) + 1 if revisions_list else 1
            )
            enriched_result = replace(result, reports={"run_db": str(archive.path)})
            public_result = self._redactor.mask(enriched_result)
            note = self._redactor.mask(note)
            binding_outcomes = self._redactor.mask(binding_outcomes)
            vulnerability_outcomes = self._redactor.mask(vulnerability_outcomes)
            revalidation_entries = self._redactor.mask(revalidation_entries)
            issues = self._redactor.mask(issues)

            # Save offsets in the exact public string that the immutable archive will contain.
            # Older accepted snapshots keep their original recorded span (or its absence).
            new_ids = set(added_snapshot_ids)
            quote_spans = {}
            for source, snapshot in zip(
                enriched_result.evidence_snapshots, public_result.evidence_snapshots, strict=True
            ):
                if snapshot.snapshot_id not in new_ids or not snapshot.quote:
                    continue
                value, quote = _citation_value(
                    snapshot.masked_transaction, snapshot.field, snapshot.quote
                )
                start = explicit_starts.get(snapshot.snapshot_id)
                if start is not None:
                    if source is not snapshot:
                        original, _ = _citation_value(
                            source.masked_transaction, source.field, source.quote
                        )
                        if isinstance(original, str):
                            start = self._redactor.public_offset(original, start)
                        if not isinstance(value, str) or not value.startswith(quote, start):
                            quote_spans[snapshot.snapshot_id] = None
                            continue
                    span = {
                        "start": start,
                        "end": start + len(quote),
                        "unit": "codepoint",
                        "source": "explicit",
                    }
                else:
                    first = value.find(quote) if isinstance(value, str) and quote else -1
                    span = (
                        {"start": first, "end": first + len(quote), "unit": "codepoint"}
                        if first >= 0 and value.find(quote, first + 1) < 0
                        else None
                    )
                quote_spans[snapshot.snapshot_id] = span

            def recorded_count(key: str, rows: tuple) -> int:
                # A result restored from an abbreviated publication holds empty lists for
                # detail it omits; its marker states what the run recorded. The history
                # (SQLite registration, JSON revision_history, Markdown table) states that
                # count, never a zero read from the empty list.
                detail = enriched_result.finding_detail
                if detail_unavailable(enriched_result) and type(detail.get(key)) is int:
                    return detail[key]
                return len(rows)

            meta = ReportRevisionMetadata(
                quote_spans=quote_spans,
                revision=next_revision,
                run_id=result.run_id,
                created_at=created_at,
                note=note,
                json_path="",
                markdown_path="",
                vulnerabilities_count=recorded_count(
                    "recorded_vulnerabilities", enriched_result.vulnerabilities
                ),
                evidence_snapshots_count=recorded_count(
                    "recorded_evidence_snapshots", enriched_result.evidence_snapshots
                ),
                added_snapshot_ids=added_snapshot_ids,
                binding_outcomes=binding_outcomes,
                vulnerability_outcomes=vulnerability_outcomes,
                revalidation_statuses={
                    v.vulnerability_id: v.revalidation_status.value
                    for v in enriched_result.vulnerabilities
                },
            )
            updated_history = ReportHistory(
                schema_version=REPORT_HISTORY_SCHEMA_VERSION,
                run_id=result.run_id,
                revisions=tuple([*revisions_list, meta]),
            )

            json_text = _render_revision_json(
                original_evidence=original_evidence,
                result=public_result,
                revision=next_revision,
                created_at=created_at,
                note=note,
                binding_outcomes=binding_outcomes,
                vulnerability_outcomes=vulnerability_outcomes,
                revalidation_entries=revalidation_entries,
                history=updated_history,
                issues=issues,
            )
            md_text = _render_revision_markdown(
                original_evidence=original_evidence,
                result=public_result,
                revision=next_revision,
                created_at=created_at,
                note=note,
                binding_outcomes=binding_outcomes,
                vulnerability_outcomes=vulnerability_outcomes,
                revalidation_entries=revalidation_entries,
                history=updated_history,
                issues=issues,
            )
            archive.publish(
                result.run_id, next_revision, sanitize_output(to_jsonable(meta)),
                json_text.encode(), sanitize_output_markdown(md_text, public_result).encode(),
                previous=revisions_list[-1].revision if revisions_list else None,
            )

            return (
                enriched_result,
                next_revision,
                "", "", "", "", "",
                updated_history,
            )


CallableReporter = TrafficReporter
EvidenceReporter = TrafficReporter
