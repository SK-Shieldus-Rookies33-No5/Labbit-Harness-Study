"""Callable Reporter: durable traffic search, scoped evidence binding, and atomic revisions."""

from __future__ import annotations

import json
from collections.abc import Callable, Mapping, Sequence
from dataclasses import dataclass, field, replace
from datetime import UTC, datetime
from pathlib import Path
from typing import Any, Protocol, runtime_checkable
from urllib.parse import urlsplit

from base_harness.errors import HarnessError
from base_harness.redaction import mask_record, mask_text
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
    redact_event_data,
    to_jsonable,
)

from .revalidation import (
    RevalidationHistory,
    RevalidationHistoryEntry,
    RunRevalidationReport,
    _atomic_write_text,
    _get_path_lock,
    _mask_target_or_text,
    _utc_now_iso,
    load_revalidation_history,
)

REPORT_REVISION_SCHEMA_VERSION = "base-harness-report-rev-1"
REPORT_HISTORY_SCHEMA_VERSION = 1
DEFAULT_QUOTE_FIELD = "/response/body/text"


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

    def __post_init__(self) -> None:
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


def _deserialize_report_history(
    path: Path, *, expected_run_id: str | None = None
) -> ReportHistory:
    if not path.exists():
        return ReportHistory(run_id=expected_run_id or "")
    try:
        payload = json.loads(path.read_text(encoding="utf-8"))
    except (OSError, ValueError) as exc:
        raise EvidenceBindingError(f"failed to load report history from {path}: {exc}") from exc
    if not isinstance(payload, Mapping):
        raise EvidenceBindingError(f"invalid report history payload in {path}")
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
        revisions.append(
            ReportRevisionMetadata(
                revision=int(item.get("revision", 0)),
                run_id=rev_run_id,
                created_at=str(item.get("created_at", "")),
                note=str(item.get("note", "")),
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
            )
        )
    return ReportHistory(
        schema_version=int(payload.get("schema_version", REPORT_HISTORY_SCHEMA_VERSION)),
        run_id=expected_run_id or manifest_run_id,
        revisions=tuple(revisions),
    )


def load_report_history(
    out_dir: Path, *, expected_run_id: str | None = None
) -> ReportHistory:
    """Load persisted report history and enforce run_id integrity checks."""
    return _deserialize_report_history(
        Path(out_dir) / "revisions" / "report.history.json",
        expected_run_id=expected_run_id,
    )


def _cell(value: object) -> str:
    return (
        str(value)
        .replace("\\", "\\\\")
        .replace("|", "\\|")
        .replace("\r\n", "<br>")
        .replace("\r", "<br>")
        .replace("\n", "<br>")
    )


def _mask_report_payload_urls(node: Any) -> Any:
    """Recursively mask URL secrets across target/finding_target/url fields in report JSON."""
    if isinstance(node, dict):
        out: dict[str, Any] = {}
        for key, value in node.items():
            if key in {"target", "finding_target", "url"} and isinstance(value, str):
                out[key] = _mask_target_or_text(value)
            else:
                out[key] = _mask_report_payload_urls(value)
        return out
    if isinstance(node, list):
        return [_mask_report_payload_urls(item) for item in node]
    return node


def _render_revision_json(
    *,
    result: EngineRunResult,
    revision: int,
    created_at: str,
    note: str,
    binding_outcomes: tuple[EvidenceBindingOutcome, ...],
    revalidation_entries: tuple[RevalidationHistoryEntry, ...],
    history: ReportHistory,
    issues: tuple[str, ...],
) -> str:
    base_payload = _mask_report_payload_urls(to_jsonable(result))
    verdict_counts = {
        v.value: sum(1 for vuln in result.vulnerabilities if vuln.finding.verdict is v)
        for v in Verdict
    }
    status_counts = {
        s.value: sum(1 for vuln in result.vulnerabilities if vuln.status is s)
        for s in VulnerabilityStatus
    }
    reval_counts = {
        r.value: sum(1 for vuln in result.vulnerabilities if vuln.revalidation_status is r)
        for r in RevalidationStatus
    }
    payload = {
        "schema_version": REPORT_REVISION_SCHEMA_VERSION,
        "revision": revision,
        "generated_at": created_at,
        "note": note,
        **base_payload,
        "summary": {
            "vulnerabilities_total": len(result.vulnerabilities),
            "evidence_snapshots_total": len(result.evidence_snapshots),
            "verdicts": verdict_counts,
            "vulnerability_statuses": status_counts,
            "revalidation_statuses": reval_counts,
            "binding_accepted": sum(1 for o in binding_outcomes if o.accepted),
            "binding_rejected": sum(1 for o in binding_outcomes if not o.accepted),
        },
        "binding_outcomes": to_jsonable(binding_outcomes),
        "revalidation_history": to_jsonable(revalidation_entries),
        "revision_history": to_jsonable(history.revisions),
        "issues": list(issues),
    }
    return json.dumps(payload, indent=2, ensure_ascii=False) + "\n"


def _render_revision_markdown(
    *,
    result: EngineRunResult,
    revision: int,
    created_at: str,
    note: str,
    binding_outcomes: tuple[EvidenceBindingOutcome, ...],
    revalidation_entries: tuple[RevalidationHistoryEntry, ...],
    history: ReportHistory,
    issues: tuple[str, ...],
) -> str:
    snaps_by_id = {s.snapshot_id: s for s in result.evidence_snapshots}
    reval_by_vuln: dict[str, list[RevalidationHistoryEntry]] = {}
    for entry in revalidation_entries:
        reval_by_vuln.setdefault(entry.vulnerability_id, []).append(entry)

    lines: list[str] = [
        "# Detailed Iterative Security Report",
        "",
        "| Field | Value |",
        "| --- | --- |",
        f"| Run ID | `{_cell(result.run_id)}` |",
        f"| Revision | {revision} |",
        f"| Generated At | {_cell(created_at)} |",
        f"| Status | `{_cell(result.status.value)}` |",
        f"| Stop Reason | `{_cell(result.stop_reason.value)}` |",
        f"| Objective | {_cell(result.objective.objective)} |",
        f"| Rounds | {result.state.round_index} |",
        f"| Intents Executed | {result.state.intents_executed} |",
        (
            f"| Total Steps (Planner) | {result.state.steps_used} "
            f"({result.state.planner_steps_used}) |"
        ),
        (
            f"| Total Tool Calls (Planner) | {result.state.tool_calls_used} "
            f"({result.state.planner_tool_calls_used}) |"
        ),
        f"| Vulnerabilities | {len(result.vulnerabilities)} |",
        f"| Evidence Snapshots | {len(result.evidence_snapshots)} |",
    ]
    if note:
        lines.append(f"| Revision Note | {_cell(note)} |")
    if result.error:
        lines.append(f"| Error | {_cell(result.error)} |")

    lines.extend(["", "## Summary", "", "| Category | Metric | Count |", "| --- | --- | --- |"])
    for verdict in Verdict:
        count = sum(1 for v in result.vulnerabilities if v.finding.verdict is verdict)
        lines.append(f"| Verdict | {verdict.value} | {count} |")
    for rstatus in RevalidationStatus:
        count = sum(1 for v in result.vulnerabilities if v.revalidation_status is rstatus)
        lines.append(f"| Revalidation | {rstatus.value} | {count} |")

    if issues:
        lines.extend(["", "## Issues & Warnings", ""])
        lines.extend(f"- {_cell(issue)}" for issue in issues)

    lines.extend(["", "## Vulnerabilities & Scoped Evidence", ""])
    if not result.vulnerabilities:
        lines.append("No vulnerabilities recorded.")
    else:
        for vuln in result.vulnerabilities:
            finding = vuln.finding
            lines.extend(
                [
                    f"### `{vuln.vulnerability_id}` {finding.title} [{finding.verdict.value}]",
                    "",
                    f"- **Check:** `{finding.check}`",
                    f"- **Target:** `{_mask_target_or_text(finding.target)}`",
                    f"- **Status:** `{vuln.status.value}`",
                    f"- **Revalidation Status:** `{vuln.revalidation_status.value}`",
                    f"- **Intent / Worker Run:** `{vuln.intent_id}` / `{vuln.worker_run_id}`",
                    f"- **Rationale:** {finding.rationale}",
                ]
            )
            if finding.reason_code:
                lines.append(f"- **Reason Code:** `{finding.reason_code}`")
            if finding.remediation:
                lines.append(f"- **Remediation:** {finding.remediation}")
            if finding.missing_evidence:
                lines.append(
                    f"- **Missing Evidence:** {', '.join(finding.missing_evidence)}"
                )
            lines.append(f"- **Bound Snapshot IDs:** {', '.join(vuln.snapshot_ids) or 'none'}")

            lines.append("- **Bound Evidence Snapshots:**")
            if not vuln.snapshot_ids:
                lines.append("  - None")
            else:
                for sid in vuln.snapshot_ids:
                    snap = snaps_by_id.get(sid)
                    if snap is None:
                        lines.append(f"  - `{sid}` (snapshot details unavailable)")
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
                        else "no response"
                    )
                    lines.append(
                        f"  - `{snap.snapshot_id}` (tx=`{snap.transaction_id}`, "
                        f"worker=`{snap.worker_run_id}`): {req_line} -> {resp_status}"
                    )
                    if snap.note:
                        lines.append(f"    - Note: {snap.note}")
                    if snap.field or snap.quote:
                        lines.append(
                            f"    - Pointer `{snap.field}` Quote: `{_cell(snap.quote)}`"
                        )
                    if isinstance(resp, Mapping):
                        body = resp.get("body")
                        if isinstance(body, Mapping) and body.get("text"):
                            excerpt = str(redact_event_data(str(body["text"]), max_str_chars=240))
                            lines.append(f"    - Masked Body Excerpt: `{_cell(excerpt)}`")

            vuln_revals = reval_by_vuln.get(vuln.vulnerability_id, [])
            if vuln_revals:
                lines.append(
                    "- **Independent Revalidation History "
                    "(fresh probes, original evidence preserved):**"
                )
                for rev_entry in vuln_revals:
                    fresh_id = (
                        rev_entry.fresh_snapshot.snapshot_id
                        if rev_entry.fresh_snapshot is not None
                        else "none"
                    )
                    lines.append(
                        f"  - `{rev_entry.entry_id}` [{rev_entry.status.value} / "
                        f"{rev_entry.reason_code}] at `{rev_entry.recorded_at}` "
                        f"(fresh_snapshot=`{fresh_id}`): {rev_entry.detail}"
                    )
            lines.append("")

    if binding_outcomes:
        lines.extend(
            [
                "## Evidence Binding Verification",
                "",
                "| Vulnerability | Transaction | Accepted | Reason Code | Snapshot | Detail |",
                "| --- | --- | --- | --- | --- | --- |",
            ]
        )
        for out in binding_outcomes:
            lines.append(
                f"| `{_cell(out.vulnerability_id)}` | `{_cell(out.transaction_id)}` | "
                f"{'yes' if out.accepted else 'no'} | `{_cell(out.reason_code)}` | "
                f"`{_cell(out.snapshot_id or '-')}` | {_cell(out.detail)} |"
            )
        lines.append("")

    lines.extend(["## Intent Summaries", ""])
    if not result.state.summaries:
        lines.append("No intent summaries recorded.")
    else:
        for summary in result.state.summaries:
            preview = redact_event_data(summary.final_text, max_str_chars=200)
            lines.append(
                f"- Round {summary.round_index} `{summary.intent_id}` "
                f"(`{summary.worker_run_id}`, {summary.stop_reason.value}): {preview}"
            )

    if history.revisions:
        lines.extend(
            [
                "",
                "## Revision History",
                "",
                "| Revision | Created At | Vulnerabilities | Snapshots | Note |",
                "| --- | --- | --- | --- | --- |",
            ]
        )
        for rev in history.revisions:
            lines.append(
                f"| {rev.revision} | {_cell(rev.created_at)} | {rev.vulnerabilities_count} | "
                f"{rev.evidence_snapshots_count} | {_cell(rev.note)} |"
            )

    return "\n".join(lines).rstrip() + "\n"


class TrafficReporter:
    """Callable Reporter for durable traffic search, evidence binding, and atomic revisions."""

    def __init__(
        self,
        traffic_store: TrafficStoreProtocol | Any,
        *,
        clock: Callable[[], datetime] = lambda: datetime.now(UTC),
    ) -> None:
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
    ) -> ReportRevisionResult:
        return self.verify_and_bind(
            result,
            bindings_by_vulnerability=bindings_by_vulnerability,
            auto_discover=auto_discover,
            revalidation=revalidation,
            out_dir=out_dir,
            note=note,
            strict=strict,
            include_persisted_revalidation=include_persisted_revalidation,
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
    ) -> ReportRevisionResult:
        """Verify scoped traffic evidence, create new immutable snapshots, and persist revisions."""
        effective_out_dir = self._resolve_out_dir(result, out_dir)
        revalidation_entries = self._collect_revalidation_entries(
            result.run_id,
            revalidation=revalidation,
            out_dir=effective_out_dir,
            include_persisted=include_persisted_revalidation,
        )
        latest_reval_by_vuln: dict[str, RevalidationHistoryEntry] = {}
        for rev_entry in revalidation_entries:
            latest_reval_by_vuln[rev_entry.vulnerability_id] = rev_entry

        all_snapshots: list[EvidenceSnapshot] = list(result.evidence_snapshots)
        existing_snaps_by_id: dict[str, EvidenceSnapshot] = {
            snap.snapshot_id: snap for snap in all_snapshots
        }
        added_snapshots: list[EvidenceSnapshot] = []
        binding_outcomes: list[EvidenceBindingOutcome] = []
        issues: list[str] = []
        updated_vulns: list[VulnerabilityRecord] = []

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

        for vuln in result.vulnerabilities:
            vuln_snap_ids = list(vuln.snapshot_ids)
            vuln_evidence = list(vuln.finding.evidence)

            # Index existing populated snapshots already attached to this vulnerability.
            populated_keys: set[tuple[str, str, str, str]] = set()
            populated_tx_ids: set[str] = set()
            for sid in vuln_snap_ids:
                existing = existing_snaps_by_id.get(sid)
                if existing is not None and bool(existing.masked_transaction):
                    populated_keys.add(
                        (
                            existing.worker_run_id,
                            existing.transaction_id or existing.call_id,
                            existing.field,
                            existing.quote,
                        )
                    )
                    populated_tx_ids.add(existing.transaction_id or existing.call_id)

            candidates: list[EvidenceBindingSpec] = []
            # 1. Re-bind existing EvidenceRef items lacking a populated masked_transaction snapshot.
            for ref in vuln.finding.evidence:
                if ref.call_id not in populated_tx_ids:
                    candidates.append(
                        EvidenceBindingSpec(
                            transaction_id=ref.call_id,
                            worker_run_id=vuln.worker_run_id,
                            intent_id=vuln.intent_id,
                            field=ref.field,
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
                    raise TypeError(
                        f"unsupported binding spec type {type(item).__name__!r}"
                    )

            # 3. Auto-discover scoped traffic if vulnerability has no populated snapshot yet.
            if auto_discover and not populated_keys and not candidates:
                discovered = self.search_traffic(
                    run_id=result.run_id,
                    intent_id=vuln.intent_id or None,
                    worker_run_id=vuln.worker_run_id or None,
                    target=vuln.finding.target,
                    limit=50,
                )
                for entry in discovered:
                    if isinstance(entry.masked_record.get("response"), Mapping):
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
                    next_seq=len(all_snapshots) + 1,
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
                    if new_snap.snapshot_id not in vuln_snap_ids:
                        vuln_snap_ids.append(new_snap.snapshot_id)
                    populated_keys.add(
                        (
                            new_snap.worker_run_id,
                            new_snap.transaction_id,
                            new_snap.field,
                            new_snap.quote,
                        )
                    )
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
            if vuln.vulnerability_id in latest_reval_by_vuln:
                new_reval_status = latest_reval_by_vuln[vuln.vulnerability_id].status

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

        for rev_entry in revalidation_entries:
            fresh_snap = rev_entry.fresh_snapshot
            if (
                fresh_snap is not None
                and fresh_snap.run_id == result.run_id
                and fresh_snap.snapshot_id not in existing_snaps_by_id
            ):
                all_snapshots.append(fresh_snap)
                existing_snaps_by_id[fresh_snap.snapshot_id] = fresh_snap

        updated_result = replace(
            result,
            vulnerabilities=tuple(updated_vulns),
            evidence_snapshots=tuple(all_snapshots),
        )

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
                added_snapshot_ids=tuple(s.snapshot_id for s in added_snapshots),
                binding_outcomes=tuple(binding_outcomes),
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
        )

    def _verify_single_binding(
        self,
        *,
        result: EngineRunResult,
        vuln: VulnerabilityRecord,
        spec: EvidenceBindingSpec,
        existing_keys: set[tuple[str, str, str, str]],
        next_seq: int,
    ) -> tuple[EvidenceBindingOutcome, EvidenceSnapshot | None]:
        effective_field = spec.field or (DEFAULT_QUOTE_FIELD if spec.quote else "")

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

        dedup_key = (
            vuln.worker_run_id,
            entry.transaction_id or spec.transaction_id,
            effective_field,
            spec.quote,
        )
        if dedup_key in existing_keys:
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

        snap_id = f"snap-{vuln.worker_run_id[:8]}-{next_seq}"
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

    def _resolve_out_dir(
        self, result: EngineRunResult, out_dir: Path | None
    ) -> Path | None:
        if out_dir is not None:
            return Path(out_dir)
        json_report = result.reports.get("json", "")
        if json_report:
            return Path(json_report).parent
        if result.events_path:
            return Path(result.events_path).parent
        return None

    def _collect_revalidation_entries(
        self,
        run_id: str,
        *,
        revalidation: RunRevalidationReport
        | RevalidationHistory
        | Sequence[RevalidationHistoryEntry]
        | None,
        out_dir: Path | None,
        include_persisted: bool,
    ) -> tuple[RevalidationHistoryEntry, ...]:
        by_id: dict[str, RevalidationHistoryEntry] = {}
        if include_persisted and out_dir is not None:
            persisted_path = out_dir / "revalidation.history.json"
            if persisted_path.exists():
                for entry in load_revalidation_history(
                    persisted_path, expected_run_id=run_id
                ).entries:
                    by_id[entry.entry_id] = entry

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
            if entry.run_id == run_id:
                by_id[entry.entry_id] = entry
        return tuple(by_id.values())

    def _persist_atomic_revision(
        self,
        *,
        result: EngineRunResult,
        out_dir: Path,
        created_at: str,
        note: str,
        added_snapshot_ids: tuple[str, ...],
        binding_outcomes: tuple[EvidenceBindingOutcome, ...],
        revalidation_entries: tuple[RevalidationHistoryEntry, ...],
        issues: tuple[str, ...],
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
        """Persist per-file crash-safe revisions under an in-process directory lock.

        Each individual file write uses temporary file + fsync + os.replace; multi-file writes
        are ordered (rev-NNNN.{json,md} -> run.report.{json,md} -> report.history.json) and are
        not a multi-file atomic transaction.
        """
        out_dir.mkdir(parents=True, exist_ok=True)
        with _get_path_lock(out_dir):
            revisions_dir = out_dir / "revisions"
            revisions_dir.mkdir(parents=True, exist_ok=True)
            history_path = revisions_dir / "report.history.json"
            latest_json_path = out_dir / "run.report.json"
            latest_md_path = out_dir / "run.report.md"

            prior_history = _deserialize_report_history(
                history_path, expected_run_id=result.run_id
            )
            revisions_list = list(prior_history.revisions)

            # Archive pre-existing initial run.report.json / .md before overwriting on rev 1.
            if not revisions_list and (latest_json_path.exists() or latest_md_path.exists()):
                if latest_json_path.exists():
                    with_existing_id = ""
                    try:
                        existing_doc = json.loads(latest_json_path.read_text(encoding="utf-8"))
                        if isinstance(existing_doc, Mapping):
                            with_existing_id = str(existing_doc.get("run_id", ""))
                    except ValueError:
                        with_existing_id = ""
                    if with_existing_id and with_existing_id != result.run_id:
                        raise EvidenceBindingError(
                            f"existing report {latest_json_path} belongs to run_id "
                            f"{with_existing_id!r}, expected {result.run_id!r}"
                        )
                rev0_json = revisions_dir / "run.report.rev-0000.json"
                rev0_md = revisions_dir / "run.report.rev-0000.md"
                if latest_json_path.exists():
                    _atomic_write_text(
                        rev0_json, latest_json_path.read_text(encoding="utf-8")
                    )
                if latest_md_path.exists():
                    _atomic_write_text(rev0_md, latest_md_path.read_text(encoding="utf-8"))
                revisions_list.append(
                    ReportRevisionMetadata(
                        revision=0,
                        run_id=result.run_id,
                        created_at=created_at,
                        note="Archived initial engine report before reporter revision",
                        json_path=str(rev0_json) if latest_json_path.exists() else "",
                        markdown_path=str(rev0_md) if latest_md_path.exists() else "",
                        vulnerabilities_count=len(result.vulnerabilities),
                        evidence_snapshots_count=max(
                            0, len(result.evidence_snapshots) - len(added_snapshot_ids)
                        ),
                    )
                )

            next_revision = (
                max(item.revision for item in revisions_list) + 1 if revisions_list else 1
            )
            rev_json_path = revisions_dir / f"run.report.rev-{next_revision:04d}.json"
            rev_md_path = revisions_dir / f"run.report.rev-{next_revision:04d}.md"

            reports_map = dict(result.reports)
            reports_map["json"] = str(latest_json_path)
            reports_map["markdown"] = str(latest_md_path)
            reports_map["history"] = str(history_path)
            reports_map["revision_json"] = str(rev_json_path)
            reports_map["revision_markdown"] = str(rev_md_path)
            enriched_result = replace(result, reports=reports_map)

            meta = ReportRevisionMetadata(
                revision=next_revision,
                run_id=result.run_id,
                created_at=created_at,
                note=note,
                json_path=str(rev_json_path),
                markdown_path=str(rev_md_path),
                vulnerabilities_count=len(enriched_result.vulnerabilities),
                evidence_snapshots_count=len(enriched_result.evidence_snapshots),
                added_snapshot_ids=added_snapshot_ids,
                binding_outcomes=binding_outcomes,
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
                result=enriched_result,
                revision=next_revision,
                created_at=created_at,
                note=note,
                binding_outcomes=binding_outcomes,
                revalidation_entries=revalidation_entries,
                history=updated_history,
                issues=issues,
            )
            md_text = _render_revision_markdown(
                result=enriched_result,
                revision=next_revision,
                created_at=created_at,
                note=note,
                binding_outcomes=binding_outcomes,
                revalidation_entries=revalidation_entries,
                history=updated_history,
                issues=issues,
            )
            history_text = (
                json.dumps(to_jsonable(updated_history), indent=2, ensure_ascii=False) + "\n"
            )

            # Ordered per-file atomic writes: immutable revision files, canonical reports, history.
            _atomic_write_text(rev_json_path, json_text)
            _atomic_write_text(rev_md_path, md_text)
            _atomic_write_text(latest_json_path, json_text)
            _atomic_write_text(latest_md_path, md_text)
            _atomic_write_text(history_path, history_text)

            return (
                enriched_result,
                next_revision,
                str(latest_json_path),
                str(latest_md_path),
                str(rev_json_path),
                str(rev_md_path),
                str(history_path),
                updated_history,
            )


CallableReporter = TrafficReporter
EvidenceReporter = TrafficReporter
