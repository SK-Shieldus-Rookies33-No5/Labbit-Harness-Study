"""Independent, guarded, safe HTTP vulnerability revalidation with durable history."""

from __future__ import annotations

import hashlib
import json
import os
import re
import sqlite3
from collections.abc import Callable, Mapping, Sequence
from dataclasses import dataclass, field, replace
from datetime import UTC, datetime
from pathlib import Path
from threading import Lock, RLock
from typing import Any, Protocol, runtime_checkable
from urllib.parse import parse_qsl, urlsplit, urlunsplit
from uuid import uuid4

from base_harness.errors import HarnessError
from base_harness.protocols import PolicyGuard, ToolCatalog, ToolExecutor
from base_harness.redaction import (
    MASK,
    is_sensitive_name,
    mask_record,
    mask_text,
    mask_url,
    redact_traffic_record,
    sanitize_output,
)
from base_harness.types import (
    EngineRunResult,
    EvidenceSnapshot,
    RevalidationResult,
    RevalidationStatus,
    ToolCall,
    ToolContext,
    ToolResult,
    ToolSpec,
    ToolStatus,
    Verdict,
    VulnerabilityRecord,
    VulnerabilityStatus,
    freeze_mapping,
    redact_event_data,
    to_jsonable,
)

SCHEMA_VERSION = "base-harness-tx-1"
REVALIDATION_HISTORY_SCHEMA_VERSION = 1

SUPPORTED_REVALIDATION_CHECKS: frozenset[str] = frozenset(
    {
        "security-headers",
        "security_headers",
        "headers",
        "http-security-headers",
        "missing-security-headers",
    }
)

DEFAULT_REQUIRED_SECURITY_HEADERS: tuple[str, ...] = (
    "content-security-policy",
    "x-content-type-options",
    "x-frame-options",
)

SUPPORTED_HEADER_RULES: tuple[str, ...] = (
    "content-security-policy",
    "x-content-type-options",
    "x-frame-options",
    "strict-transport-security",
    "referrer-policy",
    "cross-origin-opener-policy",
    "cross-origin-resource-policy",
)

UNSUPPORTED_KNOWN_HEADERS: tuple[str, ...] = (
    "permissions-policy",
    "feature-policy",
    "cache-control",
    "x-xss-protection",
    "expect-ct",
    "x-permitted-cross-domain-policies",
    "cross-origin-embedder-policy",
)

_HEADER_ALIASES: dict[str, str] = {
    "csp": "content-security-policy",
    "hsts": "strict-transport-security",
    "xfo": "x-frame-options",
    "xcto": "x-content-type-options",
}

_CSP_STRENGTH_CLAIM_TERMS: tuple[str, ...] = (
    "unsafe-inline",
    "unsafe-eval",
    "weak",
    "permissive",
    "wildcard",
    "bypass",
    "script-src",
    "object-src",
    "style-src",
    "frame-ancestors",
    "base-uri",
    "default-src",
    "directive",
    "strength",
)

_VALID_CSP_DIRECTIVES: frozenset[str] = frozenset(
    {
        "default-src",
        "script-src",
        "script-src-elem",
        "script-src-attr",
        "style-src",
        "style-src-elem",
        "style-src-attr",
        "img-src",
        "connect-src",
        "font-src",
        "object-src",
        "media-src",
        "frame-src",
        "sandbox",
        "report-uri",
        "child-src",
        "form-action",
        "frame-ancestors",
        "plugin-types",
        "base-uri",
        "report-to",
        "worker-src",
        "manifest-src",
        "prefetch-src",
        "navigate-to",
        "upgrade-insecure-requests",
        "block-all-mixed-content",
    }
)

_SAFE_REFERRER_POLICIES: frozenset[str] = frozenset(
    {
        "no-referrer",
        "same-origin",
        "strict-origin",
        "strict-origin-when-cross-origin",
    }
)

_ALL_REFERRER_POLICIES: frozenset[str] = _SAFE_REFERRER_POLICIES | frozenset(
    {
        "no-referrer-when-downgrade",
        "origin",
        "origin-when-cross-origin",
        "unsafe-url",
    }
)

_PATH_SESSION_RE = re.compile(r"(?i)(;(?:jsessionid|sid|session|token)=)([^;/?#]+)")

_PATH_LOCKS_GUARD = Lock()
_PATH_LOCKS: dict[str, RLock] = {}


class RevalidationError(HarnessError):
    """Raised when durable revalidation state or configuration is invalid."""


@runtime_checkable
class TransactionStoreView(Protocol):
    """Structural protocol for worker-local TransactionStore lookup and cleanup."""

    def records(self, run_id: str) -> dict[str, dict[str, Any]]: ...

    def discard(self, run_id: str) -> None: ...


@runtime_checkable
class TrafficAppender(Protocol):
    """Structural protocol for appending masked revalidation traffic to durable TrafficStore."""

    def append(
        self,
        *,
        run_id: str,
        intent_id: str,
        worker_run_id: str,
        record: Mapping[str, Any],
        source: str = "tool",
        context_scope: str | None = None,
    ) -> Any: ...


def _report_database(result: EngineRunResult, out_dir: Path | None) -> Path | None:
    """Explicit destination, exact existing archive, then legacy output hints."""
    from base_harness.run_db import NAME

    if out_dir is not None:
        path = Path(out_dir) / NAME
    elif source := result.reports.get("run_db"):
        path = Path(source)
        if not path.is_file():
            raise RevalidationError("missing report database")
    elif hint := result.reports.get("json") or result.events_path:
        path = Path(hint).parent / NAME
    else:
        return None
    if path.is_symlink() or any(parent.is_symlink() for parent in path.parents):
        raise RevalidationError("unsafe report database path")
    for target in (path, path.parent):
        if target.exists() and (
            not target.stat().st_mode & 0o222 or not os.access(target, os.W_OK)
        ):
            raise RevalidationError("read-only report database")
    return path


def _public_hash(value: Any) -> bytes:
    public = sanitize_output(to_jsonable(value))
    return hashlib.sha256(json.dumps(
        public, sort_keys=True, separators=(",", ":"), allow_nan=False
    ).encode()).digest()


def _check_snapshot(previous: EvidenceSnapshot | None, snapshot: EvidenceSnapshot) -> None:
    if previous is not None and (
        (previous.run_id, previous.intent_id, previous.worker_run_id)
        != (snapshot.run_id, snapshot.intent_id, snapshot.worker_run_id)
        or _public_hash(previous) != _public_hash(snapshot)
    ):
        raise RevalidationError("conflicting snapshot ID")


def _get_path_lock(path: Path) -> RLock:
    """Return an in-process RLock keyed by resolved directory path."""
    key = str(Path(path).resolve())
    with _PATH_LOCKS_GUARD:
        lock = _PATH_LOCKS.get(key)
        if lock is None:
            lock = RLock()
            _PATH_LOCKS[key] = lock
        return lock


def _utc_now_iso(clock: Callable[[], datetime]) -> str:
    return clock().astimezone(UTC).isoformat()


def _mask_target_or_text(value: str) -> str:
    return mask_text(mask_url(value)) if value else value


def _freeze_str_mapping(mapping: Mapping[str, str]) -> Mapping[str, str]:
    return freeze_mapping({str(k): str(v) for k, v in mapping.items()})


@dataclass(frozen=True, slots=True)
class RevalidationHistoryEntry:
    """Durable record of one independent revalidation execution."""

    entry_id: str
    vulnerability_id: str
    run_id: str
    intent_id: str
    original_worker_run_id: str
    revalidation_worker_run_id: str
    check: str
    target: str
    initial_verdict: Verdict
    initial_status: VulnerabilityStatus
    previous_revalidation_status: RevalidationStatus
    status: RevalidationStatus
    result: RevalidationResult
    reason_code: str
    detail: str
    checked_headers: tuple[str, ...] = ()
    missing_headers: tuple[str, ...] = ()
    observed_headers: Mapping[str, str] = field(default_factory=dict)
    fresh_snapshot: EvidenceSnapshot | None = None
    original_snapshot_ids: tuple[str, ...] = ()
    recorded_at: str = ""

    def __post_init__(self) -> None:
        object.__setattr__(self, "target", _mask_target_or_text(self.target))
        object.__setattr__(self, "detail", mask_text(self.detail))
        object.__setattr__(
            self,
            "result",
            RevalidationResult(
                vulnerability_id=self.result.vulnerability_id,
                status=self.result.status,
                detail=mask_text(self.result.detail),
            ),
        )
        object.__setattr__(
            self, "observed_headers", _freeze_str_mapping(self.observed_headers)
        )


def _check_history_ids(
    previous: RevalidationHistoryEntry, entry: RevalidationHistoryEntry
) -> bool:
    """Return True only for an identical public entry within the same run."""
    if previous.run_id != entry.run_id:
        return False
    fresh = entry.fresh_snapshot
    old = previous.fresh_snapshot
    same_entry = previous.entry_id == entry.entry_id
    shared_snapshot = old and fresh and old.snapshot_id == fresh.snapshot_id
    if not same_entry and not shared_snapshot:
        return False
    if (
        previous.original_worker_run_id != entry.original_worker_run_id
        or previous.vulnerability_id != entry.vulnerability_id
        or previous.intent_id != entry.intent_id
        or previous.revalidation_worker_run_id != entry.revalidation_worker_run_id
        or (same_entry and _public_hash(previous) != _public_hash(entry))
    ):
        raise RevalidationError("conflicting revalidation record ID")
    if shared_snapshot:
        _check_snapshot(old, fresh)
    return same_entry


@dataclass(frozen=True, slots=True)
class RevalidationHistory:
    """Persisted collection of revalidation entries for a run."""

    schema_version: int = REVALIDATION_HISTORY_SCHEMA_VERSION
    run_id: str = ""
    entries: tuple[RevalidationHistoryEntry, ...] = ()

    def for_vulnerability(self, vulnerability_id: str) -> tuple[RevalidationHistoryEntry, ...]:
        return tuple(e for e in self.entries if e.vulnerability_id == vulnerability_id)

    def latest_for(self, vulnerability_id: str) -> RevalidationHistoryEntry | None:
        matches = self.for_vulnerability(vulnerability_id)
        return matches[-1] if matches else None


@dataclass(frozen=True, slots=True)
class RunRevalidationReport:
    """Updated immutable EngineRunResult alongside revalidation outcomes and durable history."""

    result: EngineRunResult
    outcomes: tuple[RevalidationHistoryEntry, ...]
    history: RevalidationHistory
    history_path: str = ""


def _parse_http_summary_fallback(
    content: str,
    *,
    call_id: str,
    run_id: str,
    url: str,
) -> dict[str, Any]:
    """Build a masked transaction record when only `http_request` summary text is available."""
    lines = content.splitlines()
    status_code: int | None = None
    reason = ""
    http_version = "HTTP/1.1"
    duration_ms = 0
    headers: list[dict[str, str]] = []
    body_lines: list[str] = []
    in_body = False
    error_msg: str | None = None

    for idx, line in enumerate(lines):
        if idx < 2:
            continue
        if not in_body and line.startswith("request failed:"):
            error_msg = line.partition(":")[2].strip()
            break
        if not in_body and idx == 2 and line.startswith("HTTP/"):
            match = re.match(r"^(HTTP/\S+)\s+(\d{3})\s*(.*?)(?:\s+\((\d+)\s+ms\))?$", line)
            if match:
                http_version = match.group(1)
                status_code = int(match.group(2))
                reason = match.group(3).strip()
                if match.group(4):
                    duration_ms = int(match.group(4))
            continue
        if not in_body:
            if line == "":
                in_body = True
                continue
            if ":" in line:
                h_name, _, h_val = line.partition(":")
                headers.append({"name": h_name.strip(), "value": h_val.strip()})
        else:
            body_lines.append(line)

    truncated = False
    if body_lines and body_lines[-1].startswith("[body:"):
        note_line = body_lines[-1]
        truncated = "capture truncated at the size limit" in note_line
        body_lines = body_lines[:-1]
    body_text = "\n".join(body_lines)
    response: dict[str, Any] | None = None
    if status_code is not None:
        response = {
            "status": status_code,
            "reason": reason,
            "http_version": http_version,
            "headers": headers,
            "body": {
                "state": "captured",
                "text": body_text,
                "bytes": len(body_text.encode("utf-8")),
                "truncated": truncated,
            },
        }
    return redact_traffic_record(
        {
            "schema_version": SCHEMA_VERSION,
            "transaction_id": call_id,
            "run_id": run_id,
            "request": {
                "method": "GET",
                "url": url,
                "headers": [],
                "query": [
                    {"name": k, "value": v, "occurrence": 0}
                    for k, v in parse_qsl(urlsplit(url).query, keep_blank_values=True)
                ],
                "body": {"state": "not_applicable", "text": "", "truncated": False},
            },
            "response": response,
            "timing": {"duration_ms": duration_ms, "definition": "fallback summary"},
            "execution": {
                "sent_at": "",
                "redirects": [],
                "error": error_msg,
                "timeout": False,
            },
        },
        max_body_bytes=None,
    )


def _normalize_check_name(check: str) -> str:
    return check.strip().lower().replace(" ", "-")


def _sanitize_safe_target_url(target: str) -> tuple[str | None, str]:
    """Validate and sanitize target URL for a fresh read-only GET without stored credentials."""
    raw = target.strip()
    if not raw:
        return None, "finding target is blank"
    try:
        parsed = urlsplit(raw)
    except ValueError as exc:
        return None, f"malformed target URL: {exc}"
    if parsed.scheme.lower() not in {"http", "https"} or not parsed.hostname:
        return (
            None,
            f"target URL must use http or https with a host: {_mask_target_or_text(target)!r}",
        )
    if parsed.username is not None or parsed.password is not None:
        return None, "refusing target URL containing embedded credentials"
    if MASK in raw or _PATH_SESSION_RE.search(parsed.path):
        return None, "refusing target URL containing session/masked path credentials"
    for q_name, q_val in parse_qsl(parsed.query, keep_blank_values=True):
        if is_sensitive_name(q_name) or MASK in q_val:
            return None, (
                f"refusing target URL containing credential-bearing query parameter {q_name!r}"
            )
    if mask_url(raw) != raw:
        return None, "refusing target URL containing redactable credentials"
    netloc = parsed.hostname.lower()
    if ":" in netloc and not netloc.startswith("["):
        netloc = f"[{netloc}]"
    if parsed.port is not None:
        netloc = f"{netloc}:{parsed.port}"
    sanitized = urlunsplit((parsed.scheme.lower(), netloc, parsed.path or "/", parsed.query, ""))
    return sanitized, ""


def _resolve_header_scope(
    record: VulnerabilityRecord, default_required: tuple[str, ...]
) -> tuple[tuple[str, ...], str, str]:
    """Determine explicitly targeted headers from finding title/reason_code only.

    Never infers header subsets from free-form rationale, missing_evidence, or evidence notes.
    Returns `(checked_headers, error_reason_code, error_detail)`.
    """
    title_scope = f"{record.finding.title} {record.finding.reason_code}".lower()

    unsupported_found: list[str] = []
    for header in UNSUPPORTED_KNOWN_HEADERS:
        if re.search(rf"(?<![a-z0-9-]){re.escape(header)}(?![a-z0-9-])", title_scope):
            unsupported_found.append(header)
    if unsupported_found:
        return (
            (),
            "UNSUPPORTED_HEADER_CHECK",
            (
                f"header check {unsupported_found[0]!r} is outside supported revalidation "
                f"rules ({', '.join(SUPPORTED_HEADER_RULES)})"
            ),
        )

    supported_found: list[str] = []
    for header in SUPPORTED_HEADER_RULES:
        if (
            re.search(rf"(?<![a-z0-9-]){re.escape(header)}(?![a-z0-9-])", title_scope)
            and header not in supported_found
        ):
            supported_found.append(header)
    for alias, canonical in _HEADER_ALIASES.items():
        if (
            re.search(rf"\b{re.escape(alias)}\b", title_scope)
            and canonical not in supported_found
        ):
            supported_found.append(canonical)

    if not supported_found:
        return default_required, "", ""
    if len(supported_found) == 1:
        return (supported_found[0],), "", ""
    if set(supported_found) == set(default_required):
        return default_required, "", ""
    return (
        (),
        "AMBIGUOUS_HEADER_SCOPE",
        (
            f"finding title/reason_code names multiple headers ({', '.join(supported_found)}); "
            "refusing to infer multi-header pass/fail semantics from prose"
        ),
    )


def _has_csp_strength_claim(record: VulnerabilityRecord) -> bool:
    text = " ".join(
        part.lower()
        for part in (record.finding.title, record.finding.rationale, record.finding.reason_code)
        if part
    )
    return any(term in text for term in _CSP_STRENGTH_CLAIM_TERMS)


def _format_checked_headers(headers: Sequence[str]) -> str:
    return ", ".join(
        "content-security-policy (presence-only)" if h == "content-security-policy" else h
        for h in headers
    )


def _evaluate_csp_presence_only(values: Sequence[str]) -> tuple[str, str]:
    """Conservative presence-only evaluation for `content-security-policy`.

    Returns `("missing" | "present" | "inconclusive", detail)`.
    """
    non_empty = [v.strip() for v in values if v.strip()]
    if not non_empty:
        return "missing", "content-security-policy header is absent"
    if len(non_empty) != 1:
        return (
            "inconclusive",
            "multiple content-security-policy headers observed; cannot determine effective policy",
        )
    raw_policy = non_empty[0]
    directives = [part.strip() for part in raw_policy.split(";") if part.strip()]
    if not directives:
        return "missing", "content-security-policy header is empty"

    parsed_names: list[str] = []
    for directive in directives:
        tokens = directive.split()
        d_name = tokens[0].lower()
        if d_name not in _VALID_CSP_DIRECTIVES:
            return (
                "inconclusive",
                f"content-security-policy contains unrecognized directive {d_name!r}",
            )
        parsed_names.append(d_name)
        lowered_sources = [tok.lower() for tok in tokens[1:]]
        if any(
            tok in {"'unsafe-inline'", "'unsafe-eval'", "*"}
            for tok in lowered_sources
        ):
            return (
                "inconclusive",
                "content-security-policy contains wildcard or unsafe directive token; "
                "presence-only check cannot certify policy adequacy",
            )
    if not parsed_names:
        return "inconclusive", "content-security-policy has no valid directives"
    return "present", "content-security-policy (presence-only) is non-empty"


def _evaluate_header_value(name: str, values: Sequence[str]) -> tuple[str, str]:
    """Evaluate one supported security header against exact known semantics.

    Returns `("valid" | "missing_or_invalid" | "inconclusive", detail)`.
    """
    non_empty = [v.strip() for v in values if v.strip()]
    if name == "content-security-policy":
        state, detail = _evaluate_csp_presence_only(non_empty)
        if state == "missing":
            return "missing_or_invalid", detail
        if state == "present":
            return "valid", detail
        return "inconclusive", detail

    if not non_empty:
        return "missing_or_invalid", f"{name} is absent"

    lowered = [v.lower() for v in non_empty]
    if name == "x-content-type-options":
        if lowered == ["nosniff"]:
            return "valid", "x-content-type-options is 'nosniff'"
        return "missing_or_invalid", f"x-content-type-options is invalid ({non_empty!r})"

    if name == "x-frame-options":
        if lowered in (["deny"], ["sameorigin"]):
            return "valid", f"x-frame-options is {lowered[0]!r}"
        return "missing_or_invalid", f"x-frame-options is invalid ({non_empty!r})"

    if name == "strict-transport-security":
        if len(lowered) != 1:
            return "missing_or_invalid", "multiple strict-transport-security headers observed"
        parts = [p.strip() for p in lowered[0].split(";") if p.strip()]
        if not parts:
            return "missing_or_invalid", "strict-transport-security is empty"
        max_age: int | None = None
        for part in parts:
            if part in {"includesubdomains", "preload"}:
                continue
            if part.startswith("max-age="):
                raw_age = part.partition("=")[2].strip()
                if raw_age.isdigit():
                    max_age = int(raw_age)
                    continue
            return (
                "missing_or_invalid",
                f"strict-transport-security contains invalid directive {part!r}",
            )
        if max_age is not None and max_age > 0:
            return "valid", f"strict-transport-security has max-age={max_age}"
        return "missing_or_invalid", "strict-transport-security lacks positive max-age"

    if name == "referrer-policy":
        if len(lowered) != 1:
            return "missing_or_invalid", "multiple referrer-policy headers observed"
        tokens = [tok.strip() for tok in lowered[0].split(",") if tok.strip()]
        recognized = [tok for tok in tokens if tok in _ALL_REFERRER_POLICIES]
        if not tokens or len(recognized) != len(tokens):
            return "missing_or_invalid", f"referrer-policy has invalid token ({non_empty!r})"
        effective = recognized[-1]
        if effective in _SAFE_REFERRER_POLICIES:
            return "valid", f"referrer-policy effective value is {effective!r}"
        return "missing_or_invalid", f"referrer-policy {effective!r} is overly permissive"

    if name == "cross-origin-opener-policy":
        if lowered in (["same-origin"], ["same-origin-allow-popups"]):
            return "valid", f"cross-origin-opener-policy is {lowered[0]!r}"
        return "missing_or_invalid", f"cross-origin-opener-policy is invalid ({non_empty!r})"

    if name == "cross-origin-resource-policy":
        if lowered in (["same-origin"], ["same-site"]):
            return "valid", f"cross-origin-resource-policy is {lowered[0]!r}"
        return "missing_or_invalid", f"cross-origin-resource-policy is invalid ({non_empty!r})"

    return "inconclusive", f"unsupported header {name!r}"


def _serialize_history(history: RevalidationHistory) -> dict[str, Any]:
    return sanitize_output(to_jsonable(history))


def _deserialize_entry(raw: Mapping[str, Any]) -> RevalidationHistoryEntry:
    raw = sanitize_output(dict(raw))
    fresh_raw = raw.get("fresh_snapshot")
    fresh_snap: EvidenceSnapshot | None = None
    if isinstance(fresh_raw, Mapping):
        fresh_snap = EvidenceSnapshot(
            snapshot_id=str(fresh_raw.get("snapshot_id", "")),
            run_id=str(fresh_raw.get("run_id", "")),
            intent_id=str(fresh_raw.get("intent_id", "")),
            worker_run_id=str(fresh_raw.get("worker_run_id", "")),
            call_id=str(fresh_raw.get("call_id", "")),
            transaction_id=str(fresh_raw.get("transaction_id", "")),
            finding_check=str(fresh_raw.get("finding_check", "")),
            finding_target=_mask_target_or_text(str(fresh_raw.get("finding_target", ""))),
            note=str(fresh_raw.get("note", "")),
            field=str(fresh_raw.get("field", "")),
            quote=str(fresh_raw.get("quote", "")),
            masked_transaction=mask_record(
                fresh_raw.get("masked_transaction") or {}
            ),
        )
    res_raw = raw.get("result") or {}
    status = RevalidationStatus(str(raw.get("status", RevalidationStatus.INCONCLUSIVE.value)))
    result = RevalidationResult(
        vulnerability_id=str(res_raw.get("vulnerability_id", raw.get("vulnerability_id", ""))),
        status=RevalidationStatus(str(res_raw.get("status", status.value))),
        detail=mask_text(str(res_raw.get("detail", raw.get("detail", "")))),
    )
    return RevalidationHistoryEntry(
        entry_id=str(raw.get("entry_id", "")),
        vulnerability_id=str(raw.get("vulnerability_id", "")),
        run_id=str(raw.get("run_id", "")),
        intent_id=str(raw.get("intent_id", "")),
        original_worker_run_id=str(raw.get("original_worker_run_id", "")),
        revalidation_worker_run_id=str(raw.get("revalidation_worker_run_id", "")),
        check=str(raw.get("check", "")),
        target=_mask_target_or_text(str(raw.get("target", ""))),
        initial_verdict=Verdict(str(raw.get("initial_verdict", Verdict.REVIEW.value))),
        initial_status=VulnerabilityStatus(
            str(raw.get("initial_status", VulnerabilityStatus.REVIEW.value))
        ),
        previous_revalidation_status=RevalidationStatus(
            str(raw.get("previous_revalidation_status", RevalidationStatus.NOT_RUN.value))
        ),
        status=status,
        result=result,
        reason_code=str(raw.get("reason_code", "")),
        detail=mask_text(str(raw.get("detail", ""))),
        checked_headers=tuple(str(h) for h in (raw.get("checked_headers") or ())),
        missing_headers=tuple(str(h) for h in (raw.get("missing_headers") or ())),
        observed_headers={
            str(k): mask_text(str(v))
            for k, v in (raw.get("observed_headers") or {}).items()
        },
        fresh_snapshot=fresh_snap,
        original_snapshot_ids=tuple(
            str(s) for s in (raw.get("original_snapshot_ids") or ())
        ),
        recorded_at=str(raw.get("recorded_at", "")),
    )


def load_revalidation_history(
    history_path: Path, *, expected_run_id: str | None = None
) -> RevalidationHistory:
    """Load persisted revalidation history and enforce run_id integrity checks."""
    from base_harness.run_db import RunDB
    if history_path.is_symlink() or history_path.parent.is_symlink():
        raise RevalidationError("unsafe revalidation history path")
    if not history_path.exists():
        return RevalidationHistory(run_id=expected_run_id or "")
    try:
        db = RunDB(history_path)
        run = db.run_id()
        if expected_run_id is not None and run != expected_run_id:
            raise RevalidationError(
                f"revalidation history run_id {run!r} does not match "
                f"expected {expected_run_id!r}"
            )
        raw_entries = db.revalidation(run)
    except (OSError, ValueError) as exc:
        raise RevalidationError(
            f"failed to load revalidation history from {history_path}: {exc}"
        ) from exc
    entries = tuple(_deserialize_entry(item) for item in raw_entries if isinstance(item, Mapping))
    for entry in entries:
        if entry.run_id != run:
            raise RevalidationError(
                f"revalidation entry {entry.entry_id!r} run_id {entry.run_id!r} "
                f"mismatches archive run_id {run!r}"
            )
    return RevalidationHistory(run_id=run, entries=entries)


class SafeHttpVulnerabilityRevalidator:
    """Callable, independent, policy-guarded safe HTTP revalidator.

    Supported scope is strictly limited to read-only GET security-header verification on
    successful 2xx responses without credentialed URLs or arbitrary replay. Unsupported checks,
    non-2xx/redirect/incomplete responses, and CSP strength claims return ``INCONCLUSIVE``.
    """

    def __init__(
        self,
        executor: ToolExecutor,
        *,
        transaction_store: TransactionStoreView | None = None,
        traffic_store: TrafficAppender | None = None,
        policy_guard: PolicyGuard | None = None,
        catalog: ToolCatalog | None = None,
        out_dir: Path | None = None,
        expected_run_id: str | None = None,
        required_headers: Sequence[str] = DEFAULT_REQUIRED_SECURITY_HEADERS,
        http_tool_name: str = "http_request",
        timeout_s: float = 10.0,
        clock: Callable[[], datetime] = lambda: datetime.now(UTC),
    ) -> None:
        self._executor = executor
        self._transaction_store = transaction_store
        self._traffic_store = traffic_store
        self._policy_guard = policy_guard
        self._catalog = catalog
        self._out_dir = Path(out_dir) if out_dir is not None else None
        self._expected_run_id = expected_run_id
        normalized_req = tuple(h.strip().lower() for h in required_headers if h.strip())
        if not normalized_req:
            raise ValueError("required_headers must contain at least one header name")
        unsupported_req = [h for h in normalized_req if h not in SUPPORTED_HEADER_RULES]
        if unsupported_req:
            raise ValueError(
                f"required_headers contains unsupported headers {unsupported_req!r}; "
                f"supported: {SUPPORTED_HEADER_RULES}"
            )
        self._required_headers = normalized_req
        self._http_tool_name = http_tool_name
        self._timeout_s = timeout_s
        self._clock = clock
        self._lock = Lock()
        self._history: list[RevalidationHistoryEntry] = []

    def __call__(
        self,
        target: VulnerabilityRecord | EngineRunResult,
        snapshots: Sequence[EvidenceSnapshot] = (),
        *,
        expected_run_id: str | None = None,
        out_dir: Path | None = None,
    ) -> RevalidationHistoryEntry | RunRevalidationReport:
        if isinstance(target, EngineRunResult):
            return self.revalidate_run(target, out_dir=out_dir)
        if isinstance(target, VulnerabilityRecord):
            return self.revalidate_record(
                target, snapshots, expected_run_id=expected_run_id, out_dir=out_dir
            )
        raise TypeError(
            "SafeHttpVulnerabilityRevalidator expects a VulnerabilityRecord or EngineRunResult"
        )

    def revalidate(
        self, record: VulnerabilityRecord, snapshots: Sequence[EvidenceSnapshot]
    ) -> RevalidationResult:
        """Implement `VulnerabilityRevalidator` protocol while recording durable history."""
        entry = self.revalidate_record(record, snapshots)
        return entry.result

    def history(self, *, run_id: str | None = None) -> RevalidationHistory:
        with self._lock:
            entries = (
                tuple(e for e in self._history if e.run_id == run_id)
                if run_id is not None
                else tuple(self._history)
            )
        return RevalidationHistory(run_id=run_id or "", entries=entries)

    def revalidate_run(
        self,
        result: EngineRunResult,
        *,
        out_dir: Path | None = None,
    ) -> RunRevalidationReport:
        """Revalidate vulnerabilities, appending fresh snapshots while preserving originals."""
        database = _report_database(result, out_dir if out_dir is not None else self._out_dir)
        snapshots_by_id: dict[str, EvidenceSnapshot] = {}
        for snap in result.evidence_snapshots:
            _check_snapshot(snapshots_by_id.get(snap.snapshot_id), snap)
            snapshots_by_id[snap.snapshot_id] = snap
        merged_snapshots = list(snapshots_by_id.values())
        updated_vulns: list[VulnerabilityRecord] = []
        entries: list[RevalidationHistoryEntry] = []

        for vuln in result.vulnerabilities:
            vuln_snaps = [
                snapshots_by_id[sid]
                for sid in vuln.snapshot_ids
                if sid in snapshots_by_id
            ]
            entry = self.revalidate_record(
                vuln,
                vuln_snaps,
                expected_run_id=result.run_id,
                _database=database,
                _known_snapshots=snapshots_by_id,
            )
            entries.append(entry)
            updated_vulns.append(replace(vuln, revalidation_status=entry.status))
            fresh = entry.fresh_snapshot
            if fresh is not None and fresh.run_id == result.run_id:
                previous = snapshots_by_id.get(fresh.snapshot_id)
                _check_snapshot(previous, fresh)
                if previous is None:
                    merged_snapshots.append(fresh)
                    snapshots_by_id[fresh.snapshot_id] = fresh

        updated_result = replace(
            result,
            vulnerabilities=tuple(updated_vulns),
            evidence_snapshots=tuple(merged_snapshots),
        )
        history_path = str(database) if database is not None else ""
        if history_path:
            run_history = load_revalidation_history(
                Path(history_path), expected_run_id=result.run_id
            )
        else:
            run_history = self.history(run_id=result.run_id)
        return RunRevalidationReport(
            result=updated_result,
            outcomes=tuple(entries),
            history=run_history,
            history_path=history_path,
        )

    def revalidate_record(
        self,
        record: VulnerabilityRecord,
        snapshots: Sequence[EvidenceSnapshot] = (),
        *,
        expected_run_id: str | None = None,
        out_dir: Path | None = None,
        _database: Path | None = None,
        _known_snapshots: Mapping[str, EvidenceSnapshot] | None = None,
    ) -> RevalidationHistoryEntry:
        """Perform independent safe revalidation for a single `VulnerabilityRecord`."""
        scope_run_id = expected_run_id if expected_run_id is not None else self._expected_run_id
        effective_out_dir = out_dir if out_dir is not None else self._out_dir
        reval_worker_run_id = f"reval-{uuid4().hex[:12]}"
        recorded_at = _utc_now_iso(self._clock)
        original_snapshot_ids = tuple(record.snapshot_ids)
        masked_target = _mask_target_or_text(record.finding.target)

        def finalize(
            *,
            status: RevalidationStatus,
            reason_code: str,
            detail: str,
            target_url: str = masked_target,
            checked_headers: tuple[str, ...] = (),
            missing_headers: tuple[str, ...] = (),
            observed_headers: Mapping[str, str] | None = None,
            fresh_snapshot: EvidenceSnapshot | None = None,
            persist_to_disk: bool = True,
        ) -> RevalidationHistoryEntry:
            safe_target = _mask_target_or_text(target_url)
            safe_detail = mask_text(detail)
            reval_result = RevalidationResult(
                vulnerability_id=record.vulnerability_id,
                status=status,
                detail=safe_detail,
            )
            entry = RevalidationHistoryEntry(
                entry_id=f"revh-{uuid4().hex[:12]}",
                vulnerability_id=record.vulnerability_id,
                run_id=record.run_id,
                intent_id=record.intent_id,
                original_worker_run_id=record.worker_run_id,
                revalidation_worker_run_id=reval_worker_run_id,
                check=record.finding.check,
                target=safe_target,
                initial_verdict=record.finding.verdict,
                initial_status=record.status,
                previous_revalidation_status=record.revalidation_status,
                status=status,
                result=reval_result,
                reason_code=reason_code,
                detail=safe_detail,
                checked_headers=checked_headers,
                missing_headers=missing_headers,
                observed_headers=observed_headers or {},
                fresh_snapshot=fresh_snapshot,
                original_snapshot_ids=original_snapshot_ids,
                recorded_at=recorded_at,
            )
            if fresh_snapshot is not None and _known_snapshots is not None:
                _check_snapshot(_known_snapshots.get(fresh_snapshot.snapshot_id), fresh_snapshot)
            self._record_entry(
                entry, effective_out_dir if persist_to_disk else None,
                database=_database if persist_to_disk else None,
            )
            return entry

        # 1. Strict run scope verification across record and snapshots.
        if scope_run_id is not None and record.run_id != scope_run_id:
            return finalize(
                status=RevalidationStatus.INCONCLUSIVE,
                reason_code="CROSS_RUN_MISMATCH",
                detail=(
                    f"cross-run revalidation blocked: record run_id {record.run_id!r} "
                    f"does not match expected run_id {scope_run_id!r}"
                ),
                persist_to_disk=False,
            )
        foreign_snaps = [s.snapshot_id for s in snapshots if s.run_id != record.run_id]
        if foreign_snaps:
            return finalize(
                status=RevalidationStatus.INCONCLUSIVE,
                reason_code="CROSS_RUN_MISMATCH",
                detail=(
                    f"cross-run snapshot mismatch on {foreign_snaps}; "
                    "refusing to revalidate with mixed-run evidence"
                ),
            )

        # 2. Narrow supported-check boundary; never guess or arbitrarily replay unsupported checks.
        normalized_check = _normalize_check_name(record.finding.check)
        if normalized_check not in SUPPORTED_REVALIDATION_CHECKS:
            return finalize(
                status=RevalidationStatus.INCONCLUSIVE,
                reason_code="UNSUPPORTED_CHECK",
                detail=(
                    f"independent revalidation does not support check {record.finding.check!r}; "
                    "only safe read-only GET security-headers checks are supported and "
                    "arbitrary request/credential replay is disabled"
                ),
            )

        # 3. Validate header scope and reject unsupported claims before any network probe.
        checked_headers, scope_err_code, scope_err_detail = _resolve_header_scope(
            record, self._required_headers
        )
        if scope_err_code:
            return finalize(
                status=RevalidationStatus.INCONCLUSIVE,
                reason_code=scope_err_code,
                detail=scope_err_detail,
            )
        if "content-security-policy" in checked_headers and _has_csp_strength_claim(record):
            return finalize(
                status=RevalidationStatus.INCONCLUSIVE,
                reason_code="UNSUPPORTED_CSP_STRENGTH_CLAIM",
                detail=(
                    "CSP policy-strength claims are unsupported; revalidation supports "
                    "content-security-policy (presence-only) checks without grading directives"
                ),
                checked_headers=checked_headers,
            )

        # 4. Validate target URL cleanly and refuse URLs containing credentials.
        sanitized_url, url_problem = _sanitize_safe_target_url(record.finding.target)
        if sanitized_url is None:
            return finalize(
                status=RevalidationStatus.INCONCLUSIVE,
                reason_code="INVALID_TARGET",
                detail=f"cannot construct safe GET probe: {url_problem}",
                checked_headers=checked_headers,
            )

        call_id = f"reval-call-{uuid4().hex[:12]}"
        arguments: dict[str, Any] = {"url": sanitized_url, "method": "GET"}
        call = ToolCall(id=call_id, name=self._http_tool_name, arguments=arguments)

        # Optional explicit pre-check if caller injected a PolicyGuard separately from executor.
        if self._policy_guard is not None:
            spec = (
                self._catalog.get(self._http_tool_name)
                if self._catalog is not None
                else None
            ) or ToolSpec(
                name=self._http_tool_name,
                description="Safe read-only HTTP GET probe",
                parameters={"type": "object", "properties": {"url": {"type": "string"}}},
                handler=lambda _a, _c: "",
                mutating=False,
                url_params=("url",),
            )
            decision = self._policy_guard.check(spec, arguments)
            if not decision.allowed:
                return finalize(
                    status=RevalidationStatus.INCONCLUSIVE,
                    reason_code="POLICY_BLOCKED",
                    detail=(
                        f"revalidation blocked by policy rule {decision.rule}: {decision.reason}"
                    ),
                    target_url=sanitized_url,
                    checked_headers=checked_headers,
                )

        # 5. Execute fresh guarded HTTP tool call using existing ToolExecutor / PolicyGuard.
        masked_tx: dict[str, Any] | None = None
        tool_result: ToolResult
        reval_intent_id = f"revalidation:{record.intent_id}"
        tx_store_sink = (
            getattr(self._transaction_store, "durable_sink", None)
            if self._transaction_store is not None
            else None
        )
        bound_worker = False
        try:
            if (
                self._transaction_store is not None
                and tx_store_sink is not None
                and hasattr(self._transaction_store, "bind_worker")
            ):
                self._transaction_store.bind_worker(
                    reval_worker_run_id, record.run_id, reval_intent_id
                )
                bound_worker = True
            context = ToolContext(
                run_id=reval_worker_run_id,
                call_id=call_id,
                evidence_ids=frozenset(),
                timeout_s=self._timeout_s,
            )
            tool_result = self._executor.execute(call, context)
            if self._transaction_store is not None:
                records_map = self._transaction_store.records(reval_worker_run_id)
                if call_id in records_map:
                    masked_tx = mask_record(records_map[call_id])
        finally:
            if self._transaction_store is not None:
                if bound_worker and hasattr(self._transaction_store, "unbind_worker"):
                    self._transaction_store.unbind_worker(reval_worker_run_id)
                self._transaction_store.discard(reval_worker_run_id)

        if tool_result.status is ToolStatus.BLOCKED:
            return finalize(
                status=RevalidationStatus.INCONCLUSIVE,
                reason_code="POLICY_BLOCKED",
                detail=f"revalidation blocked by policy: {tool_result.content}",
                target_url=sanitized_url,
                checked_headers=checked_headers,
            )

        if masked_tx is None and tool_result.status is ToolStatus.OK:
            masked_tx = _parse_http_summary_fallback(
                tool_result.content,
                call_id=call_id,
                run_id=reval_worker_run_id,
                url=sanitized_url,
            )

        if (
            masked_tx is not None
            and self._traffic_store is not None
            and tx_store_sink is not self._traffic_store
        ):
            self._traffic_store.append(
                run_id=record.run_id,
                intent_id=reval_intent_id,
                worker_run_id=reval_worker_run_id,
                record=masked_tx,
                source="revalidation",
            )

        if tool_result.status is not ToolStatus.OK or masked_tx is None:
            return finalize(
                status=RevalidationStatus.INCONCLUSIVE,
                reason_code="HTTP_ERROR",
                detail=(
                    f"fresh HTTP probe failed ({tool_result.status.value}): "
                    f"{redact_event_data(tool_result.content, max_str_chars=240)}"
                ),
                target_url=sanitized_url,
                checked_headers=checked_headers,
            )

        execution = masked_tx.get("execution")
        if isinstance(execution, Mapping) and (
            execution.get("timeout") is True or bool(execution.get("error"))
        ):
            return finalize(
                status=RevalidationStatus.INCONCLUSIVE,
                reason_code="INCOMPLETE_OR_ERROR_RESPONSE",
                detail="fresh HTTP probe experienced execution error or timeout",
                target_url=sanitized_url,
                checked_headers=checked_headers,
            )

        response = masked_tx.get("response")
        if not isinstance(response, Mapping):
            return finalize(
                status=RevalidationStatus.INCONCLUSIVE,
                reason_code="MISSING_RESPONSE",
                detail="fresh HTTP probe produced no response",
                target_url=sanitized_url,
                checked_headers=checked_headers,
            )

        raw_headers = response.get("headers") or ()
        header_values_by_name: dict[str, list[str]] = {}
        observed_headers: dict[str, str] = {}
        for item in raw_headers:
            if not isinstance(item, Mapping):
                continue
            h_name = str(item.get("name", "")).strip()
            h_val = str(item.get("value", "")).strip()
            if not h_name:
                continue
            lower_name = h_name.lower()
            header_values_by_name.setdefault(lower_name, []).append(h_val)
            if lower_name in observed_headers:
                observed_headers[lower_name] = f"{observed_headers[lower_name]}; {h_val}"
            else:
                observed_headers[lower_name] = h_val

        headers_quote = json.dumps(to_jsonable(list(raw_headers)), ensure_ascii=False)
        fresh_snapshot = EvidenceSnapshot(
            snapshot_id=f"reval-snap-{uuid4().hex}",
            run_id=record.run_id,
            intent_id=record.intent_id,
            worker_run_id=reval_worker_run_id,
            call_id=call_id,
            transaction_id=call_id,
            finding_check=record.finding.check,
            finding_target=sanitized_url,
            note=(
                f"revalidation ({record.vulnerability_id}): "
                "Independent fresh GET security-headers probe (non-replayed)"
            ),
            field="/response/headers",
            quote=headers_quote,
            masked_transaction=masked_tx,
        )

        body = response.get("body")
        if isinstance(body, Mapping) and (
            body.get("truncated") is True
            or str(body.get("state", "")).lower() in {"error", "incomplete"}
        ):
            return finalize(
                status=RevalidationStatus.INCONCLUSIVE,
                reason_code="INCOMPLETE_OR_ERROR_RESPONSE",
                detail="fresh HTTP response capture was incomplete or truncated",
                target_url=sanitized_url,
                checked_headers=checked_headers,
                observed_headers=observed_headers,
                fresh_snapshot=fresh_snapshot,
            )

        status_code = response.get("status")
        if type(status_code) is not int:
            return finalize(
                status=RevalidationStatus.INCONCLUSIVE,
                reason_code="NON_2XX_HTTP_STATUS",
                detail="fresh HTTP probe produced a non-integer HTTP status",
                target_url=sanitized_url,
                checked_headers=checked_headers,
                observed_headers=observed_headers,
                fresh_snapshot=fresh_snapshot,
            )

        if 300 <= status_code < 400:
            return finalize(
                status=RevalidationStatus.INCONCLUSIVE,
                reason_code="REDIRECT_HTTP_STATUS",
                detail=(
                    f"fresh GET {sanitized_url} returned redirect HTTP {status_code}; "
                    "redirects are not followed and cannot conclusively confirm or refute headers"
                ),
                target_url=sanitized_url,
                checked_headers=checked_headers,
                observed_headers=observed_headers,
                fresh_snapshot=fresh_snapshot,
            )

        if not (200 <= status_code < 300):
            return finalize(
                status=RevalidationStatus.INCONCLUSIVE,
                reason_code="NON_2XX_HTTP_STATUS",
                detail=(
                    f"fresh GET {sanitized_url} returned non-2xx HTTP {status_code}; "
                    "only successful 2xx responses support conclusive security-header checks"
                ),
                target_url=sanitized_url,
                checked_headers=checked_headers,
                observed_headers=observed_headers,
                fresh_snapshot=fresh_snapshot,
            )

        missing_or_invalid: list[str] = []
        inconclusive_reasons: list[str] = []
        for header in checked_headers:
            state, reason = _evaluate_header_value(header, header_values_by_name.get(header, ()))
            if state == "missing_or_invalid":
                missing_or_invalid.append(header)
            elif state == "inconclusive":
                inconclusive_reasons.append(reason)

        if inconclusive_reasons and not missing_or_invalid:
            return finalize(
                status=RevalidationStatus.INCONCLUSIVE,
                reason_code="INCONCLUSIVE_CSP_DIRECTIVE",
                detail="; ".join(inconclusive_reasons),
                target_url=sanitized_url,
                checked_headers=checked_headers,
                observed_headers=observed_headers,
                fresh_snapshot=fresh_snapshot,
            )

        if record.finding.verdict is Verdict.PASS:
            if missing_or_invalid:
                return finalize(
                    status=RevalidationStatus.REFUTED,
                    reason_code="HEADERS_PASS_REFUTED",
                    detail=(
                        f"fresh GET {sanitized_url} (HTTP {status_code}) refuted PASS finding: "
                        f"missing or invalid headers {', '.join(missing_or_invalid)}"
                    ),
                    target_url=sanitized_url,
                    checked_headers=checked_headers,
                    missing_headers=tuple(missing_or_invalid),
                    observed_headers=observed_headers,
                    fresh_snapshot=fresh_snapshot,
                )
            if "content-security-policy" in checked_headers:
                return finalize(
                    status=RevalidationStatus.INCONCLUSIVE,
                    reason_code="UNSUPPORTED_CSP_STRENGTH_CLAIM",
                    detail=(
                        f"fresh GET {sanitized_url} (HTTP {status_code}) observed "
                        "content-security-policy (presence-only), which cannot confirm "
                        "a PASS finding's policy strength"
                    ),
                    target_url=sanitized_url,
                    checked_headers=checked_headers,
                    observed_headers=observed_headers,
                    fresh_snapshot=fresh_snapshot,
                )
            return finalize(
                status=RevalidationStatus.CONFIRMED,
                reason_code="HEADERS_PASS_CONFIRMED",
                detail=(
                    f"fresh GET {sanitized_url} (HTTP {status_code}) confirmed all "
                    f"checked security headers: {_format_checked_headers(checked_headers)}"
                ),
                target_url=sanitized_url,
                checked_headers=checked_headers,
                missing_headers=(),
                observed_headers=observed_headers,
                fresh_snapshot=fresh_snapshot,
            )

        if missing_or_invalid:
            return finalize(
                status=RevalidationStatus.CONFIRMED,
                reason_code="HEADERS_MISSING_CONFIRMED",
                detail=(
                    f"fresh GET {sanitized_url} (HTTP {status_code}) confirmed missing or "
                    f"invalid security headers: {', '.join(missing_or_invalid)}"
                ),
                target_url=sanitized_url,
                checked_headers=checked_headers,
                missing_headers=tuple(missing_or_invalid),
                observed_headers=observed_headers,
                fresh_snapshot=fresh_snapshot,
            )

        return finalize(
            status=RevalidationStatus.REFUTED,
            reason_code="HEADERS_REMEDIATED_REFUTED",
            detail=(
                f"fresh GET {sanitized_url} (HTTP {status_code}) refuted finding: all "
                f"checked security headers are now present and valid "
                f"({_format_checked_headers(checked_headers)})"
            ),
            target_url=sanitized_url,
            checked_headers=checked_headers,
            missing_headers=(),
            observed_headers=observed_headers,
            fresh_snapshot=fresh_snapshot,
        )

    def _record_entry(
        self, entry: RevalidationHistoryEntry, out_dir: Path | None, *, database: Path | None = None
    ) -> None:
        from base_harness.run_db import NAME, RunDB, publication

        if database is None and out_dir is not None:
            database = out_dir / NAME
        if database is not None:
            with _get_path_lock(database.parent):
                database.parent.mkdir(parents=True, exist_ok=True)
                db = RunDB(database)
                try:
                    db.initialize(entry.run_id)
                    # Check and append in one SQLite write transaction, including
                    # concurrent processes. Decode only possible ID collisions.
                    with publication(database), db.connect() as connection:
                        sql = "SELECT body FROM main.public_revalidation WHERE id=?"
                        params = [entry.entry_id]
                        if fresh := entry.fresh_snapshot:
                            sql += " OR json_extract(body, '$.fresh_snapshot.snapshot_id')=?"
                            params.append(fresh.snapshot_id)
                        duplicate = False
                        for (body,) in connection.execute(sql, params):
                            old = _deserialize_entry(json.loads(body))
                            duplicate |= _check_history_ids(old, entry)
                        if duplicate:
                            return
                        db.append_revalidation(entry.run_id, sanitize_output(to_jsonable(entry)))
                except (ValueError, sqlite3.Error) as exc:
                    raise RevalidationError(
                        f"failed to record revalidation for run_id {entry.run_id!r}: {exc}"
                    ) from exc
        with self._lock:
            if database is None and any(_check_history_ids(old, entry) for old in self._history):
                return
            self._history.append(entry)


IndependentRevalidator = SafeHttpVulnerabilityRevalidator
CallableRevalidator = SafeHttpVulnerabilityRevalidator
