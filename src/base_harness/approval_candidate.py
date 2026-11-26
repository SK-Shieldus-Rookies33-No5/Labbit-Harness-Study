"""Read-only validation of a prepared approval publication candidate."""

from dataclasses import dataclass
from datetime import datetime, timedelta

from base_harness.approval_initialization import (
    _TRAFFIC_RECORD_LIMIT,
    _TRAFFIC_SUPPLY_LIMIT,
    _decode_publication,
    _PublicPathMismatch,
    _sha256_text,
    _traffic_references,
    _validate_decision_projection,
    _validate_published_markdown,
    _validate_traffic_rows,
    _validate_work_projection,
)
from base_harness.errors import RevisionReadError
from base_harness.report.revision_view import _decode_json, _json_equal
from base_harness.run_db import MAX_EVENT, MAX_REPORT
from base_harness.settlement import canonical, digest


class ApprovalCandidateError(ValueError):
    """Fixed publication failure code for the caller's preparation boundary."""

    def __init__(self, code: str):
        self.code = code
        super().__init__(code)


@dataclass(frozen=True, slots=True, kw_only=True)
class ApprovalCandidateTrafficRow:
    run_id: str
    transaction_id: str
    worker_run_id: str
    created_at: str
    record_json: bytes
    intent_id: str = ""
    source: str = "tool"
    method: str = ""
    url: str = ""
    status_code: int | None = None


@dataclass(frozen=True, slots=True, kw_only=True)
class ApprovalPublicationCandidate:
    run: str
    revision: int
    previous_revision: int | None
    parent_id: str
    decision_id: str
    criteria: bytes
    criteria_hash: str
    cutoff: int
    frozen_supply: bytes
    traffic_rows: tuple[ApprovalCandidateTrafficRow, ...]
    decision_body: bytes
    metadata: bytes
    json_blob: bytes
    markdown_blob: bytes


def _validate_revision(candidate):
    previous = candidate.previous_revision
    revision = candidate.revision
    if (type(revision) is int and revision > 9999) or (type(previous) is int and previous >= 9999):
        raise ApprovalCandidateError("publication_revision_limit")
    if (
        type(revision) is not int or revision < 0
        or (previous is not None and (type(previous) is not int or previous < 0))
        or revision != (0 if previous is None else previous + 1)
    ):
        raise ApprovalCandidateError("publication_projection_mismatch")


def _decode_candidate_report(candidate):
    raw_meta = candidate.metadata
    if not isinstance(raw_meta, bytes) or len(raw_meta) > MAX_EVENT:
        raise ApprovalCandidateError("publication_metadata_invalid")
    meta, document = _decode_publication(
        candidate.run, candidate.revision, raw_meta, candidate.json_blob, candidate.markdown_blob,
    )
    if meta["decision_id"] != candidate.decision_id:
        raise ApprovalCandidateError("publication_metadata_invalid")
    _validate_report_timestamp(meta, document)
    return document


def _validate_report_timestamp(meta, document):
    generated_at = document.get("generated_at")
    if not isinstance(generated_at, str) or meta.get("created_at") != generated_at:
        raise ApprovalCandidateError("publication_metadata_invalid")
    try:
        if datetime.fromisoformat(generated_at).utcoffset() != timedelta(0):
            raise ValueError
    except ValueError as exc:
        raise ApprovalCandidateError("publication_metadata_invalid") from exc


def _validate_inline_supply(supply, kind, run):
    if (
        not isinstance(supply, dict) or supply.keys() != {"status", "items"}
        or supply["status"] not in ("complete", "partial", "unavailable")
        or not isinstance(items := supply["items"], list)
        or (supply["status"] == "unavailable" and items)
    ):
        raise _PublicPathMismatch
    keys = []
    for item in items:
        if not isinstance(item, dict) or item.keys() != {"id", "worker_run_id", "sha256", "data"}:
            raise _PublicPathMismatch
        identifier, worker, data = item["id"], item["worker_run_id"], item["data"]
        if (
            not isinstance(identifier, str) or not identifier
            or (worker is not None and (not isinstance(worker, str) or not worker))
            or not isinstance(data, dict)
            or "worker_run_id" not in data or data["worker_run_id"] != worker
            or data.get("run_id", run) != run
        ):
            raise _PublicPathMismatch
        if kind == "snapshot":
            if data.get("snapshot_id") != identifier:
                raise _PublicPathMismatch
        elif identifier != worker:
            raise _PublicPathMismatch
        encoded = canonical(data).encode()
        if len(encoded) > _TRAFFIC_RECORD_LIMIT or digest(encoded) != item["sha256"]:
            raise _PublicPathMismatch
        keys.append((identifier, worker or ""))
    if keys != sorted(set(keys)):
        raise _PublicPathMismatch
    return len(keys)


def _supply_references(supply, run):
    if (
        not isinstance(supply, dict)
        or supply.keys() != {"traffic", "snapshot", "worker_summary"}
        or len(canonical(supply).encode()) > 5 << 20
        or not isinstance(supply["traffic"], dict)
        or supply["traffic"].keys() != {"status", "items"}
    ):
        raise _PublicPathMismatch
    references = _traffic_references(supply)
    count = len(references) + sum(
        _validate_inline_supply(supply[kind], kind, run) for kind in ("snapshot", "worker_summary")
    )
    if count > _TRAFFIC_SUPPLY_LIMIT:
        raise _PublicPathMismatch
    return references


def _validate_supply(candidate, document):
    if not isinstance(candidate.frozen_supply, bytes):
        raise _PublicPathMismatch
    supply = _decode_json(candidate.frozen_supply)
    if (
        not _json_equal(supply, document.get("reviewed_evidence_supply"))
        or not isinstance(candidate.traffic_rows, tuple)
    ):
        raise _PublicPathMismatch
    references = _supply_references(supply, candidate.run)
    rows = []
    for row in candidate.traffic_rows:
        if (
            not isinstance(row, ApprovalCandidateTrafficRow)
            or not all(isinstance(value, str) for value in (
                row.run_id, row.transaction_id, row.worker_run_id, row.created_at, row.intent_id,
                row.source, row.method, row.url,
            ))
            or not isinstance(row.record_json, bytes)
            or (row.status_code is not None and type(row.status_code) is not int)
        ):
            raise _PublicPathMismatch
        rows.append((row.run_id, row.transaction_id, row.worker_run_id, row.record_json))
    _validate_traffic_rows(candidate.run, references, rows)


def validate_approval_publication_candidate(candidate: ApprovalPublicationCandidate | None) -> None:
    """Validate immutable inputs without opening SQLite or confirming approval."""
    if not isinstance(candidate, ApprovalPublicationCandidate):
        raise ApprovalCandidateError("publication_projection_mismatch")
    _validate_revision(candidate)
    blobs = (candidate.json_blob, candidate.markdown_blob)
    if any(isinstance(blob, bytes) and len(blob) > MAX_REPORT for blob in blobs):
        raise ApprovalCandidateError("publication_report_too_large")
    if not all(isinstance(blob, bytes) for blob in blobs):
        raise ApprovalCandidateError("publication_metadata_invalid")

    try:
        document = _decode_candidate_report(candidate)
        if (
            not isinstance(candidate.run, str) or not candidate.run
            or not isinstance(candidate.criteria, bytes)
            or not _sha256_text(candidate.criteria_hash)
            or digest(candidate.criteria) != candidate.criteria_hash
            or type(candidate.cutoff) is not int or candidate.cutoff < 0
            or not isinstance(candidate.decision_body, bytes)
        ):
            raise _PublicPathMismatch
        decision = _decode_json(candidate.decision_body)
        if canonical(decision).encode() != candidate.decision_body:
            raise _PublicPathMismatch
        _validate_decision_projection(
            candidate.run, candidate.revision, candidate.criteria_hash, candidate.cutoff,
            candidate.decision_id, candidate.parent_id, decision, document["settlement"],
        )
        _validate_work_projection(document, candidate.criteria, candidate.run, candidate.revision)
        _validate_supply(candidate, document)
        _validate_published_markdown(candidate.markdown_blob, decision, candidate.revision)
    except _PublicPathMismatch as exc:
        raise ApprovalCandidateError(exc.code) from exc
    except (RevisionReadError, RecursionError) as exc:
        raise ApprovalCandidateError("publication_projection_mismatch") from exc
