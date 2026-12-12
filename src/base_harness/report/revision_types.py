"""Value types shared by revision rendering and publication."""

from __future__ import annotations

from collections.abc import Mapping
from dataclasses import dataclass, field
from enum import StrEnum
from typing import Any

from base_harness.redaction import mask_record, mask_text, sanitize_output_text
from base_harness.types import freeze_mapping

REPORT_REVISION_SCHEMA_VERSION = "base-harness-report-rev-1"
REPORT_HISTORY_SCHEMA_VERSION = 1
REFERENCE_KEY = "reference"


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
