"""실행 결과 보고서의 공개 인터페이스."""

from .json_reporter import JsonReporter
from .markdown_reporter import MarkdownReporter
from .reporter import (
    EvidenceBindingOutcome,
    EvidenceBindingSpec,
    ReportHistory,
    ReportRevisionMetadata,
    ReportRevisionResult,
    TrafficReporter,
    VulnerabilityEvidenceOutcome,
    VulnerabilityEvidenceStatus,
    load_report_history,
)
from .revalidation import SafeHttpVulnerabilityRevalidator, load_revalidation_history
from .writer import write_reports

__all__ = [
    "EvidenceBindingOutcome",
    "EvidenceBindingSpec",
    "JsonReporter",
    "MarkdownReporter",
    "ReportHistory",
    "ReportRevisionMetadata",
    "ReportRevisionResult",
    "SafeHttpVulnerabilityRevalidator",
    "TrafficReporter",
    "VulnerabilityEvidenceOutcome",
    "VulnerabilityEvidenceStatus",
    "load_report_history",
    "load_revalidation_history",
    "write_reports",
]
