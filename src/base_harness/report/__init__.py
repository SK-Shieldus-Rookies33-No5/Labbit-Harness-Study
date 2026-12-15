"""실행 결과 보고서의 공개 인터페이스."""

from .docx_report import (
    export_run_dir_docx,
    render_report_docx,
    render_report_docx_from_payload,
)
from .html_report import (
    export_run_dir_html,
    render_report_html,
    render_report_html_from_payload,
)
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
from .summary import FindingsSummary, summarize_findings
from .writer import write_reports

__all__ = [
    "EvidenceBindingOutcome",
    "EvidenceBindingSpec",
    "FindingsSummary",
    "JsonReporter",
    "MarkdownReporter",
    "ReportHistory",
    "ReportRevisionMetadata",
    "ReportRevisionResult",
    "SafeHttpVulnerabilityRevalidator",
    "TrafficReporter",
    "VulnerabilityEvidenceOutcome",
    "VulnerabilityEvidenceStatus",
    "export_run_dir_docx",
    "export_run_dir_html",
    "load_report_history",
    "load_revalidation_history",
    "render_report_docx",
    "render_report_docx_from_payload",
    "render_report_html",
    "render_report_html_from_payload",
    "summarize_findings",
    "write_reports",
]
