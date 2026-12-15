"""Shared CLI job catalog, idempotent UI run starter, and loopback HTTP server."""

from __future__ import annotations

import argparse
import copy
import dataclasses
import fcntl
import hashlib
import ipaddress
import json
import os
import re
import shutil
import signal
import sqlite3
import stat
import tempfile
import threading
import time
from collections.abc import Callable, Mapping
from contextlib import contextmanager, suppress
from datetime import UTC, datetime
from http import HTTPStatus
from pathlib import Path
from types import MappingProxyType
from typing import Any
from urllib.parse import urlsplit
from uuid import uuid4

import httpx as httpx

from base_harness import (
    run_lock,
    ui_http,
    ui_job_config,
    ui_providers,
    ui_publications,
    worker_profiles,
)
from base_harness.app import Harness
from base_harness.checklist_pdf import ChecklistCatalog
from base_harness.config import (
    Approval,
    CredentialReference,
    HarnessConfig,
    PolicyConfig,
    RoleProviderConfigError,
    load_model_config,
    normalize_origin_from_url,
    read_experiment_env,
    read_xss_fire_public_base_url,
    ui_xss_browser_enabled,
)
from base_harness.engine import RunManager
from base_harness.errors import (
    ConfigError,
    EngineError,
    HarnessError,
    RevisionReadError,
    RunStateConflict,
    TrafficStoreBusy,
    _CancellationClosed,
)
from base_harness.judge_post_run import should_run_post_run_judge
from base_harness.planner.iterative import (
    FILE_DOWNLOAD_METADATA_KEY,
    FILE_DOWNLOAD_METADATA_VALUE,
)
from base_harness.policy.write_policy import (
    WritePolicyError,
    check_write_policy_accounts,
)
from base_harness.prompts import LEGACY_FULL, PromptError, normalize_prompt_layers
from base_harness.protocols import ModelClient
from base_harness.public_lineage import (
    project_state_rows,
    public_event_data,
    public_number,
)
from base_harness.read_runs import _read_traffic
from base_harness.redaction import sanitize_output, sanitize_output_text
from base_harness.run_db import NAME as RUN_DB_NAME
from base_harness.run_db import (
    RunDB,
    RunReportNotPublished,
    verified_revision_decision,
)
from base_harness.run_plan import (  # noqa: PLC2701
    CHECKLIST_CATALOG_FILE,
    CONTRACT_CATALOG_FILE,
    EFFECTIVE_CONFIG_NAME,
    BoundChecklist,
    ChecklistPdfSpec,
    ExperimentConfig,
    _validate_experiment,
    apply_auto_criteria,
    apply_contract_checks,
    apply_coverage_checks,
    auto_criteria_approval,
    backfill_provider_models,
    bind_checklist,
    coverage_metadata,
    effective_config,
    harness_config_for_selections,
    load_experiment,
    load_experiment_snapshot,
    publish_post_run_judge,
    require_oracle_profile,
    require_ptai_install,
    resolve_provider_selections,
    unknown_selected_profile_ids,
    unknown_worker_profile_ids,
    xss_browser_metadata,
)
from base_harness.scan_selection import encode_scan_profiles, selected_objective
from base_harness.settlement import CONTRACT_PRODUCER, COVERAGE_PRODUCER
from base_harness.tools.auth import AuthContextError, AuthContextStore
from base_harness.tools.builtin.xss.browser_runtime import playwright_browser_observer
from base_harness.traffic.asset_observations import LIMIT as ASSET_ROW_LIMIT
from base_harness.traffic.asset_observations import project_observations
from base_harness.traffic.page_snapshot import TrafficPageSnapshots
from base_harness.types import (
    PLANNER_GUIDANCE_METADATA_KEY,
    REVIEW_PROFILE_ID,
    ExplorationState,
    ObjectiveOutcome,
    ObjectiveSpec,
    RunLifecycleStatus,
    RunSnapshot,
    ScopeSpec,
    StopReason,
)
from base_harness.ui_attachments import (
    NO_ATTACHMENTS,
    AttachmentReservation,
    Attachments,
    is_pdf_fingerprint,
)
from base_harness.ui_config_files import _ID_RE, UiJobApiError, _validate_id, staged_json
from base_harness.ui_document_analysis import DocumentAnalysis, load_analysis_provider
from base_harness.ui_node_trace import TraceReadError, read_judge_summary, read_node_trace
from base_harness.ui_pdf import (
    PdfAnalysisError,
    PdfParser,
    pdf_start_error,
)
from base_harness.ui_publications import _MAX_EXPORT_BYTES as _MAX_EXPORT_BYTES
from base_harness.ui_start_store import _now_iso as _now_iso
from base_harness.ui_start_store import _StartStore as _StartStore

# Compatibility exports for the original UI module.
BaseHTTPRequestHandler = ui_http.BaseHTTPRequestHandler
MAX_ANALYSIS_REQUEST_BYTES = ui_http.MAX_ANALYSIS_REQUEST_BYTES
MAX_START_BYTES = ui_http.MAX_START_BYTES
ThreadingHTTPServer = ui_http.ThreadingHTTPServer
_ANALYZE_RE = ui_http._ANALYZE_RE
_ASSET_OBSERVATIONS_RE = ui_http._ASSET_OBSERVATIONS_RE
_CLIENT_GONE = ui_http._CLIENT_GONE
_JOB_DETAIL_RE = ui_http._JOB_DETAIL_RE
_JOB_START_RE = ui_http._JOB_START_RE
_MAX_BODY_BYTES = ui_http._MAX_BODY_BYTES
_PROVIDER_DETAIL_RE = ui_http._PROVIDER_DETAIL_RE
_PROVIDER_KEY_RE = ui_http._PROVIDER_KEY_RE
_RUN_CANCEL_RE = ui_http._RUN_CANCEL_RE
_RUN_DETAIL_RE = ui_http._RUN_DETAIL_RE
_RUN_EVENTS_RE = ui_http._RUN_EVENTS_RE
_RUN_JUDGE_SUMMARY_RE = ui_http._RUN_JUDGE_SUMMARY_RE
_RUN_NODE_TRACE_RE = ui_http._RUN_NODE_TRACE_RE
_RUN_PAUSE_RE = ui_http._RUN_PAUSE_RE
_RUN_PERMS_RE = ui_http._RUN_PERMS_RE
_RUN_PUBLISHED_RE = ui_http._RUN_PUBLISHED_RE
_RUN_RECOVERY_RE = ui_http._RUN_RECOVERY_RE
_RUN_RECOVER_RE = ui_http._RUN_RECOVER_RE
_RUN_REVISIONS_RE = ui_http._RUN_REVISIONS_RE
_RUN_STATE_RE = ui_http._RUN_STATE_RE
_START_LOOKUP_RE = ui_http._START_LOOKUP_RE
_UiJobHTTPServer = ui_http._UiJobHTTPServer
_UiJobHandler = ui_http._UiJobHandler
_WORKER_PROFILE_DETAIL_RE = ui_http._WORKER_PROFILE_DETAIL_RE
_XSS_ARTIFACT_RE = ui_http._XSS_ARTIFACT_RE
_XSS_CREDENTIALS_RE = ui_http._XSS_CREDENTIALS_RE
_XSS_CREDENTIAL_RE = ui_http._XSS_CREDENTIAL_RE
_XSS_FIRES_RE = ui_http._XSS_FIRES_RE
_XSS_FIRE_ID = ui_http._XSS_FIRE_ID
_XSS_FIRE_RE = ui_http._XSS_FIRE_RE
_XSS_PROBES_RE = ui_http._XSS_PROBES_RE
_XSS_RUN_ID = ui_http._XSS_RUN_ID
_unique_json_object = ui_http._unique_json_object
parse_qs = ui_http.parse_qs

CHECKLIST_TARGET_KINDS = ui_job_config.CHECKLIST_TARGET_KINDS
CONTEXT_MODES = ui_job_config.CONTEXT_MODES
CONTEXT_MODE_LEGACY = ui_job_config.CONTEXT_MODE_LEGACY
ChecklistPdfError = ui_job_config.ChecklistPdfError
ExperimentError = ui_job_config.ExperimentError
MASKED_PATH = ui_job_config.MASKED_PATH
PENTEST_ORACLE_TOOL = ui_job_config.PENTEST_ORACLE_TOOL
REQUIRED_WORK_UNSUPPORTED = ui_job_config.REQUIRED_WORK_UNSUPPORTED
SCAN_PROFILE_IDS = ui_job_config.SCAN_PROFILE_IDS
WORKER_PROFILE_ID_RE = ui_job_config.WORKER_PROFILE_ID_RE
_CHECKLIST_START_REFUSAL = ui_job_config._CHECKLIST_START_REFUSAL
_DECLARATION_FIELDS = ui_job_config._DECLARATION_FIELDS
_EXPERIMENT_TOP_FIELDS = ui_job_config._EXPERIMENT_TOP_FIELDS
_GUIDANCE_PROFILE_OF = ui_job_config._GUIDANCE_PROFILE_OF
_INVALID_DEFINITION_MESSAGE = ui_job_config._INVALID_DEFINITION_MESSAGE
_JOB_LOCK_WAIT_S = ui_job_config._JOB_LOCK_WAIT_S
_JSON_PATH_TOP_RE = ui_job_config._JSON_PATH_TOP_RE
_MASKED_MARKER_RE = ui_job_config._MASKED_MARKER_RE
_REQUIRES_FOR_DECLARATION_RE = ui_job_config._REQUIRES_FOR_DECLARATION_RE
_REQUIRES_FOR_GUIDANCE_RE = ui_job_config._REQUIRES_FOR_GUIDANCE_RE
_ROUTE_FIELDS = ui_job_config._ROUTE_FIELDS
_SHA256_HEX_RE = ui_job_config._SHA256_HEX_RE
_SQLMAP_SCAN_KEYS = ui_job_config._SQLMAP_SCAN_KEYS
_UNREADABLE_DEFINITION_MESSAGE = ui_job_config._UNREADABLE_DEFINITION_MESSAGE
_checklist_issue = ui_job_config._checklist_issue
_default_sqlmap_path = ui_job_config._default_sqlmap_path
_edit_guards = ui_job_config._edit_guards
_enforce_edit_guards = ui_job_config._enforce_edit_guards
_invalid_job = ui_job_config._invalid_job
_job_revision = ui_job_config._job_revision
_merge_context_mode = ui_job_config._merge_context_mode
_merge_coverage_checks = ui_job_config._merge_coverage_checks
_merge_file_download = ui_job_config._merge_file_download
_merge_judge_provider = ui_job_config._merge_judge_provider
_merge_worker_scope = ui_job_config._merge_worker_scope
_output_is_custom = ui_job_config._output_is_custom
_parse_experiment_json = ui_job_config._parse_experiment_json
_private_tools_is_custom = ui_job_config._private_tools_is_custom
_public_config_error = ui_job_config._public_config_error
_reject_masked_strings = ui_job_config._reject_masked_strings
_resolve_stored_path = ui_job_config._resolve_stored_path
_route_issue = ui_job_config._route_issue
_scope_is_checkbox_representable = ui_job_config._scope_is_checkbox_representable
checklist_path_parts = ui_job_config.checklist_path_parts
public_job_summary = ui_job_config.public_job_summary

APPROVAL_WORKFLOW_VERSION = ui_publications.APPROVAL_WORKFLOW_VERSION
EngineStopReason = ui_publications.EngineStopReason
MAX_EVENT = ui_publications.MAX_EVENT
MAX_REPORT = ui_publications.MAX_REPORT
REPORT_REVISION_SCHEMA_VERSION = ui_publications.REPORT_REVISION_SCHEMA_VERSION
read_verified_approval_revision = ui_publications.read_verified_approval_revision
validate_v2_publication_markdown = ui_publications.validate_v2_publication_markdown
verified_archive_report = ui_publications.verified_archive_report

# Read-only discovery of CLI runs (`run-jobs-server --cli-runs-dir`). Only the "local" principal
# sees them; every scanned directory level is capped so a huge or hostile tree cannot stall a read.
_CLI_RUN_OWNER = "local"
_CLI_RUN_SOURCE = "cli"
_CLI_EXPERIMENTS_DIR = "experiments"
_CLI_SCAN_ENTRY_LIMIT = 2048
_CLI_RUN_LIMIT = 1000
# Interrupted is inferred by the reader when a writer exits without settling the archive.
_INTERRUPTED_STATUS = "interrupted"
_INTERRUPTED_STOP_REASON = "process_terminated"
# Preserve the legacy CLI display for archives created before the writer lock existed.
_CLI_STALE_SECONDS = 1800
_CLI_ARCHIVE_FILES = ("", "-wal", "-shm")
# Statuses an engine reports while its run is still open.
_ACTIVE_LIFECYCLE = frozenset({
    RunLifecycleStatus.QUEUED.value,
    RunLifecycleStatus.RUNNING.value,
    RunLifecycleStatus.PAUSE_REQUESTED.value,
    RunLifecycleStatus.PAUSED.value,
    RunLifecycleStatus.CANCEL_REQUESTED.value,
})
_TERMINAL_SNAPSHOT_STATUSES = frozenset({
    RunLifecycleStatus.COMPLETED.value,
    RunLifecycleStatus.CANCELLED.value,
    RunLifecycleStatus.FAILED.value,
    _INTERRUPTED_STATUS,
})
_EFFECTIVE_CONFIG_MAX_BYTES = 256 * 1024
# The permission-review sidecar of any run (UI-registered or CLI) is read at most this large.
_PERMISSION_REVIEW_NAME = ".permission-review.jsonl"
_PERMISSION_REVIEW_MAX_BYTES = 2 * 1024 * 1024
_START_REQ_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._-]{7,63}$")
_MAX_PERMISSION_EVENTS = 5_000
_MAX_TRACE_EVENTS = 20_000
_MAX_RUN_API_KEY_BYTES = 4_096
_MAX_SAFE_INTEGER = 9_007_199_254_740_991
_VALID_PUBLIC_ID = re.compile(r"^[A-Za-z0-9_-]{0,64}$")
_VALID_EVENT_NAME = re.compile(r"^[a-z][a-z0-9_]{0,63}$")

_XSS_CREDENTIAL_ID_RE = re.compile(r"^[a-z][a-z0-9_-]{0,31}$")
_MAX_XSS_CREDENTIALS_PER_JOB = 4
_RUNTIME_PROFILE_IDS = frozenset({
    "general", "bola_idor", "sqli_proof", "sqli_exposure", "capture_graph_review",
    "document_summary", "document_comparison", "file_download_proof", "xss_proof",
    # Named by the runtime: the comparison arm (default exclusion) and the proxy wiring.
    *worker_profiles.STANDALONE_PROFILE_IDS, *worker_profiles.SANDBOX_PROXY_PROFILE_IDS,
})
_PROFILE_PAYLOAD_KEYS = frozenset(
    {"id", "allowed_tools", "private_tools", "skill_paths", "selection", "prompt_layers",
     "group"}
)
_IMMUTABLE_PROFILE_IDS = frozenset({
    "bola_idor", "sqli_proof", "capture_graph_review", "document_summary", "document_comparison",
    "xss_proof", "general",
})
_MAX_XSS_ARTIFACT_RESPONSE = 16 * 1024 * 1024


class _SidecarUnreadable(Exception):
    """A run-folder sidecar exists but cannot be read safely (see `_read_bounded_sidecar`)."""


def _read_bounded_sidecar(run_dir: Path, name: str, max_bytes: int) -> bytes | None:
    """Bytes of `run_dir/name`, or None when no such entry exists.

    The file is opened without following a final symlink (and non-blocking, so a FIFO cannot
    stall the request), must be a regular file of at most `max_bytes`, and must still resolve
    to a direct child of `run_dir`. Anything else (a symlink, a FIFO or directory, an oversized
    file, a read error, a path that escapes `run_dir`) raises `_SidecarUnreadable`.
    """
    path = run_dir / name
    flags = os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0) | getattr(os, "O_NONBLOCK", 0)
    try:
        fd = os.open(path, flags)
    except FileNotFoundError:
        if os.path.lexists(path):
            raise _SidecarUnreadable(name) from None
        return None
    except OSError as exc:
        raise _SidecarUnreadable(name) from exc
    try:
        info = os.fstat(fd)
        if not stat.S_ISREG(info.st_mode) or info.st_size > max_bytes:
            raise _SidecarUnreadable(name)
        if path.resolve(strict=True) != run_dir.resolve(strict=True) / name:
            raise _SidecarUnreadable(name)
        chunks: list[bytes] = []
        remaining = max_bytes + 1
        while remaining > 0:
            chunk = os.read(fd, remaining)
            if not chunk:
                break
            chunks.append(chunk)
            remaining -= len(chunk)
    except (OSError, RuntimeError) as exc:
        raise _SidecarUnreadable(name) from exc
    finally:
        os.close(fd)
    raw = b"".join(chunks)
    if len(raw) > max_bytes:
        raise _SidecarUnreadable(name)
    return raw


def _read_effective_objective(run_dir: Path) -> str:
    """Objective from `run_dir/experiment.effective.json`, or "" when it cannot be read safely.

    Read through `_read_bounded_sidecar` (no final symlink, non-blocking, regular file of at
    most 256 KiB, direct child of `run_dir`). CLI run folders are not written by this server,
    so nothing in them is trusted beyond those checks.
    """
    try:
        raw = _read_bounded_sidecar(run_dir, EFFECTIVE_CONFIG_NAME, _EFFECTIVE_CONFIG_MAX_BYTES)
        if raw is None:
            return ""
        data = json.loads(raw.decode("utf-8"))
    except (_SidecarUnreadable, ValueError, RecursionError):
        return ""
    objective = data.get("objective") if isinstance(data, dict) else None
    return objective if isinstance(objective, str) else ""


class _RunDenied(Exception):
    """The start authorizer or an operator refused the run (HTTP 403 with `code`)."""

    def __init__(self, code: str, message: str) -> None:
        super().__init__(code)
        self.code = code
        self.message = message


@dataclasses.dataclass(frozen=True)
class _PreparedRun:
    """What `UiJobService._prepare_run` built; nothing of it is on disk yet."""

    cfg: ExperimentConfig
    spec: ObjectiveSpec
    harness: Harness
    model: Any
    judge_model: Any
    effective_bytes: bytes
    checklist: BoundChecklist | None = None

    @property
    def effective_sha256(self) -> str:
        return hashlib.sha256(self.effective_bytes).hexdigest()


def _judge_after_run(judge_model: Any, *, judge_on_cancel: bool = False) -> dict[str, Any]:
    """The `after_run` keyword that publishes the opt-in post-run judge, or none.

    `judge_on_cancel` is `run-plan --judge-on-cancel` (Iter69): a cancelled run with evidence is
    judged too. Off by default, as on the command line.
    """
    if judge_model is None:
        return {}

    def judge_published_run(result, directory):
        if should_run_post_run_judge(result, judge_model, allow_cancelled=judge_on_cancel):
            publish_post_run_judge(directory, result.run_id, judge_model)

    return {"after_run": judge_published_run}


# Keys `effective_config` derives from the configuration (resolved provider routes, output
# directory, the source path, approval modes); everything else is `ExperimentConfig.to_dict()`.
_EFFECTIVE_DERIVED_KEYS = frozenset({
    "output", "source", "run_id", "permission_approval", "criteria_approval",
    "provider_selections", "provider_selection", "provider_file", "planner_provider_file",
    "worker_provider_file", "judge_provider_file", "worker_profile_provider_files",
    "worker_profile_provider_selections", "worker_profile_provider_overridden_by_cli",
})


def _drop_generated_criteria(document: dict[str, Any]) -> None:
    """Remove the criterion rules a start generated, so `_prepare_run` generates them again.

    A start applies `coverage_checks` (one `coverage_ledger` rule per check) and
    `auto_criteria` (the whole criterion) before it writes the record, but the declaration
    validator refuses both in a declared `criteria`. Nothing is trusted by this step: the
    caller renders the record again from the regenerated configuration and compares bytes,
    and the store compares the effective, spec-shape and criteria digests, so a changed
    `criteria` still refuses. Rules of any other producer stay declared criteria.
    """
    criteria = document.get("criteria")
    if not isinstance(criteria, dict):
        return
    if document.get("auto_criteria") is True:
        # `auto_criteria` cannot be declared with `criteria`: the whole criterion is generated.
        del document["criteria"]
        return
    rules = criteria.get("rules")
    generated_producers: set[str] = set()
    if "coverage_checks" in document:
        generated_producers.add(COVERAGE_PRODUCER)
    if "contract_checks" in document:
        generated_producers.add(CONTRACT_PRODUCER)
    if not generated_producers or not isinstance(rules, list):
        return
    kept = [
        rule for rule in rules
        if not (isinstance(rule, dict) and rule.get("producer") in generated_producers)
    ]
    if kept or set(criteria) - {"rules", "selection"} or criteria.get("selection") != "unique":
        document["criteria"] = {**criteria, "rules": kept}
    else:
        # No declared rule and the default selection: the job declared no `criteria`.
        del document["criteria"]


_CHECKLIST_CATALOG_MAX_BYTES = 4 * 1024 * 1024
_CHECKLIST_ERR_CODE_RE = re.compile(r"\b(checklist_pdf_[a-z0-9_]+)\b")


def _bind_ui_checklist(cfg: ExperimentConfig) -> BoundChecklist | None:
    """Bind `cfg.checklist_pdf` using run-plan's exact reader without leaking host paths."""
    if cfg.checklist_pdf is None:
        return None
    try:
        return bind_checklist(cfg)
    except ExperimentError as exc:
        text = str(exc)
        for prefix in (f"{cfg.source}: ", f"{cfg.source.resolve()}: "):
            if text.startswith(prefix):
                text = text[len(prefix):]
                break
        match = _CHECKLIST_ERR_CODE_RE.search(text)
        code = match.group(1) if match else "invalid_checklist_pdf"
        raise UiJobApiError(
            HTTPStatus.BAD_REQUEST, code, sanitize_output_text(text)
        ) from None


def _bound_checklist_from_recovery(run_dir: Path, raw_summary: Any) -> BoundChecklist:
    """Rebuild and verify a run's bound checklist from `checklist_catalog.json`."""
    if not isinstance(raw_summary, dict):
        raise ValueError("invalid checklist_pdf summary")
    source = raw_summary.get("source")
    if source not in ("config", "cli"):
        raise ValueError("invalid checklist_pdf source")
    raw_catalog = _read_bounded_sidecar(
        run_dir, CHECKLIST_CATALOG_FILE, _CHECKLIST_CATALOG_MAX_BYTES
    )
    if raw_catalog is None:
        raise ValueError("checklist catalog sidecar is missing")
    parsed = json.loads(raw_catalog.decode("utf-8"))
    catalog = ChecklistCatalog.from_dict(parsed)
    bound = BoundChecklist(catalog, source)
    if bound.summary() != raw_summary:
        raise ValueError("checklist catalog summary mismatch")
    return bound


def _config_from_effective_record(
    raw: bytes, run_id: str, *, run_dir: Path | None = None
) -> tuple[ExperimentConfig, Any, BoundChecklist | None]:
    """ENH-06 (3.6): the configuration a UI run started with, rebuilt from its effective record.

    The record is non-secret, so no key comes from it. Provider routes are taken back as the
    resolved files the record names for its `config` selections; an `env` selection stays
    with the environment of this process. The caller proves the rebuild by rendering the record
    again and comparing bytes. Raises `ValueError` or `ConfigError` for a record that is not
    a UI run's record.
    """
    data = json.loads(raw.decode("utf-8"))
    if not isinstance(data, dict) or data.get("run_id") != run_id:
        raise ValueError("effective record does not belong to this run")
    source = data.get("source")
    if not isinstance(source, str) or not source:
        raise ValueError("effective record has no source")
    document = {k: v for k, v in data.items() if k not in _EFFECTIVE_DERIVED_KEYS}
    bound_checklist: BoundChecklist | None = None
    raw_checklist = document.get("checklist_pdf")
    if isinstance(raw_checklist, dict) and "catalog_digest" in raw_checklist:
        if run_dir is None:
            raise ValueError("checklist_pdf recovery requires run_dir")
        bound_checklist = _bound_checklist_from_recovery(run_dir, raw_checklist)
        del document["checklist_pdf"]
    selections = data.get("provider_selections")
    for role in ("planner", "worker"):
        entry = selections.get(role) if isinstance(selections, dict) else None
        if isinstance(entry, dict) and entry.get("source") == "config" and entry.get("file"):
            document[f"{role}_provider_file"] = entry["file"]
    if data.get("judge_provider_file") is not None:
        document["judge_provider_file"] = data["judge_provider_file"]
    if data.get("worker_profile_provider_files"):
        document["worker_profile_provider_files"] = data["worker_profile_provider_files"]
    _drop_generated_criteria(document)
    raw_document = json.loads(json.dumps(document))
    cfg = _validate_experiment(Path(source), document)
    if bound_checklist is not None:
        # Preserve key position in `cfg.to_dict()` so `effective_config(..., checklist=...)`
        # renders byte-identical JSON to the original start record; `_prepare_run` never opens it.
        cfg = dataclasses.replace(
            cfg,
            checklist_pdf=ChecklistPdfSpec(
                declared=bound_checklist.catalog.source_name,
                target_kind=raw_checklist["target_kind"],
            ),
        )
    return cfg, raw_document, bound_checklist


_PUBLIC_STOP_REASONS = frozenset(reason.value for reason in StopReason)


def _public_id(value: Any) -> str:
    return value if isinstance(value, str) and _VALID_PUBLIC_ID.fullmatch(value) else ""


def _public_stop_reason(reason: Any) -> str:
    raw = reason.value if hasattr(reason, "value") else str(reason)
    return raw if raw in _PUBLIC_STOP_REASONS else ""


def _project_public_state(state: ExplorationState, run_id: str) -> dict[str, Any]:
    if state.run_id != run_id:
        raise UiJobApiError(
            HTTPStatus.UNPROCESSABLE_ENTITY,
            "state_identity_mismatch",
            "run state identity mismatch",
        )
    nodes, edges, summaries = project_state_rows(
        state, public_id=_public_id, stop_reason=_public_stop_reason
    )
    return {
        "run_id": run_id,
        "nodes": nodes,
        "edges": edges,
        "summaries": summaries,
    }


def list_jobs(experiments_dir: Path) -> list[dict[str, Any]]:
    """Return secret-free summaries of all valid experiment-1 CLI jobs in `experiments_dir`."""
    root = experiments_dir.resolve()
    if not root.is_dir():
        return []
    items: list[dict[str, Any]] = []
    for path in sorted(root.iterdir()):
        if path.is_symlink() or not path.is_file() or path.suffix != ".json":
            continue
        job_id = path.stem
        if ".." in job_id or _ID_RE.fullmatch(job_id) is None:
            continue
        try:
            cfg = load_experiment(path)
        except (ConfigError, OSError, ValueError):
            continue
        items.append(public_job_summary(job_id, cfg))
    return items


def load_job(experiments_dir: Path, job_id: str) -> ExperimentConfig:
    """Load a single CLI job definition by `job_id` without exposing host paths."""
    return load_job_snapshot(experiments_dir, job_id)[0]


def load_job_snapshot(experiments_dir: Path, job_id: str) -> tuple[ExperimentConfig, Any]:
    """`load_job` plus the raw parsed document from the SAME single read of the job file."""
    safe_id = _validate_id(job_id, _ID_RE, "job_id")
    root = experiments_dir.resolve()
    path = root / f"{safe_id}.json"
    if path.is_symlink() or not path.is_file() or path.parent.resolve() != root:
        raise UiJobApiError(HTTPStatus.NOT_FOUND, "job_not_found", "job definition not found")
    try:
        return load_experiment_snapshot(path)
    except (ConfigError, OSError, ValueError) as exc:
        raise UiJobApiError(
            HTTPStatus.UNPROCESSABLE_ENTITY, "invalid_job_config", "job definition is invalid"
        ) from exc


# Keep the original provider import surface.
_DEFAULT_PROVIDER_PROBES = ui_providers._DEFAULT_PROVIDER_PROBES
_FILE_ONLY_FAILOVER = ui_providers._FILE_ONLY_FAILOVER
_FILE_ONLY_REPLAY = ui_providers._FILE_ONLY_REPLAY
_MAX_PROVIDER_APPROVAL_BYTES = ui_providers._MAX_PROVIDER_APPROVAL_BYTES
_PRIVATE_PROVIDER_NETWORKS = ui_providers._PRIVATE_PROVIDER_NETWORKS
_atomic_write_json = ui_providers._atomic_write_json
_catalog_key_env = ui_providers._catalog_key_env
_check_private_file = ui_providers._check_private_file
_confirm_provider_probe = ui_providers._confirm_provider_probe
_provider_probe_approvals = ui_providers._provider_probe_approvals
_provider_probe_pair = ui_providers._provider_probe_pair
_provider_summary = ui_providers._provider_summary
_resolve_ui_provider_relpath = ui_providers._resolve_ui_provider_relpath
_resolve_worker_profile_provider_files = ui_providers._resolve_worker_profile_provider_files
_ValidationEnv = ui_providers._ValidationEnv
delete_provider = ui_providers.delete_provider


# Resolve the existing UI hooks at call time for callers that override them.
def list_providers(providers_dir: Path) -> list[dict[str, Any]]:
    return ui_providers.list_providers(
        providers_dir, read_env=read_experiment_env, load_config=load_model_config
    )


def get_provider(providers_dir: Path, provider_id: str) -> dict[str, Any]:
    return ui_providers.get_provider(
        providers_dir, provider_id, read_env=read_experiment_env, load_config=load_model_config
    )


def _approve_provider_probe(payload: Mapping[str, Any], path: Path) -> dict[str, bool]:
    return ui_providers._approve_provider_probe(payload, path, confirm=_confirm_provider_probe)


def _provider_models(
    payload: Mapping[str, Any], approvals_file: Path, *, key_override: str | None = None,
) -> dict[str, list[str]]:
    return ui_providers._provider_models(
        payload, approvals_file, key_override=key_override, read_env=read_experiment_env
    )


def save_provider(
    providers_dir: Path,
    provider_id: str,
    payload: Mapping[str, Any],
    *,
    create_only: bool,
    runtime_keys: dict[str, str] | None = None,
) -> dict[str, Any]:
    """Validate and atomically write a strict provider-1 JSON file (no secret values)."""
    return ui_providers.save_provider(
        providers_dir, provider_id, payload, create_only=create_only, runtime_keys=runtime_keys,
        read_env=read_experiment_env, load_config=load_model_config,
    )


def provider_catalog_ids(providers_dir: Path) -> frozenset[str]:
    """IDs the jobs catalog offers (the same validation as `list_providers`)."""
    return frozenset(item["provider_id"] for item in list_providers(providers_dir))


def _job_lock(experiments_dir: Path, job_id: str):
    return ui_job_config._job_lock(experiments_dir, job_id, wait_s=_JOB_LOCK_WAIT_S)


def read_job_snapshot(experiments_dir: Path, job_id: str) -> tuple[ExperimentConfig, str]:
    return ui_job_config.read_job_snapshot(experiments_dir, job_id, read_doc=_read_job_snapshot_doc)


def _read_job_snapshot_doc(
    experiments_dir: Path, job_id: str
) -> tuple[ExperimentConfig, str, dict[str, Any]]:
    return ui_job_config._read_job_snapshot_doc(
        experiments_dir, job_id, snapshot=_snapshot_with_doc
    )


def _snapshot_of(path: Path) -> tuple[ExperimentConfig, str]:
    return ui_job_config._snapshot_of(path, snapshot=_snapshot_with_doc)


def _snapshot_with_doc(path: Path) -> tuple[ExperimentConfig, str, dict[str, Any]]:
    """Like `_snapshot_of`, plus the raw stored document parsed from the same bytes."""
    return ui_job_config._snapshot_with_doc(path, validate=_validate_experiment)


def save_job(
    experiments_dir: Path,
    providers_dir: Path,
    job_id: str,
    payload: Mapping[str, Any],
    *,
    create_only: bool,
) -> dict[str, Any]:
    return ui_job_config.save_job(
        experiments_dir, providers_dir, job_id, payload, create_only=create_only,
        lock=_job_lock, save_locked=_save_job_locked,
    )


def _save_job_locked(
    exp_root: Path,
    providers_dir: Path,
    safe_id: str,
    target: Path,
    payload: Mapping[str, Any],
    *,
    create_only: bool,
) -> dict[str, Any]:
    return ui_job_config._save_job_locked(
        exp_root, providers_dir, safe_id, target, payload, create_only=create_only,
        load_config=load_experiment, catalog_ids=provider_catalog_ids,
    )


def _resolve_runtime_objective(cfg: ExperimentConfig) -> str:
    """UI objectives can use the public target URL. Environment references stay literal."""
    base_url = cfg.target.base_url.rstrip("/")
    return selected_objective(cfg.objective.replace("{base_url}", base_url), cfg.scan_profiles)


def _credential_in_job_scope(
    origin: str | None, policy: PolicyConfig, *, allow_originless: bool,
) -> bool:
    if origin is None:
        return allow_originless
    return policy.url_scope_error("origin", origin + "/") is None


def _job_login_credentials(
    operator_credentials: Mapping[str, CredentialReference],
    job_credentials: Mapping[str, CredentialReference],
    allowed_hosts: tuple[str, ...],
    *,
    allow_originless: bool = False,
) -> dict[str, CredentialReference]:
    """Return the run's `login_credentials`: operator env references plus job-scoped ones.

    Operator references come from `HARNESS_CREDENTIAL_<ID>` + `_USER` (and optional
    `_ORIGIN`) via `HarnessConfig.from_env`. A UI job's hosts are chosen by the caller,
    so by default an operator reference is offered only when its `_ORIGIN` is set and
    passes the same scope check the UI-entered references use (fail closed). An unbound
    reference (`origin is None`) is offered only when the operator opted in with
    `allow_originless`. Job-scoped references win on the same `credential_id`.
    """
    policy = PolicyConfig(allowed_hosts=allowed_hosts)
    in_scope = {
        credential_id: ref
        for credential_id, ref in operator_credentials.items()
        if _credential_in_job_scope(ref.origin, policy, allow_originless=allow_originless)
    }
    return {**in_scope, **job_credentials}


def _prepare_worker_auth(cfg: ExperimentConfig) -> tuple[str, str, str] | None:
    if cfg.auth_header is None:
        return None
    value = read_experiment_env(cfg.auth_header.value_env)
    if not value or any(ord(c) < 32 or ord(c) > 126 for c in value):
        raise UiJobApiError(
            HTTPStatus.BAD_REQUEST,
            "invalid_worker_auth",
            "declared auth_header environment value is missing or invalid",
        )
    parts = urlsplit(cfg.target.base_url)
    origin = f"{parts.scheme}://{parts.netloc}"
    try:
        AuthContextStore().register(
            "experiment_auth", origin=origin, headers={cfg.auth_header.name: value}
        )
    except AuthContextError as exc:
        raise UiJobApiError(
            HTTPStatus.BAD_REQUEST, "invalid_worker_auth", "invalid worker authentication"
        ) from exc
    return (cfg.auth_header.name, value, origin)


def _serialize_ui_snapshot(
    snap: RunSnapshot,
    *,
    job_id: str,
    public_objective: str,
    settlement_missing: bool,
) -> dict[str, Any]:
    is_terminal = snap.status in (
        RunLifecycleStatus.COMPLETED,
        RunLifecycleStatus.CANCELLED,
        RunLifecycleStatus.FAILED,
    )
    outcome = snap.objective_outcome.value if snap.objective_outcome is not None else None
    if snap.status is RunLifecycleStatus.COMPLETED and snap.settlement is None:
        outcome = ObjectiveOutcome.INCOMPLETE.value
        settlement_missing = True
    payload = {
        "run_id": snap.run_id,
        "job_id": job_id,
        "status": snap.status.value,
        "is_terminal": is_terminal,
        "stop_reason": snap.stop_reason.value if snap.stop_reason is not None else None,
        "objective_outcome": outcome,
        "settlement_missing": settlement_missing,
        "objective": sanitize_output_text(public_objective),
        "started_at": snap.started_at,
        "ended_at": snap.ended_at,
        "last_event_seq": snap.last_event_seq,
        "paused_seconds": snap.paused_seconds,
    }
    return sanitize_output(payload)


class UiJobService:
    """Coordinates CLI job definitions, idempotent UI starts, ownership, and read queries."""

    def __init__(
        self,
        *,
        experiments_dir: Path,
        out_dir: Path,
        providers_dir: Path | None = None,
        state_dir: Path | None = None,
        model_factory: Callable[[ExperimentConfig], ModelClient] | None = None,
        start_authorizer: Callable[[str, str, ExperimentConfig], tuple[bool, str]] | None = None,
        permission_reviewer: Callable[..., Any] | None = None,
        auto_approve_in_scope: bool = False,
        judge_on_cancel: bool = False,
        allow_originless_env_credentials: bool = False,
        receipt_public_key: bytes | None = None,
        analysis_provider_file: Path | None = None,
        cli_runs_dir: Path | None = None,
    ) -> None:
        self._experiments_dir = experiments_dir.resolve()
        # Opt-in: None keeps CLI runs invisible. The root is re-resolved strictly on every scan, so
        # a folder created (or replaced) after startup is judged by what is on disk at read time.
        self._cli_runs_dir = cli_runs_dir.absolute() if cli_runs_dir is not None else None
        self._providers_dir = (
            providers_dir.resolve()
            if providers_dir is not None
            else (self._experiments_dir.parent / "providers").resolve()
        )
        self._out_dir = out_dir.resolve()
        resolved_state = state_dir.resolve() if state_dir is not None else self._out_dir
        self._pdf_parser = PdfParser()
        self._document_analysis = (
            DocumentAnalysis(load_analysis_provider(
                analysis_provider_file,
                (self._providers_dir, self._experiments_dir, self._out_dir, resolved_state),
            ))
            if analysis_provider_file is not None else None
        )
        self._out_dir.mkdir(parents=True, exist_ok=True)
        self._store = _StartStore(resolved_state / "ui_job_starts.sqlite3")
        self._deferred_starts: set[tuple[str, str]] = set()
        self._lock_fd: int | None = None
        lock_path = resolved_state / ".ui_jobs.lock"
        fd = os.open(lock_path, os.O_CREAT | os.O_RDWR, 0o600)
        try:
            fcntl.flock(fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
        except OSError:
            os.close(fd)
        else:
            self._lock_fd = fd
            try:
                for row in self._store.interrupted_starts():
                    if self._reconcile_start(row) is not None:
                        self._deferred_starts.add((row["owner"], row["start_request_id"]))
            except BaseException:
                os.close(fd)
                raise
        self._model_factory = model_factory
        self._xss_browser_observer = (
            playwright_browser_observer
            if ui_xss_browser_enabled()
            else None
        )
        self._start_authorizer = start_authorizer
        self._snapshot_cache_lock = threading.Lock()
        self._snapshot_cache: dict[tuple[Any, ...], dict[str, Any]] = {}
        self._permission_reviewer = permission_reviewer
        self._auto_approve_in_scope = auto_approve_in_scope
        self._judge_on_cancel = judge_on_cancel
        # Operator opt-in: offer env login references without `_ORIGIN` to any job's hosts.
        self._allow_originless_env_credentials = allow_originless_env_credentials
        self._receipt_public_key = receipt_public_key
        self._lock = threading.RLock()
        self._admission = threading.Condition(self._lock)
        self._in_flight = 0
        self._shutdown_complete = False
        self._managers: dict[str, RunManager] = {}
        self._provider_keys: dict[str, str] = {}
        self._xss_credentials: dict[tuple[str, str, str], CredentialReference] = {}
        self._xss_bearer_credentials: dict[tuple[str, str, str], CredentialReference] = {}
        self._harnesses: dict[str, Harness] = {}
        self._closed = False

    def close(self) -> None:
        with self._admission:
            if self._closed:
                self._admission.wait_for(lambda: self._shutdown_complete)
                return
            self._closed = True
            self._admission.wait_for(lambda: self._in_flight == 0)
            managers = list(self._managers.values())
            self._managers.clear()
            self._provider_keys.clear()
            self._xss_credentials.clear()
            self._xss_bearer_credentials.clear()
            harnesses = list(self._harnesses.values())
            self._harnesses.clear()
            lock_fd = self._lock_fd
            self._lock_fd = None
        for manager in managers:
            with suppress(Exception):
                manager.shutdown(wait=True)
        for harness in harnesses:
            with suppress(Exception):
                harness.close()
        if lock_fd is not None:
            with suppress(OSError):
                fcntl.flock(lock_fd, fcntl.LOCK_UN)
            with suppress(OSError):
                os.close(lock_fd)
        with self._admission:
            self._shutdown_complete = True
            self._admission.notify_all()

    @staticmethod
    def _close_unregistered_harness(harness: Harness | None) -> None:
        if harness is not None:
            with suppress(Exception):
                harness.close()

    @contextmanager
    def _run_operation(self):
        """Keep registries and the lease alive without holding the lock during engine calls."""
        with self._admission:
            if self._closed:
                raise UiJobApiError(503, "service_closing", "service is shutting down")
            self._in_flight += 1
        try:
            yield
        finally:
            with self._admission:
                self._in_flight -= 1
                self._admission.notify_all()

    def _cleanup_attachments(self, row: dict[str, Any], reservation: AttachmentReservation) -> None:
        if (
            self._store.get_run_owner(reservation.run_id) is not None
            or reservation.archive_status() != "absent"
        ):
            return
        with suppress(OSError, ValueError):
            reservation.cleanup()
            if reservation.cleanup_complete():
                self._store.clear_attachment_cleanup(row)

    @staticmethod
    def _plain_archive_status(run_dir: Path, run_id: str) -> str:
        path = run_dir / RUN_DB_NAME
        try:
            if not stat.S_ISDIR(run_dir.lstat().st_mode):
                return "unknown"
            info = path.lstat()
        except FileNotFoundError:
            return "absent"
        except OSError:
            return "unknown"
        if not stat.S_ISREG(info.st_mode) or info.st_nlink != 1:
            return "unknown"
        try:
            with RunDB(path).connect(live=True, deadline=time.monotonic() + 0.1) as db:
                RunDB.identity(db, run_id)
        except TrafficStoreBusy:
            return "busy"
        except (OSError, ValueError, sqlite3.Error):
            return "unknown"
        return "initialized"

    def _reconcile_start(
        self, row: dict[str, Any], *, failure: str = "interrupted_before_start",
    ) -> str | None:
        """Return a retry reason only for interrupted starts that cannot yet be settled."""
        reservation = None
        if row["attachment_fingerprint"] != NO_ATTACHMENTS:
            try:
                reservation = AttachmentReservation.from_row(self._out_dir, row)
            except ValueError:
                return "archive_unverified"
        run_id = row["run_id"] or row["attachment_run_id"]
        if not isinstance(run_id, str) or ".." in run_id or not _ID_RE.fullmatch(run_id):
            return "archive_unverified"
        run_dir = self._out_dir / run_id
        if row["expected_run_dir"] not in (None, str(run_dir)):
            return "archive_unverified"
        if reservation is not None and reservation.run_id != run_id:
            return "archive_unverified"
        if row["attachment_cleanup"] == "pending" and reservation is not None:
            self._cleanup_attachments(row, reservation)
            return None
        archive = (
            reservation.archive_status() if reservation is not None
            else self._plain_archive_status(run_dir, run_id)
        )
        args = (row["owner"], row["start_request_id"], row["job_id"])
        if archive == "initialized":
            try:
                self._store.mark_started(
                    *args, run_id, run_dir, row["public_objective"], reconciled=True,
                )
            except UiJobApiError:
                return "start_state_changed"
            except sqlite3.Error:
                return "start_store_unavailable"
            return None
        if archive == "absent":
            if not self._store.mark_failed_before_start(
                *args, failure, run_id, cleanup=reservation is not None,
                reconciled=failure == "interrupted_before_start",
            ):
                return "start_state_changed"
            if reservation is not None:
                self._cleanup_attachments(row, reservation)
            return None
        return "archive_busy" if archive == "busy" else "archive_unverified"

    def _retry_deferred(self, row: dict[str, Any]) -> dict[str, Any]:
        key = row["owner"], row["start_request_id"]
        with self._lock:
            if row["status"] != "pending" or key not in self._deferred_starts:
                return row
        reason = self._reconcile_start(row)
        current = self._store.get_start(*key) or row
        if current["status"] != "pending":
            with self._lock:
                self._deferred_starts.discard(key)
        elif reason:
            current["reason_code"] = reason
        return current

    def list_providers(self) -> dict[str, Any]:
        with self._lock:
            providers = [
                self._key_status(provider) for provider in list_providers(self._providers_dir)
            ]
        return {"providers": providers, "total": len(providers)}

    def get_provider(self, provider_id: str) -> dict[str, Any]:
        with self._lock:
            return self._key_status(get_provider(self._providers_dir, provider_id))

    def _key_status(self, provider: dict[str, Any]) -> dict[str, Any]:
        return {
            **provider,
            "runtime_key_configured": provider["provider_id"] in self._provider_keys,
        }

    def set_provider_key(self, provider_id: str, payload: Mapping[str, Any]) -> dict[str, Any]:
        if set(payload) != {"api_key"}:
            raise UiJobApiError(400, "invalid_api_key", "only api_key is allowed")
        key = payload["api_key"]
        if (
            not isinstance(key, str) or not key.strip() or not key.isascii()
            or not key.isprintable() or len(key.encode("utf-8")) > _MAX_RUN_API_KEY_BYTES
        ):
            raise UiJobApiError(400, "invalid_api_key", "api_key must be printable ASCII")
        with self._lock:
            provider = get_provider(self._providers_dir, provider_id)
            self._provider_keys[provider["provider_id"]] = key
            return self._key_status(provider)

    def clear_provider_key(self, provider_id: str) -> dict[str, Any]:
        with self._lock:
            provider = get_provider(self._providers_dir, provider_id)
            self._provider_keys.pop(provider["provider_id"], None)
            return self._key_status(provider)

    @staticmethod
    def _declared_routes(raw: Any) -> dict[str, Any]:
        """Raw (un-resolved) provider route per role from the job snapshot being started.

        `raw` is the parsed document from the same read that produced the run's
        `ExperimentConfig` (`load_job_snapshot`); the file is never re-read here, so a concurrent
        edit cannot swap the declarations the cached-key check evaluates.
        Mirrors the config layer of `resolve_provider_selections` (the UI has no CLI layer):
        a role file wins over `provider_file`. A non-object snapshot yields no routes.
        """
        if not isinstance(raw, dict):
            return {}
        routes: dict[str, Any] = {}
        for role in ("planner", "worker"):
            value = raw.get(f"{role}_provider_file")
            routes[role] = value if value is not None else raw.get("provider_file")
        routes["judge"] = raw.get("judge_provider_file")
        profiles = raw.get("worker_profile_provider_files")
        if isinstance(profiles, Mapping):
            for pid, value in profiles.items():
                routes[f"profile:{pid}"] = value
        return routes

    def _declared_key_for(self, declared: Any, selected: Path | str | None) -> str | None:
        """The cached catalog key for a selected provider, judged by its DECLARED route.

        `selected` comes from `ExperimentConfig`, whose relative paths are already resolved, so
        a symlinked alias (outside or inside the provider folder) pointing at
        `<providers>/<id>.json` would look canonical. The raw declared value is therefore checked
        with the same un-resolved walk as the edit guard (`_route_issue`): any alias, external,
        missing or unavailable route gets no cached key, and the declared route must still resolve
        to the selected file.
        """
        if declared is None or selected is None:
            return None
        catalog = provider_catalog_ids(self._providers_dir)
        if _route_issue(self._experiments_dir, declared, self._providers_dir, catalog) is not None:
            return None
        stored = _resolve_stored_path(self._experiments_dir, declared)
        if stored is None or stored.resolve() != Path(selected).resolve():
            return None
        return self._runtime_key_for(selected)

    def list_xss_credentials(self, owner: str, job_id: str) -> dict[str, Any]:
        safe_job = _validate_id(job_id, _ID_RE, "job_id")
        load_job(self._experiments_dir, safe_job)
        with self._lock:
            entries = [
                {"credential_id": ref.credential_id, "origin": ref.origin, "configured": True}
                for (entry_owner, entry_job, _), ref in self._xss_credentials.items()
                if entry_owner == owner and entry_job == safe_job
            ]
            entries.extend(
                {"credential_id": ref.credential_id, "origin": ref.origin,
                 "configured": True, "kind": "customer_bearer"}
                for (entry_owner, entry_job, _), ref in self._xss_bearer_credentials.items()
                if entry_owner == owner and entry_job == safe_job
            )
        return {"credentials": sorted(entries, key=lambda row: row["credential_id"])}

    def set_xss_credential(
        self, owner: str, job_id: str, credential_id: str, payload: Mapping[str, Any]
    ) -> dict[str, Any]:
        safe_job = _validate_id(job_id, _ID_RE, "job_id")
        safe_credential = _validate_id(
            credential_id, _XSS_CREDENTIAL_ID_RE, "credential_id"
        )
        kind = payload.get("kind", "admin_cookie")
        if (
            set(payload) not in (
                {"origin", "user_id", "password"},
                {"origin", "user_id", "password", "kind"},
            )
            or kind not in {"admin_cookie", "customer_bearer"}
        ):
            raise UiJobApiError(
                400, "invalid_xss_credential", "origin, user_id, password and kind required"
            )
        origin, user_id, password = (
            payload["origin"], payload["user_id"], payload["password"]
        )
        normalized = (
            normalize_origin_from_url(origin, require_origin_only=True)
            if isinstance(origin, str) else None
        )
        if (
            normalized is None or origin != normalized
            or urlsplit(origin).scheme != "https" or len(origin) > 2048
        ):
            raise UiJobApiError(400, "invalid_xss_origin", "exact HTTPS origin required")
        if (
            not isinstance(user_id, str) or not 1 <= len(user_id) <= 128
            or user_id != user_id.strip() or not user_id.isprintable()
            or not isinstance(password, str) or not password.strip()
            or not password.isprintable()
        ):
            raise UiJobApiError(400, "invalid_xss_credential", "invalid credential fields")
        # This stores an existing test account credential; it does not create a
        # new password. Legacy lab accounts may have short passwords.
        if not 1 <= len(password.encode("utf-8")) <= 4096:
            raise UiJobApiError(400, "invalid_xss_credential", "invalid credential fields")
        cfg = load_job(self._experiments_dir, safe_job)
        if not cfg.scan_enabled("xss_proof"):
            raise UiJobApiError(409, "xss_not_selected", "XSS is not selected for this job")
        if PolicyConfig(allowed_hosts=cfg.target.allowed_hosts).url_scope_error(
            "origin", origin + "/"
        ) is not None:
            raise UiJobApiError(400, "xss_origin_out_of_scope", "origin outside job scope")
        ref = CredentialReference(safe_credential, user_id, password, origin)
        with self._lock:
            key = (owner, safe_job, safe_credential)
            count = sum(
                entry_owner == owner and entry_job == safe_job
                for entry_owner, entry_job, _ in self._xss_credentials
            ) + sum(
                entry_owner == owner and entry_job == safe_job
                for entry_owner, entry_job, _ in self._xss_bearer_credentials
            )
            target = (
                self._xss_bearer_credentials if kind == "customer_bearer"
                else self._xss_credentials
            )
            other = (
                self._xss_credentials if kind == "customer_bearer"
                else self._xss_bearer_credentials
            )
            if key in other:
                raise UiJobApiError(409, "xss_credential_id_conflict", "credential ID is in use")
            if key not in target and count >= _MAX_XSS_CREDENTIALS_PER_JOB:
                raise UiJobApiError(409, "xss_credential_limit", "credential limit reached")
            target[key] = ref
        result = {"credential_id": safe_credential, "origin": origin, "configured": True}
        if kind == "customer_bearer":
            result["kind"] = kind
        return result

    def clear_xss_credential(
        self, owner: str, job_id: str, credential_id: str
    ) -> dict[str, Any]:
        safe_job = _validate_id(job_id, _ID_RE, "job_id")
        safe_credential = _validate_id(
            credential_id, _XSS_CREDENTIAL_ID_RE, "credential_id"
        )
        load_job(self._experiments_dir, safe_job)
        with self._lock:
            key = (owner, safe_job, safe_credential)
            ref = self._xss_credentials.pop(key, None)
            if ref is None:
                ref = self._xss_bearer_credentials.pop(key, None)
        self._retire_terminal_harnesses()
        return {
            "credential_id": safe_credential,
            "origin": ref.origin if ref is not None else None,
            "configured": False,
        }

    def _retire_terminal_harnesses(self) -> None:
        """Release completed run snapshots that may still hold credential references."""
        with self._lock:
            entries = tuple(
                (run_id, manager, self._harnesses.get(run_id))
                for run_id, manager in self._managers.items()
            )
        for run_id, manager, harness in entries:
            if harness is None:
                continue
            try:
                terminal = manager.wait(run_id, timeout_s=0).status.is_terminal
            except Exception:
                continue
            if not terminal:
                continue
            with self._lock:
                if (
                    self._managers.get(run_id) is not manager
                    or self._harnesses.get(run_id) is not harness
                ):
                    continue
                self._managers.pop(run_id, None)
                self._harnesses.pop(run_id, None)
            with suppress(Exception):
                manager.shutdown(wait=False)
            with suppress(Exception):
                harness.close()

    def _runtime_key_for(self, provider_file: Path | str | None) -> str | None:
        """The cached key of the catalog entry this file IS, or None.

        A cached key is bound to the canonical catalog file `<providers>/<id>.json`: a distinct
        file that merely shares the directory and stem (e.g. `<id>.txt`, which the experiment
        loader would also accept as provider-1 JSON) never receives it.
        """
        if provider_file is None:
            return None
        path = Path(provider_file).resolve()
        if path.parent != self._providers_dir or path.suffix != ".json":
            return None
        if _ID_RE.fullmatch(path.stem) is None:
            return None
        canonical = self._providers_dir / f"{path.stem}.json"
        if canonical.is_symlink() or path != canonical.resolve():
            return None
        with self._lock:
            return self._provider_keys.get(path.stem)

    def probe_provider_models(self, payload: Mapping[str, Any]) -> dict[str, list[str]]:
        base_url, api_key_env = _provider_probe_pair(payload)
        with self._lock:
            key = next((
                self._provider_keys.get(provider["provider_id"])
                for provider in list_providers(self._providers_dir)
                if provider["base_url"].rstrip("/") == base_url
                and provider["api_key_env"] == api_key_env
                and provider["provider_id"] in self._provider_keys
            ), None)
        return _provider_models(
            payload, self._providers_dir.parent / ".provider-probes.json", key_override=key,
        )

    def approve_provider_probe(self, payload: Mapping[str, Any]) -> dict[str, bool]:
        return _approve_provider_probe(
            payload, self._providers_dir.parent / ".provider-probes.json"
        )

    def create_provider(self, payload: Mapping[str, Any]) -> dict[str, Any]:
        pid = payload.get("provider_id")
        if not isinstance(pid, str):
            raise UiJobApiError(
                HTTPStatus.BAD_REQUEST, "invalid_identifier", "provider_id string is required"
            )
        body = {k: v for k, v in payload.items() if k != "provider_id"}
        with self._lock:
            return self._key_status(save_provider(
                self._providers_dir, pid, body, create_only=True, runtime_keys=self._provider_keys,
            ))

    def update_provider(self, provider_id: str, payload: Mapping[str, Any]) -> dict[str, Any]:
        body = {k: v for k, v in payload.items() if k != "provider_id"}
        with self._lock:
            return self._key_status(save_provider(
                self._providers_dir, provider_id, body, create_only=False,
                runtime_keys=self._provider_keys,
            ))

    def delete_provider(
        self, provider_id: str, *, expected_revision: str | None = None,
    ) -> dict[str, Any]:
        with self._lock:
            delete_provider(
                self._providers_dir, provider_id, expected_revision=expected_revision,
                runtime_keys=self._provider_keys,
            )
        return {"deleted": provider_id}

    def list_jobs(self) -> dict[str, Any]:
        root = self._experiments_dir
        if not root.is_dir():
            return {
                "jobs": [], "total": 0, "invalid_jobs": [],
                "server_options": self.server_options(),
            }
        jobs: list[dict[str, Any]] = []
        # Invalid definitions stay out of `jobs` (never runnable) but are reported, sanitized.
        invalid: list[dict[str, str]] = []
        exp_root = root.resolve()
        catalog = provider_catalog_ids(self._providers_dir)
        for path in sorted(root.iterdir()):
            if path.is_symlink() or not path.is_file() or path.suffix != ".json":
                continue
            job_id = path.stem
            if ".." in job_id or _ID_RE.fullmatch(job_id) is None:
                continue
            try:
                cfg, revision, raw_doc = _snapshot_with_doc(path)
            except (ConfigError, OSError, ValueError) as exc:
                invalid.append({"job_id": job_id, **_public_config_error(path, exc)})
                continue
            guards = _edit_guards(raw_doc, exp_root, self._providers_dir, catalog)
            summary = public_job_summary(
                job_id, cfg, providers_dir=self._providers_dir, edit_guards=guards
            )
            summary["revision"] = revision
            jobs.append(summary)
        return {
            "jobs": jobs, "total": len(jobs), "invalid_jobs": invalid,
            "server_options": self.server_options(),
        }

    def server_options(self) -> dict[str, Any]:
        """How this jobs server starts every run (process flags, not job settings).

        `permission_approval` is the value written to each run's effective record.
        `recording_proxy` is always False: unlike run-plan, no start here runs a recording
        proxy, so sandbox network calls answer `proxy_required` and the in-scope sandbox POST
        allowance of `run-plan --auto-approve-in-scope` (Iter80c) never applies.
        """
        return {
            "permission_approval": (
                "auto_in_scope" if self._auto_approve_in_scope
                else "interactive" if self._permission_reviewer is not None
                else "none"
            ),
            "judge_on_cancel": self._judge_on_cancel,
            "recording_proxy": False,
            "xss_browser_enabled": self._xss_browser_observer is not None,
        }

    def list_checklist_pdfs(self) -> dict[str, Any]:
        """List non-symlink regular `.pdf` files under `experiments/` and `../docs/` (relative)."""
        exp_root = self._experiments_dir
        entries: list[dict[str, str]] = []
        scan_roots: list[tuple[Path, str]] = [(exp_root, "")]
        docs_dir = exp_root.parent / "docs"
        try:
            docs_mode = os.lstat(docs_dir).st_mode
            if stat.S_ISDIR(docs_mode) and not stat.S_ISLNK(docs_mode):
                scan_roots.append((docs_dir, "../docs/"))
        except OSError:
            pass
        for directory, prefix in scan_roots:
            if not directory.is_dir():
                continue
            try:
                children = sorted(directory.iterdir(), key=lambda p: p.name)
            except OSError:
                continue
            for child in children:
                if not child.name.lower().endswith(".pdf"):
                    continue
                rel = f"{prefix}{child.name}"
                if _checklist_issue(exp_root, rel) is None:
                    entries.append({"path": rel, "file_name": child.name})
        return {"files": entries}

    def list_skills(self) -> dict[str, Any]:
        root = worker_profiles.ROOT / "skills"
        contents: dict[str, str | None] = {}
        for path in root.rglob("*.md"):
            if path.is_symlink() or not path.is_file():
                continue
            name = path.relative_to(root).as_posix()
            try:
                contents[name] = path.read_text(encoding="utf-8")
            except (OSError, UnicodeError):
                contents[name] = None
        return {"skills": sorted(contents), "contents": contents}

    def list_worker_profiles(self) -> dict[str, Any]:
        try:
            snapshot = worker_profiles.load_snapshot()
            profiles = snapshot.profiles
        except (OSError, ValueError) as exc:
            raise UiJobApiError(
                HTTPStatus.UNPROCESSABLE_ENTITY,
                "invalid_worker_profiles",
                "Worker profile configuration could not be loaded.",
            ) from exc
        return {
            "groups": [
                {
                    "id": group.id,
                    "title": group.title,
                    "description": group.description,
                    "display_order": group.display_order,
                    "suggested_tier": group.suggested_tier,
                    "members": list(snapshot.group_members(group.id)),
                }
                for group in snapshot.groups_in_order()
            ],
            "profiles": [
                {
                    "id": profile.id,
                    "group": profile.group,
                    "allowed_tools": profile.allowed_tools,
                    "private_tools": profile.private_tools,
                    "skill_paths": profile.skill_paths,
                    "prompt_layers": (
                        LEGACY_FULL if profile.prompt_layers is None else profile.prompt_layers
                    ),
                    "selection": dataclasses.asdict(profile.selection)
                    if profile.selection
                    else None,
                    "deletable": self._worker_profile_deletable(profile.id, snapshot),
                    "editable": profile.id not in _IMMUTABLE_PROFILE_IDS,
                    # Opt-in comparison arm: left out of a run that omits worker_profiles, and
                    # a valid selection on its own (no general required).
                    "comparison_arm": profile.id in worker_profiles.STANDALONE_PROFILE_IDS,
                    # Sandbox-first: its network needs run-plan's recording proxy.
                    "requires_recording_proxy": (
                        profile.id in worker_profiles.SANDBOX_PROXY_PROFILE_IDS
                    ),
                }
                for _, profile in sorted(profiles.items())
            ],
        }

    @staticmethod
    def _worker_profile_deletable(
        profile_id: str, snapshot: worker_profiles.CapabilitySnapshot
    ) -> bool:
        return profile_id not in _RUNTIME_PROFILE_IDS and not any(
            profile_id in tool.eligible_profiles for tool in snapshot.tools.values()
        )

    def save_worker_profile(
        self, profile_id: str, payload: Mapping[str, Any], *, create: bool
    ) -> dict[str, Any]:
        """Validate the complete profile before replacing its repository JSON file."""
        if worker_profiles._ID.fullmatch(profile_id) is None or profile_id == REVIEW_PROFILE_ID:
            raise UiJobApiError(400, "invalid_profile", "Invalid worker profile id.")
        if (set(payload) - _PROFILE_PAYLOAD_KEYS
                or not {"id", "allowed_tools", "skill_paths"}.issubset(payload)
                or payload.get("id") != profile_id):
            raise UiJobApiError(400, "invalid_profile", "Profile id must match the requested id.")
        tools = payload.get("allowed_tools")
        private = payload.get("private_tools", [])
        paths = payload.get("skill_paths")
        if tools is not None and (
            not isinstance(tools, list)
            or any(not isinstance(x, str) or not x for x in tools)
            or len(set(tools)) != len(tools)
        ):
            raise UiJobApiError(
                400, "invalid_profile", "Allowed tools must be unique nonempty strings or null."
            )
        if (
            not isinstance(private, list)
            or any(not isinstance(x, str) or not x for x in private)
            or len(set(private)) != len(private)
        ):
            raise UiJobApiError(400, "invalid_profile", "Private tools must be unique strings.")
        if (
            not isinstance(paths, list)
            or any(not isinstance(x, str) or not x or Path(x).is_absolute() for x in paths)
            or len(set(paths)) != len(paths)
        ):
            raise UiJobApiError(
                400, "invalid_profile", "Skill paths must be unique relative paths."
            )
        skill_root = (worker_profiles.ROOT / "skills").resolve()
        for item in paths:
            resolved = (skill_root / item).resolve()
            if not resolved.is_relative_to(skill_root) or not resolved.is_file():
                raise UiJobApiError(400, "invalid_profile", f"Skill does not exist: {item}")
        layers_given = "prompt_layers" in payload
        try:
            layers = normalize_prompt_layers(payload.get("prompt_layers"))
        except PromptError as exc:
            raise UiJobApiError(
                400, "invalid_profile",
                "Prompt layers must be 'legacy_full' or known layer ids including base.",
            ) from exc
        if layers is not None and profile_id == "general":
            raise UiJobApiError(
                400, "invalid_profile", "The general profile always uses the full worker prompt."
            )
        group_given = "group" in payload
        group = payload.get("group")
        if group is not None and (
            not isinstance(group, str) or worker_profiles._ID.fullmatch(group) is None
        ):
            raise UiJobApiError(400, "invalid_profile", "Group must be null or a group id.")
        selection = payload.get("selection")
        if selection is not None and (
            not isinstance(selection, dict)
            or set(selection) != {"purpose", "deliverable", "prerequisites", "not_for"}
            or any(
                not isinstance(x, str) or not x.strip() or len(x) > 320
                for x in selection.values()
            )
        ):
            raise UiJobApiError(
                400, "invalid_profile",
                "Selection requires four short texts: purpose, deliverable, prerequisites "
                "and not_for.",
            )
        with self._lock:
            try:
                snapshot = worker_profiles.load_snapshot()
            except (OSError, ValueError) as exc:
                raise UiJobApiError(
                    422,
                    "invalid_worker_profiles",
                    "Worker profile configuration could not be loaded.",
                ) from exc
            existing = snapshot.profiles.get(profile_id)
            if create == (existing is not None):
                raise UiJobApiError(
                    409 if create else 404,
                    "profile_exists" if create else "profile_not_found",
                    "Profile already exists." if create else "Profile not found.",
                )
            if not create and profile_id in _IMMUTABLE_PROFILE_IDS:
                raise UiJobApiError(409, "profile_in_use", "This runtime profile cannot be edited.")
            for name in private:
                manifest = snapshot.tools.get(name)
                if manifest is None or profile_id not in manifest.eligible_profiles:
                    raise UiJobApiError(
                        400, "invalid_profile", f"Private tool is not eligible: {name}"
                    )
            if (
                existing
                and any(profile_id in tool.eligible_profiles for tool in snapshot.tools.values())
                and (tools != [] or selection is None)
            ):
                raise UiJobApiError(
                    409,
                    "profile_in_use",
                    "A text tool requires this tool-free profile and its selection card.",
                )
            root = (worker_profiles.ROOT / "profiles" / "workers").resolve()
            target = existing.source if existing else root / f"{profile_id}.json"
            if (
                target.parent.resolve() != root
                or target.is_symlink()
                or (create and target.exists())
            ):
                raise UiJobApiError(409, "unsafe_profile_path", "Profile path is unavailable.")
            if not layers_given and existing is not None:
                layers = existing.prompt_layers  # Editing without the key keeps the stored layers.
            if not group_given and existing is not None:
                group = existing.group  # Editing without the key keeps the stored group.
            if group is not None and group not in snapshot.groups:
                raise UiJobApiError(400, "invalid_profile", f"Unknown worker group: {group}")
            document = {
                "schema_version": 1,
                "id": profile_id,
                "allowed_tools": tools,
                "skill_paths": paths,
            }
            if group is not None:
                document["group"] = group
            if layers is not None:
                document["prompt_layers"] = list(layers)
            if private:
                document["private_tools"] = private
            if selection is not None:
                document["selection"] = selection
            with tempfile.TemporaryDirectory(prefix="worker-profile-check-") as staging:
                candidate_root = Path(staging)
                for directory in ("profiles/groups", "profiles/workers", "skills", "text_tools"):
                    source = worker_profiles.ROOT / directory
                    if source.exists():
                        shutil.copytree(source, candidate_root / directory, symlinks=True)
                candidate = candidate_root / "profiles" / "workers" / target.name
                candidate.parent.mkdir(parents=True, exist_ok=True)
                candidate.write_text(json.dumps(document, ensure_ascii=False), encoding="utf-8")
                try:
                    worker_profiles.load_snapshot(root=candidate_root)
                except (OSError, ValueError) as exc:
                    raise UiJobApiError(
                        400, "invalid_profile", "Profile violates the capability contract."
                    ) from exc
            root.mkdir(parents=True, exist_ok=True)
            content = (json.dumps(document, ensure_ascii=False, indent=2) + "\n").encode("utf-8")
            with staged_json(target, content, fsync=True, prefix=".profile-", suffix=".tmp"):
                pass
        return {"id": profile_id}

    def delete_worker_profile(self, profile_id: str) -> dict[str, str]:
        with self._lock:
            try:
                snapshot = worker_profiles.load_snapshot()
            except (OSError, ValueError) as exc:
                raise UiJobApiError(
                    422,
                    "invalid_worker_profiles",
                    "Worker profile configuration could not be loaded.",
                ) from exc
            profile = snapshot.profiles.get(profile_id)
            if profile is None:
                raise UiJobApiError(404, "profile_not_found", "Profile not found.")
            if not self._worker_profile_deletable(profile_id, snapshot):
                raise UiJobApiError(
                    409, "profile_in_use", "This profile is required by the runtime or a text tool."
                )
            if profile.source.is_symlink():
                raise UiJobApiError(409, "unsafe_profile_path", "Profile path is unavailable.")
            profile.source.unlink()
        return {"deleted": profile_id}

    def get_job(self, job_id: str) -> dict[str, Any]:
        # One file snapshot feeds both the configuration and the revision token.
        cfg, revision, raw_doc = _read_job_snapshot_doc(self._experiments_dir, job_id)
        guards = _edit_guards(
            raw_doc,
            self._experiments_dir.resolve(),
            self._providers_dir,
            provider_catalog_ids(self._providers_dir),
        )
        summary = public_job_summary(
            job_id, cfg, providers_dir=self._providers_dir, edit_guards=guards
        )
        summary["revision"] = revision
        return summary

    def create_job(self, payload: Mapping[str, Any]) -> dict[str, Any]:
        jid = payload.get("job_id")
        if not isinstance(jid, str):
            raise UiJobApiError(
                HTTPStatus.BAD_REQUEST, "invalid_identifier", "job_id string is required"
            )
        body = {k: v for k, v in payload.items() if k != "job_id"}
        return save_job(self._experiments_dir, self._providers_dir, jid, body, create_only=True)

    def update_job(self, job_id: str, payload: Mapping[str, Any]) -> dict[str, Any]:
        body = {k: v for k, v in payload.items() if k != "job_id"}
        return save_job(self._experiments_dir, self._providers_dir, job_id, body, create_only=False)

    def start_job(
        self,
        owner: str,
        job_id: str,
        start_request_id: str,
        attachments: Attachments | None = None,
        *,
        api_key: str | None = None,
        judge_on_cancel: bool | None = None,
        xss_browser_enabled: bool | None = None,
    ) -> tuple[int, dict[str, Any]]:
        safe_job = _validate_id(job_id, _ID_RE, "job_id")
        safe_req = _validate_id(start_request_id, _START_REQ_RE, "start_request_id")
        if api_key is not None and (
            not isinstance(api_key, str)
            or not api_key.strip()
            or not api_key.isascii()
            or not api_key.isprintable()
            or len(api_key.encode("utf-8")) > _MAX_RUN_API_KEY_BYTES
        ):
            raise UiJobApiError(
                HTTPStatus.BAD_REQUEST,
                "invalid_api_key",
                "api_key must be a nonempty printable ASCII string",
            )
        if judge_on_cancel is not None and type(judge_on_cancel) is not bool:
            raise UiJobApiError(
                HTTPStatus.BAD_REQUEST,
                "invalid_request",
                "judge_on_cancel must be a boolean",
            )
        if xss_browser_enabled is not None and type(xss_browser_enabled) is not bool:
            raise UiJobApiError(
                HTTPStatus.BAD_REQUEST,
                "invalid_request",
                "xss_browser_enabled must be a boolean",
            )
        if attachments is not None and not attachments.pins:
            attachments = None
        with self._run_operation():
            if self._lock_fd is None:
                row = self._store.get_start(owner, safe_req)
                if row is not None and (
                    attachments is None or attachments.pdf_ids
                    or is_pdf_fingerprint(row["attachment_fingerprint"])
                ):
                    return self._handle_existing_start(owner, safe_job, safe_req, row, attachments)
                if attachments is not None:
                    raise UiJobApiError(
                        503, "attachment_writer_unavailable", "attachment writer is unavailable"
                    )
                raise UiJobApiError(503, "start_writer_unavailable", "start writer is unavailable")
            return self._start_job(
                owner,
                safe_job,
                safe_req,
                attachments,
                api_key,
                judge_on_cancel=judge_on_cancel,
                xss_browser_enabled=xss_browser_enabled,
            )

    def _prepare_run(
        self,
        owner: str,
        safe_job: str,
        run_id: str,
        api_key: str | None,
        *,
        attachments: Attachments | None = None,
        snapshot: tuple[ExperimentConfig, Any] | None = None,
        bound_checklist: BoundChecklist | None = None,
        xss_browser_enabled: bool | None = None,
        review: bool = True,
    ) -> _PreparedRun:
        """Everything a run needs before its directory exists: configuration, keys, harness,
        spec and the bytes of `experiment.effective.json`.

        A fresh start reads the job file; a recovery (ENH-06, 3.6) passes `snapshot`, rebuilt
        from the run's effective record. Keys always come from this process (the environment,
        cached catalog keys, `api_key`), never from disk. `review=False` (the recovery
        preflight) asks no operator for approvals. Writes nothing; a refusal by the start
        authorizer or an operator raises `_RunDenied`. On failure the harness is closed.
        """
        harness: Harness | None = None
        try:
            # One read: the raw declarations used for cached-key checks below come from the same
            # snapshot as the validated configuration this run starts with.
            cfg, raw_job = (
                snapshot if snapshot is not None
                else load_job_snapshot(self._experiments_dir, safe_job)
            )
            if xss_browser_enabled is False and cfg.xss_browser is not None:
                cfg = dataclasses.replace(cfg, xss_browser=None)
            elif xss_browser_enabled is True and cfg.xss_browser is None:
                raise UiJobApiError(
                    HTTPStatus.BAD_REQUEST,
                    "invalid_request",
                    "xss_browser_enabled requires a job with xss_browser",
                )
            cfg = apply_coverage_checks(cfg)
            cfg = apply_contract_checks(cfg)
            cfg, auto_criteria = apply_auto_criteria(cfg)
            criteria_approval = auto_criteria_approval(cfg, auto_criteria)
            if self._start_authorizer is not None:
                allowed, reason_code = self._start_authorizer(owner, safe_job, cfg)
                if not allowed:
                    raise _RunDenied(
                        reason_code or "start_permission_denied", "start request denied"
                    )

            sqlmap_approvals = (
                tuple(
                    Approval(
                        approval_ref=f"EXPERIMENT-SQLMAP-{method}",
                        tool="sqlmap_sqli_scan",
                        method=method,
                        url=cfg.private_sqlmap.approval_url,
                        max_calls=cfg.private_sqlmap.max_calls,
                    )
                    for method in cfg.private_sqlmap.methods
                )
                if cfg.private_sqlmap is not None and cfg.scan_enabled("sqli_proof")
                else ()
            )
            if (
                review
                and sqlmap_approvals
                and not self._auto_approve_in_scope
                and (
                    self._permission_reviewer is None
                    or not self._permission_reviewer(sqlmap_approvals)
                )
            ):
                raise _RunDenied(
                    "sqlmap_approval_denied", "private sqlmap approval was not granted"
                )

            if attachments is not None and attachments.pdf_ids:
                self._pdf_parser.validate(attachments.pins[key] for key in attachments.pdf_ids)

            oracle_approvals = cfg.oracle_approvals()
            if (
                review
                and oracle_approvals
                and not self._auto_approve_in_scope
                and (
                    self._permission_reviewer is None
                    or not self._permission_reviewer(oracle_approvals)
                )
            ):
                raise _RunDenied(
                    "oracle_approval_denied",
                    "private pentest_oracle approval was not granted",
                )
            try:
                # The profile the tool is registered for, then the one child process before
                # the run: the configured interpreter must have the pinned ptai.
                require_oracle_profile(cfg)
                require_ptai_install(cfg)
            except ConfigError as exc:
                raise UiJobApiError(
                    HTTPStatus.UNPROCESSABLE_ENTITY,
                    "pentest_oracle_unavailable",
                    sanitize_output_text(str(exc)),
                ) from exc

            checklist = (
                bound_checklist if bound_checklist is not None else _bind_ui_checklist(cfg)
            )

            selections = resolve_provider_selections(cfg)
            try:
                unknown_selected = unknown_selected_profile_ids(cfg)
                unknown_profiles = unknown_worker_profile_ids(selections)
            except (OSError, ValueError) as exc:
                raise UiJobApiError(
                    HTTPStatus.UNPROCESSABLE_ENTITY,
                    "invalid_worker_profiles",
                    "Worker profile configuration could not be loaded.",
                ) from exc
            if unknown_selected:
                names = ", ".join(sanitize_output_text(p[:64]) for p in unknown_selected)
                raise UiJobApiError(
                    HTTPStatus.BAD_REQUEST,
                    "invalid_job_config",
                    f"unknown worker profile id(s) in worker_profiles: {names}",
                )
            if unknown_profiles:
                names = ", ".join(sanitize_output_text(p[:64]) for p in unknown_profiles)
                raise UiJobApiError(
                    HTTPStatus.BAD_REQUEST,
                    "invalid_job_config",
                    f"unknown worker profile id(s) in worker_profile_provider_files: {names}",
                )
            model = self._model_factory(cfg) if self._model_factory is not None else None
            try:
                declared = self._declared_routes(raw_job)
                planner_key = (
                    self._declared_key_for(declared.get("planner"), selections["planner"][1])
                    if api_key is None else None
                )
                worker_key = (
                    self._declared_key_for(declared.get("worker"), selections["worker"][1])
                    if api_key is None else None
                )
                worker_provider_path = selections.worker[1]
                profile_keys: dict[str, str] = {}
                leaf_groups: dict[str, str | None] = {}
                if any(
                    key.startswith("profile:" + worker_profiles.GROUP_PROVIDER_PREFIX)
                    for key in declared
                ):
                    # A failed reload only drops cached keys (the provider env var applies).
                    with suppress(OSError, ValueError):
                        leaf_groups = {
                            pid: p.group
                            for pid, p in worker_profiles.load_snapshot().profiles.items()
                        }
                for profile_id, (_, profile_path) in selections.worker_profiles.items():
                    # A leaf routed by its group's default has no leaf key of its own.
                    route_key = f"profile:{profile_id}"
                    if route_key not in declared and leaf_groups.get(profile_id):
                        route_key = (
                            f"profile:{worker_profiles.GROUP_PROVIDER_PREFIX}"
                            f"{leaf_groups[profile_id]}"
                        )
                    same_worker_provider = (
                        worker_provider_path is not None
                        and profile_path.resolve() == worker_provider_path.resolve()
                    )
                    profile_key = (
                        api_key
                        if api_key is not None and same_worker_provider
                        else self._declared_key_for(declared.get(route_key), profile_path)
                    )
                    if profile_key is not None:
                        profile_keys[profile_id] = profile_key
                # The judge only reuses the one-time UI key when it targets the worker provider
                # file; otherwise its own runtime key (or the provider's env var) applies.
                judge_path = selections.judge[1]
                judge_key = (
                    (
                        api_key
                        if api_key is not None
                        and worker_provider_path is not None
                        and judge_path.resolve() == worker_provider_path.resolve()
                        else self._declared_key_for(declared.get("judge"), judge_path)
                    )
                    if judge_path is not None else None
                )
                base_config = (
                    HarnessConfig()
                    if model is not None
                    else harness_config_for_selections(
                        selections,
                        api_key_override=api_key,
                        planner_api_key_override=planner_key,
                        worker_api_key_override=worker_key,
                        worker_profile_api_key_overrides=profile_keys,
                        judge_api_key_override=judge_key,
                    )
                )
            except ConfigError as exc:
                failed_role = exc.role if isinstance(exc, RoleProviderConfigError) else None
                profile_id = exc.profile_id if isinstance(exc, RoleProviderConfigError) else None
                if failed_role in ("planner", "worker", "judge"):
                    message = f"{failed_role} provider configuration is invalid or unavailable"
                elif failed_role == "worker_profile" and profile_id:
                    message = (
                        f"worker profile '{sanitize_output_text(profile_id[:64])}' "
                        "provider configuration is invalid or unavailable"
                    )
                else:
                    message = "provider configuration is invalid or unavailable"
                raise UiJobApiError(
                    HTTPStatus.BAD_REQUEST, "provider_config_error", message
                ) from exc

            worker_auth = _prepare_worker_auth(cfg)
            objective = _resolve_runtime_objective(cfg)
            base_url = cfg.target.base_url.rstrip("/")
            hosts = cfg.target.allowed_hosts
            with self._lock:
                xss_credentials = {
                    credential_id: ref
                    for (entry_owner, entry_job, credential_id), ref
                    in self._xss_credentials.items()
                    if entry_owner == owner and entry_job == safe_job
                    and cfg.scan_enabled("xss_proof")
                    and PolicyConfig(allowed_hosts=hosts).url_scope_error(
                        "origin", str(ref.origin) + "/"
                    ) is None
                }
                bearer_credentials = {
                    credential_id: ref
                    for (entry_owner, entry_job, credential_id), ref
                    in self._xss_bearer_credentials.items()
                    if entry_owner == owner and entry_job == safe_job
                    and cfg.scan_enabled("xss_proof")
                    and PolicyConfig(allowed_hosts=hosts).url_scope_error(
                        "origin", str(ref.origin) + "/"
                    ) is None
                }
            if cfg.xss_browser is not None and self._xss_browser_observer is None:
                raise UiJobApiError(
                    HTTPStatus.CONFLICT,
                    "xss_browser_unavailable",
                    "XSS browser observation is disabled on this UI jobs server",
                )
            # Keep the operator's in-scope env login references (browser_login's
            # credential_id); replacing them with the job's bearer references dropped them.
            login_credentials = _job_login_credentials(
                base_config.login_credentials, bearer_credentials, hosts,
                allow_originless=self._allow_originless_env_credentials,
            )
            if cfg.write_policy is not None:
                try:
                    check_write_policy_accounts(
                        cfg.write_policy,
                        target_base_url=cfg.target.base_url,
                        account_origins={
                            credential_id: reference.origin
                            for credential_id, reference in login_credentials.items()
                        },
                    )
                except WritePolicyError as exc:
                    raise UiJobApiError(
                        HTTPStatus.BAD_REQUEST,
                        "invalid_write_policy",
                        sanitize_output_text(str(exc)),
                    ) from None
            policy = PolicyConfig(
                allowed_hosts=hosts,
                approvals=(*sqlmap_approvals, *oracle_approvals),
                write_policy=cfg.write_policy,
            )
            credential_origins = {
                cred_id: origin
                for cred_id, origin in base_config.credential_origins.items()
                if _credential_in_job_scope(
                    origin, policy, allow_originless=self._allow_originless_env_credentials
                )
            }
            harness_config = dataclasses.replace(
                base_config,
                loop=cfg.loop,
                tools=dataclasses.replace(base_config.tools, timeout_s=cfg.tool_timeout_s),
                policy=policy,
                credentials=MappingProxyType({
                    cred_id: base_config.credentials[cred_id] for cred_id in credential_origins
                }),
                credential_origins=credential_origins,
                xss_login_credentials=xss_credentials,
                login_credentials=login_credentials,
                log_dir=self._out_dir,
                file_download_profile=(
                    cfg.file_download if cfg.scan_enabled("file_download_proof") else None
                ),
            )
            harness = Harness(
                harness_config,
                model=model,
                private_sqlmap=(
                    (
                        cfg.private_sqlmap.executable,
                        cfg.private_sqlmap.max_requests,
                        cfg.private_sqlmap.timeout_s,
                    )
                    if cfg.private_sqlmap is not None and cfg.scan_enabled("sqli_proof")
                    else None
                ),
                private_oracle=cfg.oracle_settings(),
                llm_admission=cfg.llm_admission,
                # BUG-26: same Coverage Unlock verifiers as run-plan. The Harness derives each
                # verifier's artifact root from the run directory, so the flag is the wiring.
                passive_http_verify=cfg.passive_http_verify,
                auth_token_tamper=cfg.auth_token_tamper,
                worker_profile_ids=cfg.worker_profiles if cfg.scan_profiles is None else None,
                worker_auth_header=worker_auth,
                xss_browser_observer=(
                    self._xss_browser_observer if cfg.xss_browser is not None else None
                ),
                contract_catalog=cfg.contract_checks,
                checklist_catalog=checklist.catalog if checklist is not None else None,
                # Built in (default on); an explicit `"bola_read_attestation": false` turns it off.
                bola_read_attestation=cfg.bola_read_attestation,
                frontier_coverage_gate=cfg.frontier_coverage_gate,
            )
            spec = ObjectiveSpec(
                objective=objective,
                scope=ScopeSpec(
                    allowed_hosts=hosts,
                    target_urls=(
                        cfg.xss_browser.target_urls
                        if cfg.xss_browser is not None
                        else (f"{base_url}/",)
                    ),
                ),
                constraints=cfg.constraints,
                metadata={
                    "experiment": cfg.name,
                    "ui_job_id": safe_job,
                    **(
                        {"scan_profiles": encode_scan_profiles(cfg.scan_profiles)}
                        if cfg.scan_profiles is not None
                        else {}
                    ),
                    **(
                        {PLANNER_GUIDANCE_METADATA_KEY: ",".join(cfg.planner_guidance)}
                        if cfg.planner_guidance
                        else {}
                    ),
                    **cfg.oracle_metadata(),
                    # One helper builds this for the UI and the CLI opt-in alike.
                    **xss_browser_metadata(cfg),
                    **(
                        {FILE_DOWNLOAD_METADATA_KEY: FILE_DOWNLOAD_METADATA_VALUE}
                        if cfg.file_download is not None and cfg.scan_enabled("file_download_proof")
                        else {}
                    ),
                    **({"criteria_approval": criteria_approval} if criteria_approval else {}),
                    **coverage_metadata(cfg),
                    **(
                        {
                            "declared_auth_header": cfg.auth_header.name,
                            "auth_header_status": "declared_only",
                        }
                        if cfg.auth_header
                        else {}
                    ),
                },
                criteria=cfg.criteria,
                **cfg.objective_options(),
            )

            record = effective_config(cfg, out_dir=self._out_dir, checklist=checklist)
            if criteria_approval:
                record["criteria_approval"] = criteria_approval
            record["permission_approval"] = (
                "auto_in_scope"
                if self._auto_approve_in_scope
                else "interactive"
                if self._permission_reviewer is not None
                else "none"
            )
            if model is None:
                backfill_provider_models(record, base_config)
            # Non-secret by contract (3.6): keys are resolved for the model input only.
            effective_bytes = (
                json.dumps({**record, "run_id": run_id}, ensure_ascii=False, indent=2) + "\n"
            ).encode("utf-8")
        except BaseException:
            self._close_unregistered_harness(harness)
            raise
        return _PreparedRun(
            cfg=cfg,
            spec=spec,
            harness=harness,
            model=model,
            judge_model=base_config.judge_model,
            effective_bytes=effective_bytes,
            checklist=checklist,
        )

    def _start_job(
        self,
        owner: str,
        safe_job: str,
        safe_req: str,
        attachments: Attachments | None,
        api_key: str | None,
        *,
        judge_on_cancel: bool | None = None,
        xss_browser_enabled: bool | None = None,
    ) -> tuple[int, dict[str, Any]]:
        prefix = safe_job[:55].rstrip("._-") or "run"
        provisional_run_id = f"{prefix}-{uuid4().hex[:8]}"

        state, row = self._store.reserve_start(
            owner, safe_req, safe_job, provisional_run_id, attachments,
            run_dir=self._out_dir / provisional_run_id,
        )
        if state == "existing":
            return self._handle_existing_start(
                owner, safe_job, safe_req, self._retry_deferred(row), attachments
            )

        run_id = row["run_id"] or provisional_run_id
        reservation = (
            AttachmentReservation.from_row(self._out_dir, row) if attachments is not None else None
        )
        harness: Harness | None = None
        try:
            prepared = self._prepare_run(
                owner,
                safe_job,
                run_id,
                api_key,
                attachments=attachments,
                xss_browser_enabled=xss_browser_enabled,
            )
            harness, cfg = prepared.harness, prepared.cfg
            spec, model, judge_model = prepared.spec, prepared.model, prepared.judge_model
            run_dir = self._out_dir / run_id
            # Detached publication requires an owner-writable-only directory under any umask.
            run_dir.mkdir(mode=0o700 if judge_model else 0o777, parents=True, exist_ok=False)
            (run_dir / EFFECTIVE_CONFIG_NAME).write_bytes(prepared.effective_bytes)
            if cfg.contract_checks is not None:
                # The canonical catalog text whose SHA-256 the contract rules pin, kept for replay.
                (run_dir / CONTRACT_CATALOG_FILE).write_text(
                    cfg.contract_checks.canonical_text() + "\n", encoding="utf-8"
                )
            if prepared.checklist is not None:
                # The parsed catalog whose digest effective_config records (PDF is not copied).
                (run_dir / CHECKLIST_CATALOG_FILE).write_text(
                    json.dumps(
                        prepared.checklist.catalog.to_dict(),
                        ensure_ascii=False,
                        sort_keys=True,
                        separators=(",", ":"),
                    ) + "\n",
                    encoding="utf-8",
                )
            self._store.set_pending_objective(row, cfg.objective)
            row["public_objective"] = cfg.objective

            manager = self._create_run_manager(harness, model)
            # ENH-06 (3.6): the record's digest binds the run's checkpoint store, so this run
            # writes round commits under `private/` and holds `.run.lock` like a CLI run. A
            # manager without the hook (a test double) starts the run without a store.
            try:
                bind = getattr(manager, "bind_recovery", None)
                if callable(bind):
                    bind(run_id, prepared.effective_sha256)
            except Exception:
                with suppress(Exception):
                    manager.shutdown(wait=True)
                raise
            with self._lock:
                self._managers[run_id] = manager
                self._harnesses[run_id] = harness
        except _RunDenied as exc:
            self._close_unregistered_harness(harness)
            self._store.mark_denied(owner, safe_req, safe_job, exc.code, run_id)
            return HTTPStatus.FORBIDDEN, {"error": {"code": exc.code, "message": exc.message}}
        except PdfAnalysisError as exc:
            self._close_unregistered_harness(harness)
            self._store.mark_failed_before_start(owner, safe_req, safe_job, exc.code, run_id)
            return exc.status, exc.payload()
        except UiJobApiError as exc:
            self._close_unregistered_harness(harness)
            self._store.mark_failed_before_start(owner, safe_req, safe_job, exc.code, run_id)
            raise
        except Exception as exc:
            self._close_unregistered_harness(harness)
            self._store.mark_failed_before_start(
                owner, safe_req, safe_job, "start_preparation_failed", run_id
            )
            raise UiJobApiError(
                HTTPStatus.INTERNAL_SERVER_ERROR,
                "start_preparation_failed",
                "failed to prepare run",
            ) from exc

        try:
            if reservation is not None:
                reservation.write(attachments)

            effective_judge_on_cancel = (
                self._judge_on_cancel if judge_on_cancel is None else judge_on_cancel
            )
            snap = manager.start_run(
                spec, run_id=run_id, background=True,
                **_judge_after_run(judge_model, judge_on_cancel=effective_judge_on_cancel),
            )
        except Exception as exc:
            self._stop_unregistered(run_id, manager, harness)
            if self._reconcile_start(row, failure="start_failed") is not None:
                with self._lock:
                    self._deferred_starts.add((owner, safe_req))
            raise UiJobApiError(
                HTTPStatus.INTERNAL_SERVER_ERROR, "start_failed", "failed to start run"
            ) from exc

        try:
            self._store.mark_started(owner, safe_req, safe_job, run_id, run_dir, cfg.objective)
        except Exception:
            # A commit error can be ambiguous. Retry the transaction, never the engine call.
            try:
                current = self._store.get_start(owner, safe_req)
                if current is None or current["run_id"] != run_id or current["status"] != "started":
                    self._store.mark_started(
                        owner, safe_req, safe_job, run_id, run_dir, cfg.objective
                    )
            except Exception as exc:
                with suppress(Exception):
                    manager.cancel_run(run_id, reason="start registration failed")
                self._stop_unregistered(run_id, manager, harness)
                with self._lock:
                    self._deferred_starts.add((owner, safe_req))
                raise UiJobApiError(
                    HTTPStatus.INTERNAL_SERVER_ERROR,
                    "start_record_failed",
                    "failed to persist start registration",
                ) from exc

        serialized = _serialize_ui_snapshot(
            snap,
            job_id=safe_job,
            public_objective=cfg.objective,
            settlement_missing=False,
        )
        return HTTPStatus.CREATED, {
            "idempotent_replay": False,
            "start_request_id": safe_req,
            "job_id": safe_job,
            "run_id": run_id,
            "run": serialized,
        }

    def _stop_unregistered(self, run_id: str, manager: RunManager, harness: Harness) -> None:
        with self._lock:
            if self._managers.get(run_id) is not manager:
                return
            self._managers.pop(run_id)
            self._harnesses.pop(run_id)
        try:
            manager.shutdown(wait=True)
        except Exception:
            # Keep both resources reachable if the join was not confirmed.
            with self._lock:
                self._managers[run_id] = manager
                self._harnesses[run_id] = harness
        else:
            self._close_unregistered_harness(harness)

    def _handle_existing_start(
        self, owner: str, safe_job: str, safe_req: str, row: dict[str, Any],
        attachments: Attachments | None,
    ) -> tuple[int, dict[str, Any]]:
        status = row["status"]
        if status == "abandoned":
            self._store.record_audit(
                owner, safe_job, safe_req, "abandoned_replay", reason_code="start_request_abandoned"
            )
            return HTTPStatus.CONFLICT, {
                "error": {
                    "code": "start_request_abandoned",
                    "message": "start_request_id was already confirmed absent",
                }
            }
        nonce = row["attachment_nonce"]
        expected_fingerprint = row["attachment_fingerprint"]
        if (
            (row["job_id"] and row["job_id"] != safe_job)
            or (attachments is None and expected_fingerprint != NO_ATTACHMENTS)
            or (
                attachments is not None
                and (
                    expected_fingerprint == NO_ATTACHMENTS
                    or not attachments.matches(nonce, expected_fingerprint)
                )
            )
        ):
            self._store.record_audit(
                owner, safe_job, safe_req, "conflict", reason_code="start_request_conflict"
            )
            return HTTPStatus.CONFLICT, {
                "error": {
                    "code": "start_request_conflict",
                    "message": "start_request_id conflicts with an earlier request",
                }
            }
        if status == "pending":
            return HTTPStatus.CONFLICT, {
                "error": {
                    "code": "start_in_progress",
                    "message": "start request is currently being processed",
                }
            }
        if status == "started" and row["run_id"]:
            run_id = row["run_id"]
            self._store.record_audit(owner, row["job_id"], safe_req, "replayed", run_id=run_id)
            snap = self.get_run(owner, run_id)
            return HTTPStatus.OK, {
                "idempotent_replay": True,
                "start_request_id": safe_req,
                "job_id": row["job_id"],
                "run_id": run_id,
                "run": snap,
            }
        if status == "denied":
            reason = row.get("reason_code") or "start_permission_denied"
            self._store.record_audit(
                owner, row["job_id"], safe_req, "denied_replay", reason_code=reason
            )
            return HTTPStatus.FORBIDDEN, {
                "error": {"code": reason, "message": "start request was denied"}
            }
        reason = row.get("reason_code") or "start_failed"
        if status == "failed_before_start" and (error := pdf_start_error(reason)) is not None:
            return error.status, error.payload()
        return HTTPStatus.CONFLICT, {
            "error": {"code": reason, "message": "prior start request failed before creating run"}
        }

    def lookup_start(self, owner: str, start_request_id: str) -> tuple[int, dict[str, Any]]:
        safe_req = _validate_id(start_request_id, _START_REQ_RE, "start_request_id")
        row = self._store.lookup_or_fence_absent(owner, safe_req)
        if row is None or row["status"] == "abandoned":
            return HTTPStatus.NOT_FOUND, {
                "error": {"code": "start_request_not_found", "message": "start request not found"}
            }
        if row["status"] == "pending":
            with self._run_operation():
                row = self._retry_deferred(row)
        if row["status"] == "pending":
            return HTTPStatus.OK, {
                "status": "pending",
                "start_request_id": safe_req,
                "job_id": row["job_id"],
                **({"reason_code": row["reason_code"]} if row["reason_code"] else {}),
            }
        if row["status"] == "denied":
            return HTTPStatus.OK, {
                "status": "denied",
                "start_request_id": safe_req,
                "job_id": row["job_id"],
                "reason_code": row.get("reason_code") or "start_permission_denied",
            }
        if row["status"] == "failed_before_start":
            return HTTPStatus.OK, {
                "status": "failed_before_start",
                "start_request_id": safe_req,
                "job_id": row["job_id"],
                "reason_code": row.get("reason_code") or "start_failed",
            }
        run_id = row["run_id"]
        snap = self.get_run(owner, run_id)
        return HTTPStatus.OK, {
            "status": "created",
            "start_request_id": safe_req,
            "job_id": row["job_id"],
            "run_id": run_id,
            "run": snap,
        }

    def _authorize_run(self, owner: str, run_id: str) -> dict[str, Any]:
        safe_run = _validate_id(run_id, _ID_RE, "run_id")
        record = self._store.get_run_owner(safe_run)
        if record is None:
            # A registered run always wins; CLI runs fill only ids nobody registered, and only for
            # the local principal. Other owners get the same 404 as for an absent run.
            if owner == _CLI_RUN_OWNER and self._cli_runs_dir is not None:
                cli_record = self._find_cli_run(safe_run)
                if cli_record is not None:
                    return cli_record
            raise UiJobApiError(HTTPStatus.NOT_FOUND, "run_not_found", "run not found")
        if record["owner"] != owner:
            self._store.record_audit(
                owner,
                record["job_id"],
                record["start_request_id"],
                "read_denied",
                run_id=safe_run,
                reason_code="forbidden",
            )
            raise UiJobApiError(HTTPStatus.FORBIDDEN, "forbidden", "access denied")
        return record

    def _cli_root(self) -> Path | None:
        """The CLI folder itself must be a real directory; a symlinked root is refused."""
        if self._cli_runs_dir is None:
            return None
        try:
            if not stat.S_ISDIR(self._cli_runs_dir.lstat().st_mode):
                return None
            root = self._cli_runs_dir.resolve(strict=True)
        except (OSError, RuntimeError):
            return None
        return root if root.is_dir() else None

    @staticmethod
    def _cli_job_id(exp_name: str | None) -> str:
        if not exp_name:
            return _CLI_RUN_SOURCE
        candidate = re.sub(r"[^A-Za-z0-9._-]+", "-", f"cli-{exp_name}")[:64].rstrip(".-_")
        if ".." in candidate or _ID_RE.fullmatch(candidate) is None:
            return _CLI_RUN_SOURCE
        return candidate

    def _cli_run_record(
        self, root: Path, run_dir: Path, exp_name: str | None
    ) -> dict[str, Any] | None:
        """Read-only owner record for one CLI run folder, or None if any hygiene check fails."""
        run_id = run_dir.name
        if ".." in run_id or _ID_RE.fullmatch(run_id) is None:
            return None
        try:
            if not stat.S_ISDIR(run_dir.lstat().st_mode):
                return None
            resolved = run_dir.resolve(strict=True)
            if resolved == root or not resolved.is_relative_to(root):
                return None
            # Direct children of the UI out dir are UI run slots (possibly a pending start of
            # another owner); they are never re-labelled as CLI runs.
            if resolved.parent == self._out_dir:
                return None
            run_db = resolved / RUN_DB_NAME
            db_stat = run_db.lstat()
            if not stat.S_ISREG(db_stat.st_mode) or run_db.resolve(strict=True) != run_db:
                return None
        except (OSError, RuntimeError, ValueError):
            return None
        created_at = (
            datetime.fromtimestamp(db_stat.st_mtime, UTC)
            .isoformat(timespec="microseconds")
            .replace("+00:00", "Z")
        )
        return {
            "run_id": run_id,
            "owner": _CLI_RUN_OWNER,
            "job_id": self._cli_job_id(exp_name),
            "run_dir": str(resolved),
            "start_request_id": "",
            "created_at": created_at,
            "source": _CLI_RUN_SOURCE,
        }

    def _discover_cli_runs(self) -> list[dict[str, Any]]:
        """CLI runs in one canonical order, first match per run id wins.

        Order: `<root>/<run_id>` by name, then `<root>/experiments/<exp>/<run_id>` by experiment
        and run name. One entry budget is shared by every directory read in the scan, and the
        scan stops at the run cap. Targeted lookups reuse this scan, so a run can be opened
        exactly when it is listed and a duplicate id always resolves to the same archive.
        """
        root = self._cli_root()
        if root is None:
            return []
        budget = _CLI_SCAN_ENTRY_LIMIT

        def subdirs(parent: Path) -> list[str]:
            nonlocal budget
            names: list[str] = []
            try:
                with os.scandir(parent) as entries:
                    for entry in entries:
                        if budget <= 0:
                            break
                        budget -= 1
                        with suppress(OSError):
                            if entry.is_dir(follow_symlinks=False):
                                names.append(entry.name)
            except OSError:
                return []
            return sorted(names)

        found: dict[str, dict[str, Any]] = {}
        valid = 0

        def consider(run_dir: Path, exp_name: str | None) -> bool:
            """Record one candidate; False once the run cap is reached."""
            nonlocal valid
            record = self._cli_run_record(root, run_dir, exp_name)
            if record is not None:
                valid += 1
                found.setdefault(record["run_id"], record)
            return valid < _CLI_RUN_LIMIT

        top = subdirs(root)
        for name in top:
            if not consider(root / name, None):
                return list(found.values())
        if _CLI_EXPERIMENTS_DIR in top:
            experiments = root / _CLI_EXPERIMENTS_DIR
            for exp_name in subdirs(experiments):
                if budget <= 0:
                    break
                for run_name in subdirs(experiments / exp_name):
                    if not consider(experiments / exp_name / run_name, exp_name):
                        return list(found.values())
        return list(found.values())

    def _find_cli_run(self, run_id: str) -> dict[str, Any] | None:
        """Targeted lookup through the same bounded scan as the list (see `_discover_cli_runs`)."""
        return next((rec for rec in self._discover_cli_runs() if rec["run_id"] == run_id), None)

    @staticmethod
    @contextmanager
    def _cli_archive_errors(record: dict[str, Any]):
        """A CLI archive is outside input: its damage is the caller's 422, not our 500.

        UI-registered runs keep their established error mapping unchanged.
        """
        if record.get("source") != _CLI_RUN_SOURCE:
            yield
            return
        try:
            yield
        except (UiJobApiError, RevisionReadError) as exc:
            if exc.status < 500:
                raise
            raise UiJobApiError(
                HTTPStatus.UNPROCESSABLE_ENTITY, "run_unreadable", "run archive is unreadable"
            ) from exc
        except sqlite3.Error as exc:
            raise UiJobApiError(
                HTTPStatus.UNPROCESSABLE_ENTITY, "run_unreadable", "run archive is unreadable"
            ) from exc

    @staticmethod
    def _refuse_cli_run(record: dict[str, Any]) -> None:
        # Endpoints backed by process-wide writable stores or UI start rows (XSS fire store,
        # document analysis) have nothing to say about a CLI run; refuse before touching them.
        # Lifecycle control (cancel, pause, resume) is refused the same way: no in-process
        # manager owns a CLI run, and the client maps this code to its read-only explanation.
        # The refusal comes before any archive read, so it does not depend on the run's state.
        if record.get("source") == _CLI_RUN_SOURCE:
            raise UiJobApiError(
                HTTPStatus.CONFLICT, "cli_run_read_only", "not available for CLI runs"
            )

    @staticmethod
    def _tag_source(record: dict[str, Any], snapshot: dict[str, Any]) -> dict[str, Any]:
        # Only CLI snapshots carry a source tag; UI snapshots keep their established shape.
        if record.get("source") == _CLI_RUN_SOURCE:
            snapshot["source"] = _CLI_RUN_SOURCE
        return snapshot

    def _manager_for(self, run_id: str) -> RunManager | None:
        with self._lock:
            return self._managers.get(run_id)

    def _public_objective_for(self, owner_record: dict[str, Any]) -> str:
        stored = owner_record.get("public_objective")
        if isinstance(stored, str) and stored:
            return stored
        objective = _read_effective_objective(Path(owner_record["run_dir"]))
        return objective or owner_record["job_id"]

    def _run_read_error(self, owner_record: dict[str, Any], **timing: Any) -> dict[str, Any]:
        public_objective = owner_record.get("public_objective")
        if not isinstance(public_objective, str) or not public_objective:
            public_objective = owner_record["job_id"]
        return sanitize_output(
            {
                "run_id": owner_record["run_id"],
                "job_id": owner_record["job_id"],
                "status": "read_error",
                "read_error": True,
                "is_terminal": False,
                "stop_reason": None,
                "objective_outcome": None,
                "settlement_missing": False,
                "objective": sanitize_output_text(public_objective),
                "started_at": None,
                "ended_at": None,
                "last_event_seq": 0,
                **timing,
            }
        )

    @staticmethod
    def _archive_file_sig(run_dir: Path) -> tuple[Any, ...] | None:
        """File-stat signature of an archived run's DB, WAL, and effective config."""
        db_path = run_dir / RUN_DB_NAME
        try:
            db_st = db_path.lstat()
        except OSError:
            return None
        wal_sig: tuple[int, int] | None = None
        try:
            wal_st = Path(f"{db_path}-wal").lstat()
            wal_sig = (wal_st.st_mtime_ns, wal_st.st_size)
        except OSError:
            pass
        eff_sig: tuple[int, int] | None = None
        try:
            eff_st = (run_dir / "experiment.effective.json").lstat()
            eff_sig = (eff_st.st_mtime_ns, eff_st.st_size)
        except OSError:
            pass
        return (db_st.st_dev, db_st.st_ino, db_st.st_mtime_ns, db_st.st_size, wal_sig, eff_sig)

    def _read_run_snapshot(
        self, owner_record: dict[str, Any], *, _second_read: bool = False
    ) -> dict[str, Any]:
        """One public snapshot of a run.

        Probe unmanaged runs after closing the read snapshot. Before reporting an interruption,
        read the archive again because a writer can settle it just before releasing the lock.
        """
        run_id = owner_record["run_id"]
        job_id = owner_record["job_id"]
        manager = self._manager_for(run_id)
        run_dir = Path(owner_record["run_dir"])
        cache_key: tuple[Any, ...] | None = None
        if manager is None and not _second_read:
            sig = self._archive_file_sig(run_dir)
            if sig is not None:
                cache_key = (run_id, str(run_dir), job_id, sig)
                with self._snapshot_cache_lock:
                    cached = self._snapshot_cache.get(cache_key)
                if cached is not None:
                    return copy.deepcopy(cached)
        archive = RunDB(run_dir / RUN_DB_NAME)
        timing: dict[str, Any] = {}
        unmanaged_active = False
        try:
            with archive.revision_snapshot(
                run_id, _defer_unpublished_approval=manager is not None
            ) as (db, ruleset, head):
                if head is None and manager is not None:
                    return _serialize_ui_snapshot(
                        manager.get_snapshot(run_id),
                        job_id=job_id,
                        public_objective=self._public_objective_for(owner_record),
                        settlement_missing=False,
                    )

                started_at, ended_at = db.execute(
                    "SELECT started_at, ended_at FROM main.archive WHERE singleton=1 AND run=?",
                    (run_id,),
                ).fetchone()
                (last,) = db.execute(
                    "SELECT coalesce(max(seq),0) FROM main.public_events"
                ).fetchone()
                timing = {
                    "started_at": started_at if isinstance(started_at, str) else None,
                    "ended_at": ended_at if isinstance(ended_at, str) else None,
                    "last_event_seq": public_number(last),
                }
                if head is not None:
                    status, stop_reason, outcome = self._read_published_run_verdict(
                        db, ruleset, run_id, head
                    )
                    settlement_missing = False
                else:
                    verdict = self._read_unpublished_run_verdict(db, run_id, ended_at)
                    if verdict is None:
                        return self._run_read_error(owner_record, **timing)
                    status, stop_reason, outcome, settlement_missing = verdict
                    unmanaged_active = (
                        manager is None and not ended_at and status in _ACTIVE_LIFECYCLE
                    )
        except RevisionReadError as exc:
            if exc.code == "run_not_found":
                if manager is None:
                    raise UiJobApiError(
                        HTTPStatus.NOT_FOUND, "run_not_found", "run archive not found"
                    ) from exc
                return _serialize_ui_snapshot(
                    manager.get_snapshot(run_id),
                    job_id=job_id,
                    public_objective=self._public_objective_for(owner_record),
                    settlement_missing=False,
                )
            # Validation may wrap a database or schema failure with the same code.
            if exc.code in ("revision_unreadable", "revision_identity_mismatch") and not isinstance(
                exc.__cause__, (sqlite3.Error, HarnessError)
            ):
                return self._run_read_error(owner_record, **timing)
            raise

        liveness_fields: dict[str, Any] = {}
        if unmanaged_active:
            liveness: run_lock.Liveness = "unknown"
            with suppress(OSError):
                liveness = run_lock.probe(run_dir)
            liveness_fields = {"liveness": liveness, "recovery": {"state": "unknown"}}
            legacy_cli_stale = (
                liveness == "unknown"
                and owner_record.get("source") == _CLI_RUN_SOURCE
                and self._legacy_cli_archive_is_stale(run_dir)
            )
            if liveness == "terminated" or legacy_cli_stale:
                if not _second_read:
                    return self._read_run_snapshot(owner_record, _second_read=True)
                status = _INTERRUPTED_STATUS
                stop_reason = _INTERRUPTED_STOP_REASON
                outcome = _INTERRUPTED_STATUS
            elif liveness == "live":
                status = RunLifecycleStatus.RUNNING.value

        snapshot = sanitize_output(
            {
                "run_id": run_id,
                "job_id": job_id,
                "status": status,
                "is_terminal": status in _TERMINAL_SNAPSHOT_STATUSES,
                "stop_reason": stop_reason,
                "objective_outcome": outcome,
                "settlement_missing": settlement_missing,
                "objective": sanitize_output_text(self._public_objective_for(owner_record)),
                **liveness_fields,
                **timing,
            }
        )
        if cache_key is not None and snapshot.get("is_terminal") is True:
            with self._snapshot_cache_lock:
                if len(self._snapshot_cache) >= 512:
                    self._snapshot_cache.pop(next(iter(self._snapshot_cache)))
                self._snapshot_cache[cache_key] = copy.deepcopy(snapshot)
        return snapshot

    @staticmethod
    def _legacy_cli_archive_is_stale(run_dir: Path) -> bool:
        """Apply the legacy CLI freshness rule only when the lock file is absent."""
        try:
            (run_dir / run_lock.LOCK_NAME).lstat()
        except FileNotFoundError:
            pass
        except OSError:
            return False
        else:
            return False

        latest: float | None = None
        for suffix in _CLI_ARCHIVE_FILES:
            try:
                mtime = (run_dir / f"{RUN_DB_NAME}{suffix}").lstat().st_mtime
            except FileNotFoundError:
                continue
            except OSError:
                return False
            latest = mtime if latest is None else max(latest, mtime)
        return latest is not None and time.time() - latest >= _CLI_STALE_SECONDS

    @staticmethod
    def _read_unpublished_run_verdict(
        db: sqlite3.Connection, run_id: str, ended_at: str | None
    ) -> tuple[str, str | None, str | None, bool] | None:
        if db.execute("SELECT 1 FROM main.sqlite_schema WHERE name='runs'").fetchone():
            row = db.execute(
                "SELECT body FROM main.decisions JOIN main.runs ON current=id WHERE runs.run=?",
                (run_id,),
            ).fetchone()
            if row:
                decision = json.loads(row[0])
                return (
                    str(decision["status"] or RunLifecycleStatus.RUNNING.value),
                    decision["stop_reason"],
                    decision["objective_outcome"],
                    False,
                )
        if not ended_at:
            return RunLifecycleStatus.RUNNING.value, None, None, False

        row = db.execute(
            "SELECT body FROM main.public_events "
            "WHERE event='engine_run_finished' ORDER BY seq DESC LIMIT 1"
        ).fetchone()
        if row is None:
            return None
        body = json.loads(row[0]) if isinstance(row[0], str) else {}
        event = body.get("data") if isinstance(body.get("data"), dict) else body
        status = event.get("status")
        stop_reason = event.get("stop_reason")
        if status in (RunLifecycleStatus.FAILED.value, RunLifecycleStatus.CANCELLED.value):
            return status, stop_reason, status, False
        return (
            RunLifecycleStatus.COMPLETED.value,
            stop_reason,
            ObjectiveOutcome.INCOMPLETE.value,
            True,
        )

    def list_runs(self, owner: str) -> dict[str, Any]:
        self._retire_terminal_harnesses()
        records = self._store.list_runs_for_owner(owner)
        if owner == _CLI_RUN_OWNER and self._cli_runs_dir is not None:
            registered = self._store.registered_run_ids()
            cli_records = [
                rec for rec in self._discover_cli_runs() if rec["run_id"] not in registered
            ]
            if cli_records:
                # Stable sort keeps the store's order among UI runs with equal timestamps.
                records = sorted(
                    [*records, *cli_records], key=lambda rec: rec["created_at"], reverse=True
                )
        runs: list[dict[str, Any]] = []
        for rec in records:
            try:
                snapshot = self._read_run_snapshot(rec)
            except (HarnessError, sqlite3.Error, OSError, ValueError):
                snapshot = self._run_read_error(rec)
            runs.append(self._tag_source(rec, snapshot))
        return {"runs": runs, "total": len(runs)}

    def get_run(self, owner: str, run_id: str) -> dict[str, Any]:
        self._retire_terminal_harnesses()
        rec = self._authorize_run(owner, run_id)
        return self._get_run_snapshot(rec)

    def list_xss_probes(self, owner: str, run_id: str) -> dict[str, Any]:
        self._refuse_cli_run(self._authorize_run(owner, run_id))
        from base_harness.xss_fire import XssFireStore, default_db_path, probe_script_url

        probes = XssFireStore(default_db_path()).list_probes(run_id=run_id, limit=100)
        public_base = read_xss_fire_public_base_url()
        for probe in probes:
            probe["script_url"] = None
            if public_base:
                with suppress(ValueError):
                    probe["script_url"] = probe_script_url(probe["probe_id"], public_base)
        return {"run_id": run_id, "probes": probes, "returned": len(probes)}

    def list_xss_fires(self, owner: str, run_id: str) -> dict[str, Any]:
        self._refuse_cli_run(self._authorize_run(owner, run_id))
        from base_harness.xss_fire import XssFireStore, default_db_path

        fires = XssFireStore(default_db_path()).list_fires(run_id=run_id, limit=100)
        return {"run_id": run_id, "fires": fires, "returned": len(fires)}

    def get_xss_fire(self, owner: str, run_id: str, fire_id: str) -> dict[str, Any]:
        self._refuse_cli_run(self._authorize_run(owner, run_id))
        from base_harness.xss_fire import XssFireStore, default_db_path

        fire = XssFireStore(default_db_path()).get_fire(fire_id)
        if fire is None or fire.get("run_id") != run_id:
            raise UiJobApiError(HTTPStatus.NOT_FOUND, "xss_fire_not_found", "XSS fire not found")
        return fire

    def get_xss_fire_artifact(
        self, owner: str, run_id: str, fire_id: str, kind: str
    ) -> tuple[bytes, str, str]:
        self._refuse_cli_run(self._authorize_run(owner, run_id))
        from base_harness.xss_fire import XssFireStore, default_db_path

        store = XssFireStore(default_db_path())
        fire = store.get_fire(fire_id)
        if fire is None or fire.get("run_id") != run_id:
            raise UiJobApiError(HTTPStatus.NOT_FOUND, "xss_fire_not_found", "XSS fire not found")
        artifact = store.get_artifact(fire_id, kind)
        if artifact is None:
            raise UiJobApiError(
                HTTPStatus.NOT_FOUND, "xss_artifact_not_found", "XSS artifact not found"
            )
        mime, content = artifact
        if len(content) > _MAX_XSS_ARTIFACT_RESPONSE or (
            kind == "screenshot" and mime != "image/png"
        ):
            raise UiJobApiError(
                HTTPStatus.UNPROCESSABLE_ENTITY,
                "xss_artifact_invalid",
                "XSS artifact is unavailable",
            )
        if kind == "screenshot":
            return content, "image/png", f"xss-fire-{fire_id}.png"
        return content, "text/plain; charset=utf-8", f"xss-fire-{fire_id}-{kind}.txt"

    def asset_observations(self, owner: str, run_id: str) -> dict[str, Any]:
        record = self._authorize_run(owner, run_id)
        if record.get("source") == _CLI_RUN_SOURCE:
            # CLI runs live outside the UI out dir; the record was just rebuilt from disk, but the
            # containment is re-checked here so this read never trusts a stale path.
            directory = Path(record["run_dir"])
            cli_root = self._cli_root()
            if (
                cli_root is None
                or directory.name != run_id
                or directory == cli_root
                or not directory.is_relative_to(cli_root)
            ):
                raise UiJobApiError(422, "run_unreadable", "run archive is unavailable")
        else:
            directory = self._out_dir / run_id
        if record["run_id"] != run_id or record["run_dir"] != str(directory):
            raise UiJobApiError(422, "run_unreadable", "run archive is unavailable")
        manager = self._manager_for(run_id)
        if manager and not manager.managed_status(run_id).is_terminal:
            raise UiJobApiError(503, "run_active", "retry after the run finishes")
        try:
            path = directory / RUN_DB_NAME
            if path.resolve(strict=True) != path or not path.is_file():
                raise ValueError("invalid archive path")
            directory_identity = directory.lstat()
            job_id = _validate_id(record["job_id"], _ID_RE, "job_id")
            page = _read_traffic(TrafficPageSnapshots(), run_id, path, limit=ASSET_ROW_LIMIT)
            if path.resolve(strict=True) != path or not os.path.samestat(
                directory_identity, directory.lstat()
            ):
                raise TrafficStoreBusy("archive directory changed during read")
            return project_observations(page, run_id, job_id)
        except FileNotFoundError as exc:
            raise UiJobApiError(404, "archive_missing", "run archive is missing") from exc
        except TrafficStoreBusy as exc:
            raise UiJobApiError(503, "archive_busy", "retry archive read") from exc
        except (HarnessError, OSError, ValueError, TypeError, KeyError, AttributeError) as exc:
            raise UiJobApiError(422, "run_unreadable", "run archive is unavailable") from exc

    def cancel_run(self, owner: str, run_id: str) -> dict[str, Any]:
        rec = self._authorize_run(owner, run_id)
        self._refuse_cli_run(rec)
        current = self._get_run_snapshot(rec)
        if current["is_terminal"] or current.get("read_error"):
            raise UiJobApiError(HTTPStatus.CONFLICT, "run_not_active", "run is not active")
        manager = self._manager_for(rec["run_id"])
        if manager is None:
            raise UiJobApiError(HTTPStatus.CONFLICT, "run_not_active", "run is not active here")
        try:
            manager.cancel_run(rec["run_id"], reason="stopped by operator")
        except _CancellationClosed as exc:
            raise UiJobApiError(
                HTTPStatus.CONFLICT, "run_not_active", "cancellation is closed"
            ) from exc
        return self._get_run_snapshot(rec)

    def _create_run_manager(self, harness: Harness, model: Any) -> RunManager:
        """The run's own manager, with this service's permission mode (start and recovery)."""
        reviewer = (
            (lambda _requests: True)
            if self._auto_approve_in_scope
            else self._permission_reviewer
        )
        return harness.create_manager(
            planner_model=model,
            out_dir=self._out_dir,
            permission_reviewer=reviewer,
            permission_approval_mode=(
                "auto_in_scope" if self._auto_approve_in_scope else "interactive"
            ),
        )

    def _runs_here(self, run_id: str) -> bool:
        """A manager of this service still runs it (row 3, `run_active`). A finished run's
        manager stays registered for reads; its archive answers the rows instead."""
        manager = self._manager_for(run_id)
        if manager is None:
            return False
        try:
            return not manager.managed_status(run_id).is_terminal
        except Exception:  # an unknown or unreadable entry is treated as live
            return True

    def _rebuild_for_recovery(
        self, owner: str, rec: dict[str, Any], *, review: bool
    ) -> tuple[_PreparedRun | None, Any]:
        """ENH-06 (3.6, 5.3 step 5): the run's spec rebuilt from its effective record.

        Returns `(prepared, None)`, or `(None, binding)` with a binding that fails closed at
        row 15 or 17 once rows 2 to 14 have passed, so the first failing row still decides the
        code. The record is read through the bounded no-follow reader and its bytes must equal
        the record rendered again from the rebuilt configuration; the store compares their
        digest with the one it was bound to. A start authorizer or operator refusal raises.
        """
        from base_harness.engine import recovery as _recovery
        from base_harness.engine.checkpoint import Binding

        def mismatch(reason: str) -> Binding:
            # No store is bound to this digest, so row 15 answers `checkpoint_spec_mismatch`.
            return Binding(ObjectiveSpec("unbound"), "0" * 64, None, "", reason)

        run_dir = Path(rec["run_dir"])
        try:
            raw = _read_bounded_sidecar(run_dir, EFFECTIVE_CONFIG_NAME, _EFFECTIVE_CONFIG_MAX_BYTES)
        except _SidecarUnreadable:
            raw = None
        if raw is None:
            return None, mismatch("effective_record_unreadable")
        try:
            cfg_snap, raw_doc, bound_checklist = _config_from_effective_record(
                raw, rec["run_id"], run_dir=run_dir
            )
        except (ConfigError, ValueError, TypeError, RecursionError):
            return None, mismatch("effective_record_invalid")
        try:
            prepared = self._prepare_run(
                owner,
                rec["job_id"],
                rec["run_id"],
                None,
                snapshot=(cfg_snap, raw_doc),
                bound_checklist=bound_checklist,
                review=review,
            )
        except _RunDenied as exc:
            raise UiJobApiError(HTTPStatus.FORBIDDEN, exc.code, exc.message) from exc
        except UiJobApiError as exc:
            # Providers, keys, the oracle interpreter or the XSS observer of this process.
            return None, _recovery.unbound(exc.code)
        except Exception as exc:  # the rebuild must not leak a value; the type names it
            return None, _recovery.unbound(type(exc).__name__)
        if prepared.effective_bytes != raw:
            self._close_unregistered_harness(prepared.harness)
            return None, mismatch("effective_record_differs")
        return prepared, None

    def _recovery_refusal(
        self, owner: str, rec: dict[str, Any], code: str, *, admitted: bool = False
    ) -> None:
        # 5.4: the refusal is recorded in the caller's own sink, the service state database.
        with suppress(Exception):
            self._store.record_audit(
                owner, rec.get("job_id") or "", "",
                "recovered" if admitted else "recovery_refused",
                run_id=rec["run_id"], reason_code=None if admitted else code,
            )

    def recovery_status(self, owner: str, run_id: str) -> dict[str, Any]:
        """ENH-06 `GET /runs/{id}/recovery`: steps 0 to 6 of 5.3 (rows 1 to 17), no write.

        Step 0 (the owner record, then CLI runs, `cli_run_read_only`) comes before any file
        is opened. The spec is rebuilt from the run's effective record and the keys of this
        process; no operator is asked for approvals. Every file of the run directory is left
        byte-identical (G6). Codes and counts only; no value of the run is returned.
        """
        rec = self._authorize_run(owner, run_id)

        def unavailable(code: str) -> dict[str, Any]:
            return {
                "run_id": rec["run_id"], "state": "unavailable", "recoverable": False,
                "code": code,
            }

        if rec.get("source") == _CLI_RUN_SOURCE:
            return unavailable("cli_run_read_only")
        if self._runs_here(rec["run_id"]):
            return unavailable("run_active")
        from base_harness.engine import recovery as _recovery
        from base_harness.engine.checkpoint import Binding, RecoveryRefused

        prepared, binding = self._rebuild_for_recovery(owner, rec, review=False)
        try:
            if prepared is not None:
                try:
                    compat, digest, error = prepared.harness.describe_engine(prepared.spec)
                except Exception as exc:  # pure by contract; any failure refuses (row 16/17)
                    compat, digest, error = None, "", type(exc).__name__
                binding = Binding(
                    prepared.spec, prepared.effective_sha256, compat, digest, error
                )
            run_dir = Path(rec["run_dir"])
            plan = _recovery.inspect_run(run_dir.parent.resolve(), run_dir.name, binding)
        except RecoveryRefused as exc:
            return unavailable(exc.code)
        finally:
            if prepared is not None:
                self._close_unregistered_harness(prepared.harness)
        return {"run_id": rec["run_id"], "state": "available", **_recovery.describe(plan)}

    def recover_run(self, owner: str, run_id: str) -> dict[str, Any]:
        with self._run_operation():
            return self._recover_run(owner, run_id)

    def _recover_run(self, owner: str, run_id: str) -> dict[str, Any]:
        """ENH-06 `POST /runs/{id}/recover`: continue an interrupted UI run (5.3).

        The same rows as the GET, then `RunManager.recover_run` admits the run (row 18,
        `checkpoint_changed`, is POST-only) and continues it in the background from its last
        round commit under a new manager of this service. Approvals are asked again as at a
        start. A refusal is a 409 with the first failing code and writes nothing in the run
        directory. `/resume` keeps its pause meaning.
        """
        rec = self._authorize_run(owner, run_id)
        self._refuse_cli_run(rec)
        from base_harness.engine import recovery as _recovery
        from base_harness.engine.checkpoint import RecoveryRefused

        def refuse(code: str) -> UiJobApiError:
            self._recovery_refusal(owner, rec, code)
            return UiJobApiError(HTTPStatus.CONFLICT, code, "run cannot be recovered")

        if self._runs_here(rec["run_id"]):
            raise refuse("run_active")
        run_dir = Path(rec["run_dir"])
        prepared, binding = self._rebuild_for_recovery(owner, rec, review=True)
        if prepared is None:
            try:
                _recovery.inspect_run(run_dir.parent.resolve(), run_dir.name, binding)
            except RecoveryRefused as exc:
                raise refuse(exc.code) from None
            raise refuse("recovery_config_unavailable")  # unreachable: the binding refuses
        harness = prepared.harness
        manager: RunManager | None = None
        try:
            manager = self._create_run_manager(harness, prepared.model)
            manager.recover_run(
                rec["run_id"], prepared.spec, prepared.effective_sha256,
                out_dir=run_dir.parent.resolve(), background=True,
                **_judge_after_run(
                    prepared.judge_model, judge_on_cancel=self._judge_on_cancel
                ),
            )
        except Exception as exc:
            # An attempt that failed after its admission stays spent. Join before release.
            if manager is not None:
                manager.shutdown(wait=True)
            self._close_unregistered_harness(harness)
            if isinstance(exc, RecoveryRefused):
                raise refuse(exc.code) from None
            if isinstance(exc, UiJobApiError):
                raise
            raise UiJobApiError(
                HTTPStatus.INTERNAL_SERVER_ERROR, "recovery_failed", "failed to recover run"
            ) from exc
        with self._lock:
            self._managers[rec["run_id"]] = manager
            self._harnesses[rec["run_id"]] = harness
        self._recovery_refusal(owner, rec, "", admitted=True)
        return self._get_run_snapshot(rec)

    def pause_run(self, owner: str, run_id: str) -> dict[str, Any]:
        return self._toggle_pause(owner, run_id, resume=False)

    def resume_run(self, owner: str, run_id: str) -> dict[str, Any]:
        return self._toggle_pause(owner, run_id, resume=True)

    def _toggle_pause(self, owner: str, run_id: str, *, resume: bool) -> dict[str, Any]:
        rec = self._authorize_run(owner, run_id)
        self._refuse_cli_run(rec)
        current = self._get_run_snapshot(rec)
        if current["is_terminal"] or current.get("read_error"):
            raise UiJobApiError(HTTPStatus.CONFLICT, "run_not_active", "run is not active")
        manager = self._manager_for(rec["run_id"])
        if manager is None:
            raise UiJobApiError(HTTPStatus.CONFLICT, "run_not_active", "run is not active here")
        try:
            if resume:
                manager.resume_run(rec["run_id"])
            else:
                manager.pause_run(rec["run_id"])
        except RunStateConflict as exc:
            action = "resumed" if resume else "paused"
            raise UiJobApiError(
                HTTPStatus.CONFLICT, "invalid_run_state", f"run cannot be {action} now"
            ) from exc
        try:
            return self._get_run_snapshot(rec)
        except TrafficStoreBusy:
            # A resumed engine starts writing at once; the change was applied, so answer
            # from the live manager rather than failing a request that succeeded.
            return _serialize_ui_snapshot(
                manager.get_snapshot(rec["run_id"]),
                job_id=rec["job_id"],
                public_objective=self._public_objective_for(rec),
                settlement_missing=False,
            )

    def get_run_detail(self, owner: str, run_id: str) -> dict[str, Any]:
        rec = self._authorize_run(owner, run_id)
        snapshot = self._get_run_snapshot(rec)
        row = self._store.get_start(owner, rec["start_request_id"])
        if row is None or row["attachment_fingerprint"] == NO_ATTACHMENTS:
            snapshot["attachments"] = []
        else:
            snapshot["attachments"] = None
            with suppress(OSError, ValueError, RecursionError):
                reservation = AttachmentReservation.from_row(self._out_dir, row)
                if row["run_id"] == reservation.run_id == run_id:
                    snapshot["attachments"] = reservation.read()
        return snapshot

    def analyze_document(
        self, owner: str, run_id: str, identifier: str, payload: dict[str, Any],
    ) -> dict[str, Any]:
        record = self._authorize_run(owner, run_id)
        self._refuse_cli_run(record)
        pages = payload.get("pages")
        if (
            payload.keys() != {"pages"} or not isinstance(pages, list)
            or not 1 <= len(pages) <= 3
            or any(type(page) is not int or page < 1 or page > 2000 for page in pages)
            or len(set(pages)) != len(pages)
        ):
            raise UiJobApiError(400, "invalid_pages", "Select one to three distinct page numbers")
        request_id = record["start_request_id"]
        row = self._store.get_start(owner, request_id)
        if (
            row is None or row["status"] != "started" or row["owner"] != owner
            or row["start_request_id"] != request_id or row["job_id"] != record["job_id"]
            or row["run_id"] != run_id or row["attachment_run_id"] != run_id
            or row["attachment_fingerprint"] == NO_ATTACHMENTS
        ):
            raise UiJobApiError(404, "document_not_found", "PDF attachment not found")
        try:
            reservation = AttachmentReservation.from_row(self._out_dir, row)
            original = reservation.read_pdf(identifier)
        except (OSError, ValueError, RecursionError):
            raise UiJobApiError(
                422, "document_unreadable", "PDF attachment is unavailable"
            ) from None
        if original is None:
            raise UiJobApiError(404, "document_not_found", "PDF attachment not found")
        if self._document_analysis is None:
            raise UiJobApiError(503, "analysis_unavailable", "Document analysis is unavailable")
        extracted = self._pdf_parser.extract(original, pages)
        summary = self._document_analysis.summarize(identifier, extracted)
        return {
            "summary": summary,
            "pages": [{"page": item["page"], "truncated": item["truncated"]} for item in extracted],
        }

    def _get_run_snapshot(self, rec: dict[str, Any]) -> dict[str, Any]:
        try:
            with self._cli_archive_errors(rec):
                return self._tag_source(rec, self._read_run_snapshot(rec))
        except RevisionReadError as exc:
            raise UiJobApiError(exc.status, exc.code, str(exc)) from exc
        except (sqlite3.Error, OSError, ValueError) as exc:
            raise UiJobApiError(
                HTTPStatus.UNPROCESSABLE_ENTITY, "run_unreadable", "run archive is unreadable"
            ) from exc

    def wait_run(self, run_id: str, timeout_s: float = 10.0) -> RunSnapshot | None:
        """Helper for tests or local callers to wait on a background run."""
        manager = self._manager_for(run_id)
        if manager is None:
            return None
        return manager.wait(run_id, timeout_s=timeout_s)

    def get_state(self, owner: str, run_id: str) -> dict[str, Any]:
        rec = self._authorize_run(owner, run_id)
        manager = self._manager_for(run_id)
        try:
            if manager is not None:
                state = manager.get_state(run_id)
            else:
                db_path = Path(rec["run_dir"]) / RUN_DB_NAME
                if not db_path.is_file():
                    raise UiJobApiError(
                        HTTPStatus.CONFLICT,
                        "run_not_finished",
                        "run state is not yet published",
                    )
                state = RunDB(db_path).result(run_id).state
            return _project_public_state(state, run_id)
        except UiJobApiError:
            raise
        except RunReportNotPublished as exc:
            raise UiJobApiError(
                HTTPStatus.CONFLICT, "run_not_finished", "run state is not yet published"
            ) from exc
        except RevisionReadError as exc:
            raise UiJobApiError(exc.status, exc.code, str(exc)) from exc
        except (sqlite3.Error, KeyError, ValueError, TypeError, OSError, EngineError) as exc:
            raise UiJobApiError(
                HTTPStatus.UNPROCESSABLE_ENTITY, "state_unreadable", "run state is unreadable"
            ) from exc

    def get_events(
        self, owner: str, run_id: str, *, after_seq: int = 0, limit: int = 100
    ) -> dict[str, Any]:
        rec = self._authorize_run(owner, run_id)
        if after_seq < 0 or not 1 <= limit <= 500:
            raise UiJobApiError(
                HTTPStatus.BAD_REQUEST, "invalid_query_param", "invalid cursor/limit"
            )
        manager = self._manager_for(run_id)
        if manager is not None:
            page = manager.get_events(run_id, after_seq=after_seq, limit=limit)
            raw_events = [
                {
                    "seq": ev.seq,
                    "ts": ev.ts,
                    "run_id": ev.run_id,
                    "event": (
                        ev.event if _VALID_EVENT_NAME.fullmatch(ev.event) else "unrecognized_event"
                    ),
                    "round_index": ev.round_index,
                    "intent_id": _public_id(ev.intent_id),
                    "worker_run_id": _public_id(ev.worker_run_id),
                    **public_event_data(ev.event, ev.data, _public_id),
                }
                for ev in page.events
            ]
            return {
                "run_id": run_id,
                "events": raw_events,
                "next_cursor": page.next_cursor,
                "has_more": page.has_more,
            }
        db_path = Path(rec["run_dir"]) / RUN_DB_NAME
        if not db_path.is_file():
            return {"run_id": run_id, "events": [], "next_cursor": after_seq, "has_more": False}
        with self._cli_archive_errors(rec):
            fetched = RunDB(db_path).events(run_id, after=after_seq, limit=limit + 1)
        has_more = len(fetched) > limit
        sliced = fetched[:limit]
        raw_events = [
            {
                "seq": ev["seq"],
                "ts": ev.get("ts", ""),
                "run_id": ev.get("run_id", run_id),
                "event": (
                    ev["event"]
                    if isinstance(ev.get("event"), str) and _VALID_EVENT_NAME.fullmatch(ev["event"])
                    else "unrecognized_event"
                ),
                "round_index": ev.get("round_index", 0),
                "intent_id": _public_id(ev.get("intent_id")),
                "worker_run_id": _public_id(ev.get("worker_run_id")),
                **public_event_data(ev.get("event"), ev.get("data"), _public_id),
            }
            for ev in sliced
        ]
        next_cursor = raw_events[-1]["seq"] if raw_events else after_seq
        return {
            "run_id": run_id,
            "events": raw_events,
            "next_cursor": next_cursor,
            "has_more": has_more,
        }

    def _trace_public_events(self, rec: dict[str, Any], run_id: str) -> list[dict[str, Any]]:
        """The run's public events for a node trace, live or archived, at most a fixed count."""
        manager = self._manager_for(run_id)
        if manager is not None:
            events: list[dict[str, Any]] = []
            cursor = 0
            while len(events) < _MAX_TRACE_EVENTS:
                page = manager.get_events(run_id, after_seq=cursor, limit=500)
                events.extend(
                    {
                        "seq": ev.seq,
                        "ts": ev.ts,
                        "event": ev.event,
                        "round_index": ev.round_index,
                        "intent_id": ev.intent_id,
                        "worker_run_id": ev.worker_run_id,
                        "data": ev.data,
                    }
                    for ev in page.events
                )
                if not page.has_more or page.next_cursor <= cursor:
                    break
                cursor = page.next_cursor
            return events[:_MAX_TRACE_EVENTS]
        db_path = Path(rec["run_dir"]) / RUN_DB_NAME
        if not db_path.is_file():
            raise UiJobApiError(
                HTTPStatus.CONFLICT, "run_not_finished", "run events are not yet published"
            )
        with self._cli_archive_errors(rec):
            return RunDB(db_path).events(run_id, limit=_MAX_TRACE_EVENTS)

    def get_node_trace(
        self,
        owner: str,
        run_id: str,
        *,
        intent_id: str | None = None,
        worker_run_id: str | None = None,
        scope: str = "worker",
    ) -> dict[str, Any]:
        """Reasoning and tool calls of one Intent Graph node (see `ui_node_trace`). Read-only."""
        rec = self._authorize_run(owner, run_id)
        events = self._trace_public_events(rec, run_id)
        # Iter43 6.2: the run's public state as `get_state` reads it; any failure is None,
        # which restricts the planner turns and never fails the trace.
        public_state: Any = None
        try:
            manager = self._manager_for(run_id)
            if manager is not None:
                public_state = manager.get_state(run_id)
            else:
                db_path = Path(rec["run_dir"]) / RUN_DB_NAME
                if db_path.is_file():
                    public_state = RunDB(db_path).result(run_id).state
        except Exception:
            public_state = None
        try:
            return read_node_trace(
                Path(rec["run_dir"]),
                run_id,
                events,
                intent_id=intent_id,
                worker_run_id=worker_run_id,
                scope=scope,
                public_state=public_state,
            )
        except TraceReadError as exc:
            status = (
                HTTPStatus.NOT_FOUND if exc.code == "node_not_found" else HTTPStatus.BAD_REQUEST
            )
            raise UiJobApiError(status, exc.code, str(exc)) from exc
        except (OSError, sqlite3.Error, ValueError) as exc:
            raise UiJobApiError(
                HTTPStatus.UNPROCESSABLE_ENTITY, "run_unreadable", "run archive is unreadable"
            ) from exc

    def get_judge_summary(self, owner: str, run_id: str) -> dict[str, Any]:
        """Counts of the post-run Layer 3 judge beside the archive; `status: absent` without one."""
        rec = self._authorize_run(owner, run_id)
        return read_judge_summary(Path(rec["run_dir"]), run_id)

    @staticmethod
    def _permission_review_lines(run_dir: Path, *, strict: bool) -> list[str]:
        """Lines of a run's permission-review sidecar ([] when it is absent).

        Every run is read through `_read_bounded_sidecar`: a sidecar that is a symlink, a FIFO or
        directory, larger than the cap, or outside `run_dir` is the caller's 422
        `run_unreadable`, never a 400 or 500 and never a silent partial read.

        `strict` is for CLI archives, which are closed outside input: an undecodable file or a
        line that is not a JSON object is also 422. A UI-registered run's sidecar is appended by
        the live engine, so a line that cannot be decoded is dropped here and the caller skips
        lines that are not JSON objects; a half-written tail must not fail the whole listing.
        """
        unreadable = UiJobApiError(
            HTTPStatus.UNPROCESSABLE_ENTITY, "run_unreadable", "run archive is unreadable"
        )
        try:
            raw = _read_bounded_sidecar(
                run_dir, _PERMISSION_REVIEW_NAME, _PERMISSION_REVIEW_MAX_BYTES
            )
        except _SidecarUnreadable as exc:
            raise unreadable from exc
        if raw is None:
            return []
        if not strict:
            lines = []
            for chunk in raw.split(b"\n"):
                with suppress(UnicodeDecodeError):
                    lines.append(chunk.decode("utf-8"))
            return lines
        try:
            lines = raw.decode("utf-8").splitlines()
            for line in lines:
                if line.strip() and not isinstance(json.loads(line), dict):
                    raise ValueError("permission review line is not an object")
        except (ValueError, RecursionError) as exc:
            raise unreadable from exc
        return lines

    def get_permissions(self, owner: str, run_id: str) -> dict[str, Any]:
        rec = self._authorize_run(owner, run_id)
        records: list[dict[str, Any]] = []
        review_lines = self._permission_review_lines(
            Path(rec["run_dir"]), strict=rec.get("source") == _CLI_RUN_SOURCE
        )
        if review_lines:
            for line in review_lines:
                if not line.strip():
                    continue
                with suppress(ValueError, RecursionError):
                    raw = json.loads(line)
                    if isinstance(raw, dict) and raw.get("run_id") == run_id:
                        status = str(raw.get("status") or "unknown")
                        records.append(
                            sanitize_output(
                                {
                                    "status": status,
                                    "approved": status == "approved",
                                    "round": raw.get("round"),
                                    "denial_seq": raw.get("denial_seq"),
                                    "request_index": raw.get("request_index"),
                                    "reason_code": raw.get("reason_code"),
                                    "intent_ids": raw.get("intent_ids") or [],
                                    "original": raw.get("original"),
                                    "candidate": raw.get("candidate"),
                                    "comparison": raw.get("comparison"),
                                }
                            )
                        )
        activity_events: list[dict[str, Any]] = []
        cursor = 0
        total_scanned = 0
        truncated = False
        while True:
            page = self.get_events(owner, run_id, after_seq=cursor, limit=500)
            batch = page["events"]
            total_scanned += len(batch)
            for ev in batch:
                if ev["event"] in {
                    "permission_decision",
                    "intent_started",
                    "intent_completed",
                    "intent_skipped",
                }:
                    activity_events.append(ev)
            cursor = page["next_cursor"]
            if not page["has_more"]:
                break
            if total_scanned >= _MAX_PERMISSION_EVENTS:
                truncated = True
                break
        return {
            "run_id": run_id,
            "records": records,
            "events": activity_events,
            "events_truncated": truncated,
        }

    def list_report_revisions(self, owner: str, run_id: str) -> dict[str, Any]:
        rec = self._authorize_run(owner, run_id)
        return ui_publications.list_report_revisions(
            run_id, rec, self._cli_archive_errors, self._manager_for
        )

    def _verify_v2_settlement(
        self,
        db: sqlite3.Connection,
        run_id: str,
        revision: int,
        head: int,
        ruleset: str | None,
        raw_meta: bytes | None,
        json_blob: bytes,
    ) -> tuple[dict[str, Any], dict[str, Any]]:
        return ui_publications._verify_v2_settlement(
            db, run_id, revision, head, ruleset, raw_meta, json_blob,
            receipt_public_key=self._receipt_public_key, verify_decision=verified_revision_decision,
        )

    def _read_published_run_verdict(
        self,
        db: sqlite3.Connection,
        ruleset: str | None,
        run_id: str,
        head: int,
    ) -> tuple[str, str, str]:
        return ui_publications._read_published_run_verdict(
            db, ruleset, run_id, head, verify_settlement=self._verify_v2_settlement
        )

    def get_published_report(
        self, owner: str, run_id: str, revision: int, fmt: str
    ) -> tuple[bytes, str, str]:
        rec = self._authorize_run(owner, run_id)
        return ui_publications.get_published_report(
            run_id, revision, fmt, rec, self._cli_archive_errors, self._verify_v2_settlement
        )

    def audit_rows(self) -> list[dict[str, Any]]:
        return self._store.audit_rows()


class UiJobServer:
    """Bounded loopback-only HTTP server wrapping `UiJobService`."""

    def __init__(
        self,
        service: UiJobService,
        *,
        host: str = "127.0.0.1",
        port: int = 8766,
        token_principals: Mapping[str, str] | None = None,
    ) -> None:
        if not ipaddress.ip_address(host).is_loopback:
            raise ValueError("UiJobServer requires a loopback host")
        self._service = service
        self._host = host
        self._port = port
        self._token_principals = token_principals
        self._httpd: _UiJobHTTPServer | None = None
        self._thread: threading.Thread | None = None

    @property
    def port(self) -> int:
        if self._httpd is None:
            raise RuntimeError("server not started")
        return int(self._httpd.server_address[1])

    @property
    def url(self) -> str:
        return f"http://{self._host}:{self.port}"

    def start(self) -> UiJobServer:
        if self._httpd is not None:
            return self
        httpd = _UiJobHTTPServer(
            (self._host, self._port),
            _UiJobHandler,
            service=self._service,
            token_principals=self._token_principals,
        )
        thread = threading.Thread(
            target=httpd.serve_forever,
            kwargs={"poll_interval": 0.05},
            name=f"ui-job-server-{httpd.server_address[1]}",
            daemon=True,
        )
        self._httpd = httpd
        self._thread = thread
        thread.start()
        return self

    def close(self) -> None:
        if self._httpd is not None:
            self._httpd.shutdown()
            self._httpd.server_close()
            self._httpd = None
        if self._thread is not None:
            self._thread.join(timeout=3.0)
            self._thread = None

    def __enter__(self) -> UiJobServer:
        return self.start()

    def __exit__(self, *_exc: Any) -> None:
        self.close()


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="Start the Labbit Loop UI jobs HTTP server.")
    parser.add_argument("--experiments-dir", type=Path, default=Path("experiments"))
    parser.add_argument("--providers-dir", type=Path, default=Path("providers"))
    parser.add_argument(
        "--analysis-provider-file", type=Path,
        help="Absolute path to an operator-managed provider-1 file for PDF page analysis",
    )
    parser.add_argument("--out-dir", type=Path, default=Path("runs/ui"))
    parser.add_argument(
        "--cli-runs-dir",
        type=Path,
        default=None,
        help=(
            "Optional CLI output folder; its runs (<dir>/<run_id>, "
            "<dir>/experiments/<exp>/<run_id>) become read-only runs of the local owner"
        ),
    )
    parser.add_argument("--port", type=int, default=8766)
    parser.add_argument("--auto-approve-in-scope", action="store_true")
    parser.add_argument(
        "--judge-on-cancel", action="store_true", default=False,
        help=(
            "Also run the opt-in post-run judge on a cancelled run with evidence "
            "(as run-plan --judge-on-cancel)"
        ),
    )
    parser.add_argument(
        "--allow-env-login-credentials",
        action="store_true",
        help=(
            "Also offer HARNESS_CREDENTIAL_<ID> PINs and login references without _ORIGIN to every "
            "job's hosts (also HARNESS_UI_ALLOW_ENV_LOGIN_CREDENTIALS=1). Off by default: "
            "only references whose _ORIGIN is inside the job scope are offered."
        ),
    )
    parser.add_argument(
        "--token-principals-file",
        type=Path,
        help="Optional JSON mapping bearer tokens to owner names",
    )
    parser.add_argument(
        "--allowed-start-owners",
        help="Optional comma-separated owner names permitted to start jobs",
    )
    args = parser.parse_args(argv)
    principals: dict[str, str] | None = None
    if args.token_principals_file is not None:
        raw_map = json.loads(args.token_principals_file.read_text(encoding="utf-8"))
        if not isinstance(raw_map, dict) or not all(
            isinstance(k, str) and isinstance(v, str) for k, v in raw_map.items()
        ):
            raise ValueError("token principals file must map string tokens to owner names")
        principals = dict(raw_map)
    allowed_owners = (
        {item.strip() for item in args.allowed_start_owners.split(",") if item.strip()}
        if args.allowed_start_owners
        else None
    )
    authorizer = (
        (lambda owner, _job_id, _cfg: (owner in allowed_owners, "start_permission_denied"))
        if allowed_owners is not None
        else None
    )
    service = UiJobService(
        experiments_dir=args.experiments_dir,
        providers_dir=args.providers_dir,
        analysis_provider_file=args.analysis_provider_file,
        out_dir=args.out_dir,
        auto_approve_in_scope=args.auto_approve_in_scope,
        judge_on_cancel=args.judge_on_cancel,
        allow_originless_env_credentials=(
            args.allow_env_login_credentials
            or os.environ.get("HARNESS_UI_ALLOW_ENV_LOGIN_CREDENTIALS") == "1"
        ),
        start_authorizer=authorizer,
        cli_runs_dir=args.cli_runs_dir,
    )
    stopped = threading.Event()
    for sig in (signal.SIGINT, signal.SIGTERM):
        signal.signal(sig, lambda _s, _f: stopped.set())
    try:
        with UiJobServer(service, port=args.port, token_principals=principals) as server:
            print(server.url, flush=True)
            stopped.wait()
    finally:
        service.close()
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
