"""Shared CLI job catalog, idempotent UI run starter, and loopback HTTP server."""

from __future__ import annotations

import argparse
import dataclasses
import fcntl
import hashlib
import ipaddress
import json
import os
import re
import select
import shutil
import signal
import sqlite3
import stat
import tempfile
import termios
import threading
import time
from collections.abc import Callable, Mapping
from contextlib import contextmanager, suppress
from datetime import UTC, datetime
from http import HTTPStatus
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from types import MappingProxyType
from typing import Any
from urllib.parse import parse_qs, urlsplit
from uuid import uuid4

import httpx
from dotenv import dotenv_values

from base_harness import run_lock, worker_profiles
from base_harness.app import Harness
from base_harness.checklist_pdf import ChecklistPdfError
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
from base_harness.prompts import LEGACY_FULL, PromptError, normalize_prompt_layers
from base_harness.protocols import ModelClient
from base_harness.public_lineage import project_public_edges, public_event_data
from base_harness.read_runs import _read_traffic
from base_harness.redaction import sanitize_output, sanitize_output_text
from base_harness.report.approval_revision_read import read_verified_approval_revision
from base_harness.report.publication_markdown import validate_v2_publication_markdown
from base_harness.report.reporter import REPORT_REVISION_SCHEMA_VERSION
from base_harness.report.revision_view import verified_archive_report
from base_harness.run_db import (
    APPROVAL_WORKFLOW_VERSION,
    MAX_EVENT,
    MAX_REPORT,
    RunDB,
    RunReportNotPublished,
    verified_revision_decision,
)
from base_harness.run_db import NAME as RUN_DB_NAME
from base_harness.run_plan import (  # noqa: PLC2701
    CHECKLIST_TARGET_KINDS,
    EFFECTIVE_CONFIG_NAME,
    ExperimentConfig,
    ExperimentError,
    _parse_experiment_json,
    _validate_experiment,
    apply_auto_criteria,
    apply_coverage_checks,
    auto_criteria_approval,
    backfill_provider_models,
    checklist_path_parts,
    coverage_metadata,
    effective_config,
    harness_config_for_selections,
    load_experiment,
    load_experiment_snapshot,
    publish_post_run_judge,
    require_oracle_profile,
    require_ptai_install,
    resolve_provider_selections,
    unknown_worker_profile_ids,
    xss_browser_metadata,
)
from base_harness.scan_selection import SCAN_PROFILE_IDS, encode_scan_profiles, selected_objective
from base_harness.settlement import COVERAGE_PRODUCER
from base_harness.tools.auth import AuthContextError, AuthContextStore
from base_harness.tools.builtin.xss.browser_runtime import playwright_browser_observer
from base_harness.traffic.asset_observations import LIMIT as ASSET_ROW_LIMIT
from base_harness.traffic.asset_observations import project_observations
from base_harness.traffic.page_snapshot import TrafficPageSnapshots
from base_harness.types import (
    CONTEXT_MODE_LEGACY,
    CONTEXT_MODES,
    PLANNER_GUIDANCE_METADATA_KEY,
    REQUIRED_WORK_UNSUPPORTED,
    REVIEW_PROFILE_ID,
    WORKER_PROFILE_ID_RE,
    EngineStopReason,
    ExplorationState,
    ObjectiveOutcome,
    ObjectiveSpec,
    RunLifecycleStatus,
    RunSnapshot,
    ScopeSpec,
    StopReason,
)
from base_harness.types import (
    PLANNER_GUIDANCE_PROFILE as _GUIDANCE_PROFILE_OF,
)
from base_harness.ui_attachments import (
    MAX_START_BYTES,
    NO_ATTACHMENTS,
    AttachmentReservation,
    Attachments,
    is_pdf_fingerprint,
)
from base_harness.ui_document_analysis import DocumentAnalysis, load_analysis_provider
from base_harness.ui_node_trace import TraceReadError, read_judge_summary, read_node_trace
from base_harness.ui_pdf import (
    MAX_ANALYSIS_REQUEST_BYTES,
    PdfAnalysisError,
    PdfParser,
    pdf_start_error,
)
from base_harness.worker_profiles import PENTEST_ORACLE_TOOL

_ID_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._-]{0,127}$")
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
_MAX_BODY_BYTES = 65_536
_MAX_EXPORT_BYTES = MAX_REPORT
_MAX_PERMISSION_EVENTS = 5_000
_MAX_TRACE_EVENTS = 20_000
_MAX_PROVIDER_APPROVAL_BYTES = 65_536
_MAX_RUN_API_KEY_BYTES = 4_096
_PRIVATE_PROVIDER_NETWORKS = tuple(
    ipaddress.ip_network(network)
    # Tailscale IPv4 uses shared address space; an exact URL/key approval still applies.
    for network in ("10.0.0.0/8", "100.64.0.0/10", "172.16.0.0/12", "192.168.0.0/16", "fc00::/7")
)
_DEFAULT_PROVIDER_PROBES = {
    "https://api.openai.com/v1": "OPENAI_API_KEY",
    "https://basalt.ctype.cloud/v1": "BASALT_API_KEY",
}
_MAX_SAFE_INTEGER = 9_007_199_254_740_991
_VALID_PUBLIC_ID = re.compile(r"^[A-Za-z0-9_-]{0,64}$")
_VALID_EVENT_NAME = re.compile(r"^[a-z][a-z0-9_]{0,63}$")

_PROVIDER_DETAIL_RE = re.compile(r"^/providers/([^/]+)$")
_PROVIDER_KEY_RE = re.compile(r"^/providers/([^/]+)/key$")
_XSS_CREDENTIALS_RE = re.compile(r"^/jobs/([^/]+)/xss-credentials$")
_XSS_CREDENTIAL_RE = re.compile(r"^/jobs/([^/]+)/xss-credentials/([^/]+)$")
_XSS_CREDENTIAL_ID_RE = re.compile(r"^[a-z][a-z0-9_-]{0,31}$")
_MAX_XSS_CREDENTIALS_PER_JOB = 4
_JOB_DETAIL_RE = re.compile(r"^/jobs/([^/]+)$")
_WORKER_PROFILE_DETAIL_RE = re.compile(r"^/worker-profiles/([A-Za-z0-9_-]{1,64})$")
_RUNTIME_PROFILE_IDS = frozenset({
    "general", "bola_idor", "sqli_proof", "sqli_exposure", "capture_graph_review",
    "document_summary", "document_comparison", "file_download_proof", "xss_proof",
})
_PROFILE_PAYLOAD_KEYS = frozenset(
    {"id", "allowed_tools", "private_tools", "skill_paths", "selection", "prompt_layers",
     "group"}
)
_IMMUTABLE_PROFILE_IDS = frozenset({
    "bola_idor", "sqli_proof", "capture_graph_review", "document_summary", "document_comparison",
    "xss_proof", "general",
})
_JOB_START_RE = re.compile(r"^/jobs/([^/]+)/start$")
_START_LOOKUP_RE = re.compile(r"^/starts/([^/]+)$")
_RUN_DETAIL_RE = re.compile(r"^/runs/([^/]+)$")
_ASSET_OBSERVATIONS_RE = re.compile(
    r"^/runs/([A-Za-z0-9][A-Za-z0-9._-]{0,127})/asset-observations$"
)
_RUN_CANCEL_RE = re.compile(r"^/runs/([^/]+)/cancel$")
_RUN_PAUSE_RE = re.compile(r"^/runs/([^/]+)/(pause|resume)$")
# ENH-06: crash recovery (`/resume` keeps its pause meaning).
_RUN_RECOVERY_RE = re.compile(r"^/runs/([^/]+)/recovery$")
_RUN_RECOVER_RE = re.compile(r"^/runs/([^/]+)/recover$")
_ANALYZE_RE = re.compile(r"^/runs/([^/]+)/documents/(d(?:0[1-9]|1[0-9]|20))/analyze$")
_RUN_STATE_RE = re.compile(r"^/runs/([^/]+)/state$")
_RUN_EVENTS_RE = re.compile(r"^/runs/([^/]+)/events$")
_RUN_PERMS_RE = re.compile(r"^/runs/([^/]+)/permissions$")
_RUN_REVISIONS_RE = re.compile(r"^/runs/([^/]+)/report/revisions$")
_RUN_NODE_TRACE_RE = re.compile(r"^/runs/([^/]+)/node-trace$")
_RUN_JUDGE_SUMMARY_RE = re.compile(r"^/runs/([^/]+)/judge-summary$")
_RUN_PUBLISHED_RE = re.compile(
    r"^/runs/([^/]+)/report/revisions/(0|[1-9][0-9]{0,3})/published/(json|markdown)$"
)
_XSS_RUN_ID = r"[A-Za-z0-9][A-Za-z0-9._-]{0,127}"
_XSS_FIRE_ID = r"[a-f0-9]{32}"
_XSS_PROBES_RE = re.compile(rf"^/runs/({_XSS_RUN_ID})/xss/probes$")
_XSS_FIRES_RE = re.compile(rf"^/runs/({_XSS_RUN_ID})/xss/fires$")
_XSS_FIRE_RE = re.compile(rf"^/runs/({_XSS_RUN_ID})/xss/fires/({_XSS_FIRE_ID})$")
_XSS_ARTIFACT_RE = re.compile(
    rf"^/runs/({_XSS_RUN_ID})/xss/fires/({_XSS_FIRE_ID})/artifact/(dom|cookies|screenshot)$"
)
_MAX_XSS_ARTIFACT_RESPONSE = 16 * 1024 * 1024


class UiJobApiError(HarnessError):
    """Structured HTTP API error for UI job operations."""

    def __init__(self, status: int, code: str, message: str) -> None:
        super().__init__(message)
        self.status = status
        self.code = code
        self.message = message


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

    @property
    def effective_sha256(self) -> str:
        return hashlib.sha256(self.effective_bytes).hexdigest()


def _judge_after_run(judge_model: Any) -> dict[str, Any]:
    """The `after_run` keyword that publishes the opt-in post-run judge, or none."""
    if judge_model is None:
        return {}

    def judge_published_run(result, directory):
        if should_run_post_run_judge(result, judge_model):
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
    if "coverage_checks" not in document or not isinstance(rules, list):
        return
    kept = [
        rule for rule in rules
        if not (isinstance(rule, dict) and rule.get("producer") == COVERAGE_PRODUCER)
    ]
    if kept or set(criteria) - {"rules", "selection"} or criteria.get("selection") != "unique":
        document["criteria"] = {**criteria, "rules": kept}
    else:
        # No declared rule and the default selection: the job declared no `criteria`.
        del document["criteria"]


def _config_from_effective_record(raw: bytes, run_id: str) -> tuple[ExperimentConfig, Any]:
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
    return _validate_experiment(Path(source), document), raw_document


def _now_iso() -> str:
    return datetime.now(UTC).isoformat().replace("+00:00", "Z")


def _validate_id(value: str, pattern: re.Pattern[str], label: str) -> str:
    if not isinstance(value, str) or ".." in value or pattern.fullmatch(value) is None:
        raise UiJobApiError(HTTPStatus.BAD_REQUEST, "invalid_identifier", f"invalid {label}")
    return value


def _unique_json_object(pairs: list[tuple[str, Any]]) -> dict[str, Any]:
    result = dict(pairs)
    if len(result) != len(pairs):
        raise ValueError("duplicate JSON member")
    return result


_PUBLIC_STOP_REASONS = frozenset(reason.value for reason in StopReason)


def _public_id(value: Any) -> str:
    return value if isinstance(value, str) and _VALID_PUBLIC_ID.fullmatch(value) else ""


def _public_number(value: Any) -> int:
    return value if type(value) is int and 0 <= value <= _MAX_SAFE_INTEGER else 0


def _project_public_state(state: ExplorationState, run_id: str) -> dict[str, Any]:
    if state.run_id != run_id:
        raise UiJobApiError(
            HTTPStatus.UNPROCESSABLE_ENTITY,
            "state_identity_mismatch",
            "run state identity mismatch",
        )
    objective = f"objective:{run_id}"
    nodes: dict[str, dict[str, str]] = {}
    for node in state.nodes:
        is_objective = node.kind == "objective" and node.node_id == objective
        is_intent = (
            node.kind == "intent"
            and node.node_id.startswith("intent:")
            and bool(_public_id(node.node_id.removeprefix("intent:")))
        )
        if is_objective or is_intent:
            nodes[node.node_id] = {"node_id": node.node_id, "kind": node.kind}
    edges = project_public_edges(state.edges, nodes, objective)
    summaries: list[dict[str, Any]] = []
    for summary in state.summaries:
        intent = _public_id(summary.intent_id)
        worker = _public_id(summary.worker_run_id)
        if intent or worker:
            raw_reason = (
                summary.stop_reason.value
                if hasattr(summary.stop_reason, "value")
                else str(summary.stop_reason)
            )
            summaries.append(
                {
                    "intent_id": intent,
                    "worker_run_id": worker,
                    "round_index": _public_number(summary.round_index),
                    "stop_reason": raw_reason if raw_reason in _PUBLIC_STOP_REASONS else "",
                }
            )
    return {
        "run_id": run_id,
        "nodes": list(nodes.values()),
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


def _atomic_write_json(target: Path, document: Mapping[str, Any], *, max_bytes: int) -> None:
    content = (json.dumps(document, ensure_ascii=False, indent=2) + "\n").encode("utf-8")
    if len(content) > max_bytes:
        raise UiJobApiError(
            HTTPStatus.CONFLICT, "provider_approval_limit", "The provider approval file is full."
        )
    target.parent.mkdir(parents=True, exist_ok=True)
    fd, tmp_name = tempfile.mkstemp(prefix=".tmp-", suffix=".json", dir=str(target.parent))
    tmp_path = Path(tmp_name)
    try:
        with os.fdopen(fd, "wb") as stream:
            stream.write(content)
            stream.flush()
            os.fsync(stream.fileno())
        os.chmod(tmp_path, 0o600)
        os.replace(tmp_path, target)
    except BaseException:
        with suppress(OSError):
            tmp_path.unlink(missing_ok=True)
        raise


def _provider_summary(
    provider_id: str, raw: Mapping[str, Any], api_key_env: str, max_output_tokens: int | None
) -> dict[str, Any]:
    reasoning = raw.get("reasoning")
    summary: dict[str, Any] = {
        "provider_id": provider_id,
        "schema_version": "provider-1",
        "base_url": str(raw.get("base_url", "")),
        "model": str(raw["model"]),
        "api_key_env": api_key_env,
        "env_configured": bool(read_experiment_env(api_key_env)),
        "timeout_s": raw.get("timeout_s"),
        "temperature": raw.get("temperature"),
        "max_output_tokens": max_output_tokens,
        "context_window_tokens": raw.get("context_window_tokens"),
        "context_output_reserve_tokens": raw.get("context_output_reserve_tokens"),
        "prompt_cache_key": raw.get("prompt_cache_key"),
        "supports_tool_choice_none": bool(raw.get("supports_tool_choice_none", False)),
        "api_format": raw.get("api_format", "openai_responses"),
        "anthropic_version": raw.get("anthropic_version"),
        "prompt_cache_ttl": raw.get("prompt_cache_ttl"),
        "reasoning_effort": (reasoning.get("effort") if isinstance(reasoning, Mapping) else None),
        "max_retries": raw.get("max_retries"),
        "retry_backoff_base_s": raw.get("retry_backoff_base_s"),
        "retry_backoff_max_s": raw.get("retry_backoff_max_s"),
    }
    public = sanitize_output(summary)
    public["api_key_env"] = api_key_env
    return public


def _catalog_key_env(raw: Mapping[str, Any]) -> str | None:
    """The key variable a provider-1 document names, or None when it names none.

    A `claude_cli` document has no key (the CLI holds its own sign-in), so it yields "".
    """
    if raw.get("api_format") == "claude_cli":
        return ""
    api_key_env = raw.get("api_key_env")
    return api_key_env if isinstance(api_key_env, str) and api_key_env.strip() else None


def list_providers(providers_dir: Path) -> list[dict[str, Any]]:
    """Return secret-free summaries of all valid provider-1 files in `providers_dir`."""
    root = providers_dir.resolve()
    if not root.is_dir():
        return []
    items: list[dict[str, Any]] = []
    for path in sorted(root.iterdir()):
        if path.is_symlink() or not path.is_file() or path.suffix != ".json":
            continue
        provider_id = path.stem
        if ".." in provider_id or _ID_RE.fullmatch(provider_id) is None:
            continue
        try:
            raw = json.loads(path.read_text(encoding="utf-8"))
            if not isinstance(raw, dict) or raw.get("schema_version") != "provider-1":
                continue
            api_key_env = _catalog_key_env(raw)
            if api_key_env is None:
                continue
            validated = load_model_config(
                path, {api_key_env: "validation-placeholder"} if api_key_env else {}
            )
            if validated.api_key_env != api_key_env:
                continue
        except (ConfigError, OSError, ValueError):
            continue
        items.append(
            _provider_summary(provider_id, raw, validated.api_key_env, validated.max_output_tokens)
        )
    return items


def get_provider(providers_dir: Path, provider_id: str) -> dict[str, Any]:
    """Read and validate a single provider-1 JSON file without exposing secrets."""
    safe_id = _validate_id(provider_id, _ID_RE, "provider_id")
    root = providers_dir.resolve()
    path = root / f"{safe_id}.json"
    if path.is_symlink() or not path.is_file() or path.parent.resolve() != root:
        raise UiJobApiError(HTTPStatus.NOT_FOUND, "provider_not_found", "provider not found")
    try:
        raw = json.loads(path.read_text(encoding="utf-8"))
        if not isinstance(raw, dict):
            raise ConfigError("invalid provider-1 document")
        keyless = raw.get("api_format") == "claude_cli"
        if not keyless and not isinstance(raw.get("api_key_env"), str):
            raise ConfigError("invalid provider-1 document")
        api_key_env = "" if keyless else raw["api_key_env"]
        validated = load_model_config(
            path, {} if keyless else {api_key_env: "validation-placeholder"}
        )
        if validated.api_key_env != api_key_env:
            raise ConfigError("provider environment variable name changed during validation")
    except (ConfigError, OSError, ValueError) as exc:
        raise UiJobApiError(
            HTTPStatus.UNPROCESSABLE_ENTITY, "invalid_provider_config", "provider is invalid"
        ) from exc
    return _provider_summary(safe_id, raw, validated.api_key_env, validated.max_output_tokens)


def _provider_probe_pair(payload: Mapping[str, Any]) -> tuple[str, str]:
    base_url = payload.get("base_url")
    api_key_env = payload.get("api_key_env")
    if (
        set(payload) != {"base_url", "api_key_env"}
        or not isinstance(base_url, str)
        or not isinstance(api_key_env, str)
        or re.fullmatch(r"[A-Za-z_][A-Za-z0-9_]*", api_key_env) is None
    ):
        raise UiJobApiError(HTTPStatus.BAD_REQUEST, "invalid_provider_probe", "Invalid provider settings.")
    base_url = base_url.rstrip("/")
    try:
        url = urlsplit(base_url)
        host = url.hostname
        private_http = host == "localhost"
        if url.scheme == "http" and host and not private_http:
            with suppress(ValueError):
                address = ipaddress.ip_address(host)
                private_http = address.is_loopback or any(address in network for network in _PRIVATE_PROVIDER_NETWORKS)
        if (
            not host or url.username is not None or "?" in base_url or "#" in base_url
            or "\\" in base_url or any(char.isspace() or not char.isprintable() for char in base_url)
            or (url.scheme != "https" and not (url.scheme == "http" and private_http))
        ):
            raise ValueError("invalid URL")
    except ValueError as exc:
        raise UiJobApiError(HTTPStatus.BAD_REQUEST, "invalid_probe_url", "Invalid provider URL.") from exc
    return base_url, api_key_env


def _check_private_file(fd: int) -> None:
    info = os.fstat(fd)
    if not stat.S_ISREG(info.st_mode) or info.st_uid != os.geteuid() or info.st_mode & 0o022:
        raise ValueError("not an operator-owned regular file")


def _provider_probe_approvals(path: Path) -> dict[str, str]:
    try:
        fd = os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK)
        with os.fdopen(fd, "rb") as stream:
            _check_private_file(stream.fileno())
            raw = stream.read(_MAX_PROVIDER_APPROVAL_BYTES + 1)
        if len(raw) > _MAX_PROVIDER_APPROVAL_BYTES:
            raise ValueError("approval file too large")
        data = json.loads(raw)
        if not isinstance(data, dict) or not all(isinstance(value, str) for value in data.values()):
            raise ValueError("expected URL-to-key-name mapping")
        return data
    except FileNotFoundError:
        return {}
    except (OSError, ValueError) as exc:
        raise UiJobApiError(
            HTTPStatus.SERVICE_UNAVAILABLE, "invalid_probe_configuration", "Invalid server probe allowlist."
        ) from exc


def _confirm_provider_probe(base_url: str, api_key_env: str) -> bool:
    challenge = uuid4().hex[:8]
    try:
        fd = os.open("/dev/tty", os.O_RDWR | os.O_NONBLOCK)
        try:
            if not os.isatty(fd) or os.tcgetpgrp(fd) != os.getpgrp():
                return False
            original_mode = termios.tcgetattr(fd)
            line_mode = original_mode.copy()
            line_mode[0] = (line_mode[0] & ~(termios.IGNCR | termios.INLCR)) | termios.ICRNL
            line_mode[3] |= termios.ICANON
            prompt = (
                f"\nLLM key destination approval (expires in 25 seconds)\n"
                f"  Destination: {ascii(base_url + '/models')}\n"
                f"  Key variable: {api_key_env}\n"
                f"This saves or replaces approval for this URL. Type {challenge} to approve, or press Enter to deny: "
            )
            termios.tcsetattr(fd, termios.TCSAFLUSH, line_mode)
            try:
                os.write(fd, prompt.encode("ascii"))
                ready, _, _ = select.select([fd], [], [], 25)
                return bool(ready) and os.read(fd, 256).decode("ascii", errors="replace").strip() == challenge
            finally:
                termios.tcsetattr(fd, termios.TCSANOW, original_mode)
        finally:
            os.close(fd)
    except (OSError, termios.error):
        return False


def _approve_provider_probe(payload: Mapping[str, Any], path: Path) -> dict[str, bool]:
    base_url, api_key_env = _provider_probe_pair(payload)
    if _DEFAULT_PROVIDER_PROBES.get(base_url) == api_key_env:
        return {"approved": True}
    try:
        fd = os.open(path.with_suffix(".lock"), os.O_CREAT | os.O_RDWR | os.O_NOFOLLOW | os.O_NONBLOCK, 0o600)
        try:
            _check_private_file(fd)
            try:
                fcntl.flock(fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
            except BlockingIOError as exc:
                raise UiJobApiError(
                    HTTPStatus.CONFLICT, "provider_approval_pending", "An operator approval is already pending."
                ) from exc
            allowed = _provider_probe_approvals(path)
            if allowed.get(base_url) == api_key_env:
                return {"approved": True}
            if not _confirm_provider_probe(base_url, api_key_env):
                raise UiJobApiError(
                    HTTPStatus.FORBIDDEN, "provider_approval_denied", "No local operator confirmation was received."
                )
            _atomic_write_json(path, {**allowed, base_url: api_key_env}, max_bytes=_MAX_PROVIDER_APPROVAL_BYTES)
            return {"approved": True}
        finally:
            os.close(fd)
    except (OSError, ValueError) as exc:
        raise UiJobApiError(
            HTTPStatus.SERVICE_UNAVAILABLE, "invalid_probe_configuration", "Could not save server probe approval."
        ) from exc


def _provider_models(
    payload: Mapping[str, Any], approvals_file: Path, *, key_override: str | None = None,
) -> dict[str, list[str]]:
    base_url, api_key_env = _provider_probe_pair(payload)
    if (
        _DEFAULT_PROVIDER_PROBES.get(base_url) != api_key_env
        and _provider_probe_approvals(approvals_file).get(base_url) != api_key_env
    ):
        raise UiJobApiError(
            HTTPStatus.FORBIDDEN, "provider_probe_not_allowed", "Base URL and key name are not enabled for probing."
        )
    key = key_override or read_experiment_env(api_key_env) or dotenv_values(
        approvals_file.parent / ".env", interpolate=False,
    ).get(api_key_env)
    if not key:
        raise UiJobApiError(
            HTTPStatus.UNPROCESSABLE_ENTITY, "provider_probe_key_missing", "The server key is not configured."
        )
    # Reuse the OpenAI-compatible list endpoint; do not send a generation request.
    deadline = time.monotonic() + 10
    try:
        with httpx.stream(
            "GET", f"{base_url}/models", headers={"Authorization": f"Bearer {key}"},
            timeout=5, follow_redirects=False, trust_env=False,
        ) as response:
            if response.status_code in (401, 403):
                raise UiJobApiError(
                    HTTPStatus.BAD_GATEWAY, "provider_probe_auth_failed", "The provider rejected the key."
                )
            response.raise_for_status()
            body = bytearray()
            for chunk in response.iter_bytes():
                body.extend(chunk)
                if len(body) > 1_048_576 or time.monotonic() > deadline:
                    raise ValueError("model list exceeded the response size or time limit")
        rows = json.loads(body)["data"]
        if not isinstance(rows, list):
            raise ValueError("invalid model list")
        models = {
            model for row in rows if isinstance(row, dict)
            and isinstance(model := row.get("id"), str)
            and 0 < len(model) <= 256 and model.isprintable() and key not in model
        }
        if rows and not models:
            raise ValueError("no valid model IDs")
    except (httpx.HTTPError, httpx.InvalidURL, ValueError, KeyError, TypeError) as exc:
        raise UiJobApiError(
            HTTPStatus.BAD_GATEWAY, "provider_probe_failed", "The provider model list could not be retrieved."
        ) from exc
    return {"models": sorted(models)}


# Planner transcript replay (ModelConfig.cross_round_delta): set by editing the provider file
# only; the editor form neither shows nor sends it, and an unrelated edit keeps it.
_FILE_ONLY_REPLAY = ("cross_round_delta", "cross_round_delta_rounds")
# Model failover chain (ModelConfig.fallbacks): file-only as well, kept by an unrelated edit.
_FILE_ONLY_FAILOVER = ("fallback_provider_files", "failover_cooldown_s")


class _ValidationEnv(dict[str, str]):
    """Validation environment in which every key variable reads as set.

    A provider's fallback files name their own `api_key_env`; their keys are not needed to
    validate the document, only to run it.
    """

    def get(self, key: str, default: str | None = None) -> str:  # type: ignore[override]
        return "validation-placeholder"


def save_provider(
    providers_dir: Path,
    provider_id: str,
    payload: Mapping[str, Any],
    *,
    create_only: bool,
) -> dict[str, Any]:
    """Validate and atomically write a strict provider-1 JSON file (no secret values)."""
    safe_id = _validate_id(provider_id, _ID_RE, "provider_id")
    root = providers_dir.resolve()
    root.mkdir(parents=True, exist_ok=True)
    target = root / f"{safe_id}.json"
    if target.is_symlink():
        raise UiJobApiError(HTTPStatus.FORBIDDEN, "unsafe_path", "symlink target is not allowed")
    exists = target.is_file()
    if create_only and exists:
        raise UiJobApiError(HTTPStatus.CONFLICT, "provider_exists", "provider already exists")
    if not create_only and not exists:
        raise UiJobApiError(HTTPStatus.NOT_FOUND, "provider_not_found", "provider not found")

    if "api_key" in payload:
        raise UiJobApiError(
            HTTPStatus.BAD_REQUEST,
            "invalid_provider_config",
            "field 'api_key' is forbidden; use 'api_key_env' instead",
        )
    # Editable optional fields an update keeps when the payload omits them.
    preserved_keys = (
        "context_window_tokens",
        "context_output_reserve_tokens",
        "retry_backoff_base_s",
        "retry_backoff_max_s",
        # The form sends "reasoning" only when the operator changes the effort: the summary
        # carries a sanitized `reasoning_effort`, never the stored object, so a form that
        # echoed it back would overwrite the raw value. Explicit null (or "") clears it.
        "reasoning",
        "prompt_cache_key",
        "supports_tool_choice_none",
        "api_format",
        "anthropic_version",
        "prompt_cache_ttl",
    )
    # Valid only with api_format "anthropic" (config.py rejects them otherwise).
    anthropic_only_keys = ("anthropic_version", "prompt_cache_ttl")
    allowed_keys = {
        "schema_version",
        "base_url",
        "model",
        "api_key_env",
        "timeout_s",
        "temperature",
        "max_output_tokens",
        *preserved_keys,
        "max_retries",
    }
    unknown = sorted(set(payload) - allowed_keys)
    if unknown:
        raise UiJobApiError(
            HTTPStatus.BAD_REQUEST,
            "invalid_provider_config",
            f"unknown field(s): {unknown}",
        )
    doc: dict[str, Any] = {
        "schema_version": "provider-1",
        "base_url": payload.get("base_url"),
        "model": payload.get("model"),
        "api_key_env": payload.get("api_key_env"),
    }
    if payload.get("schema_version") not in (None, "provider-1"):
        raise UiJobApiError(
            HTTPStatus.BAD_REQUEST, "invalid_provider_config", "schema_version must be 'provider-1'"
        )
    for opt in ("timeout_s", "temperature", "max_retries"):
        if opt in payload and payload[opt] is not None:
            doc[opt] = payload[opt]
    max_output_tokens = payload.get("max_output_tokens")
    if (
        max_output_tokens is not None
        and max_output_tokens != ""
        and not (type(max_output_tokens) is int and max_output_tokens == 0)
    ):
        doc["max_output_tokens"] = max_output_tokens

    # Clients omit keys they did not change. Explicit null or an empty string clears a field.
    omitted_preserved_keys = [key for key in preserved_keys if key not in payload]
    if not create_only:
        try:
            existing = json.loads(target.read_text(encoding="utf-8"))
            if not isinstance(existing, dict):
                raise ValueError("provider must be a JSON object")
        except (OSError, ValueError) as exc:
            raise UiJobApiError(
                HTTPStatus.BAD_REQUEST,
                "invalid_provider_config",
                "existing provider could not be read",
            ) from exc
        # Auth mode, access programs and the planner replay opt-in can only come from the
        # existing provider file.
        for key in (
            *omitted_preserved_keys,
            "auth_mode",
            "access_programs",
            *_FILE_ONLY_REPLAY,
            *_FILE_ONLY_FAILOVER,
        ):
            if key in existing:
                doc[key] = existing[key]
    for key in preserved_keys:
        value = payload.get(key)
        if value is not None and value != "":
            doc[key] = value
    if doc.get("api_format", "openai_responses") != "anthropic":
        # Switching away from Anthropic drops carried-over Anthropic-only settings; an
        # explicit value in the payload is kept so the strict validation below rejects it.
        for key in anthropic_only_keys:
            if key in omitted_preserved_keys:
                doc.pop(key, None)
    if doc.get("api_format", "openai_responses") != "openai_responses":
        # The planner replay opt-in is valid only for the Responses client (config.py).
        for key in _FILE_ONLY_REPLAY:
            doc.pop(key, None)

    fd, tmp_name = tempfile.mkstemp(prefix=".tmp-", suffix=".json", dir=str(root))
    tmp_path = Path(tmp_name)
    try:
        with os.fdopen(fd, "w", encoding="utf-8") as stream:
            stream.write(json.dumps(doc, ensure_ascii=False, indent=2) + "\n")
            stream.flush()
        env_name = doc.get("api_key_env")
        validated = load_model_config(tmp_path, _ValidationEnv())
        if validated.api_key_env != env_name:
            raise ConfigError("provider environment variable name changed during validation")
        os.chmod(tmp_path, 0o600)
        os.replace(tmp_path, target)
    except (ConfigError, OverflowError, ValueError) as exc:
        # ConfigError carries the validator's own message. OverflowError (an integer no float
        # can hold, e.g. 10**400 in a numeric field) and ValueError (a document that cannot be
        # serialized: a lone surrogate, an integer past the int-to-str digit limit) are bad
        # input too, not server faults; they get a fixed message instead of interpreter text.
        with suppress(OSError):
            tmp_path.unlink(missing_ok=True)
        message = (
            sanitize_output_text(str(exc))
            if isinstance(exc, ConfigError)
            else "provider contains a value that is out of range or cannot be stored"
        )
        raise UiJobApiError(HTTPStatus.BAD_REQUEST, "invalid_provider_config", message) from exc
    except BaseException:
        with suppress(OSError):
            tmp_path.unlink(missing_ok=True)
        raise
    return _provider_summary(safe_id, doc, validated.api_key_env, validated.max_output_tokens)


def _resolve_ui_provider_relpath(
    providers_dir: Path, exp_root: Path, raw_id: Any, field_name: str
) -> str | None:
    """Validate a UI provider id and return its path relative to the experiments root."""
    if not (isinstance(raw_id, str) and raw_id.strip()):
        return None
    safe_pid = _validate_id(raw_id.strip(), _ID_RE, field_name)
    prov_root = providers_dir.resolve()
    prov_path = prov_root / f"{safe_pid}.json"
    if (
        prov_path.is_symlink()
        or not prov_path.is_file()
        or prov_path.parent.resolve() != prov_root
    ):
        raise UiJobApiError(
            HTTPStatus.BAD_REQUEST, "invalid_job_config", f"unknown {field_name}: {safe_pid}"
        )
    return os.path.relpath(prov_path, exp_root)


def _resolve_worker_profile_provider_files(
    providers_dir: Path, exp_root: Path, raw: Any
) -> dict[str, str]:
    """`worker_profile_provider_ids` 입력을 검증해 `{profile_id: 상대경로}`로 바꾼다."""
    if raw is None:
        return {}
    if not isinstance(raw, Mapping):
        raise UiJobApiError(
            HTTPStatus.BAD_REQUEST,
            "invalid_job_config",
            "worker_profile_provider_ids must be an object",
        )
    # 빈 값은 키 검증 전에 제거한다(삭제된 프로필 정리 허용).
    active = {
        key: value
        for key, value in raw.items()
        if not (value is None or (isinstance(value, str) and not value.strip()))
    }
    if len(active) > 32:
        raise UiJobApiError(
            HTTPStatus.BAD_REQUEST,
            "invalid_job_config",
            "worker_profile_provider_ids must contain at most 32 entries",
        )
    if not active:
        return {}
    try:
        snapshot = worker_profiles.load_snapshot()
    except (OSError, ValueError) as exc:
        raise UiJobApiError(
            HTTPStatus.UNPROCESSABLE_ENTITY,
            "invalid_worker_profiles",
            "Worker profile configuration could not be loaded.",
        ) from exc
    known = snapshot.profiles
    out: dict[str, str] = {}
    for pid, raw_prov_id in active.items():
        shown = sanitize_output_text(str(pid)[:64])
        # `group:<id>` routes every selected leaf of a task-nature group (leaf keys win).
        group_id = (
            pid.removeprefix(worker_profiles.GROUP_PROVIDER_PREFIX)
            if isinstance(pid, str) and pid.startswith(worker_profiles.GROUP_PROVIDER_PREFIX)
            else None
        )
        if group_id is not None:
            if group_id not in snapshot.groups:
                raise UiJobApiError(
                    HTTPStatus.BAD_REQUEST,
                    "invalid_job_config",
                    f"unknown worker group in worker_profile_provider_ids: {shown}",
                )
        elif not (
            isinstance(pid, str)
            and WORKER_PROFILE_ID_RE.fullmatch(pid)
            and pid != REVIEW_PROFILE_ID
            and pid in known
        ):
            raise UiJobApiError(
                HTTPStatus.BAD_REQUEST,
                "invalid_job_config",
                f"invalid worker profile id in worker_profile_provider_ids: {shown}",
            )
        relpath = _resolve_ui_provider_relpath(
            providers_dir, exp_root, raw_prov_id, f"worker_profile_provider_ids[{pid}]"
        )
        if relpath is not None:
            out[pid] = relpath
    return dict(sorted(out.items()))


def delete_provider(providers_dir: Path, provider_id: str) -> None:
    safe_id = _validate_id(provider_id, _ID_RE, "provider_id")
    root = providers_dir.resolve()
    target = root / f"{safe_id}.json"
    if target.is_symlink():
        raise UiJobApiError(HTTPStatus.FORBIDDEN, "unsafe_path", "symlink target is not allowed")
    if not target.is_file() or target.parent.resolve() != root:
        raise UiJobApiError(HTTPStatus.NOT_FOUND, "provider_not_found", "provider not found")
    target.unlink()


def public_job_summary(
    job_id: str,
    cfg: ExperimentConfig,
    *,
    providers_dir: Path | None = None,
    edit_guards: Mapping[str, Any] | None = None,
) -> dict[str, Any]:
    """Project an `ExperimentConfig` into a secret-free, host-path-free UI summary.

    `edit_guards` (from `_edit_guards`) is attached as is: it names only fields, profile IDs and
    reason codes, never a path.
    """
    eff = effective_config(cfg)

    def _declared_id(declared: Path | None) -> str | None:
        if declared is None or providers_dir is None:
            return None
        resolved_p = Path(declared).resolve()
        if resolved_p.parent == providers_dir.resolve() and resolved_p.suffix == ".json":
            return resolved_p.stem
        return None

    def _resolved_summary(role: str) -> dict[str, Any]:
        source, path = getattr(resolved_selections, role)
        return {
            "source": source,
            "file_name": path.name if path else None,
            "exists": path.is_file() if path else None,
        }

    resolved_selections = resolve_provider_selections(cfg)
    output_subdir = cfg.output_dir.name if cfg.output_dir else cfg.name
    summary: dict[str, Any] = {
        "job_id": job_id,
        "name": cfg.name,
        "schema_version": eff["schema_version"],
        "objective": cfg.objective,
        "target": eff["target"],
        "budgets": eff["budgets"],
        "loop": eff["loop"],
        "timeouts": eff["timeouts"],
        "has_criteria": bool(cfg.criteria.rules),
        "criteria": dataclasses.asdict(cfg.criteria) if cfg.criteria.rules else None,
        "auto_criteria": cfg.auto_criteria,
        # The declared list (it may hold `group:<id>` selectors) is what an untouched save
        # keeps; the leaf ids it resolves to are a read-only companion for the editor.
        **(
            {"worker_profiles": list(cfg.declared_worker_profiles)}
            if cfg.declared_worker_profiles is not None else {}
        ),
        **(
            {"worker_profiles_resolved": list(cfg.worker_profiles)}
            if cfg.worker_profiles_declared is not None and cfg.worker_profiles is not None
            else {}
        ),
        **(
            {"planner_guidance": list(cfg.planner_guidance)}
            if cfg.planner_guidance else {}
        ),
        "coverage_checks": eff.get("coverage_checks"),
        **(
            {
                # Read-only in the UI: the catalog is authored offline and kept on edits.
                "contract_checks": {
                    "read_only": True,
                    "catalog_id": cfg.contract_checks.catalog_id,
                    "catalog_sha256": cfg.contract_checks.sha256,
                    "planner_claim": cfg.contract_checks.planner_claim,
                    "items": len(cfg.contract_checks.items),
                }
            }
            if cfg.contract_checks is not None else {}
        ),
        **(
            {
                # Read-only in the UI: bound by run-plan, kept as written on edits. Listings
                # neither open nor hash the file; only its name is shown.
                "checklist_pdf": {
                    "read_only": True,
                    "file_name": cfg.checklist_pdf.declared.rsplit("/", 1)[-1],
                    "target_kind": cfg.checklist_pdf.target_kind,
                }
            }
            if cfg.checklist_pdf is not None else {}
        ),
        "output_subdir": output_subdir,
        "provider_id": _declared_id(cfg.provider_file),
        "planner_provider_id": _declared_id(cfg.planner_provider_file),
        "worker_provider_id": _declared_id(cfg.worker_provider_file),
        "judge_provider_id": _declared_id(cfg.judge_provider_file),
        "provider": _resolved_summary("worker"),
        "planner_provider": _resolved_summary("planner"),
        "worker_provider": _resolved_summary("worker"),
        "judge_provider": _resolved_summary("judge"),
        "auth_header": (
            {"name": cfg.auth_header.name, "value_env": cfg.auth_header.value_env}
            if cfg.auth_header is not None
            else None
        ),
        "file_download": eff.get("file_download"),
        "xss_browser": eff.get("xss_browser"),
        # Read-only opt-in verification switches of the experiment file (shown, never edited here).
        "verification_options": {
            "bola_read_attestation": cfg.bola_read_attestation,
            "archive_coverage_report": cfg.archive_coverage_report,
            "frontier_coverage_gate": (
                {
                    "max_stagnant_rounds": cfg.frontier_coverage_gate.max_stagnant_rounds,
                    "top_k": cfg.frontier_coverage_gate.top_k,
                }
                if cfg.frontier_coverage_gate is not None
                else None
            ),
        },
        "private_tools": (
            {
                **(
                    {
                        "sqlmap_sqli_scan": {
                            "max_requests": cfg.private_sqlmap.max_requests,
                            "timeout_s": cfg.private_sqlmap.timeout_s,
                            "approval_url": cfg.private_sqlmap.approval_url,
                            "methods": list(cfg.private_sqlmap.methods),
                            "max_calls": cfg.private_sqlmap.max_calls,
                        }
                    }
                    if cfg.private_sqlmap is not None
                    else {}
                ),
                # The interpreter path stays out of the summary, like the sqlmap executable.
                **(
                    {
                        PENTEST_ORACLE_TOOL: {
                            "ptai_version": cfg.private_oracle.settings.ptai_version,
                            "approval_url": cfg.private_oracle.approval_url,
                            "methods": list(cfg.private_oracle.methods),
                            "bundles": list(cfg.private_oracle.settings.bundles),
                            "intensity": cfg.private_oracle.settings.intensity,
                            "max_requests": cfg.private_oracle.settings.max_requests,
                            "timeout_s": cfg.private_oracle.settings.timeout_s,
                            "max_calls": cfg.private_oracle.max_calls,
                        }
                    }
                    if cfg.private_oracle is not None
                    else {}
                ),
            }
            if cfg.private_sqlmap is not None or cfg.private_oracle is not None
            else None
        ),
    }
    if cfg.llm_admission_declared is not None:
        summary["llm_admission"] = cfg.llm_admission_declared
    sanitized = sanitize_output(summary)
    if cfg.xss_browser is not None:
        # These are validated URL paths, not local filesystem paths. Preserve
        # editability while retaining the normal credential masking rules.
        sanitized["xss_browser"] = sanitize_output(
            eff["xss_browser"], redact_paths=False
        )
    if cfg.auth_header is not None:
        sanitized["auth_header"] = {
            "name": sanitize_output_text(cfg.auth_header.name),
            "value_env": sanitize_output_text(cfg.auth_header.value_env),
        }
    # 프로필 ID(session_fixation 등)가 마스킹되지 않도록 sanitize 이후에 주입한다.
    declared_ids: dict[str, str] = {}
    declared_profile_files = (
        cfg.worker_profile_provider_declared
        if cfg.worker_profile_provider_declared is not None
        else cfg.worker_profile_provider_files
    )
    for pid, declared_path in declared_profile_files.items():
        declared = _declared_id(declared_path)
        if declared is not None:
            declared_ids[pid] = declared
    sanitized["worker_profile_provider_ids"] = declared_ids
    sanitized["worker_profile_providers"] = {
        pid: {
            "source": source,
            "file_name": sanitize_output_text(path.name),
            "exists": path.is_file(),
        }
        for pid, (source, path) in resolved_selections.worker_profiles.items()
    }
    # The structured target path is never shown, whatever its shape: the narrative sanitizer only
    # recognizes some path prefixes, so a fixed placeholder replaces it on every public summary.
    public_fd = sanitized.get("file_download")
    if isinstance(public_fd, dict) and "target_path" in public_fd:
        public_fd["target_path"] = MASKED_PATH
    if edit_guards is not None:
        sanitized["edit_guards"] = dict(edit_guards)
        # A route the editor cannot round-trip (e.g. an external alias resolving into the
        # catalog) must not be offered as a catalog ID either.
        for issue in edit_guards.get("routes", ()):
            field = issue.get("field")
            if field in _ROUTE_FIELDS:
                sanitized[field.replace("_file", "_id")] = None
            elif field == "worker_profile_provider_files" and issue.get("profile_id"):
                sanitized["worker_profile_provider_ids"].pop(issue["profile_id"], None)
    return sanitized


# ------------------------------------------------------------------ edit guards
#
# The editable summary cannot represent every stored declaration. These guards are derived on the
# server from the STORED document and the current provider catalog, never from client input, so an
# unrelated edit cannot silently rewrite what the editor cannot show.

_ROUTE_FIELDS = (
    "provider_file", "planner_provider_file", "worker_provider_file", "judge_provider_file"
)
MASKED_PATH = "[path]"
_SQLMAP_SCAN_KEYS = frozenset(
    {"executable", "max_requests", "timeout_s", "approval_url", "methods", "max_calls"}
)


def provider_catalog_ids(providers_dir: Path) -> frozenset[str]:
    """IDs the jobs catalog offers (the same validation as `list_providers`)."""
    return frozenset(item["provider_id"] for item in list_providers(providers_dir))


def _resolve_stored_path(exp_root: Path, value: Any) -> Path | None:
    """Resolve a stored relative path the way `run_plan._resolve` does; None if not a string."""
    if not isinstance(value, str) or not value.strip():
        return None
    candidate = Path(value).expanduser()
    return candidate if candidate.is_absolute() else (exp_root / candidate).resolve()


def _route_issue(
    exp_root: Path, value: Any, providers_dir: Path, catalog: frozenset[str]
) -> str | None:
    """Why a stored provider reference cannot round-trip through a catalog ID, or None."""
    path = _resolve_stored_path(exp_root, value)
    if path is None:
        return "external"
    # The DECLARED path must itself name `<providers>/<id>.json`: an alias (a symlink outside, or
    # a symlinked entry inside, the provider folder) resolving into the catalog would be rewritten
    # to the catalog file on save and stop following the alias.
    candidate = Path(value).expanduser()
    prov_root = providers_dir.resolve()
    prov_spellings = {prov_root, Path(os.path.normpath(providers_dir.absolute()))}
    # Walk the raw components before normpath collapses anything: `dir/..` is only canonical as a
    # leading climb out of the experiment folder, and every traversed directory below that must be
    # a real directory (or the provider folder itself), so `providers/<symlink>/../id.json` and
    # similar spellings that pass through an alias are not mistaken for a catalog file.
    walked = Path(candidate.anchor) if candidate.is_absolute() else exp_root
    climbing = not candidate.is_absolute()
    for part in candidate.parts[1:] if candidate.is_absolute() else candidate.parts:
        if part == "..":
            if not climbing:
                return "external"
            walked = walked / part
            continue
        climbing = False
        walked = walked / part
        if Path(os.path.normpath(walked)) in prov_spellings:
            continue
        if not candidate.is_absolute() and walked.is_symlink():
            return "external"
    lexical = Path(os.path.normpath(candidate if candidate.is_absolute() else exp_root / candidate))
    if lexical.parent not in prov_spellings or lexical.suffix != ".json" or lexical.is_symlink():
        return "external"
    resolved = path.resolve()
    if resolved.parent != prov_root:
        return "external"
    if not resolved.is_file():
        return "missing"
    if resolved.stem not in catalog:
        return "unavailable"
    return None


_CHECKLIST_START_REFUSAL = "jobs with checklist_pdf start from run-plan, not the jobs server"


def _checklist_issue(exp_root: Path, value: Any) -> str | None:
    """Why a stored `checklist_pdf` cannot be kept by an edit, or None. No read, no parse.

    The lexical rule is run-plan's, applied to the spelling as written. The path is then walked
    with `lstat` from its containment root (the experiment folder, or its parent after one
    leading `..`): `external` for an absolute path, any other `..` or a symlink at any
    component; `invalid` for a malformed declaration; `missing` for an absent file or
    directory; `not_regular` when the name is not a regular file.
    """
    declared = value
    if isinstance(value, Mapping):
        kind = value.get("target_kind", "web")
        if (
            "path" not in value
            or set(value) - {"path", "target_kind"}
            or not isinstance(kind, str)
            or kind not in CHECKLIST_TARGET_KINDS
        ):
            return "invalid"
        declared = value["path"]
    try:
        climbs, parts = checklist_path_parts(declared)
    except ChecklistPdfError as exc:
        return "external" if exc.code == "checklist_pdf_path_escape" else "invalid"
    walked = exp_root.parent if climbs else exp_root
    for index, part in enumerate(parts):
        walked = walked / part
        try:
            mode = os.lstat(walked).st_mode
        except (OSError, ValueError):
            return "missing"
        if stat.S_ISLNK(mode):
            return "external"
        if index < len(parts) - 1:
            if not stat.S_ISDIR(mode):
                return "missing"
        elif not stat.S_ISREG(mode):
            return "not_regular"
    return None


def _output_is_custom(exp_root: Path, raw_doc: Mapping[str, Any]) -> bool:
    """True when `output.dir` is not `<experiments>/../runs/experiments/<safe name>`."""
    output = raw_doc.get("output")
    if output is None:
        return False
    if not isinstance(output, Mapping) or set(output) - {"dir"}:
        return True
    if "dir" not in output:
        return False
    path = _resolve_stored_path(exp_root, output["dir"])
    if path is None:
        return True
    resolved = path.resolve()
    name = resolved.name
    return (
        resolved.parent != (exp_root.parent / "runs" / "experiments").resolve()
        or ".." in name
        or _ID_RE.fullmatch(name) is None
    )


def _default_sqlmap_path(exp_root: Path) -> Path:
    return (exp_root.parent / ".local-tools" / "sqlmap" / "sqlmap.py").resolve()


def _private_tools_is_custom(exp_root: Path, raw_doc: Mapping[str, Any]) -> bool:
    """True when the editor's fixed sqlmap reconstruction would change the stored declaration."""
    private = raw_doc.get("private_tools")
    if private is None:
        return False
    if not isinstance(private, Mapping) or set(private) != {"sqlmap_sqli_scan"}:
        return True
    scan = private["sqlmap_sqli_scan"]
    if not isinstance(scan, Mapping) or set(scan) - _SQLMAP_SCAN_KEYS:
        return True
    path = _resolve_stored_path(exp_root, scan.get("executable"))
    return path is None or path.resolve() != _default_sqlmap_path(exp_root)


def _edit_guards(
    raw_doc: Mapping[str, Any], exp_root: Path, providers_dir: Path, catalog: frozenset[str]
) -> dict[str, Any]:
    """Server-derived editability of a stored experiment document (no paths disclosed)."""
    routes: list[dict[str, str]] = []
    for field in _ROUTE_FIELDS:
        if field in raw_doc and raw_doc[field] is not None:
            reason = _route_issue(exp_root, raw_doc[field], providers_dir, catalog)
            if reason is not None:
                routes.append({"field": field, "reason": reason})
    profile_files = raw_doc.get("worker_profile_provider_files")
    if isinstance(profile_files, Mapping):
        for pid in sorted(profile_files, key=str):
            reason = _route_issue(exp_root, profile_files[pid], providers_dir, catalog)
            if reason is not None:
                shown = str(pid)
                if WORKER_PROFILE_ID_RE.fullmatch(shown) is None:
                    shown = sanitize_output_text(shown[:64])
                routes.append({
                    "field": "worker_profile_provider_files",
                    "profile_id": shown,
                    "reason": reason,
                })
    elif profile_files is not None:
        routes.append({"field": "worker_profile_provider_files", "reason": "external"})
    guards: dict[str, Any] = {
        "routes": routes,
        "output_custom": _output_is_custom(exp_root, raw_doc),
        "private_tools_custom": _private_tools_is_custom(exp_root, raw_doc),
    }
    if "checklist_pdf" in raw_doc:
        # Present only for a job whose stored checklist reference has an issue, so the guards
        # of every other job keep their shape. A reason code only, never the path.
        reason = _checklist_issue(exp_root, raw_doc["checklist_pdf"])
        if reason is not None:
            guards["checklist"] = {"reason": reason}
    return guards


def _scope_is_checkbox_representable(value: Any) -> bool:
    """A non-empty, duplicate-free subset of the four scan families (the sheet's checkboxes)."""
    return (
        isinstance(value, list)
        and bool(value)
        and len(set(map(str, value))) == len(value)
        and all(isinstance(item, str) and item in SCAN_PROFILE_IDS for item in value)
    )


# Top-level fields of the experiment-1 schema (run_plan._validate_experiment); only these names
# may be echoed back in a diagnostic.
_EXPERIMENT_TOP_FIELDS = frozenset({
    "schema_version", "name", "objective", "target", "budgets", "loop", "timeouts",
    "provider_file", "planner_provider_file", "worker_provider_file", "judge_provider_file",
    "worker_profile_provider_files", "output", "file_download", "auth_header", "criteria",
    "auto_criteria", "coverage_checks", "contract_checks", "checklist_pdf", "private_tools",
    "worker_profiles",
    "scan_profiles", "planner_guidance", "required_work",
})
_INVALID_DEFINITION_MESSAGE = "definition does not pass the current experiment validation"
_UNREADABLE_DEFINITION_MESSAGE = "definition is not readable experiment JSON"
_JSON_PATH_TOP_RE = re.compile(r"\$\.([a-z_]{1,64})(?=$|[.\[])")
_REQUIRES_FOR_GUIDANCE_RE = re.compile(
    r"must include ([a-z_]{1,64}) because planner_guidance includes ([a-z_]{1,32})"
)
_REQUIRES_FOR_DECLARATION_RE = re.compile(
    r"must include ([a-z_]{1,64}) because ([a-z_.]{1,64}) is declared"
)
_DECLARATION_FIELDS = frozenset({
    "coverage_checks.bola", "coverage_checks.sqli", "private_tools.sqlmap_sqli_scan",
    "file_download",
})


def _public_config_error(path: Path, exc: BaseException) -> dict[str, str | None]:
    """A structured, input-free diagnostic for an invalid stored definition.

    Loader messages may quote stored values (e.g. an invalid `schema_version`), so nothing from
    the message is echoed except a top-level JSON field name of the experiment schema and, for
    the profile-requirement rule, IDs checked against the code's own fixed vocabulary.
    """
    if not isinstance(exc, ExperimentError):
        return {"field": None, "reason": "unreadable", "error": _UNREADABLE_DEFINITION_MESSAGE}
    text = str(exc)
    for shown in sorted({str(path.resolve()), str(path)}, key=len, reverse=True):
        if text.startswith(f"{shown}: "):
            text = text[len(shown) + 2:]
            break
    json_path, _sep, why = text.partition(": ")
    if not json_path.startswith("$"):
        return {"field": None, "reason": "unreadable", "error": _UNREADABLE_DEFINITION_MESSAGE}
    top = _JSON_PATH_TOP_RE.match(json_path)
    field = f"$.{top.group(1)}" if top and top.group(1) in _EXPERIMENT_TOP_FIELDS else None
    guidance = _REQUIRES_FOR_GUIDANCE_RE.fullmatch(why)
    if (
        field == "$.worker_profiles"
        and guidance
        and guidance.group(2) in _GUIDANCE_PROFILE_OF
        and _GUIDANCE_PROFILE_OF[guidance.group(2)] == guidance.group(1)
    ):
        return {"field": field, "reason": "requires_profile", "error": guidance.group(0)}
    declared = _REQUIRES_FOR_DECLARATION_RE.fullmatch(why)
    if (
        field == "$.worker_profiles"
        and declared
        and declared.group(1) in _GUIDANCE_PROFILE_OF.values()
        and declared.group(2) in _DECLARATION_FIELDS
    ):
        return {"field": field, "reason": "requires_profile", "error": declared.group(0)}
    message = f"{field}: {_INVALID_DEFINITION_MESSAGE}" if field else _INVALID_DEFINITION_MESSAGE
    return {"field": field, "reason": "invalid_definition", "error": message}


# Longest wait for another writer of the same job before the save is refused with 409 job_busy.
_JOB_LOCK_WAIT_S = 5.0
_JOB_LOCK_POLL_S = 0.005
_MASKED_MARKER_RE = re.compile(r"\[(?:path|masked|redacted)\]", re.IGNORECASE)
_SHA256_HEX_RE = re.compile(r"^[0-9a-f]{64}$")


@contextmanager
def _job_lock(experiments_dir: Path, job_id: str):
    """Exclusive per-job write lock shared by threads and processes (flock, bounded wait).

    The lock file lives in `<experiments>/.locks/<job_id>.lock` (mode 0600), which is neither a
    `*.json` file nor a regular entry of the listing. Guarantee: it serializes every writer that
    goes through `save_job`. A person editing the JSON by hand is outside the lock; the
    `expected_revision` check inside the lock still rejects a hand edit made before it.
    """
    lock_dir = experiments_dir / ".locks"
    lock_dir.mkdir(mode=0o700, exist_ok=True)
    flags = os.O_RDWR | os.O_CREAT | getattr(os, "O_NOFOLLOW", 0) | getattr(os, "O_CLOEXEC", 0)
    try:
        fd = os.open(lock_dir / f"{job_id}.lock", flags, 0o600)
    except OSError as exc:
        raise UiJobApiError(
            HTTPStatus.FORBIDDEN, "unsafe_path", "job lock file is not usable"
        ) from exc
    try:
        deadline = time.monotonic() + _JOB_LOCK_WAIT_S
        while True:
            try:
                fcntl.flock(fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
                break
            except BlockingIOError:
                if time.monotonic() >= deadline:
                    raise UiJobApiError(
                        HTTPStatus.CONFLICT, "job_busy", "job definition is being edited"
                    ) from None
                time.sleep(_JOB_LOCK_POLL_S)
        try:
            yield
        finally:
            fcntl.flock(fd, fcntl.LOCK_UN)
    finally:
        os.close(fd)


def _job_revision(raw: bytes) -> str:
    return hashlib.sha256(raw).hexdigest()


def read_job_snapshot(experiments_dir: Path, job_id: str) -> tuple[ExperimentConfig, str]:
    """Return `(config, revision)` derived from ONE read of the stored file's bytes.

    The revision is the SHA-256 of exactly the bytes the configuration was parsed from, so a
    concurrent replace can never pair old content with a new token (or the reverse).
    """
    cfg, revision, _doc = _read_job_snapshot_doc(experiments_dir, job_id)
    return cfg, revision


def _read_job_snapshot_doc(
    experiments_dir: Path, job_id: str
) -> tuple[ExperimentConfig, str, dict[str, Any]]:
    safe_id = _validate_id(job_id, _ID_RE, "job_id")
    root = experiments_dir.resolve()
    path = root / f"{safe_id}.json"
    if path.is_symlink() or not path.is_file() or path.parent.resolve() != root:
        raise UiJobApiError(HTTPStatus.NOT_FOUND, "job_not_found", "job definition not found")
    try:
        return _snapshot_with_doc(path)
    except (ConfigError, OSError, ValueError) as exc:
        raise UiJobApiError(
            HTTPStatus.UNPROCESSABLE_ENTITY, "invalid_job_config", "job definition is invalid"
        ) from exc


def _snapshot_of(path: Path) -> tuple[ExperimentConfig, str]:
    """Read `path` once; the config and the revision both come from those bytes."""
    cfg, revision, _doc = _snapshot_with_doc(path)
    return cfg, revision


def _snapshot_with_doc(path: Path) -> tuple[ExperimentConfig, str, dict[str, Any]]:
    """Like `_snapshot_of`, plus the raw stored document parsed from the same bytes."""
    raw = path.read_bytes()
    parsed = _parse_experiment_json(path, raw.decode("utf-8"))
    cfg = _validate_experiment(path.resolve(), parsed)
    return cfg, _job_revision(raw), parsed if isinstance(parsed, dict) else {}


def _invalid_job(message: str) -> UiJobApiError:
    return UiJobApiError(HTTPStatus.BAD_REQUEST, "invalid_job_config", message)


def _reject_masked_strings(value: Any, *, field: str = "coverage_checks") -> None:
    if isinstance(value, str):
        if _MASKED_MARKER_RE.search(value):
            raise _invalid_job(
                f"{field} contains a masked value; send the real declaration, "
                "not a value copied from a job summary"
            )
    elif isinstance(value, Mapping):
        for key, item in value.items():
            _reject_masked_strings(key, field=field)
            _reject_masked_strings(item, field=field)
    elif isinstance(value, (list, tuple)):
        for item in value:
            _reject_masked_strings(item, field=field)


def _merge_coverage_checks(
    payload: Mapping[str, Any], raw_doc: Mapping[str, Any] | None, *, create_only: bool
) -> tuple[bool, Any]:
    """Return `(present, value)` of the merged `coverage_checks` for the document to write.

    Update semantics (`create_only=False`): key absent keeps the stored RAW value; `null` deletes
    the declaration; an object replaces/deletes(null)/keeps(unmentioned) check by check on top
    of the stored RAW value. `create_only=True` takes the payload value as is.
    """
    if create_only:
        value = payload.get("coverage_checks")
        merged = value
        present = value is not None
    elif "coverage_checks" not in payload:
        if raw_doc is None:
            raise UiJobApiError(
                HTTPStatus.UNPROCESSABLE_ENTITY,
                "invalid_job_config",
                "stored job definition is unreadable",
            )
        present = "coverage_checks" in raw_doc
        merged = raw_doc.get("coverage_checks")
    elif payload["coverage_checks"] is None:
        present, merged = False, None
    else:
        patch = payload["coverage_checks"]
        if not isinstance(patch, Mapping):
            raise _invalid_job("coverage_checks must be an object or null")
        if raw_doc is None:
            raise UiJobApiError(
                HTTPStatus.UNPROCESSABLE_ENTITY,
                "invalid_job_config",
                "stored job definition is unreadable",
            )
        stored = raw_doc.get("coverage_checks")
        checks: dict[str, Any] = dict(stored) if isinstance(stored, Mapping) else {}
        for check, value in patch.items():
            if value is None:
                checks.pop(check, None)
            else:
                checks[check] = value
        present, merged = bool(checks), checks
    if present:
        _reject_masked_strings(merged)
    return present, merged


def save_job(
    experiments_dir: Path,
    providers_dir: Path,
    job_id: str,
    payload: Mapping[str, Any],
    *,
    create_only: bool,
) -> dict[str, Any]:
    """Validate and atomically write an `experiment-1` CLI JSON file via `load_experiment`.

    The whole read -> merge -> temp write -> `load_experiment` -> replace sequence runs under the
    job's exclusive lock (409 `job_busy` after a bounded wait). An update may carry
    `expected_revision`: it is compared inside the lock to the hash of the bytes just read and a
    mismatch is 409 `job_conflict` with the file untouched.

    Update semantics of the sections the editor cannot always represent (`file_download`,
    `worker_profiles`/`scan_profiles`, `output_subdir` -> `output`, `private_tools`): an absent
    key keeps the stored RAW section, `null` removes it, a value replaces it. An explicit
    `file_download` replacement may not carry a redaction marker (400). Under the same lock the
    stored definition's `_edit_guards` refuse, with the file untouched, any update of a job whose
    model routes are outside the current catalog (409 `job_route_unrepresentable`), a change of an
    explicit scope the checkboxes cannot represent (409 `job_scope_unrepresentable`), and a
    rewrite of a custom output location or private tool (409 `job_output_unrepresentable`,
    `job_private_tools_unrepresentable`). Create keeps the payload-as-is semantics.
    """
    safe_id = _validate_id(job_id, _ID_RE, "job_id")
    exp_root = experiments_dir.resolve()
    exp_root.mkdir(parents=True, exist_ok=True)
    target = exp_root / f"{safe_id}.json"
    if target.is_symlink():
        raise UiJobApiError(HTTPStatus.FORBIDDEN, "unsafe_path", "symlink target is not allowed")
    with _job_lock(exp_root, safe_id):
        return _save_job_locked(
            exp_root, providers_dir, safe_id, target, payload, create_only=create_only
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
    if target.is_symlink():
        raise UiJobApiError(HTTPStatus.FORBIDDEN, "unsafe_path", "symlink target is not allowed")
    exists = target.is_file()
    if create_only and exists:
        raise UiJobApiError(HTTPStatus.CONFLICT, "job_exists", "job definition already exists")
    if not create_only and not exists:
        raise UiJobApiError(HTTPStatus.NOT_FOUND, "job_not_found", "job definition not found")

    allowed_top = {
        "schema_version",
        "name",
        "objective",
        "target",
        "budgets",
        "loop",
        "timeouts",
        "provider_id",
        "planner_provider_id",
        "worker_provider_id",
        "judge_provider_id",
        "output_subdir",
        "file_download",
        "auth_header",
        "criteria",
        "auto_criteria",
        "coverage_checks",
        "private_tools",
        "llm_admission",
        "worker_profiles",
        "scan_profiles",  # legacy name of worker_profiles
        "planner_guidance",
        "xss_browser",
        "worker_profile_provider_ids",
        "expected_revision",
    }
    if "required_work" in payload:
        raise UiJobApiError(
            HTTPStatus.BAD_REQUEST, "invalid_job_config", REQUIRED_WORK_UNSUPPORTED
        )
    unknown = sorted(set(payload) - allowed_top)
    if unknown:
        raise UiJobApiError(
            HTTPStatus.BAD_REQUEST, "invalid_job_config", f"unknown field(s): {unknown}"
        )
    if payload.get("schema_version") not in (None, "experiment-1"):
        raise UiJobApiError(
            HTTPStatus.BAD_REQUEST, "invalid_job_config", "schema_version must be 'experiment-1'"
        )

    expected_revision = payload.get("expected_revision")
    if expected_revision is not None:
        if create_only:
            raise _invalid_job("expected_revision is not valid when creating a job")
        if (
            not isinstance(expected_revision, str)
            or _SHA256_HEX_RE.fullmatch(expected_revision) is None
        ):
            raise _invalid_job("expected_revision must be a SHA-256 hex digest")
    raw_doc: dict[str, Any] | None = None
    if not create_only:
        try:
            raw_bytes = target.read_bytes()
        except OSError as exc:
            raise UiJobApiError(
                HTTPStatus.NOT_FOUND, "job_not_found", "job definition not found"
            ) from exc
        if expected_revision is not None and _job_revision(raw_bytes) != expected_revision:
            raise UiJobApiError(
                HTTPStatus.CONFLICT,
                "job_conflict",
                "job definition changed since it was loaded; reload and retry",
            )
        try:
            parsed = json.loads(raw_bytes.decode("utf-8"))
            raw_doc = parsed if isinstance(parsed, dict) else None
        except (ValueError, RecursionError):
            raw_doc = None
    has_coverage, coverage_value = _merge_coverage_checks(
        payload, raw_doc, create_only=create_only
    )
    stored: Mapping[str, Any] = {}
    if not create_only:
        # An unparseable stored file has no section to keep; a full payload may repair it (the
        # coverage merge above still answers 422 when it needs the stored declaration).
        stored = raw_doc if raw_doc is not None else {}
        _enforce_edit_guards(payload, stored, exp_root, providers_dir)

    doc: dict[str, Any] = {
        "schema_version": "experiment-1",
        "name": payload.get("name") or safe_id,
        "objective": payload.get("objective"),
        "target": payload.get("target"),
    }
    for key in (
        "budgets",
        "loop",
        "timeouts",
        "auth_header",
        "criteria",
        "auto_criteria",
        "planner_guidance",
    ):
        val = payload.get(key)
        if val is not None:
            doc[key] = val
    # Update: an absent key keeps the stored RAW section, null removes it, a value replaces it.
    # Create keeps its original semantics (the payload value as is).
    _merge_file_download(doc, payload, stored, create_only=create_only)
    _merge_worker_scope(doc, payload, stored, create_only=create_only)
    _merge_context_mode(doc, payload, stored, create_only=create_only)
    if "xss_browser" in payload:
        if payload["xss_browser"] is not None:
            doc["xss_browser"] = payload["xss_browser"]
    elif not create_only and "xss_browser" in stored:
        doc["xss_browser"] = stored["xss_browser"]
    if has_coverage:
        doc["coverage_checks"] = coverage_value
    # The contract catalog is not editable here (it is not in allowed_top, so a payload carrying
    # it is refused above). An update keeps the stored raw section byte for byte.
    if not create_only and "contract_checks" in stored:
        doc["contract_checks"] = stored["contract_checks"]
    # The checklist PDF reference is not editable either (not in allowed_top). An update keeps
    # the stored raw value, string or object form, exactly as written. A reference the guard
    # cannot vouch for never reaches this line: `_enforce_edit_guards` refused it above.
    if not create_only and "checklist_pdf" in stored:
        doc["checklist_pdf"] = stored["checklist_pdf"]
    # Opt-in verification switches are shown read-only (`verification_options`) and not in
    # allowed_top. An unrelated edit keeps them as written instead of silently turning them off.
    for key in ("bola_read_attestation", "archive_coverage_report", "frontier_coverage_gate"):
        if not create_only and key in stored:
            doc[key] = stored[key]

    for field in ("provider_id", "planner_provider_id", "worker_provider_id"):
        relpath = _resolve_ui_provider_relpath(
            providers_dir, exp_root, payload.get(field), field
        )
        if relpath is not None:
            doc[field.replace("_id", "_file")] = relpath
    _merge_judge_provider(doc, payload, stored, providers_dir, exp_root, create_only=create_only)

    profile_files = _resolve_worker_profile_provider_files(
        providers_dir, exp_root, payload.get("worker_profile_provider_ids")
    )
    if profile_files:
        doc["worker_profile_provider_files"] = profile_files

    raw_out = payload.get("output_subdir")
    if not create_only and "output_subdir" not in payload:
        if "output" in stored:
            doc["output"] = stored["output"]
    elif isinstance(raw_out, str) and raw_out.strip():
        safe_out = _validate_id(raw_out.strip(), _ID_RE, "output_subdir")
        doc["output"] = {"dir": f"../runs/experiments/{safe_out}"}

    raw_private = payload.get("private_tools")
    if not create_only and "private_tools" not in payload:
        if "private_tools" in stored:
            doc["private_tools"] = stored["private_tools"]
    elif raw_private is not None:
        # pentest_oracle is refused here with every other key: its interpreter path decides
        # which program this host starts, so the operator writes it in the experiment file. An
        # update keeps a stored declaration (omit private_tools); no request sets or replaces it.
        if not isinstance(raw_private, Mapping) or set(raw_private) != {"sqlmap_sqli_scan"}:
            raise UiJobApiError(
                HTTPStatus.BAD_REQUEST,
                "invalid_job_config",
                f"private_tools must contain only sqlmap_sqli_scan ({PENTEST_ORACLE_TOOL} is "
                "declared in the experiment file, not through the UI)",
            )
        scan = raw_private["sqlmap_sqli_scan"]
        if not isinstance(scan, Mapping):
            raise UiJobApiError(
                HTTPStatus.BAD_REQUEST, "invalid_job_config", "sqlmap_sqli_scan must be an object"
            )
        sqlmap_path = _default_sqlmap_path(exp_root)
        scan_doc = {
            k: v
            for k, v in scan.items()
            if k in {"max_requests", "timeout_s", "approval_url", "methods", "max_calls"}
            and v is not None
        }
        scan_doc["executable"] = os.path.relpath(sqlmap_path, exp_root)
        doc["private_tools"] = {"sqlmap_sqli_scan": scan_doc}

    # Absent keeps the stored value, null removes it, a value replaces it. The loader below
    # refuses a job that declares pentest_oracle without it (llm_admission_required).
    if "llm_admission" in payload:
        if payload["llm_admission"] is not None:
            doc["llm_admission"] = payload["llm_admission"]
    elif not create_only and "llm_admission" in stored:
        doc["llm_admission"] = stored["llm_admission"]

    content = (json.dumps(doc, ensure_ascii=False, indent=2) + "\n").encode("utf-8")
    fd, tmp_name = tempfile.mkstemp(prefix=".tmp-", suffix=".json", dir=str(exp_root))
    tmp_path = Path(tmp_name)
    try:
        with os.fdopen(fd, "wb") as stream:
            stream.write(content)
            stream.flush()
        cfg = load_experiment(tmp_path)
        os.chmod(tmp_path, 0o600)
        os.replace(tmp_path, target)
    except (ConfigError, OSError, ValueError) as exc:
        with suppress(OSError):
            tmp_path.unlink(missing_ok=True)
        raise UiJobApiError(
            HTTPStatus.BAD_REQUEST, "invalid_job_config", sanitize_output_text(str(exc))
        ) from exc
    except BaseException:
        with suppress(OSError):
            tmp_path.unlink(missing_ok=True)
        raise
    guards = _edit_guards(doc, exp_root, providers_dir, provider_catalog_ids(providers_dir))
    summary = public_job_summary(safe_id, cfg, providers_dir=providers_dir, edit_guards=guards)
    summary["revision"] = _job_revision(content)
    return summary


def _enforce_edit_guards(
    payload: Mapping[str, Any], stored: Mapping[str, Any], exp_root: Path, providers_dir: Path
) -> None:
    """Refuse (409, file untouched) an update that would rewrite what the editor cannot show."""
    guards = _edit_guards(stored, exp_root, providers_dir, provider_catalog_ids(providers_dir))
    if guards["routes"]:
        raise UiJobApiError(
            HTTPStatus.CONFLICT,
            "job_route_unrepresentable",
            "job declares a model provider route outside the current provider catalog; "
            "edit the experiment file directly",
        )
    if guards.get("checklist") is not None:
        raise UiJobApiError(
            HTTPStatus.CONFLICT,
            "job_checklist_unrepresentable",
            "job declares a checklist_pdf that is missing, malformed, a symlink or outside "
            "the experiment folder; edit the experiment file directly",
        )
    if guards["output_custom"] and "output_subdir" in payload:
        raise UiJobApiError(
            HTTPStatus.CONFLICT,
            "job_output_unrepresentable",
            "job declares a custom output.dir; omit output_subdir or edit the file directly",
        )
    if guards["private_tools_custom"] and "private_tools" in payload:
        raise UiJobApiError(
            HTTPStatus.CONFLICT,
            "job_private_tools_unrepresentable",
            "job declares a custom private tool; omit private_tools or edit the file directly",
        )
    scope_keys = {"worker_profiles", "scan_profiles"} & set(payload)
    stored_key = next((key for key in ("worker_profiles", "scan_profiles") if key in stored), None)
    if scope_keys and stored_key is not None:
        current = stored[stored_key]
        if not _scope_is_checkbox_representable(current) and any(
            payload[key] != current for key in scope_keys
        ):
            raise UiJobApiError(
                HTTPStatus.CONFLICT,
                "job_scope_unrepresentable",
                "job declares an explicit worker_profiles list the editor cannot represent; "
                "omit worker_profiles to keep it or edit the file directly",
            )


def _merge_judge_provider(
    doc: dict[str, Any],
    payload: Mapping[str, Any],
    stored: Mapping[str, Any],
    providers_dir: Path,
    exp_root: Path,
    *,
    create_only: bool,
) -> None:
    """The opt-in judge route: an absent key keeps the stored RAW value on update (no silent
    removal), null or "" clears it, and a catalog id replaces it. Create uses the payload as is.

    A stored route the editor cannot represent never reaches here: `_enforce_edit_guards`
    already refused the whole update with 409 and left the bytes unchanged.
    """
    if not create_only and "judge_provider_id" not in payload:
        if stored.get("judge_provider_file") is not None:
            doc["judge_provider_file"] = stored["judge_provider_file"]
        return
    raw = payload.get("judge_provider_id")
    if raw is not None and not isinstance(raw, str):
        raise _invalid_job("judge_provider_id must be a string or null")
    relpath = _resolve_ui_provider_relpath(providers_dir, exp_root, raw, "judge_provider_id")
    if relpath is None:
        return
    # A newly chosen id must be in the current VALIDATED catalog, not merely an existing file:
    # persisting a stale choice whose provider no longer validates would store an `unavailable`
    # route that the edit guard then refuses to change (409). Refuse it here, before the write.
    safe_pid = Path(relpath).stem
    if safe_pid not in provider_catalog_ids(providers_dir):
        raise _invalid_job(f"unavailable judge_provider_id: {safe_pid}")
    doc["judge_provider_file"] = relpath


def _merge_file_download(
    doc: dict[str, Any], payload: Mapping[str, Any], stored: Mapping[str, Any], *, create_only: bool
) -> None:
    if not create_only and "file_download" not in payload:
        if "file_download" in stored:
            doc["file_download"] = stored["file_download"]
        return
    value = payload.get("file_download")
    if value is None:
        return
    if not create_only:
        _reject_masked_strings(value, field="file_download")
    doc["file_download"] = value


def _merge_context_mode(
    doc: dict[str, Any], payload: Mapping[str, Any], stored: Mapping[str, Any], *, create_only: bool
) -> None:
    """`budgets.context_mode` (RFC v6 section 8): a value replaces, an absent key keeps it.

    Only the two enum strings pass (fixed message, the value is never echoed), the same check as
    `run_plan` and `server/api.py`. `"legacy"` is the default and is written by omitting the
    key, so a legacy job keeps the file shape it had before the field existed. An update whose
    `budgets` do not name the key keeps the stored mode: a client that predates the field cannot
    silently switch a lineage job back to legacy; it sends `"legacy"` to do so.
    """
    budgets = doc.get("budgets")
    if budgets is not None and not isinstance(budgets, Mapping):
        return  # not an object: the loader refuses it with its own JSON path
    if budgets is not None and "context_mode" in budgets:
        value = budgets["context_mode"]
        if type(value) is not str or value not in CONTEXT_MODES:
            raise _invalid_job("budgets.context_mode must be one of " + ", ".join(CONTEXT_MODES))
        if value == CONTEXT_MODE_LEGACY:
            doc["budgets"] = {k: v for k, v in budgets.items() if k != "context_mode"}
        return
    if create_only:
        return
    stored_budgets = stored.get("budgets")
    if not isinstance(stored_budgets, Mapping) or "context_mode" not in stored_budgets:
        return
    kept = stored_budgets["context_mode"]
    if kept != CONTEXT_MODE_LEGACY:
        # A malformed stored value is carried as is and refused by the loader (fail closed).
        doc["budgets"] = {**(budgets or {}), "context_mode": kept}


def _merge_worker_scope(
    doc: dict[str, Any], payload: Mapping[str, Any], stored: Mapping[str, Any], *, create_only: bool
) -> None:
    keys = [key for key in ("worker_profiles", "scan_profiles") if key in payload]
    if not create_only and not keys:
        for key in ("worker_profiles", "scan_profiles"):
            if key in stored:
                doc[key] = stored[key]
        return
    for key in keys:
        if payload[key] is not None or create_only:
            doc[key] = payload[key]


class _StartStore:
    """Durable SQLite store for idempotent UI starts, run ownership, and start audits."""

    def __init__(self, db_path: Path) -> None:
        self.path = db_path.resolve()
        self.path.parent.mkdir(parents=True, exist_ok=True)
        self._lock = threading.RLock()
        self._initialize()

    @contextmanager
    def _connect(self, *, write: bool = False):
        conn = sqlite3.connect(str(self.path), timeout=5.0, isolation_level=None)
        conn.row_factory = sqlite3.Row
        try:
            if write:
                conn.execute("BEGIN IMMEDIATE")
            yield conn
            if write and conn.in_transaction:
                conn.execute("COMMIT")
        except BaseException:
            if write and conn.in_transaction:
                with suppress(sqlite3.Error):
                    conn.execute("ROLLBACK")
            raise
        finally:
            conn.close()

    def _initialize(self) -> None:
        with self._lock:
            if not self.path.exists():
                self.path.touch(mode=0o600, exist_ok=True)
            with self._connect(write=True) as conn:
                conn.execute(
                    """
                    CREATE TABLE IF NOT EXISTS start_requests (
                        owner TEXT NOT NULL,
                        start_request_id TEXT NOT NULL,
                        job_id TEXT NOT NULL,
                        status TEXT NOT NULL,
                        run_id TEXT,
                        reason_code TEXT,
                        public_objective TEXT NOT NULL DEFAULT '',
                        created_at TEXT NOT NULL,
                        PRIMARY KEY (owner, start_request_id)
                    )
                    """
                )
                conn.execute(
                    """
                    CREATE TABLE IF NOT EXISTS run_owners (
                        run_id TEXT PRIMARY KEY,
                        owner TEXT NOT NULL,
                        job_id TEXT NOT NULL,
                        start_request_id TEXT NOT NULL,
                        run_dir TEXT NOT NULL,
                        public_objective TEXT NOT NULL DEFAULT '',
                        created_at TEXT NOT NULL
                    )
                    """
                )
                conn.execute(
                    """
                    CREATE TABLE IF NOT EXISTS start_audit (
                        seq INTEGER PRIMARY KEY AUTOINCREMENT,
                        ts TEXT NOT NULL,
                        owner TEXT NOT NULL,
                        job_id TEXT NOT NULL,
                        start_request_id TEXT NOT NULL,
                        outcome TEXT NOT NULL,
                        run_id TEXT,
                        reason_code TEXT
                    )
                    """
                )
                for table in ("start_requests", "run_owners"):
                    cols = {
                        row["name"]
                        for row in conn.execute(f"PRAGMA table_info({table})").fetchall()
                    }
                    if "public_objective" not in cols:
                        conn.execute(
                            f"ALTER TABLE {table} "
                            "ADD COLUMN public_objective TEXT NOT NULL DEFAULT ''"
                        )
                cols = {row["name"] for row in conn.execute("PRAGMA table_info(start_requests)")}
                for name, declaration in (
                    ("attachment_fingerprint", f"TEXT NOT NULL DEFAULT '{NO_ATTACHMENTS}'"),
                    ("attachment_run_id", "TEXT"),
                    ("attachment_nonce", "TEXT"),
                    ("attachment_cleanup", "TEXT"),
                ):
                    if name not in cols:
                        conn.execute(f"ALTER TABLE start_requests ADD COLUMN {name} {declaration}")
            with suppress(OSError):
                os.chmod(self.path, 0o600)

    def reserve_start(
        self,
        owner: str,
        start_request_id: str,
        job_id: str,
        run_id: str,
        attachments: Attachments | None = None,
    ) -> tuple[str, dict[str, Any]]:
        """Atomically reserve `(owner, start_request_id)` as `pending` before side effects."""
        now = _now_iso()
        with self._lock, self._connect(write=True) as conn:
            row = conn.execute(
                "SELECT * FROM start_requests WHERE owner=? AND start_request_id=?",
                (owner, start_request_id),
            ).fetchone()
            if row is not None:
                return "existing", dict(row)
            nonce = os.urandom(16).hex() if attachments is not None else None
            fingerprint = attachments.fingerprint(nonce) if nonce is not None else NO_ATTACHMENTS
            conn.execute(
                """
                INSERT INTO start_requests(
                    owner, start_request_id, job_id, status, run_id,
                    reason_code, public_objective, created_at,
                    attachment_fingerprint, attachment_run_id, attachment_nonce
                ) VALUES (?, ?, ?, 'pending', ?, NULL, '', ?, ?, ?, ?)
                """,
                (
                    owner, start_request_id, job_id, run_id, now,
                    fingerprint, run_id if nonce is not None else None, nonce,
                ),
            )
            created = conn.execute(
                "SELECT * FROM start_requests WHERE owner=? AND start_request_id=?",
                (owner, start_request_id),
            ).fetchone()
            return "reserved", dict(created)

    def mark_started(
        self,
        owner: str,
        start_request_id: str,
        job_id: str,
        run_id: str,
        run_dir: Path,
        public_objective: str,
        *,
        reconciled: bool = False,
    ) -> None:
        now = _now_iso()
        with self._lock, self._connect(write=True) as conn:
            cur = conn.execute(
                """
                UPDATE start_requests
                   SET status='started', run_id=?, reason_code=NULL, public_objective=?
                 WHERE owner=? AND start_request_id=? AND status='pending' AND run_id=?
                """,
                (run_id, public_objective, owner, start_request_id, run_id),
            )
            if cur.rowcount != 1:
                raise UiJobApiError(
                    HTTPStatus.CONFLICT,
                    "start_state_changed",
                    "start reservation state changed",
                )
            conn.execute(
                """
                INSERT INTO run_owners(
                    run_id, owner, job_id, start_request_id, run_dir,
                    public_objective, created_at
                ) VALUES (?, ?, ?, ?, ?, ?, ?)
                """,
                (run_id, owner, job_id, start_request_id, str(run_dir), public_objective, now),
            )
            conn.execute(
                """
                INSERT INTO start_audit(
                    ts, owner, job_id, start_request_id, outcome, run_id, reason_code
                ) VALUES (?, ?, ?, ?, ?, ?, NULL)
                """,
                (
                    now, owner, job_id, start_request_id,
                    "reconciled_started" if reconciled else "started", run_id,
                ),
            )

    def mark_denied(self, owner: str, start_request_id: str, job_id: str, reason_code: str) -> None:
        now = _now_iso()
        with self._lock, self._connect(write=True) as conn:
            conn.execute(
                """
                INSERT INTO start_requests(
                    owner, start_request_id, job_id, status, run_id,
                    reason_code, public_objective, created_at
                ) VALUES (?, ?, ?, 'denied', NULL, ?, '', ?)
                ON CONFLICT(owner, start_request_id) DO UPDATE
                    SET status='denied', run_id=NULL, reason_code=excluded.reason_code
                """,
                (owner, start_request_id, job_id, reason_code, now),
            )
            conn.execute(
                """
                INSERT INTO start_audit(
                    ts, owner, job_id, start_request_id, outcome, run_id, reason_code
                ) VALUES (?, ?, ?, ?, 'denied', NULL, ?)
                """,
                (now, owner, job_id, start_request_id, reason_code),
            )

    def mark_failed_before_start(
        self,
        owner: str,
        start_request_id: str,
        job_id: str,
        reason_code: str,
        *,
        cleanup: bool = False,
        reconciled: bool = False,
    ) -> None:
        now = _now_iso()
        with self._lock, self._connect(write=True) as conn:
            conn.execute(
                """
                INSERT INTO start_requests(
                    owner, start_request_id, job_id, status, run_id,
                    reason_code, public_objective, created_at, attachment_cleanup
                ) VALUES (?, ?, ?, 'failed_before_start', NULL, ?, '', ?, ?)
                ON CONFLICT(owner, start_request_id) DO UPDATE
                    SET status='failed_before_start', run_id=NULL, reason_code=excluded.reason_code,
                        attachment_cleanup=excluded.attachment_cleanup
                """,
                (owner, start_request_id, job_id, reason_code, now, "pending" if cleanup else None),
            )
            conn.execute(
                """
                INSERT INTO start_audit(
                    ts, owner, job_id, start_request_id, outcome, run_id, reason_code
                ) VALUES (?, ?, ?, ?, ?, NULL, ?)
                """,
                (
                    now, owner, job_id, start_request_id,
                    "reconciled_failed" if reconciled else "failed", reason_code,
                ),
            )

    def set_pending_objective(self, row: dict[str, Any], objective: str) -> None:
        with self._lock, self._connect(write=True) as conn:
            conn.execute(
                "UPDATE start_requests SET public_objective=? "
                "WHERE owner=? AND start_request_id=? AND status='pending'",
                (objective, row["owner"], row["start_request_id"]),
            )

    def clear_attachment_cleanup(self, row: dict[str, Any]) -> None:
        with self._lock, self._connect(write=True) as conn:
            conn.execute(
                "UPDATE start_requests SET attachment_cleanup=NULL "
                "WHERE owner=? AND start_request_id=? AND attachment_nonce=?",
                (row["owner"], row["start_request_id"], row["attachment_nonce"]),
            )

    def get_start(self, owner: str, start_request_id: str) -> dict[str, Any] | None:
        with self._lock, self._connect() as conn:
            row = conn.execute(
                "SELECT * FROM start_requests WHERE owner=? AND start_request_id=?",
                (owner, start_request_id),
            ).fetchone()
            return dict(row) if row is not None else None

    def interrupted_attachments(self) -> list[dict[str, Any]]:
        with self._lock, self._connect() as conn:
            return [
                dict(row)
                for row in conn.execute(
                    "SELECT * FROM start_requests WHERE attachment_cleanup='pending' "
                    "OR (status='pending' AND attachment_fingerprint<>?)",
                    (NO_ATTACHMENTS,),
                )
            ]

    def lookup_or_fence_absent(self, owner: str, start_request_id: str) -> dict[str, Any] | None:
        """Return existing start row, or insert an `abandoned` tombstone before returning None."""
        now = _now_iso()
        with self._lock, self._connect(write=True) as conn:
            row = conn.execute(
                "SELECT * FROM start_requests WHERE owner=? AND start_request_id=?",
                (owner, start_request_id),
            ).fetchone()
            if row is not None:
                return dict(row)
            conn.execute(
                """
                INSERT INTO start_requests(
                    owner, start_request_id, job_id, status, run_id,
                    reason_code, public_objective, created_at
                ) VALUES (?, ?, '', 'abandoned', NULL, 'lookup_confirmed_absent', '', ?)
                """,
                (owner, start_request_id, now),
            )
            conn.execute(
                """
                INSERT INTO start_audit(
                    ts, owner, job_id, start_request_id, outcome, run_id, reason_code
                ) VALUES (?, ?, '', ?, 'abandoned', NULL, 'lookup_confirmed_absent')
                """,
                (now, owner, start_request_id),
            )
            return None

    def reconcile_pending(self, out_dir: Path) -> None:
        """Promote or fail any `pending` rows left by an interrupted process."""
        now = _now_iso()
        with self._lock, self._connect(write=True) as conn:
            pending_rows = conn.execute(
                "SELECT * FROM start_requests WHERE status='pending' AND attachment_fingerprint=?",
                (NO_ATTACHMENTS,),
            ).fetchall()
            for row in pending_rows:
                run_id = row["run_id"]
                run_dir = (out_dir / run_id) if run_id else None
                if run_id and run_dir is not None and (run_dir / RUN_DB_NAME).is_file():
                    conn.execute(
                        "UPDATE start_requests SET status='started' "
                        "WHERE owner=? AND start_request_id=?",
                        (row["owner"], row["start_request_id"]),
                    )
                    conn.execute(
                        """
                        INSERT OR IGNORE INTO run_owners(
                            run_id, owner, job_id, start_request_id, run_dir,
                            public_objective, created_at
                        ) VALUES (?, ?, ?, ?, ?, ?, ?)
                        """,
                        (
                            run_id,
                            row["owner"],
                            row["job_id"],
                            row["start_request_id"],
                            str(run_dir),
                            row["public_objective"],
                            now,
                        ),
                    )
                    conn.execute(
                        """
                        INSERT INTO start_audit(
                            ts, owner, job_id, start_request_id, outcome, run_id, reason_code
                        ) VALUES (?, ?, ?, ?, 'reconciled_started', ?, NULL)
                        """,
                        (now, row["owner"], row["job_id"], row["start_request_id"], run_id),
                    )
                else:
                    conn.execute(
                        """
                        UPDATE start_requests
                           SET status='failed_before_start', run_id=NULL,
                               reason_code='interrupted_before_start'
                         WHERE owner=? AND start_request_id=?
                        """,
                        (row["owner"], row["start_request_id"]),
                    )
                    conn.execute(
                        """
                        INSERT INTO start_audit(
                            ts, owner, job_id, start_request_id, outcome, run_id, reason_code
                        ) VALUES (?, ?, ?, ?, 'reconciled_failed', NULL, 'interrupted_before_start')
                        """,
                        (now, row["owner"], row["job_id"], row["start_request_id"]),
                    )

    def record_audit(
        self,
        owner: str,
        job_id: str,
        start_request_id: str,
        outcome: str,
        run_id: str | None = None,
        reason_code: str | None = None,
    ) -> None:
        now = _now_iso()
        with self._lock, self._connect(write=True) as conn:
            conn.execute(
                """
                INSERT INTO start_audit(
                    ts, owner, job_id, start_request_id, outcome, run_id, reason_code
                ) VALUES (?, ?, ?, ?, ?, ?, ?)
                """,
                (now, owner, job_id, start_request_id, outcome, run_id, reason_code),
            )

    def list_runs_for_owner(self, owner: str) -> list[dict[str, Any]]:
        with self._lock, self._connect() as conn:
            rows = conn.execute(
                "SELECT * FROM run_owners WHERE owner=? ORDER BY created_at DESC, rowid DESC",
                (owner,),
            ).fetchall()
            return [dict(r) for r in rows]

    def get_run_owner(self, run_id: str) -> dict[str, Any] | None:
        with self._lock, self._connect() as conn:
            row = conn.execute("SELECT * FROM run_owners WHERE run_id=?", (run_id,)).fetchone()
            return dict(row) if row else None

    def registered_run_ids(self) -> frozenset[str]:
        """Every run id any owner registered; such ids are never shadowed by CLI discovery."""
        with self._lock, self._connect() as conn:
            return frozenset(row[0] for row in conn.execute("SELECT run_id FROM run_owners"))

    def audit_rows(self) -> list[dict[str, Any]]:
        with self._lock, self._connect() as conn:
            rows = conn.execute("SELECT * FROM start_audit ORDER BY seq ASC").fetchall()
            return [dict(r) for r in rows]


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
                self._store.reconcile_pending(self._out_dir)
                self._reconcile_attachments()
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
        self._permission_reviewer = permission_reviewer
        self._auto_approve_in_scope = auto_approve_in_scope
        # Operator opt-in: offer env login references without `_ORIGIN` to any job's hosts.
        self._allow_originless_env_credentials = allow_originless_env_credentials
        self._receipt_public_key = receipt_public_key
        self._lock = threading.RLock()
        self._attachment_writers = threading.Condition(self._lock)
        self._active_attachment_writes = 0
        self._managers: dict[str, RunManager] = {}
        self._provider_keys: dict[str, str] = {}
        self._xss_credentials: dict[tuple[str, str, str], CredentialReference] = {}
        self._xss_bearer_credentials: dict[tuple[str, str, str], CredentialReference] = {}
        self._harnesses: dict[str, Harness] = {}
        self._closed = False

    def close(self) -> None:
        with self._attachment_writers:
            if self._closed:
                return
            self._closed = True
            self._attachment_writers.wait_for(lambda: self._active_attachment_writes == 0)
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

    @staticmethod
    def _close_unregistered_harness(harness: Harness | None) -> None:
        if harness is not None:
            with suppress(Exception):
                harness.close()

    @contextmanager
    def _attachment_writer(self):
        with self._attachment_writers:
            if self._closed or self._lock_fd is None:
                raise UiJobApiError(
                    HTTPStatus.SERVICE_UNAVAILABLE,
                    "attachment_writer_unavailable",
                    "attachment writer is unavailable",
                )
            self._active_attachment_writes += 1
        try:
            yield
        finally:
            with self._attachment_writers:
                self._active_attachment_writes -= 1
                self._attachment_writers.notify_all()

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

    def _fail_attachment_start(
        self, row: dict[str, Any], reservation: AttachmentReservation, reason: str,
        *, reconciled: bool = False,
    ) -> None:
        self._store.mark_failed_before_start(
            row["owner"], row["start_request_id"], row["job_id"], reason,
            cleanup=True, reconciled=reconciled,
        )
        self._cleanup_attachments(row, reservation)

    def _reconcile_attachments(self) -> None:
        for row in self._store.interrupted_attachments():
            try:
                reservation = AttachmentReservation.from_row(self._out_dir, row)
            except ValueError:
                continue
            if row["attachment_cleanup"] == "pending":
                self._cleanup_attachments(row, reservation)
                continue
            if row["run_id"] != reservation.run_id or self._store.get_run_owner(reservation.run_id):
                continue
            archive = reservation.archive_status()
            if archive == "initialized":
                # A damaged manifest or pin affects only the owner detail response.
                with suppress(OSError, ValueError, RecursionError):
                    reservation.read()
                self._store.mark_started(
                    row["owner"], row["start_request_id"], row["job_id"], reservation.run_id,
                    reservation.run_dir, row["public_objective"], reconciled=True,
                )
            elif archive == "absent":
                self._fail_attachment_start(
                    row, reservation, "interrupted_before_start", reconciled=True,
                )

    def list_providers(self) -> dict[str, Any]:
        with self._lock:
            providers = [self._key_status(provider) for provider in list_providers(self._providers_dir)]
        return {"providers": providers, "total": len(providers)}

    def get_provider(self, provider_id: str) -> dict[str, Any]:
        with self._lock:
            return self._key_status(get_provider(self._providers_dir, provider_id))

    def _key_status(self, provider: dict[str, Any]) -> dict[str, Any]:
        return {**provider, "runtime_key_configured": provider["provider_id"] in self._provider_keys}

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
                if self._managers.get(run_id) is not manager or self._harnesses.get(run_id) is not harness:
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
        return _approve_provider_probe(payload, self._providers_dir.parent / ".provider-probes.json")

    def create_provider(self, payload: Mapping[str, Any]) -> dict[str, Any]:
        pid = payload.get("provider_id")
        if not isinstance(pid, str):
            raise UiJobApiError(
                HTTPStatus.BAD_REQUEST, "invalid_identifier", "provider_id string is required"
            )
        body = {k: v for k, v in payload.items() if k != "provider_id"}
        with self._lock:
            return self._key_status(save_provider(self._providers_dir, pid, body, create_only=True))

    def update_provider(self, provider_id: str, payload: Mapping[str, Any]) -> dict[str, Any]:
        body = {k: v for k, v in payload.items() if k != "provider_id"}
        with self._lock:
            before = get_provider(self._providers_dir, provider_id)
            updated = save_provider(self._providers_dir, provider_id, body, create_only=False)
            if (before["base_url"], before["api_key_env"]) != (updated["base_url"], updated["api_key_env"]):
                self._provider_keys.pop(updated["provider_id"], None)
            return self._key_status(updated)

    def delete_provider(self, provider_id: str) -> dict[str, Any]:
        with self._lock:
            delete_provider(self._providers_dir, provider_id)
            self._provider_keys.pop(provider_id, None)
        return {"deleted": provider_id}

    def list_jobs(self) -> dict[str, Any]:
        root = self._experiments_dir
        if not root.is_dir():
            return {"jobs": [], "total": 0, "invalid_jobs": []}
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
        return {"jobs": jobs, "total": len(jobs), "invalid_jobs": invalid}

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
                    "selection": dataclasses.asdict(profile.selection) if profile.selection else None,
                    "deletable": self._worker_profile_deletable(profile.id, snapshot),
                    "editable": profile.id not in _IMMUTABLE_PROFILE_IDS,
                }
                for _, profile in sorted(profiles.items())
            ],
        }

    @staticmethod
    def _worker_profile_deletable(profile_id: str, snapshot: worker_profiles.CapabilitySnapshot) -> bool:
        return (profile_id not in _RUNTIME_PROFILE_IDS
                and not any(profile_id in tool.eligible_profiles for tool in snapshot.tools.values()))

    def save_worker_profile(self, profile_id: str, payload: Mapping[str, Any], *, create: bool) -> dict[str, Any]:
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
        if tools is not None and (not isinstance(tools, list) or any(not isinstance(x, str) or not x for x in tools) or len(set(tools)) != len(tools)):
            raise UiJobApiError(400, "invalid_profile", "Allowed tools must be unique nonempty strings or null.")
        if not isinstance(private, list) or any(not isinstance(x, str) or not x for x in private) or len(set(private)) != len(private):
            raise UiJobApiError(400, "invalid_profile", "Private tools must be unique strings.")
        if not isinstance(paths, list) or any(not isinstance(x, str) or not x or Path(x).is_absolute() for x in paths) or len(set(paths)) != len(paths):
            raise UiJobApiError(400, "invalid_profile", "Skill paths must be unique relative paths.")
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
                raise UiJobApiError(422, "invalid_worker_profiles", "Worker profile configuration could not be loaded.") from exc
            existing = snapshot.profiles.get(profile_id)
            if create == (existing is not None):
                raise UiJobApiError(409 if create else 404, "profile_exists" if create else "profile_not_found", "Profile already exists." if create else "Profile not found.")
            if not create and profile_id in _IMMUTABLE_PROFILE_IDS:
                raise UiJobApiError(409, "profile_in_use", "This runtime profile cannot be edited.")
            for name in private:
                manifest = snapshot.tools.get(name)
                if manifest is None or profile_id not in manifest.eligible_profiles:
                    raise UiJobApiError(400, "invalid_profile", f"Private tool is not eligible: {name}")
            if existing and any(profile_id in tool.eligible_profiles for tool in snapshot.tools.values()) and (tools != [] or selection is None):
                raise UiJobApiError(409, "profile_in_use", "A text tool requires this tool-free profile and its selection card.")
            root = (worker_profiles.ROOT / "profiles" / "workers").resolve()
            target = existing.source if existing else root / f"{profile_id}.json"
            if target.parent.resolve() != root or target.is_symlink() or (create and target.exists()):
                raise UiJobApiError(409, "unsafe_profile_path", "Profile path is unavailable.")
            if not layers_given and existing is not None:
                layers = existing.prompt_layers  # Editing without the key keeps the stored layers.
            if not group_given and existing is not None:
                group = existing.group  # Editing without the key keeps the stored group.
            if group is not None and group not in snapshot.groups:
                raise UiJobApiError(400, "invalid_profile", f"Unknown worker group: {group}")
            document = {"schema_version": 1, "id": profile_id, "allowed_tools": tools, "skill_paths": paths}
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
                    raise UiJobApiError(400, "invalid_profile", "Profile violates the capability contract.") from exc
            root.mkdir(parents=True, exist_ok=True)
            fd, temporary = tempfile.mkstemp(prefix=".profile-", suffix=".tmp", dir=root)
            try:
                with os.fdopen(fd, "w", encoding="utf-8") as stream:
                    json.dump(document, stream, ensure_ascii=False, indent=2)
                    stream.write("\n")
                    stream.flush()
                    os.fsync(stream.fileno())
                os.replace(temporary, target)
            finally:
                with suppress(OSError):
                    os.unlink(temporary)
        return {"id": profile_id}

    def delete_worker_profile(self, profile_id: str) -> dict[str, str]:
        with self._lock:
            try:
                snapshot = worker_profiles.load_snapshot()
            except (OSError, ValueError) as exc:
                raise UiJobApiError(422, "invalid_worker_profiles", "Worker profile configuration could not be loaded.") from exc
            profile = snapshot.profiles.get(profile_id)
            if profile is None:
                raise UiJobApiError(404, "profile_not_found", "Profile not found.")
            if not self._worker_profile_deletable(profile_id, snapshot):
                raise UiJobApiError(409, "profile_in_use", "This profile is required by the runtime or a text tool.")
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
        if attachments is not None and attachments.pins:
            if self._lock_fd is None:
                row = self._store.get_start(owner, safe_req)
                if row is not None and (
                    attachments.pdf_ids or is_pdf_fingerprint(row["attachment_fingerprint"])
                ):
                    return self._handle_existing_start(owner, safe_job, safe_req, row, attachments)
            with self._attachment_writer():
                return self._start_job(owner, safe_job, safe_req, attachments, api_key)
        return self._start_job(owner, safe_job, safe_req, None, api_key)

    def _prepare_run(
        self,
        owner: str,
        safe_job: str,
        run_id: str,
        api_key: str | None,
        *,
        attachments: Attachments | None = None,
        snapshot: tuple[ExperimentConfig, Any] | None = None,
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
            if cfg.contract_checks is not None:
                # Contract runs start from run-plan only in Phase 1; this start path does not
                # wire the host evaluator, so it refuses instead of silently ignoring the catalog.
                raise UiJobApiError(
                    HTTPStatus.BAD_REQUEST, "contract_checks_unsupported",
                    "jobs with contract_checks start from run-plan, not the jobs server",
                )
            if cfg.checklist_pdf is not None:
                # This start path does not bind the checklist catalog (no read, hash or
                # matrix), so it refuses instead of silently ignoring the declared PDF.
                raise UiJobApiError(
                    HTTPStatus.BAD_REQUEST, "checklist_pdf_unsupported",
                    _CHECKLIST_START_REFUSAL,
                )
            if cfg.write_policy is not None:
                # Coverage Unlock RFC 2.4 (F3): this start path builds its own PolicyConfig and
                # does not carry the write policy, so it refuses instead of dropping the key.
                raise UiJobApiError(
                    HTTPStatus.BAD_REQUEST, "write_policy_unsupported",
                    "jobs with write_policy start from run-plan, not the jobs server",
                )
            cfg = apply_coverage_checks(cfg)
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

            selections = resolve_provider_selections(cfg)
            try:
                unknown_profiles = unknown_worker_profile_ids(selections)
            except (OSError, ValueError) as exc:
                raise UiJobApiError(
                    HTTPStatus.UNPROCESSABLE_ENTITY,
                    "invalid_worker_profiles",
                    "Worker profile configuration could not be loaded.",
                ) from exc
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
            policy = PolicyConfig(
                allowed_hosts=hosts, approvals=(*sqlmap_approvals, *oracle_approvals)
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
                # Keep the operator's in-scope env login references (browser_login's
                # credential_id); replacing them with the job's bearer references dropped them.
                login_credentials=_job_login_credentials(
                    base_config.login_credentials, bearer_credentials, hosts,
                    allow_originless=self._allow_originless_env_credentials,
                ),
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
                worker_profile_ids=cfg.worker_profiles if cfg.scan_profiles is None else None,
                worker_auth_header=worker_auth,
                xss_browser_observer=(
                    self._xss_browser_observer if cfg.xss_browser is not None else None
                ),
                # Built in (default on); an explicit `"bola_read_attestation": false` turns it off.
                bola_read_attestation=cfg.bola_read_attestation,
            )
            spec = ObjectiveSpec(
                objective=objective,
                scope=ScopeSpec(
                    allowed_hosts=hosts,
                    target_urls=(
                        cfg.xss_browser.target_urls
                        if cfg.xss_browser is not None else (f"{base_url}/",)
                    ),
                ),
                constraints=cfg.constraints,
                metadata={
                    "experiment": cfg.name,
                    "ui_job_id": safe_job,
                    **({"scan_profiles": encode_scan_profiles(cfg.scan_profiles)} if cfg.scan_profiles is not None else {}),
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
                        if cfg.file_download is not None
                        and cfg.scan_enabled("file_download_proof")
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
            )

            record = effective_config(cfg, out_dir=self._out_dir)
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
        )

    def _start_job(
        self,
        owner: str,
        safe_job: str,
        safe_req: str,
        attachments: Attachments | None,
        api_key: str | None,
    ) -> tuple[int, dict[str, Any]]:
        prefix = safe_job[:55].rstrip("._-") or "run"
        provisional_run_id = f"{prefix}-{uuid4().hex[:8]}"

        state, row = self._store.reserve_start(
            owner, safe_req, safe_job, provisional_run_id, attachments
        )
        if state == "existing":
            return self._handle_existing_start(owner, safe_job, safe_req, row, attachments)

        run_id = row["run_id"] or provisional_run_id
        reservation = (
            AttachmentReservation.from_row(self._out_dir, row) if attachments is not None else None
        )
        harness: Harness | None = None
        try:
            prepared = self._prepare_run(
                owner, safe_job, run_id, api_key, attachments=attachments
            )
            harness, cfg = prepared.harness, prepared.cfg
            spec, model, judge_model = prepared.spec, prepared.model, prepared.judge_model
            run_dir = self._out_dir / run_id
            # Detached publication requires an owner-writable-only directory under any umask.
            run_dir.mkdir(mode=0o700 if judge_model else 0o777, parents=True, exist_ok=False)
            (run_dir / EFFECTIVE_CONFIG_NAME).write_bytes(prepared.effective_bytes)
            if reservation is not None:
                self._store.set_pending_objective(row, cfg.objective)

            manager = self._create_run_manager(harness, model)
            # ENH-06 (3.6): the record's digest binds the run's checkpoint store, so this run
            # writes round commits under `private/` and holds `.run.lock` like a CLI run. A
            # manager without the hook (a test double) starts the run without a store.
            bind = getattr(manager, "bind_recovery", None)
            if callable(bind):
                bind(run_id, prepared.effective_sha256)
            with self._lock:
                if self._closed:
                    manager.shutdown(wait=False)
                    raise UiJobApiError(
                        HTTPStatus.SERVICE_UNAVAILABLE,
                        "service_closing",
                        "service is shutting down",
                    )
                self._managers[run_id] = manager
                self._harnesses[run_id] = harness
        except _RunDenied as exc:
            self._close_unregistered_harness(harness)
            self._store.mark_denied(owner, safe_req, safe_job, exc.code)
            return HTTPStatus.FORBIDDEN, {"error": {"code": exc.code, "message": exc.message}}
        except PdfAnalysisError as exc:
            self._close_unregistered_harness(harness)
            self._store.mark_failed_before_start(owner, safe_req, safe_job, exc.code)
            return exc.status, exc.payload()
        except UiJobApiError as exc:
            self._close_unregistered_harness(harness)
            self._store.mark_failed_before_start(owner, safe_req, safe_job, exc.code)
            raise
        except Exception as exc:
            self._close_unregistered_harness(harness)
            self._store.mark_failed_before_start(
                owner, safe_req, safe_job, "start_preparation_failed"
            )
            raise UiJobApiError(
                HTTPStatus.INTERNAL_SERVER_ERROR,
                "start_preparation_failed",
                "failed to prepare run",
            ) from exc

        try:
            if reservation is not None:
                reservation.write(attachments)

            snap = manager.start_run(
                spec, run_id=run_id, background=True, **_judge_after_run(judge_model)
            )
        except Exception as exc:
            with self._lock:
                self._managers.pop(run_id, None)
                self._harnesses.pop(run_id, None)
            manager.shutdown(wait=False)
            self._close_unregistered_harness(harness)
            if reservation is None:
                self._store.mark_failed_before_start(owner, safe_req, safe_job, "start_failed")
            elif reservation.archive_status() == "absent":
                self._fail_attachment_start(row, reservation, "start_failed")
            raise UiJobApiError(
                HTTPStatus.INTERNAL_SERVER_ERROR, "start_failed", "failed to start run"
            ) from exc

        try:
            self._store.mark_started(owner, safe_req, safe_job, run_id, run_dir, cfg.objective)
        except Exception as exc:
            with self._lock:
                self._managers.pop(run_id, None)
            with suppress(_CancellationClosed):
                manager.cancel_run(run_id, reason="start registration failed")
            manager.shutdown(wait=False)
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
        if status == "failed_before_start" and reason == "checklist_pdf_unsupported":
            # An identical replay of a refused checklist start gets the same refusal, not a
            # conflict: nothing about the request changed and no run was ever created.
            return HTTPStatus.BAD_REQUEST, {
                "error": {"code": reason, "message": _CHECKLIST_START_REFUSAL}
            }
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
            return HTTPStatus.OK, {
                "status": "pending",
                "start_request_id": safe_req,
                "job_id": row["job_id"],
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
                    "last_event_seq": _public_number(last),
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

        return sanitize_output(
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
            raise UiJobApiError(HTTPStatus.CONFLICT, "run_not_active", "cancellation is closed") from exc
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
            snapshot = _config_from_effective_record(raw, rec["run_id"])
        except (ConfigError, ValueError, TypeError, RecursionError):
            return None, mismatch("effective_record_invalid")
        try:
            prepared = self._prepare_run(
                owner, rec["job_id"], rec["run_id"], None, snapshot=snapshot, review=review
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
            with self._lock:
                if self._closed:
                    raise UiJobApiError(
                        HTTPStatus.SERVICE_UNAVAILABLE, "service_closing",
                        "service is shutting down",
                    )
            manager = self._create_run_manager(harness, prepared.model)
            manager.recover_run(
                rec["run_id"], prepared.spec, prepared.effective_sha256,
                out_dir=run_dir.parent.resolve(), background=True,
                **_judge_after_run(prepared.judge_model),
            )
        except RecoveryRefused as exc:
            if manager is not None:
                manager.shutdown(wait=False)
            self._close_unregistered_harness(harness)
            raise refuse(exc.code) from None
        except UiJobApiError:
            if manager is not None:
                manager.shutdown(wait=False)
            self._close_unregistered_harness(harness)
            raise
        except Exception as exc:
            # Steps 8 and 9 (5.3): an attempt that failed after its admission stays spent.
            if manager is not None:
                manager.shutdown(wait=False)
            self._close_unregistered_harness(harness)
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
        db_path = Path(rec["run_dir"]) / RUN_DB_NAME
        if not db_path.is_file():
            if self._manager_for(run_id) is not None:
                return {"run_id": run_id, "published": False, "revisions": []}
            raise UiJobApiError(
                HTTPStatus.UNPROCESSABLE_ENTITY, "archive_missing", "run archive is missing"
            )
        archive = RunDB(db_path)
        try:
            with self._cli_archive_errors(rec), archive.revision_snapshot(
                run_id, consider_legacy=False
            ) as (db, _ruleset, head):
                if head is None:
                    return {"run_id": run_id, "published": False, "revisions": []}
                rows = db.execute(
                    "SELECT revision, meta FROM main.public_reports ORDER BY revision DESC"
                ).fetchall()
                revisions: list[dict[str, Any]] = []
                for rev_num, raw_meta in rows:
                    meta = json.loads(raw_meta) if isinstance(raw_meta, str) else {}
                    if meta.get("run_id") != run_id or meta.get("revision") != rev_num:
                        raise RevisionReadError(409, "revision_identity_mismatch")
                    revisions.append(
                        sanitize_output(
                            {
                                "run_id": run_id,
                                "revision": rev_num,
                                "registered": True,
                                "created_at": meta.get("created_at", ""),
                                "note": meta.get("note", ""),
                            }
                        )
                    )
                return {"run_id": run_id, "published": True, "revisions": revisions}
        except RevisionReadError as exc:
            raise UiJobApiError(exc.status, exc.code, str(exc)) from exc
        except (sqlite3.Error, ValueError, TypeError) as exc:
            raise UiJobApiError(
                HTTPStatus.UNPROCESSABLE_ENTITY, "revision_unreadable", "archive is unreadable"
            ) from exc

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
        if raw_meta is None or len(raw_meta) > MAX_EVENT or len(json_blob) > MAX_REPORT:
            raise RevisionReadError(422, "revision_unreadable")
        report, _ = verified_archive_report(
            json_blob, raw_meta, run_id, revision, self._receipt_public_key
        )
        decision = verified_revision_decision(
            db, run_id, revision, head, ruleset, report, embedded_required=True
        )
        if decision is None:
            # Owned UI publications require a ledger. Plain reports still use
            # their existing report-view and export paths.
            raise RevisionReadError(500, "internal_error")
        return report, decision

    def _read_published_run_verdict(
        self,
        db: sqlite3.Connection,
        ruleset: str | None,
        run_id: str,
        head: int,
    ) -> tuple[str, str, str]:
        try:
            if ruleset == APPROVAL_WORKFLOW_VERSION:
                _, document, _ = read_verified_approval_revision(db, run_id, head)
                decision = document["settlement"]
            else:
                row = db.execute(
                    "SELECT CAST(meta AS BLOB), json FROM main.public_reports WHERE revision=?",
                    (head,),
                ).fetchone()
                if row is None or not isinstance(row[1], bytes):
                    raise RevisionReadError(422, "revision_unreadable")
                _, decision = self._verify_v2_settlement(db, run_id, head, head, ruleset, *row)
            status = RunLifecycleStatus(decision["status"])
            stop_reason = EngineStopReason(decision["stop_reason"])
            outcome = ObjectiveOutcome(decision["objective_outcome"])
        except (ValueError, TypeError, KeyError, AttributeError, RecursionError) as exc:
            raise RevisionReadError(422, "revision_unreadable") from exc
        if not status.is_terminal:
            raise RevisionReadError(422, "revision_unreadable")
        return status.value, stop_reason.value, outcome.value

    def get_published_report(
        self, owner: str, run_id: str, revision: int, fmt: str
    ) -> tuple[bytes, str, str]:
        rec = self._authorize_run(owner, run_id)
        if not 0 <= revision <= 9999 or fmt not in ("json", "markdown"):
            raise UiJobApiError(
                HTTPStatus.BAD_REQUEST, "invalid_query_param", "invalid revision/format"
            )
        db_path = Path(rec["run_dir"]) / RUN_DB_NAME
        if not db_path.is_file():
            raise UiJobApiError(HTTPStatus.NOT_FOUND, "revision_not_found", "report not published")
        archive = RunDB(db_path)
        try:
            with self._cli_archive_errors(rec), archive.revision_snapshot(
                run_id, consider_legacy=False
            ) as (db, ruleset, head):
                if head is None or revision > head:
                    raise RevisionReadError(404, "revision_not_found")
                if ruleset == APPROVAL_WORKFLOW_VERSION:
                    _, document, _ = read_verified_approval_revision(db, run_id, revision)
                    row = db.execute(
                        f"SELECT {fmt} FROM main.public_reports WHERE revision=?", (revision,)
                    ).fetchone()
                    if row is None or not isinstance(row[0], bytes):
                        raise RevisionReadError(422, "revision_unreadable")
                    content = row[0]
                    if fmt == "json" and sanitize_output(document) != document:
                        raise RevisionReadError(500, "invalid_export")
                    if fmt == "markdown":
                        text = content.decode("utf-8")
                        if sanitize_output_text(text) != text:
                            raise RevisionReadError(500, "invalid_export")
                else:
                    row = db.execute(
                        "SELECT CAST(meta AS BLOB), json, markdown "
                        "FROM main.public_reports WHERE revision=?",
                        (revision,),
                    ).fetchone()
                    if row is None:
                        raise RevisionReadError(404, "revision_not_found")
                    raw_meta, json_blob, md_blob = row
                    if not isinstance(json_blob, bytes) or (
                        fmt == "markdown" and not isinstance(md_blob, bytes)
                    ):
                        raise RevisionReadError(422, "revision_unreadable")
                    if len(json_blob) > _MAX_EXPORT_BYTES or (
                        isinstance(md_blob, bytes) and len(md_blob) > _MAX_EXPORT_BYTES
                    ):
                        raise RevisionReadError(413, "export_too_large")
                    report, _ = self._verify_v2_settlement(
                        db, run_id, revision, head, ruleset, raw_meta, json_blob
                    )
                    detailed = report.get("schema_version") == REPORT_REVISION_SCHEMA_VERSION
                    has_correction = "operator_correction" in report
                    corrected = has_correction or (not detailed and revision > 0)
                    if fmt == "markdown":
                        validate_v2_publication_markdown(
                            md_blob,
                            run_id,
                            revision,
                            detailed=detailed,
                            correction=report["settlement"] if corrected else None,
                        )
                        content = md_blob
                    else:
                        content = json_blob
        except RevisionReadError as exc:
            raise UiJobApiError(exc.status, exc.code, str(exc)) from exc
        except (sqlite3.Error, ValueError, TypeError, KeyError, UnicodeDecodeError) as exc:
            raise UiJobApiError(
                HTTPStatus.UNPROCESSABLE_ENTITY,
                "revision_unreadable",
                "report verification failed",
            ) from exc

        mime = (
            "application/json; charset=utf-8" if fmt == "json" else "text/markdown; charset=utf-8"
        )
        suffix = "json" if fmt == "json" else "md"
        filename = f"{run_id}.rev-{revision:04d}.{suffix}"
        return content, mime, filename

    def audit_rows(self) -> list[dict[str, Any]]:
        return self._store.audit_rows()


class _UiJobHTTPServer(ThreadingHTTPServer):
    daemon_threads = True
    allow_reuse_address = True

    def __init__(
        self,
        server_address: tuple[str, int],
        handler_class: type[BaseHTTPRequestHandler],
        *,
        service: UiJobService,
        token_principals: Mapping[str, str] | None = None,
    ) -> None:
        super().__init__(server_address, handler_class)
        self.service = service
        self.token_principals = dict(token_principals) if token_principals is not None else None


# A write that failed because the client closed its end (a proxy that aborts a response, a
# closed browser tab). Nothing more can reach that socket, an error reply least of all.
_CLIENT_GONE = (BrokenPipeError, ConnectionResetError, ConnectionAbortedError)


class _UiJobHandler(BaseHTTPRequestHandler):
    protocol_version = "HTTP/1.1"

    def parse_request(self) -> bool:
        if not super().parse_request():
            return False
        if self.command != "GET" and _ASSET_OBSERVATIONS_RE.fullmatch(self.path.partition("?")[0]):
            self.close_connection = True
            if self._check_host() and self._authenticate() is not None:
                self._send_error_json(405, "method_not_allowed", "GET required")
            return False
        return True

    def log_message(self, format: str, *args: Any) -> None:  # noqa: A002
        return

    def _send_json(self, status: int, payload: Any) -> None:
        body = json.dumps(payload, ensure_ascii=False).encode("utf-8")
        self.send_response(status)
        self.send_header("Content-Type", "application/json; charset=utf-8")
        self.send_header("Content-Length", str(len(body)))
        self.send_header("Cache-Control", "no-store")
        self.send_header("Connection", "close")
        self._finish_response(body if self.command != "HEAD" else None)

    def _finish_response(self, body: bytes | None) -> None:
        """End the headers and write the body; every response of this handler ends here.

        Only these writes are treated as a client disconnect: the same exception raised while
        a response is being produced still reaches the caller's `except Exception` as a 500.
        Swallowing it here keeps that handler from writing an error JSON to the dead socket,
        which raised a second, unhandled BrokenPipeError."""
        try:
            self.end_headers()
            if body is not None:
                self.wfile.write(body)
        except _CLIENT_GONE:
            self.close_connection = True

    def send_error(
        self, code: int, message: str | None = None, explain: str | None = None,
    ) -> None:
        # BaseHTTPRequestHandler otherwise uses an HTML response for unknown methods.
        path = getattr(self, "path", "").partition("?")[0]
        if code == HTTPStatus.NOT_IMPLEMENTED and _ANALYZE_RE.fullmatch(path):
            if self._check_host() and self._authenticate() is not None:
                self._send_error_json(405, "method_not_allowed", "analysis requires POST")
            return
        try:
            super().send_error(code, message, explain)
        except _CLIENT_GONE:
            self.close_connection = True

    def _send_attachment(
        self, content: bytes, content_type: str, filename: str, *, sandbox: bool = False
    ) -> None:
        self.send_response(HTTPStatus.OK)
        self.send_header("Content-Type", content_type)
        self.send_header("Content-Disposition", f'attachment; filename="{filename}"')
        self.send_header("Content-Length", str(len(content)))
        self.send_header("Cache-Control", "no-store")
        self.send_header("X-Content-Type-Options", "nosniff")
        if sandbox:
            self.send_header("Content-Security-Policy", "sandbox")
        self.send_header("Connection", "close")
        self._finish_response(content)

    def _send_error_json(self, status: int, code: str, message: str) -> None:
        self._send_json(status, {"error": {"code": code, "message": message}})

    def _check_host(self) -> bool:
        port = self.server.server_port
        expected = "127.0.0.1" if port == 80 else f"127.0.0.1:{port}"
        if self.headers.get_all("Host") != [expected]:
            self._send_error_json(HTTPStatus.FORBIDDEN, "invalid_host", "loopback Host required")
            return False
        return True

    def _authenticate(self) -> str | None:
        principals = self.server.token_principals
        if principals is None:
            return "local"
        auth = self.headers.get("Authorization", "")
        if not auth.startswith("Bearer "):
            self._send_error_json(HTTPStatus.UNAUTHORIZED, "unauthorized", "bearer token required")
            return None
        token = auth.removeprefix("Bearer ").strip()
        owner = principals.get(token)
        if not owner:
            self._send_error_json(HTTPStatus.UNAUTHORIZED, "unauthorized", "invalid bearer token")
            return None
        return owner

    def _read_json_body(
        self, *, max_bytes: int = _MAX_BODY_BYTES, unique_keys: bool = False
    ) -> dict[str, Any]:
        raw_len = self.headers.get("Content-Length")
        if raw_len is None or not raw_len.isdigit():
            raise UiJobApiError(
                HTTPStatus.BAD_REQUEST, "invalid_request", "Content-Length required"
            )
        length = int(raw_len)
        if length > max_bytes:
            raise UiJobApiError(
                HTTPStatus.REQUEST_ENTITY_TOO_LARGE, "payload_too_large", "body too large"
            )
        ctype = (self.headers.get("Content-Type") or "").split(";", 1)[0].strip().lower()
        if ctype != "application/json":
            raise UiJobApiError(
                HTTPStatus.UNSUPPORTED_MEDIA_TYPE,
                "unsupported_media_type",
                "application/json required",
            )
        raw = self.rfile.read(length)
        try:
            obj = json.loads(
                raw.decode("utf-8"), object_pairs_hook=_unique_json_object if unique_keys else None
            )
        except (ValueError, RecursionError) as exc:
            if isinstance(exc, RecursionError) and not unique_keys:
                raise
            raise UiJobApiError(
                HTTPStatus.BAD_REQUEST, "invalid_json", "malformed JSON body"
            ) from exc
        if not isinstance(obj, dict):
            raise UiJobApiError(HTTPStatus.BAD_REQUEST, "invalid_json", "JSON object required")
        return obj

    def _require_empty_xss_get(self, path: str) -> None:
        if (
            self.requestline.split()[1] != path
            or self.headers.get_all("Transfer-Encoding")
            or self.headers.get_all("Content-Length", []) not in ([], ["0"])
        ):
            self.close_connection = True
            raise UiJobApiError(
                HTTPStatus.BAD_REQUEST, "invalid_request", "query and body are not allowed"
            )

    def do_GET(self) -> None:  # noqa: N802
        if not self._check_host():
            return
        owner = self._authenticate()
        if owner is None:
            return
        path, _, query = self.path.partition("?")
        svc: UiJobService = self.server.service
        try:
            if path == "/providers":
                return self._send_json(HTTPStatus.OK, svc.list_providers())
            if m := _PROVIDER_DETAIL_RE.fullmatch(path):
                return self._send_json(HTTPStatus.OK, svc.get_provider(m.group(1)))
            if path == "/jobs":
                return self._send_json(HTTPStatus.OK, svc.list_jobs())
            if m := _XSS_CREDENTIALS_RE.fullmatch(path):
                self._require_empty_xss_get(path)
                return self._send_json(
                    HTTPStatus.OK, svc.list_xss_credentials(owner, m.group(1))
                )
            if path == "/skills":
                return self._send_json(HTTPStatus.OK, svc.list_skills())
            if path == "/worker-profiles":
                if query:
                    raise UiJobApiError(
                        HTTPStatus.BAD_REQUEST, "invalid_query_param", "unexpected query"
                    )
                return self._send_json(HTTPStatus.OK, svc.list_worker_profiles())
            if m := _JOB_DETAIL_RE.fullmatch(path):
                return self._send_json(HTTPStatus.OK, svc.get_job(m.group(1)))
            if m := _START_LOOKUP_RE.fullmatch(path):
                status, body = svc.lookup_start(owner, m.group(1))
                return self._send_json(status, body)
            if path == "/runs":
                return self._send_json(HTTPStatus.OK, svc.list_runs(owner))
            if m := _RUN_RECOVERY_RE.fullmatch(path):
                if "?" in self.path:
                    raise UiJobApiError(400, "invalid_query_param", "unexpected query")
                return self._send_json(HTTPStatus.OK, svc.recovery_status(owner, m.group(1)))
            if m := _ASSET_OBSERVATIONS_RE.fullmatch(path):
                if (
                    self.requestline.split()[1] != path
                    or self.headers.get_all("Transfer-Encoding")
                    or self.headers.get_all("Content-Length", []) not in ([], ["0"])
                ):
                    self.close_connection = True
                    raise UiJobApiError(400, "invalid_request", "query and body are not allowed")
                return self._send_json(HTTPStatus.OK, svc.asset_observations(owner, m.group(1)))
            if m := _XSS_PROBES_RE.fullmatch(path):
                self._require_empty_xss_get(path)
                return self._send_json(HTTPStatus.OK, svc.list_xss_probes(owner, m.group(1)))
            if m := _XSS_FIRES_RE.fullmatch(path):
                self._require_empty_xss_get(path)
                return self._send_json(HTTPStatus.OK, svc.list_xss_fires(owner, m.group(1)))
            if m := _XSS_FIRE_RE.fullmatch(path):
                self._require_empty_xss_get(path)
                return self._send_json(
                    HTTPStatus.OK, svc.get_xss_fire(owner, m.group(1), m.group(2))
                )
            if m := _XSS_ARTIFACT_RE.fullmatch(path):
                self._require_empty_xss_get(path)
                content, ctype, filename = svc.get_xss_fire_artifact(
                    owner, m.group(1), m.group(2), m.group(3)
                )
                return self._send_attachment(content, ctype, filename, sandbox=True)
            if m := _RUN_DETAIL_RE.fullmatch(path):
                return self._send_json(HTTPStatus.OK, svc.get_run_detail(owner, m.group(1)))
            if m := _RUN_STATE_RE.fullmatch(path):
                if query:
                    raise UiJobApiError(
                        HTTPStatus.BAD_REQUEST, "invalid_query_param", "unexpected query"
                    )
                return self._send_json(HTTPStatus.OK, svc.get_state(owner, m.group(1)))
            if m := _RUN_EVENTS_RE.fullmatch(path):
                qs = parse_qs(query, keep_blank_values=True)
                if set(qs) - {"after_seq", "limit"}:
                    raise UiJobApiError(
                        HTTPStatus.BAD_REQUEST, "invalid_query_param", "unexpected query"
                    )
                after_seq = int(qs["after_seq"][0]) if "after_seq" in qs else 0
                limit = int(qs["limit"][0]) if "limit" in qs else 100
                return self._send_json(
                    HTTPStatus.OK,
                    svc.get_events(owner, m.group(1), after_seq=after_seq, limit=limit),
                )
            if m := _RUN_PERMS_RE.fullmatch(path):
                return self._send_json(HTTPStatus.OK, svc.get_permissions(owner, m.group(1)))
            if m := _RUN_NODE_TRACE_RE.fullmatch(path):
                qs = parse_qs(query, keep_blank_values=True)
                if set(qs) - {"intent_id", "worker_run_id", "scope"} or any(
                    len(values) != 1 for values in qs.values()
                ):
                    raise UiJobApiError(
                        HTTPStatus.BAD_REQUEST, "invalid_query_param", "unexpected query"
                    )
                return self._send_json(
                    HTTPStatus.OK,
                    svc.get_node_trace(
                        owner,
                        m.group(1),
                        intent_id=qs["intent_id"][0] if "intent_id" in qs else None,
                        worker_run_id=qs["worker_run_id"][0] if "worker_run_id" in qs else None,
                        scope=qs["scope"][0] if "scope" in qs else "worker",
                    ),
                )
            if m := _RUN_JUDGE_SUMMARY_RE.fullmatch(path):
                if query:
                    raise UiJobApiError(
                        HTTPStatus.BAD_REQUEST, "invalid_query_param", "unexpected query"
                    )
                return self._send_json(HTTPStatus.OK, svc.get_judge_summary(owner, m.group(1)))
            if m := _RUN_REVISIONS_RE.fullmatch(path):
                return self._send_json(HTTPStatus.OK, svc.list_report_revisions(owner, m.group(1)))
            if m := _RUN_PUBLISHED_RE.fullmatch(path):
                content, ctype, filename = svc.get_published_report(
                    owner, m.group(1), int(m.group(2)), m.group(3)
                )
                return self._send_attachment(content, ctype, filename)
            self._send_error_json(HTTPStatus.NOT_FOUND, "not_found", "endpoint not found")
        except UiJobApiError as exc:
            self._send_error_json(exc.status, exc.code, exc.message)
        except ValueError as exc:
            self._send_error_json(HTTPStatus.BAD_REQUEST, "invalid_query_param", str(exc))
        except Exception:
            self._send_error_json(
                HTTPStatus.INTERNAL_SERVER_ERROR, "internal_error", "internal server error"
            )

    def do_POST(self) -> None:  # noqa: N802
        if not self._check_host():
            return
        owner = self._authenticate()
        if owner is None:
            return
        path, _, _ = self.path.partition("?")
        svc: UiJobService = self.server.service
        try:
            if path == "/worker-profiles":
                if "?" in self.path:
                    raise UiJobApiError(400, "invalid_query_param", "unexpected query")
                body = self._read_json_body(unique_keys=True)
                profile_id = body.get("id")
                if not isinstance(profile_id, str):
                    raise UiJobApiError(400, "invalid_profile", "Profile id is required.")
                return self._send_json(HTTPStatus.CREATED, svc.save_worker_profile(profile_id, body, create=True))
            if path == "/provider-models":
                body = self._read_json_body(max_bytes=4096, unique_keys=True)
                return self._send_json(HTTPStatus.OK, svc.probe_provider_models(body))
            if path == "/provider-models/approve":
                body = self._read_json_body(max_bytes=4096, unique_keys=True)
                return self._send_json(HTTPStatus.OK, svc.approve_provider_probe(body))
            if path == "/providers":
                body = self._read_json_body()
                created = svc.create_provider(body)
                return self._send_json(HTTPStatus.CREATED, created)
            if path == "/jobs":
                body = self._read_json_body()
                created = svc.create_job(body)
                return self._send_json(HTTPStatus.CREATED, created)
            if m := _RUN_CANCEL_RE.fullmatch(path):
                if "?" in self.path or self._read_json_body(unique_keys=True):
                    raise UiJobApiError(HTTPStatus.BAD_REQUEST, "invalid_request", "empty JSON body required")
                return self._send_json(HTTPStatus.OK, svc.cancel_run(owner, m.group(1)))
            if m := _RUN_RECOVER_RE.fullmatch(path):
                if "?" in self.path or self._read_json_body(unique_keys=True):
                    raise UiJobApiError(
                        HTTPStatus.BAD_REQUEST, "invalid_request", "empty JSON body required"
                    )
                return self._send_json(HTTPStatus.ACCEPTED, svc.recover_run(owner, m.group(1)))
            if m := _RUN_PAUSE_RE.fullmatch(path):
                if "?" in self.path or self._read_json_body(unique_keys=True):
                    raise UiJobApiError(
                        HTTPStatus.BAD_REQUEST, "invalid_request", "empty JSON body required"
                    )
                run, action = m.groups()
                toggle = svc.resume_run if action == "resume" else svc.pause_run
                return self._send_json(HTTPStatus.OK, toggle(owner, run))
            analysis = _ANALYZE_RE.fullmatch(path)
            if analysis is not None:
                if "?" in self.path:
                    raise UiJobApiError(
                        400, "invalid_query_param", "query parameter is not allowed"
                    )
                body = self._read_json_body(max_bytes=MAX_ANALYSIS_REQUEST_BYTES, unique_keys=True)
                result = svc.analyze_document(owner, *analysis.groups(), body)
                return self._send_json(HTTPStatus.OK, result)
            m = _JOB_START_RE.fullmatch(path)
            if m is None:
                self._send_error_json(HTTPStatus.NOT_FOUND, "not_found", "endpoint not found")
                return
            body = self._read_json_body(max_bytes=MAX_START_BYTES, unique_keys=True)
            if (
                set(body) - {"start_request_id", "attachments", "api_key"}
                or not isinstance(body.get("start_request_id"), str)
                or ("api_key" in body and not isinstance(body["api_key"], str))
            ):
                raise UiJobApiError(
                    HTTPStatus.BAD_REQUEST,
                    "invalid_request",
                    "string start_request_id is required; attachments and api_key are optional",
                )
            try:
                attachments = (
                    Attachments.parse(body["attachments"]) if "attachments" in body else None
                )
            except ValueError as exc:
                raise UiJobApiError(
                    HTTPStatus.BAD_REQUEST, "invalid_attachments", "invalid attachments"
                ) from exc
            status, payload = svc.start_job(
                owner, m.group(1), body["start_request_id"], attachments,
                api_key=body.get("api_key"),
            )
            self._send_json(status, payload)
        except PdfAnalysisError as exc:
            self._send_json(exc.status, exc.payload())
        except UiJobApiError as exc:
            self._send_error_json(exc.status, exc.code, exc.message)
        except Exception:
            self._send_error_json(
                HTTPStatus.INTERNAL_SERVER_ERROR, "internal_error", "internal server error"
            )

    def do_PUT(self) -> None:  # noqa: N802
        if not self._check_host():
            return
        owner = self._authenticate()
        if owner is None:
            return
        path, _, _ = self.path.partition("?")
        svc: UiJobService = self.server.service
        try:
            if m := _WORKER_PROFILE_DETAIL_RE.fullmatch(path):
                if "?" in self.path:
                    raise UiJobApiError(400, "invalid_query_param", "unexpected query")
                body = self._read_json_body(unique_keys=True)
                return self._send_json(HTTPStatus.OK, svc.save_worker_profile(m.group(1), body, create=False))
            if m := _PROVIDER_KEY_RE.fullmatch(path):
                if "?" in self.path:
                    raise UiJobApiError(400, "invalid_query_param", "unexpected query")
                body = self._read_json_body(max_bytes=8192, unique_keys=True)
                return self._send_json(HTTPStatus.OK, svc.set_provider_key(m.group(1), body))
            if m := _XSS_CREDENTIAL_RE.fullmatch(path):
                if "?" in self.path:
                    raise UiJobApiError(400, "invalid_query_param", "unexpected query")
                body = self._read_json_body(max_bytes=8192, unique_keys=True)
                return self._send_json(
                    HTTPStatus.OK,
                    svc.set_xss_credential(owner, m.group(1), m.group(2), body),
                )
            if m := _PROVIDER_DETAIL_RE.fullmatch(path):
                body = self._read_json_body()
                return self._send_json(HTTPStatus.OK, svc.update_provider(m.group(1), body))
            if m := _JOB_DETAIL_RE.fullmatch(path):
                body = self._read_json_body()
                return self._send_json(HTTPStatus.OK, svc.update_job(m.group(1), body))
            self._send_error_json(HTTPStatus.NOT_FOUND, "not_found", "endpoint not found")
        except UiJobApiError as exc:
            self._send_error_json(exc.status, exc.code, exc.message)
        except Exception:
            self._send_error_json(
                HTTPStatus.INTERNAL_SERVER_ERROR, "internal_error", "internal server error"
            )

    def do_DELETE(self) -> None:  # noqa: N802
        if not self._check_host():
            return
        owner = self._authenticate()
        if owner is None:
            return
        path, _, _ = self.path.partition("?")
        svc: UiJobService = self.server.service
        try:
            if m := _WORKER_PROFILE_DETAIL_RE.fullmatch(path):
                if "?" in self.path or self.headers.get_all("Transfer-Encoding") or self.headers.get_all("Content-Length", []) not in ([], ["0"]):
                    raise UiJobApiError(400, "invalid_request", "query and body are not allowed")
                return self._send_json(HTTPStatus.OK, svc.delete_worker_profile(m.group(1)))
            if m := _PROVIDER_KEY_RE.fullmatch(path):
                if "?" in self.path or self.headers.get_all("Transfer-Encoding") or self.headers.get_all("Content-Length", []) not in ([], ["0"]):
                    raise UiJobApiError(400, "invalid_request", "query and body are not allowed")
                return self._send_json(HTTPStatus.OK, svc.clear_provider_key(m.group(1)))
            if m := _XSS_CREDENTIAL_RE.fullmatch(path):
                if (
                    "?" in self.path
                    or self.headers.get_all("Transfer-Encoding")
                    or self.headers.get_all("Content-Length", []) not in ([], ["0"])
                ):
                    raise UiJobApiError(400, "invalid_request", "query and body are not allowed")
                return self._send_json(
                    HTTPStatus.OK,
                    svc.clear_xss_credential(owner, m.group(1), m.group(2)),
                )
            if m := _PROVIDER_DETAIL_RE.fullmatch(path):
                return self._send_json(HTTPStatus.OK, svc.delete_provider(m.group(1)))
            self._send_error_json(HTTPStatus.NOT_FOUND, "not_found", "endpoint not found")
        except UiJobApiError as exc:
            self._send_error_json(exc.status, exc.code, exc.message)
        except Exception:
            self._send_error_json(
                HTTPStatus.INTERNAL_SERVER_ERROR, "internal_error", "internal server error"
            )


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
