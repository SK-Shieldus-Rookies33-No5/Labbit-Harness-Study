"""Public job configuration, revisions and guarded document edits."""

from __future__ import annotations

import copy
import dataclasses
import hashlib
import json
import os
import re
import stat
from collections.abc import Callable, Mapping
from http import HTTPStatus
from pathlib import Path
from typing import Any

from base_harness.checklist_pdf import ChecklistPdfError
from base_harness.errors import ConfigError
from base_harness.experiment_validation import (
    EXPERIMENT_OPTIONAL_TOP_FIELDS,
    EXPERIMENT_REQUIRED_TOP_FIELDS,
)
from base_harness.redaction import sanitize_output, sanitize_output_text
from base_harness.run_plan import (
    CHECKLIST_TARGET_KINDS,
    ExperimentConfig,
    ExperimentError,
    _parse_experiment_json,
    _validate_experiment,
    checklist_path_parts,
    effective_config,
    load_experiment,
    resolve_provider_selections,
)
from base_harness.scan_selection import SCAN_PROFILE_IDS
from base_harness.types import (
    CONTEXT_MODE_LEGACY,
    CONTEXT_MODES,
    REQUIRED_WORK_UNSUPPORTED,
    WORKER_PROFILE_ID_RE,
)
from base_harness.types import PLANNER_GUIDANCE_PROFILE as _GUIDANCE_PROFILE_OF
from base_harness.ui_config_files import (
    _ID_RE,
    UiJobApiError,
    _validate_id,
    config_lock,
    config_storage_errors,
    staged_json,
)
from base_harness.ui_providers import (
    _resolve_ui_provider_relpath,
    _resolve_worker_profile_provider_files,
    list_providers,
)
from base_harness.worker_profiles import PENTEST_ORACLE_TOOL, SANDBOX_PROXY_PROFILE_IDS

# Start refusals of the jobs server (`ui_jobs._prepare_run`) a job summary can predict from its
# configuration alone, in the order the start path checks them. Each code is the exact
# `error.code` that start answers; such a job starts from `run-plan` only.
# Retained as constants for backward compatibility; contract_checks, checklist_pdf and write_policy
# are now wired into `ui_jobs._prepare_run` and start on the jobs server.
START_REFUSAL_CONTRACT_CHECKS = "contract_checks_unsupported"
START_REFUSAL_CHECKLIST_PDF = "checklist_pdf_unsupported"
START_REFUSAL_WRITE_POLICY = "write_policy_unsupported"
# Advisory (the start is accepted): the jobs server starts no recording proxy, so a sandbox-first
# profile's `code_sandbox(allow_network=true)` answers `proxy_required` and its in-scope POSTs
# are never allowed (that needs `run-plan --auto-approve-in-scope`, Iter80c).
START_NOTICE_SANDBOX_PROXY = "sandbox_proxy_unavailable"


def jobs_server_start_refusals(cfg: ExperimentConfig) -> list[str]:
    """Codes the jobs server's start refuses this configuration with (empty: it may start)."""
    _ = cfg
    return []


def jobs_server_start_notices(cfg: ExperimentConfig) -> list[str]:
    """Advisory codes for a start the jobs server accepts but runs with less than run-plan."""
    selected = cfg.worker_profiles or ()
    return [START_NOTICE_SANDBOX_PROXY] if SANDBOX_PROXY_PROFILE_IDS & set(selected) else []


def _run_options(cfg: ExperimentConfig) -> dict[str, Any]:
    """The file-only run/planner opt-ins (Iter49-54), always at their effective values."""
    return {
        "ledger_projection": cfg.ledger_projection,
        "ledger_fold_threshold_bytes": cfg.ledger_fold_threshold_bytes,
        "core_compat": cfg.core_compat,
        "planner_prompt_mode": cfg.planner_prompt_mode,
        "run_notes": cfg.run_notes,
        # Declared settings only matter to a pi_compaction run; their values stay in the file.
        "pi_compaction": cfg.pi_compaction is not None,
        "requirements": len(cfg.requirements),
    }


def _write_policy_summary(cfg: ExperimentConfig) -> dict[str, Any] | None:
    """Shape of a declared write policy without its accounts, paths or deny list."""
    policy = cfg.write_policy
    if policy is None:
        return None
    return {
        "mode": policy.mode,
        "lab_confirmed": policy.lab_confirmed,
        "allow_rules": len(policy.allow),
        "value_transfer_rules": len(policy.allow_value_transfer),
        "max_writes_total": policy.max_writes_total,
    }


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
                # Summary only: full catalog is kept verbatim on unrelated edits or replaced
                # explicitly via JSON input.
                "contract_checks": {
                    "read_only": False,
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
                # Validated relative path only (never a host path); listings neither open nor
                # hash the file.
                "checklist_pdf": {
                    "read_only": False,
                    "path": cfg.checklist_pdf.declared,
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
        # Read-only file opt-ins of the planner/run (kept by every unrelated save).
        "run_options": _run_options(cfg),
        "start_refusals": jobs_server_start_refusals(cfg),
        "start_notices": jobs_server_start_notices(cfg),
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
    # Coverage Unlock declarations (docs/engineering/coverage-unlock-rfc.md), read-only, in a
    # block of their own so `verification_options` stays byte-stable for older clients. Added
    # after sanitizing: it holds only booleans, counts and the validated mode, and the tool name
    # `auth_token_tamper_verify` would otherwise be masked as a credential key.
    sanitized["coverage_unlock"] = {
        "passive_http_verify": cfg.passive_http_verify,
        "auth_token_tamper_verify": cfg.auth_token_tamper is not None,
        "write_policy": _write_policy_summary(cfg),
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


# Top-level fields of the experiment-1 schema (experiment_validation); only these names
# may be echoed back in a diagnostic.
# `required_work` is refused by the loader with its own message, so it is named here too.
_EXPERIMENT_TOP_FIELDS = frozenset({
    *EXPERIMENT_REQUIRED_TOP_FIELDS, *EXPERIMENT_OPTIONAL_TOP_FIELDS, "required_work",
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
_MASKED_MARKER_RE = re.compile(r"\[(?:path|masked|redacted)\]", re.IGNORECASE)
_SHA256_HEX_RE = re.compile(r"^[0-9a-f]{64}$")


def _job_lock(experiments_dir: Path, job_id: str, *, wait_s: float = _JOB_LOCK_WAIT_S):
    return config_lock(experiments_dir, job_id, "job", wait_s=wait_s)


def _job_revision(raw: bytes) -> str:
    return hashlib.sha256(raw).hexdigest()


def _snapshot_with_doc(
    path: Path, *, validate: Callable = _validate_experiment
) -> tuple[ExperimentConfig, str, dict[str, Any]]:
    """Like `_snapshot_of`, plus the raw stored document parsed from the same bytes."""
    raw = path.read_bytes()
    parsed = _parse_experiment_json(path, raw.decode("utf-8"))
    cfg = validate(path.resolve(), parsed)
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


def _save_job_locked(
    exp_root: Path,
    providers_dir: Path,
    safe_id: str,
    target: Path,
    payload: Mapping[str, Any],
    *,
    create_only: bool,
    load_config: Callable[[Path], ExperimentConfig] = load_experiment,
    catalog_ids: Callable[[Path], frozenset[str]] = provider_catalog_ids,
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
        "contract_checks",
        "checklist_pdf",
        "write_policy",
        "core_compat",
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
        raw_bytes = target.read_bytes()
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
    # A revision-bound PUT containing only provider selections repairs missing routes
    # without rebuilding (and potentially dropping) unrelated file-only settings.
    route_keys = {field.replace("_file", "_id") for field in _ROUTE_FIELDS}
    route_keys.add("worker_profile_provider_ids")
    if (
        expected_revision is not None and raw_doc is not None
        and set(payload) - {"expected_revision"} <= route_keys
    ):
        repaired = _repair_missing_routes(
            raw_doc, payload, exp_root, providers_dir, catalog_ids(providers_dir)
        )
        return _publish_job(
            target, safe_id, repaired, exp_root, providers_dir, catalog_ids, load_config,
            repair_source=raw_doc,
        )

    has_coverage, coverage_value = _merge_coverage_checks(
        payload, raw_doc, create_only=create_only
    )
    stored: Mapping[str, Any] = {}
    if not create_only:
        # An unparseable stored file has no section to keep; a full payload may repair it (the
        # coverage merge above still answers 422 when it needs the stored declaration).
        stored = raw_doc if raw_doc is not None else {}
        _enforce_edit_guards(payload, stored, exp_root, providers_dir, catalog_ids=catalog_ids)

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
    _merge_stored_budget_extras(doc, stored, create_only=create_only)
    if "xss_browser" in payload:
        if payload["xss_browser"] is not None:
            doc["xss_browser"] = payload["xss_browser"]
    elif not create_only and "xss_browser" in stored:
        doc["xss_browser"] = stored["xss_browser"]
    if has_coverage:
        doc["coverage_checks"] = coverage_value
    _merge_contract_checks(doc, payload, stored, create_only=create_only)
    _merge_checklist_pdf(doc, payload, stored, exp_root, create_only=create_only)
    _merge_write_policy(doc, payload, stored, create_only=create_only)
    _merge_core_compat(doc, payload, stored, create_only=create_only)
    # Preserve file-only settings even when disabled.
    for key in (
        "bola_read_attestation",
        "archive_coverage_report",
        "frontier_coverage_gate",
        "passive_http_verify",
        # Iter49: the run requirement catalog is file-only (not in allowed_top); an unrelated
        # save keeps it.
        "requirements",
        # Iter51: file-only run opt-ins, kept by an unrelated save like requirements.
        "ledger_projection",
        "ledger_fold_threshold_bytes",
        # Iter52: the file-only planner prompt mode, kept by an unrelated save.
        "planner_prompt_mode",
        # Iter53: the file-only Pi compaction settings, kept by an unrelated save.
        "pi_compaction",
        # Iter54: the file-only shared worker run notes opt-in, kept by an unrelated save.
        "run_notes",
    ):
        if not create_only and key in stored:
            doc[key] = copy.deepcopy(stored[key])

    for field in ("provider_id", "planner_provider_id", "worker_provider_id"):
        relpath = _resolve_ui_provider_relpath(
            providers_dir, exp_root, payload.get(field), field
        )
        if relpath is not None:
            doc[field.replace("_id", "_file")] = relpath
    _merge_judge_provider(
        doc, payload, stored, providers_dir, exp_root,
        create_only=create_only,
    )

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

    return _publish_job(target, safe_id, doc, exp_root, providers_dir, catalog_ids, load_config)


def _repair_missing_routes(
    stored: dict[str, Any], payload: Mapping[str, Any], exp_root: Path,
    providers_dir: Path, catalog: frozenset[str],
) -> dict[str, Any]:
    doc = copy.deepcopy(stored)
    changed = False
    for key, value in payload.items():
        if key == "expected_revision":
            continue
        if key == "worker_profile_provider_ids":
            replacements = _resolve_worker_profile_provider_files(providers_dir, exp_root, value)
            original = doc.get("worker_profile_provider_files", {})
            if not isinstance(original, dict) or not value or len(replacements) != len(value):
                raise _invalid_job("explicit replacement provider ids required")
            for profile, path in replacements.items():
                if (
                    _route_issue(exp_root, original.get(profile), providers_dir, catalog)
                    != "missing"
                ):
                    raise UiJobApiError(409, "job_route_unrepresentable", "route is not missing")
                original[profile] = path
                changed = True
        else:
            field = key.replace("_id", "_file")
            if _route_issue(exp_root, doc.get(field), providers_dir, catalog) != "missing":
                raise UiJobApiError(409, "job_route_unrepresentable", "route is not missing")
            path = _resolve_ui_provider_relpath(providers_dir, exp_root, value, key)
            if path is None:
                raise _invalid_job("explicit replacement provider id required")
            doc[field] = path
            changed = True
    if not changed:
        raise _invalid_job("missing provider selection")
    return doc


def _publish_job(
    target: Path, safe_id: str, doc: dict[str, Any], exp_root: Path, providers_dir: Path,
    catalog_ids: Callable[[Path], frozenset[str]], load_config: Callable[[Path], ExperimentConfig],
    *, repair_source: dict[str, Any] | None = None,
) -> dict[str, Any]:
    try:
        content = (json.dumps(doc, ensure_ascii=False, indent=2) + "\n").encode("utf-8")
    except (OverflowError, ValueError) as exc:
        raise _invalid_job("job contains an invalid value") from exc
    with staged_json(target, content) as tmp_path:
        try:
            cfg = load_config(tmp_path)
        except (ConfigError, ValueError) as exc:
            if isinstance(exc.__context__, OSError):
                raise OSError("cannot read staged configuration") from exc
            raise _invalid_job(sanitize_output_text(str(exc))) from exc
        guards = _edit_guards(doc, exp_root, providers_dir, catalog_ids(providers_dir))
        for issue in guards["routes"]:
            field = issue["field"]
            if repair_source is not None:
                # Other missing or external declarations must survive a targeted repair.
                before, after = repair_source.get(field), doc.get(field)
                if isinstance(before, dict) and isinstance(after, dict):
                    profile = issue.get("profile_id")
                    before, after = before.get(profile), after.get(profile)
                if before == after:
                    continue
            key = field.replace("_file", "_id")
            raise _invalid_job(f"unavailable {key}: select a valid catalog provider")
        summary = public_job_summary(safe_id, cfg, providers_dir=providers_dir, edit_guards=guards)
        summary["revision"] = _job_revision(content)
    return summary


def _enforce_edit_guards(
    payload: Mapping[str, Any], stored: Mapping[str, Any], exp_root: Path, providers_dir: Path,
    *, catalog_ids: Callable[[Path], frozenset[str]] = provider_catalog_ids,
) -> None:
    """Refuse (409, file untouched) an update that would rewrite what the editor cannot show."""
    guards = _edit_guards(stored, exp_root, providers_dir, catalog_ids(providers_dir))
    if guards["routes"]:
        raise UiJobApiError(
            HTTPStatus.CONFLICT,
            "job_route_unrepresentable",
            "job declares a model provider route outside the current provider catalog; "
            "edit the experiment file directly",
        )
    if guards.get("checklist") is not None and "checklist_pdf" not in payload:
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
    """Omission preserves the opt-in judge route. Explicit null or blank clears it."""
    if not create_only and "judge_provider_id" not in payload:
        if stored.get("judge_provider_file") is not None:
            doc["judge_provider_file"] = stored["judge_provider_file"]
        return
    relpath = _resolve_ui_provider_relpath(
        providers_dir, exp_root, payload.get("judge_provider_id"), "judge_provider_id"
    )
    if relpath is None:
        return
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

    Only the CONTEXT_MODES enum strings pass (fixed message, the value is never echoed), the
    same check as `run_plan` and `server/api.py`. `"legacy"` is the default and is written by
    omitting the key, so a legacy job keeps the file shape it had before the field existed. An
    update whose `budgets` do not name the key keeps the stored mode: a client that predates
    the field cannot silently switch a lineage or pi_compaction job back to legacy; it sends
    `"legacy"` to do so.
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


_CLI_BUDGET_EXTRA_KEYS = (
    "max_consecutive_planner_errors",
    "max_retries_per_reason",
    "max_retries_per_target",
    "max_final_review_sweep_rounds",
)


def _merge_stored_budget_extras(
    doc: dict[str, Any], stored: Mapping[str, Any], *, create_only: bool
) -> None:
    """Keep CLI-only budget subfields the sheet does not render when absent from an update."""
    if create_only:
        return
    stored_budgets = stored.get("budgets")
    budgets = doc.get("budgets")
    if not isinstance(stored_budgets, Mapping) or not isinstance(budgets, Mapping):
        return
    missing = {
        key: copy.deepcopy(stored_budgets[key])
        for key in _CLI_BUDGET_EXTRA_KEYS
        if key in stored_budgets and key not in budgets
    }
    if missing:
        doc["budgets"] = {**budgets, **missing}


def _merge_core_compat(
    doc: dict[str, Any], payload: Mapping[str, Any], stored: Mapping[str, Any], *, create_only: bool
) -> None:
    """`core_compat`: true enables it, false/null omits (default), absent keeps stored value."""
    if "core_compat" not in payload:
        if not create_only and "core_compat" in stored:
            doc["core_compat"] = stored["core_compat"]
        return
    value = payload["core_compat"]
    if value is None:
        return
    if type(value) is not bool:
        raise _invalid_job("core_compat must be a boolean")
    if value:
        doc["core_compat"] = True


def _merge_write_policy(
    doc: dict[str, Any], payload: Mapping[str, Any], stored: Mapping[str, Any], *, create_only: bool
) -> None:
    """`write_policy`: absent keeps stored raw value, null removes it, value replaces it."""
    if not create_only and "write_policy" not in payload:
        if "write_policy" in stored:
            doc["write_policy"] = copy.deepcopy(stored["write_policy"])
        return
    value = payload.get("write_policy")
    if value is None:
        return
    _reject_masked_strings(value, field="write_policy")
    doc["write_policy"] = value


def _merge_checklist_pdf(
    doc: dict[str, Any],
    payload: Mapping[str, Any],
    stored: Mapping[str, Any],
    exp_root: Path,
    *,
    create_only: bool,
) -> None:
    """`checklist_pdf`: absent keeps stored raw value, null removes, value validates fail closed."""
    if not create_only and "checklist_pdf" not in payload:
        if "checklist_pdf" in stored:
            doc["checklist_pdf"] = copy.deepcopy(stored["checklist_pdf"])
        return
    value = payload.get("checklist_pdf")
    if value is None:
        return
    _reject_masked_strings(value, field="checklist_pdf")
    reason = _checklist_issue(exp_root, value)
    if reason is not None:
        raise _invalid_job(f"checklist_pdf is invalid ({reason})")
    doc["checklist_pdf"] = value


def _merge_contract_checks(
    doc: dict[str, Any], payload: Mapping[str, Any], stored: Mapping[str, Any], *, create_only: bool
) -> None:
    """`contract_checks`: absent keeps stored raw value, null removes it, value replaces it."""
    if not create_only and "contract_checks" not in payload:
        if "contract_checks" in stored:
            doc["contract_checks"] = copy.deepcopy(stored["contract_checks"])
        return
    value = payload.get("contract_checks")
    if value is None:
        return
    _reject_masked_strings(value, field="contract_checks")
    doc["contract_checks"] = value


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


def save_job(
    experiments_dir: Path,
    providers_dir: Path,
    job_id: str,
    payload: Mapping[str, Any],
    *,
    create_only: bool,
    lock: Callable = _job_lock,
    save_locked: Callable = _save_job_locked,
) -> dict[str, Any]:
    """Validate and atomically write an `experiment-1` CLI JSON file via `load_experiment`.

    The whole read -> merge -> temp write -> `load_experiment` -> replace sequence runs under the
    job's exclusive lock (409 `job_busy` after a bounded wait). An update may carry
    `expected_revision`: it is compared inside the lock to the hash of the bytes just read and a
    mismatch is 409 `job_conflict` with the file untouched. A PUT with just that revision
    and provider IDs replaces only missing routes, preserving all unrelated declarations.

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
    with config_storage_errors():
        exp_root.mkdir(parents=True, exist_ok=True)
        target = exp_root / f"{safe_id}.json"
        with lock(exp_root, safe_id):
            return save_locked(
                exp_root, providers_dir, safe_id, target, payload, create_only=create_only
            )


def _read_job_snapshot_doc(
    experiments_dir: Path, job_id: str, *, snapshot: Callable = _snapshot_with_doc
) -> tuple[ExperimentConfig, str, dict[str, Any]]:
    safe_id = _validate_id(job_id, _ID_RE, "job_id")
    root = experiments_dir.resolve()
    path = root / f"{safe_id}.json"
    if path.is_symlink() or not path.is_file() or path.parent.resolve() != root:
        raise UiJobApiError(HTTPStatus.NOT_FOUND, "job_not_found", "job definition not found")
    try:
        return snapshot(path)
    except (ConfigError, OSError, ValueError) as exc:
        raise UiJobApiError(
            HTTPStatus.UNPROCESSABLE_ENTITY, "invalid_job_config", "job definition is invalid"
        ) from exc


def read_job_snapshot(
    experiments_dir: Path, job_id: str, *, read_doc: Callable = _read_job_snapshot_doc
) -> tuple[ExperimentConfig, str]:
    """Return `(config, revision)` derived from ONE read of the stored file's bytes.

    The revision is the SHA-256 of exactly the bytes the configuration was parsed from, so a
    concurrent replace can never pair old content with a new token (or the reverse).
    """
    cfg, revision, _doc = read_doc(experiments_dir, job_id)
    return cfg, revision


def _snapshot_of(
    path: Path, *, snapshot: Callable = _snapshot_with_doc
) -> tuple[ExperimentConfig, str]:
    """Read `path` once; the config and the revision both come from those bytes."""
    cfg, revision, _doc = snapshot(path)
    return cfg, revision
