"""검증된 실험 설정에 실행 옵션과 점검 기준을 적용한다."""

from __future__ import annotations

import dataclasses
import os
from typing import Any

from base_harness import worker_profiles
from base_harness.checklist_pdf import ChecklistPdfError, parse_checklist_pdf
from base_harness.experiment_types import (
    _CATALOG_TARGETS,
    ORACLE_PROFILE_ID,
    BoundChecklist,
    ExperimentConfig,
    ExperimentError,
    checklist_path_parts,
)
from base_harness.settlement import (
    COVERAGE_COLUMNS,
    COVERAGE_PRODUCER,
    COVERAGE_SCOPE_METADATA_KEY,
    FILE_DOWNLOAD_VERIFICATION_ARTIFACT,
    FILE_DOWNLOAD_VERIFICATION_COLUMNS,
    Criteria,
    Rule,
    canonical,
    coverage_scope_attempt,
)
from base_harness.tools.builtin.oracle.runner_process import installed_ptai_version
from base_harness.worker_profiles import (
    AUTH_TAMPER_PROFILE_ID,
    AUTH_TOKEN_TAMPER_TOOL,
    PENTEST_ORACLE_TOOL,
)


def bind_checklist(
    cfg: ExperimentConfig, checklist_pdf: str | os.PathLike[str] | None = None
) -> BoundChecklist | None:
    """Select, read once, hash and parse the checklist PDF of a run; None when there is none.

    Selection is `--checklist-pdf` > `$.checklist_pdf` > none; no environment variable takes
    part. `None` means the flag is absent. Any other value is an explicit override, so an empty
    or unusable one is an error and never falls back to the JSON declaration. The override
    replaces only the path: `target_kind` still comes from the JSON or its default.

    The CLI spelling is passed on as written (no `expanduser`, no `resolve`), so the
    descriptor walk opens the named final component with `O_NOFOLLOW` and rejects a symlink.
    The JSON spelling is walked from the experiment folder (its parent after one leading
    `..`), and its file is not opened at all when the CLI overrides it.
    """
    spec = cfg.checklist_pdf
    target = _CATALOG_TARGETS[spec.target_kind if spec is not None else "web"]
    where = "--checklist-pdf"
    try:
        if checklist_pdf is not None:
            raw = os.fspath(checklist_pdf)
            if not isinstance(raw, str) or not raw.strip():
                raise ChecklistPdfError(
                    "checklist_pdf_invalid_path", "an explicit override must name a PDF file"
                )
            return BoundChecklist(parse_checklist_pdf(raw, None, target), "cli")
        if spec is None:
            return None
        where = f"{cfg.source}: $.checklist_pdf"
        climbs, parts = checklist_path_parts(spec.declared)
        anchor = cfg.source.parent.parent if climbs else cfg.source.parent
        return BoundChecklist(parse_checklist_pdf("/".join(parts), anchor, target), "config")
    except ChecklistPdfError as exc:
        raise ExperimentError(f"{where}: {exc.code}: {exc}") from None


def apply_contract_checks(cfg: ExperimentConfig) -> ExperimentConfig:
    """Add the two contract receipt rules, bound to the catalog digest (never to metadata)."""
    if cfg.contract_checks is None:
        return cfg
    declared = {rule.artifact for rule in cfg.criteria.rules}
    rules = tuple(
        rule for rule in cfg.contract_checks.settlement_rules() if rule.artifact not in declared
    )
    return dataclasses.replace(cfg, criteria=Criteria(
        rules=(*cfg.criteria.rules, *rules), selection=cfg.criteria.selection,
    ))


CONTRACT_CATALOG_FILE = "contract_catalog.json"


def unknown_selected_profile_ids(cfg: ExperimentConfig) -> tuple[str, ...]:
    """Selected profile IDs that no profile file defines; reads the snapshot only if needed."""
    if cfg.worker_profiles is None:
        return ()
    known = worker_profiles.load_snapshot().profiles
    return tuple(sorted(set(cfg.worker_profiles) - set(known)))


def require_oracle_profile(cfg: ExperimentConfig) -> None:
    """Refuse a private host verifier declaration (pentest_oracle, auth_token_tamper_verify)
    when the profile it is registered for is missing."""
    if cfg.auth_token_tamper is not None:
        _require_installed_profile(
            cfg, AUTH_TAMPER_PROFILE_ID, f"$.private_tools.{AUTH_TOKEN_TAMPER_TOOL}"
        )
    if cfg.private_oracle is None:
        return
    try:
        known = worker_profiles.load_snapshot().profiles
    except (OSError, ValueError) as exc:
        raise ExperimentError(
            f"{cfg.source}: $.private_tools.{PENTEST_ORACLE_TOOL}: "
            f"cannot load worker profiles: {exc}"
        ) from exc
    if ORACLE_PROFILE_ID not in known:
        raise ExperimentError(
            f"{cfg.source}: $.private_tools.{PENTEST_ORACLE_TOOL}: "
            f"worker profile {ORACLE_PROFILE_ID} is not installed"
        )


def _require_installed_profile(cfg: ExperimentConfig, profile_id: str, where: str) -> None:
    try:
        known = worker_profiles.load_snapshot().profiles
    except (OSError, ValueError) as exc:
        raise ExperimentError(
            f"{cfg.source}: {where}: cannot load worker profiles: {exc}"
        ) from exc
    if profile_id not in known:
        raise ExperimentError(
            f"{cfg.source}: {where}: worker profile {profile_id} is not installed"
        )


def require_ptai_install(cfg: ExperimentConfig) -> None:
    """Once, before any worker starts: the configured interpreter has the pinned ptai.

    Not part of `run-plan check`, which starts no process (design 9.3).
    """
    settings = cfg.oracle_settings()
    if settings is None:
        return
    found, problem = installed_ptai_version(settings.python)
    where = f"{cfg.source}: $.private_tools.{PENTEST_ORACLE_TOOL}"
    if problem:
        raise ExperimentError(f"{where}.python: cannot read the installed ptai version: {problem}")
    if found != settings.ptai_version:
        raise ExperimentError(
            f"{where}.ptai_version: the interpreter has ptai {found!r}, "
            f"not {settings.ptai_version!r}"
        )


COVERAGE_CHECKS_APPROVAL = "auto_proposed:coverage-ledger-v1"


def apply_coverage_checks(cfg: ExperimentConfig) -> ExperimentConfig:
    """Add one coverage_ledger rule per declared check, bound to the hash of the scope."""
    if cfg.coverage_checks is None:
        return cfg
    attempt = coverage_scope_attempt(canonical(cfg.coverage_checks))
    declared = {rule.artifact for rule in cfg.criteria.rules}
    rules = tuple(
        Rule(
            artifact=f"coverage_{check}", kind="csv", required=True, allow_empty=True,
            columns=COVERAGE_COLUMNS, producer=COVERAGE_PRODUCER, attempts=(attempt,),
        )
        for check in sorted(cfg.coverage_checks)
        if f"coverage_{check}" not in declared
    )
    return dataclasses.replace(cfg, criteria=Criteria(
        rules=(*cfg.criteria.rules, *rules), selection=cfg.criteria.selection,
    ))


def coverage_metadata(cfg: ExperimentConfig) -> dict[str, str]:
    """Objective metadata pinning the declared scope as canonical JSON text."""
    if cfg.coverage_checks is None:
        return {}
    return {COVERAGE_SCOPE_METADATA_KEY: canonical(cfg.coverage_checks)}


def apply_auto_criteria(cfg: ExperimentConfig) -> tuple[ExperimentConfig, bool]:
    """Choose the fixed criterion for the declared experiment capability."""
    if cfg.auto_criteria and not cfg.criteria_declared and not cfg.criteria.rules:
        template = (
            _file_download_criteria()
            if cfg.uses_file_download_criterion() else _inventory_criteria()
        )
        return dataclasses.replace(cfg, criteria=Criteria.parse(template)), True
    return cfg, False


def auto_criteria_approval(cfg: ExperimentConfig, auto_criteria: bool) -> str:
    """The criteria_approval label for an auto-applied criterion; empty when none applied."""
    if cfg.coverage_checks is not None:
        return COVERAGE_CHECKS_APPROVAL
    if not auto_criteria:
        return ""
    if cfg.uses_file_download_criterion():
        return "auto_proposed:file-download-verification-v1"
    return "auto_proposed:evidence-inventory-v1"


# --------------------------------------------------------------------------- Reporting criteria
_INVENTORY_OBJECTIVE = "Produce a nonempty inventory of evidence snapshot IDs for this run."


def _inventory_criteria() -> dict[str, Any]:
    return {
        "rules": [
            {
                "artifact": "evidence_inventory",
                "kind": "csv",
                "required": True,
                "allow_empty": False,
                "columns": ["snapshot_id"],
                "producer": "evidence_inventory",
            }
        ],
    }


def _file_download_criteria() -> dict[str, Any]:
    return {
        "rules": [
            {
                "artifact": FILE_DOWNLOAD_VERIFICATION_ARTIFACT,
                "kind": "csv",
                "required": True,
                "allow_empty": False,
                "columns": list(FILE_DOWNLOAD_VERIFICATION_COLUMNS),
                "producer": "file_download_verifier",
            }
        ],
    }
