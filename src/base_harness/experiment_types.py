"""실험 설정 값과 명시적 JSON 직렬화 규칙."""

from __future__ import annotations

import dataclasses
import json
from collections.abc import Mapping
from dataclasses import dataclass
from pathlib import Path
from types import MappingProxyType
from typing import Any

from base_harness.checklist_pdf import ChecklistCatalog, ChecklistPdfError
from base_harness.config import (
    Approval,
    LoopLimits,
    PentestOracleSettings,
)
from base_harness.contracts import ContractCatalog
from base_harness.errors import ConfigError
from base_harness.planner.frontier import FrontierCoverageGate
from base_harness.policy.write_policy import WritePolicy
from base_harness.settlement import (
    Criteria,
    canonical,
)
from base_harness.tools.builtin.auth.token_tamper import AuthTokenTamperSettings
from base_harness.tools.builtin.file_download.observed import TraversalProfile
from base_harness.tools.builtin.oracle.catalog import kinds_for_bundles
from base_harness.types import (
    LEDGER_PROJECTION_DEFAULT,
    ORACLE_KINDS_METADATA_KEY,
    PLANNER_PROMPT_MODE_DEFAULT,
    ObjectiveOutcome,
    PiCompactionConfig,
    RunConstraints,
)
from base_harness.worker_profiles import (
    AUTH_TOKEN_TAMPER_TOOL,
    HOST_VERIFIER_TOOLS,
    PENTEST_ORACLE_TOOL,
    is_standalone_selection,
)

SCHEMA_VERSION = "experiment-1"


class ExperimentError(ConfigError):
    """실험 설정 또는 실행 준비 오류. 메시지에 파일과 JSON 경로가 들어 있다."""


@dataclass(frozen=True, slots=True)
class TargetConfig:
    base_url: str
    allowed_hosts: tuple[str, ...]


@dataclass(frozen=True, slots=True)
class PrivateSqlmapConfig:
    executable: Path
    max_requests: int
    timeout_s: float
    approval_url: str
    methods: tuple[str, ...]
    max_calls: int


@dataclass(frozen=True, slots=True)
class PrivateOracleConfig:
    """`private_tools.pentest_oracle` of an experiment (design 9). No environment fallback."""

    settings: PentestOracleSettings
    approval_url: str
    methods: tuple[str, ...] = ("GET",)
    max_calls: int = 5


ORACLE_PROFILE_ID = HOST_VERIFIER_TOOLS[PENTEST_ORACLE_TOOL].profile_id


@dataclass(frozen=True, slots=True)
class AuthHeaderDeclaration:
    name: str
    value_env: str


@dataclass(frozen=True, slots=True)
class XssBrowserConfig:
    """Operator-confirmed, exact GET targets for an optional UI browser observer."""

    target_urls: tuple[str, ...]
    customer_target_urls: tuple[str, ...] = ()
    static_paths: tuple[str, ...] = ()
    repeat_safe_query_paths: tuple[XssBrowserQueryPath, ...] = ()
    external_static_origins: tuple[str, ...] = ()
    local_signer_status: bool = False
    # "exact": only the listed GET URLs (default). "origin": the whole single target origin,
    # for multi-surface runs whose other workers also use http_request. Opt-in only.
    scope_mode: str = "exact"


XSS_SCOPE_MODE_EXACT = "exact"
XSS_SCOPE_MODE_ORIGIN = "origin"
XSS_SCOPE_MODES = (XSS_SCOPE_MODE_EXACT, XSS_SCOPE_MODE_ORIGIN)


@dataclass(frozen=True, slots=True)
class XssBrowserQueryPath:
    path: str
    parameter_names: tuple[str, ...]


# Public `target_kind` values (design 1.1) and the catalog's own vocabulary for each.
CHECKLIST_TARGET_KINDS = ("web", "app", "all")
_CATALOG_TARGETS = {"web": "web", "app": "mobile", "all": "all"}
_PUBLIC_TARGETS = {catalog: public for public, catalog in _CATALOG_TARGETS.items()}
CHECKLIST_CATALOG_FILE = "checklist_catalog.json"


@dataclass(frozen=True, slots=True)
class ChecklistPdfSpec:
    """`$.checklist_pdf` as declared. Syntax only: the file is not opened until binding."""

    declared: str  # the path exactly as written, relative to the experiment file
    target_kind: str = "web"
    object_form: bool = False  # written as {"path": ..., "target_kind": ...}

    def to_json(self) -> Any:
        if not self.object_form:
            return self.declared
        return {"path": self.declared, "target_kind": self.target_kind}


@dataclass(frozen=True, slots=True)
class BoundChecklist:
    """The checklist PDF a run is bound to: one read, one hash, one frozen catalog."""

    catalog: ChecklistCatalog
    source: str  # "cli" | "config"

    def summary(self) -> dict[str, Any]:
        """Non-secret record for `experiment.effective.json` and `check` (no host path)."""
        active = sum(1 for item in self.catalog.items if item.applicable)
        return {
            "source_name": self.catalog.source_name,
            "pdf_sha256": self.catalog.pdf_sha256,
            "catalog_digest": self.catalog.catalog_digest,
            "page_count": self.catalog.page_count,
            # The public spelling, as declared ("app" for the catalog's "mobile").
            "target_kind": _PUBLIC_TARGETS[self.catalog.target_kind],
            "active_count": active,
            "inapplicable_count": len(self.catalog.items) - active,
            "source": self.source,
        }


def checklist_path_parts(declared: Any) -> tuple[bool, tuple[str, ...]]:
    """Lexical check of a JSON-declared checklist path, on the spelling as written.

    Returns `(climbs, components)`: `climbs` is True when the path starts with one `..` (the
    way `../providers/x.json` is written), which moves the containment root to the parent of
    the experiment folder. Nothing is opened or normalized. Raises `ChecklistPdfError`.
    """
    if not isinstance(declared, str) or not declared.strip() or len(declared) > 1024:
        raise ChecklistPdfError(
            "checklist_pdf_invalid_path", "must be a path string of 1..1024 characters"
        )
    if "\0" in declared or declared.startswith("~"):
        raise ChecklistPdfError("checklist_pdf_invalid_path", "must be a plain relative path")
    if declared.startswith("/"):
        raise ChecklistPdfError(
            "checklist_pdf_path_escape", "must be relative to the experiment file"
        )
    parts = declared.split("/")
    climbs = parts[0] == ".."
    rest = tuple(parts[1:] if climbs else parts)
    if ".." in rest:
        raise ChecklistPdfError(
            "checklist_pdf_path_escape", "'..' is allowed only as one leading component"
        )
    if not rest or "" in rest:
        raise ChecklistPdfError("checklist_pdf_invalid_path", "has an empty path component")
    if not rest[-1].lower().endswith(".pdf"):
        raise ChecklistPdfError("checklist_pdf_invalid_path", "must name a .pdf file")
    return climbs, rest


@dataclass(frozen=True, slots=True)
class ExperimentConfig:
    name: str
    objective: str
    target: TargetConfig
    constraints: RunConstraints
    loop: LoopLimits
    tool_timeout_s: float
    wait_timeout_s: float
    output_dir: Path
    provider_file: Path | None
    source: Path  # 읽어 들인 JSON 파일(절대 경로)
    file_download: TraversalProfile | None = None
    private_sqlmap: PrivateSqlmapConfig | None = None
    criteria: Criteria = dataclasses.field(default_factory=Criteria)
    criteria_declared: bool = False
    auto_criteria: bool = False
    auth_header: AuthHeaderDeclaration | None = None
    # Declared coverage checks, e.g. {"bola": {"methods": ["GET"]}}; None when not declared.
    coverage_checks: Mapping[str, Any] | None = None
    # Worker profiles the run may use, as concrete leaf ids (`group:<id>` selectors already
    # expanded); None (field omitted) means every profile.
    worker_profiles: tuple[str, ...] | None = None
    # Explicit domain guidance packs for the iterative planner (independent of objective wording).
    planner_guidance: tuple[str, ...] = ()
    planner_provider_file: Path | None = None
    worker_provider_file: Path | None = None
    # `{profile_id: provider-1 path}` (absolute, key-sorted, read-only); empty when unset.
    # Leaf-level routes: `group:<id>` declarations are already expanded to the selected leaves
    # of that group, and an explicit leaf key wins over its group's default.
    worker_profile_provider_files: Mapping[str, Path] = dataclasses.field(
        default_factory=lambda: MappingProxyType({})
    )
    # Frozen host contract catalog (contract_checks v1); None when not declared. Bound to the
    # run only through the auto-declared contract_ledger rules, never objective metadata.
    contract_checks: ContractCatalog | None = dataclasses.field(default=None, kw_only=True)
    # Opt-in Layer 3 judge provider; None disables the judge (no fallback to other providers).
    # Keyword-only optional fields preserve the existing positional constructor signature.
    judge_provider_file: Path | None = dataclasses.field(default=None, kw_only=True)
    xss_browser: XssBrowserConfig | None = dataclasses.field(default=None, kw_only=True)
    archive_coverage_report: bool = dataclasses.field(default=False, kw_only=True)
    # Opt-in planner frontier coverage gate; None (absent from the JSON) keeps it disabled.
    frontier_coverage_gate: FrontierCoverageGate | None = dataclasses.field(
        default=None, kw_only=True
    )
    private_oracle: PrivateOracleConfig | None = dataclasses.field(default=None, kw_only=True)
    # How a finding no host verifier attested is admitted (verdict tiers). `None`: not stated
    # in the JSON or on the command line, which is "admit" and is refused with pentest_oracle.
    llm_admission_declared: str | None = dataclasses.field(default=None, kw_only=True)
    # Built in, default on: bola_verify_case may decide a GET read case PASS/FAIL from
    # host-verified login principals. An explicit `$.bola_read_attestation: false` turns it off
    # and keeps every BOLA read case REVIEW.
    bola_read_attestation: bool = dataclasses.field(default=True, kw_only=True)
    # Declared checklist PDF (syntax only); None when not declared. Bound by `bind_checklist`.
    checklist_pdf: ChecklistPdfSpec | None = dataclasses.field(default=None, kw_only=True)
    # Coverage Unlock (docs/engineering/coverage-unlock-rfc.md), each absent by default:
    # `$.write_policy` (ENH-08, frozen into PolicyConfig), `$.passive_http_verify.enabled`
    # (ENH-10) and `$.private_tools.auth_token_tamper_verify` (ENH-09).
    write_policy: WritePolicy | None = dataclasses.field(default=None, kw_only=True)
    passive_http_verify: bool = dataclasses.field(default=False, kw_only=True)
    auth_token_tamper: AuthTokenTamperSettings | None = dataclasses.field(
        default=None, kw_only=True
    )
    # `$.worker_profile_provider_files` as declared (leaf and `group:<id>` keys, resolved
    # paths); None when it holds no group key, in which case the leaf map above is the
    # declaration itself. `to_dict` writes this form back so a reload expands it again.
    worker_profile_provider_declared: Mapping[str, Path] | None = dataclasses.field(
        default=None, kw_only=True
    )
    # `$.worker_profiles` as declared when it holds a `group:<id>` selector; None otherwise, in
    # which case `worker_profiles` is the declaration itself. `to_dict` writes this form back so
    # a reload expands it again against the catalog of that time.
    worker_profiles_declared: tuple[str, ...] | None = dataclasses.field(
        default=None, kw_only=True
    )
    # `$.requirements`: run requirements issued as U1..Un (base_harness.requirements); empty
    # (absent from the JSON) keeps every payload and serialization unchanged.
    requirements: tuple[str, ...] = dataclasses.field(default=(), kw_only=True)
    # Iter51 opt-ins (`$.ledger_projection`, `$.ledger_fold_threshold_bytes`, `$.core_compat`);
    # at their defaults they are absent from `to_dict` and every run is unchanged.
    ledger_projection: str = dataclasses.field(default=LEDGER_PROJECTION_DEFAULT, kw_only=True)
    ledger_fold_threshold_bytes: int | None = dataclasses.field(default=None, kw_only=True)
    core_compat: bool = dataclasses.field(default=False, kw_only=True)
    # Iter52 opt-in (`$.planner_prompt_mode`); absent from `to_dict` at its default.
    planner_prompt_mode: str = dataclasses.field(
        default=PLANNER_PROMPT_MODE_DEFAULT, kw_only=True
    )
    # Iter53 opt-in (`$.pi_compaction`), read only by a pi_compaction run; None keeps the Pi
    # defaults and is absent from `to_dict`.
    pi_compaction: PiCompactionConfig | None = dataclasses.field(default=None, kw_only=True)
    # Iter54 opt-in (`$.run_notes`): shared advisory worker notes; absent from `to_dict` at
    # its default (false).
    run_notes: bool = dataclasses.field(default=False, kw_only=True)

    def objective_options(self) -> dict[str, Any]:
        """The `ObjectiveSpec` keyword arguments of the run-level opt-ins, shared by the CLI
        (`run_plan`) and the jobs server (`ui_jobs`, start and recovery) so both build the
        same spec."""
        return {
            "requirements": self.requirements,
            "ledger_projection": self.ledger_projection,
            "ledger_fold_threshold_bytes": self.ledger_fold_threshold_bytes,
            "core_compat": self.core_compat,
            "planner_prompt_mode": self.planner_prompt_mode,
            "pi_compaction": self.pi_compaction,
            "run_notes": self.run_notes,
        }

    @property
    def scan_profiles(self) -> tuple[str, ...] | None:
        """The selected scan families of a scan-only run: worker_profiles without general.

        A selection that includes general only limits which profiles the planner may choose.
        One without general also scopes tools to the selected families and requires a scan
        tool result for each of them.
        """
        if (
            self.worker_profiles is None
            or "general" in self.worker_profiles
            or "sandbox_recon" in self.worker_profiles
            # A comparison-arm-only selection (sandbox_only) is a worker selection, not a scan.
            or is_standalone_selection(self.worker_profiles)
        ):
            return None
        return self.worker_profiles

    @property
    def declared_worker_profiles(self) -> tuple[str, ...] | None:
        """`$.worker_profiles` as written (may hold `group:<id>`); None when omitted."""
        if self.worker_profiles_declared is not None:
            return self.worker_profiles_declared
        return self.worker_profiles

    @property
    def llm_admission(self) -> str:
        return self.llm_admission_declared or "admit"

    def oracle_settings(self) -> PentestOracleSettings | None:
        """The oracle settings of a run whose selection includes the oracle profile."""
        if self.private_oracle is None or not self.scan_enabled(ORACLE_PROFILE_ID):
            return None
        return self.private_oracle.settings

    def oracle_metadata(self) -> dict[str, str]:
        """Objective metadata that tells the planner which oracle kinds this run enabled."""
        settings = self.oracle_settings()
        if settings is None:
            return {}
        kinds = (spec.kind for spec in kinds_for_bundles(settings.bundles))
        return {ORACLE_KINDS_METADATA_KEY: ",".join(kinds)}

    def oracle_approvals(self) -> tuple[Approval, ...]:
        """The approval records the oracle tool spends, one call each (design 5.8)."""
        if self.oracle_settings() is None:
            return ()
        assert self.private_oracle is not None
        return tuple(
            Approval(
                approval_ref=f"EXPERIMENT-ORACLE-{method}", tool=PENTEST_ORACLE_TOOL,
                method=method, url=self.private_oracle.approval_url,
                max_calls=self.private_oracle.max_calls,
            ) for method in self.private_oracle.methods
        )

    def scan_enabled(self, profile_id: str) -> bool:
        return self.worker_profiles is None or profile_id in self.worker_profiles

    def uses_file_download_criterion(self) -> bool:
        return self.file_download is not None and (
            self.scan_profiles is None or self.scan_profiles == ("file_download_proof",)
        )

    def to_dict(self) -> dict[str, Any]:
        """비밀이 없는 직렬화(스키마와 같은 모양)."""
        c, lp = dataclasses.asdict(self.constraints), dataclasses.asdict(self.loop)
        for key in (
            "planner_tools",
            "max_plan_chars",
            "max_run_seconds",
            "planner_round_timeout_s",
            "request_timeout_s",
            "finalize_reserve_s",
        ):
            c.pop(key)
        # Opt-in recovery: the default 0 is left out so existing serializations stay unchanged.
        if not c["max_consecutive_planner_errors"]:
            c.pop("max_consecutive_planner_errors")
        # Like to_jsonable: additive opt-in fields stay out of the export at their default, so
        # a loaded plan still round-trips through this module's unchanged parser.
        for item in dataclasses.fields(self.constraints):
            if item.metadata.get("omit_default") and c.get(item.name, item) == item.default:
                c.pop(item.name)
        target = {
            "base_url": self.target.base_url,
            "allowed_hosts": list(self.target.allowed_hosts),
        }
        result = {
            "schema_version": SCHEMA_VERSION,
            "name": self.name,
            "objective": self.objective,
            **(
                {"xss_browser": {
                    "enabled": True,
                    "repeat_safe_get_confirmed": True,
                    "target_urls": list(self.xss_browser.target_urls),
                    **({"customer_target_urls": list(self.xss_browser.customer_target_urls)}
                       if self.xss_browser.customer_target_urls else {}),
                    "static_paths": list(self.xss_browser.static_paths),
                    "repeat_safe_query_paths": [
                        {"path": item.path, "parameter_names": list(item.parameter_names)}
                        for item in self.xss_browser.repeat_safe_query_paths
                    ],
                    "external_static_origins": list(self.xss_browser.external_static_origins),
                    **({"local_signer_status": True}
                       if self.xss_browser.local_signer_status else {}),
                    # Omitted at the default so existing serializations keep their bytes.
                    **(
                        {"scope_mode": self.xss_browser.scope_mode}
                        if self.xss_browser.scope_mode != XSS_SCOPE_MODE_EXACT else {}
                    ),
                }}
                if self.xss_browser is not None else {}
            ),
            **({"criteria": dataclasses.asdict(self.criteria)} if self.criteria.rules else {}),
            **(
                {"archive_coverage_report": {"enabled": True}}
                if self.archive_coverage_report else {}
            ),
            **(
                {"frontier_coverage_gate": {
                    "enabled": True,
                    "max_stagnant_rounds": self.frontier_coverage_gate.max_stagnant_rounds,
                    "top_k": self.frontier_coverage_gate.top_k,
                }}
                if self.frontier_coverage_gate is not None else {}
            ),
            **({"auto_criteria": True} if self.auto_criteria else {}),
            # Default on: only an explicit opt-out is written back.
            **({} if self.bola_read_attestation else {"bola_read_attestation": False}),
            **(
                {"coverage_checks": json.loads(canonical(self.coverage_checks))}
                if self.coverage_checks is not None else {}
            ),
            **(
                {"contract_checks": self.contract_checks.to_json()}
                if self.contract_checks is not None else {}
            ),
            **(
                {"checklist_pdf": self.checklist_pdf.to_json()}
                if self.checklist_pdf is not None else {}
            ),
            **(
                {"worker_profiles": list(self.declared_worker_profiles)}
                if self.declared_worker_profiles is not None else {}
            ),
            **(
                {"planner_guidance": list(self.planner_guidance)}
                if self.planner_guidance else {}
            ),
            **({"requirements": list(self.requirements)} if self.requirements else {}),
            **(
                {"ledger_projection": self.ledger_projection}
                if self.ledger_projection != LEDGER_PROJECTION_DEFAULT else {}
            ),
            **(
                {"ledger_fold_threshold_bytes": self.ledger_fold_threshold_bytes}
                if self.ledger_fold_threshold_bytes is not None else {}
            ),
            **({"core_compat": True} if self.core_compat else {}),
            **(
                {"planner_prompt_mode": self.planner_prompt_mode}
                if self.planner_prompt_mode != PLANNER_PROMPT_MODE_DEFAULT else {}
            ),
            **(
                {"pi_compaction": self.pi_compaction.to_dict()}
                if self.pi_compaction is not None else {}
            ),
            **({"run_notes": True} if self.run_notes else {}),
            "target": target,
            "budgets": c,
            "loop": lp,
            "timeouts": {
                "run_s": self.constraints.max_run_seconds,
                "planner_round_s": self.constraints.planner_round_timeout_s,
                "request_s": self.constraints.request_timeout_s,
                "finalize_reserve_s": self.constraints.finalize_reserve_s,
                "tool_s": self.tool_timeout_s,
                "run_wait_s": self.wait_timeout_s,
            },
            "provider_file": str(self.provider_file) if self.provider_file else None,
            "output": {"dir": str(self.output_dir)},
        }
        for role_key in ("planner_provider_file", "worker_provider_file", "judge_provider_file"):
            role_path = getattr(self, role_key)
            if role_path is not None:
                result[role_key] = str(role_path)
        declared_profile_files = (
            self.worker_profile_provider_declared
            if self.worker_profile_provider_declared is not None
            else self.worker_profile_provider_files
        )
        if declared_profile_files:
            result["worker_profile_provider_files"] = {
                pid: str(path) for pid, path in sorted(declared_profile_files.items())
            }
        if self.file_download is not None:
            result["file_download"] = {
                "target_path": self.file_download.target_path,
                "max_depth": self.file_download.max_depth,
                "expected_markers": list(self.file_download.expected_markers),
            }
        if self.private_sqlmap is not None:
            item = self.private_sqlmap
            result["private_tools"] = {"sqlmap_sqli_scan": {
                "executable": str(item.executable), "max_requests": item.max_requests,
                "timeout_s": item.timeout_s, "approval_url": item.approval_url,
                "methods": list(item.methods), "max_calls": item.max_calls,
            }}
        if self.private_oracle is not None:
            oracle, settings = self.private_oracle, self.private_oracle.settings
            result.setdefault("private_tools", {})[PENTEST_ORACLE_TOOL] = {
                "python": settings.python, "ptai_version": settings.ptai_version,
                "approval_url": oracle.approval_url, "methods": list(oracle.methods),
                "bundles": list(settings.bundles), "intensity": settings.intensity,
                "max_requests": settings.max_requests, "timeout_s": settings.timeout_s,
                "max_calls": oracle.max_calls,
            }
        if self.auth_token_tamper is not None:
            result.setdefault("private_tools", {})[AUTH_TOKEN_TAMPER_TOOL] = (
                self.auth_token_tamper.to_json()
            )
        if self.write_policy is not None:
            result["write_policy"] = self.write_policy.to_json()
        if self.passive_http_verify:
            result["passive_http_verify"] = {"enabled": True}
        if self.llm_admission_declared is not None:
            result["llm_admission"] = self.llm_admission_declared
        if self.auth_header is not None:
            result["auth_header"] = dataclasses.asdict(self.auth_header)
        return result


@dataclass(frozen=True, slots=True)
class ExperimentResult:
    run_id: str
    run_dir: Path
    objective_outcome: ObjectiveOutcome | None
    exit_code: int
    status: str
    stop_reason: str
    effective_config_path: Path
    events_path: str
    reports: Mapping[str, str]
    target_base_url: str
    settlement: Mapping[str, Any] | None = None
    # ENH-06 `--resume-check`: the closed-grammar preflight result (no write was made).
    recovery: Mapping[str, Any] | None = None
