"""JSON 실험 설정(`experiment-1`)의 검증된 계약과 러너. 예제와 실제 실험이 같은 경로를 쓴다.

    cfg = load_experiment("experiments/local-baseline.json")      # 엄격 검증, 부작용 없음
    result = run_experiment(cfg)                                  # provider JSON 모델로 실행

CLI:
    run-plan check experiments/local-baseline.json
    run-plan run   experiments/local-baseline.json [--provider-file P]
    run-plan propose-criteria SOURCE --output PROPOSAL
    run-plan adopt-criteria SOURCE PROPOSAL --output NEW_CONFIG

원칙
  * 입력 전용: 설정 JSON은 실험을 *서술*만 한다. 산출물은 `output.dir`(기본 runs/…) 아래에 쓴다.
  * 엄격: 모든 수준에서 알 수 없는 필드·잘못된 타입(bool은 int가 아니다)·범위 밖 값을 거부하고
    파일 경로와 JSON 경로(`$.budgets.max_rounds`)를 오류에 담는다. 조용한 대체값은 없다.
  * 비밀 없음: JSON에 비밀값을 쓰지 않는다. auth_header.value_env는 run에서만 읽고
    대상 origin에 묶인 워커 인증 컨텍스트에 전달한다. 유효 설정에는 이름만 남긴다.
  * 모든 검증은 스레드·서버·네트워크를 시작하기 전에 끝난다.
  * 상대 경로(`provider_file`, `planner_provider_file`, `worker_provider_file`,
    `judge_provider_file`, `output.dir`)는
    JSON 파일이 있는 디렉터리 기준이다.
    provider 우선순위(역할 R별): CLI(--R-provider-file > --provider-file) >
    JSON(R_provider_file > provider_file) > 환경(LLM_R_PROVIDER_FILE > LLM_PROVIDER_FILE).
    워커 프로필별 provider(`worker_profile_provider_files`)는 CLI 워커 override
    (--provider-file 또는 --worker-provider-file)가 있으면 *전부* 무효화된다(파일도 열지 않는다).
    Judge provider(opt-in)는 --judge-provider-file > JSON judge_provider_file > 비활성 순이며
    다른 provider 선택이나 환경 변수로 대체되지 않는다. 선택된 경우에만 run이 run.sqlite3 게시와
    매니저 종료 뒤 Layer 3 Judge를 한 번 실행해 `run_dir/judge/`에 산출물을 쓰고 report.md 끝에
    구분된 참고용 절을 덧붙인다. 정산·종료 코드·run.sqlite3은 바뀌지 않으며 Judge 실패는 그
    절의 안내문으로만 남는다.
  * 점검 기준표 PDF(`checklist_pdf`)는 플래그 없이 JSON 선언만으로 check/run이 인식해
    한 번 읽고 SHA-256과 카탈로그를 고정한다. 우선순위는 --checklist-pdf > JSON > 없음이며
    환경 변수는 없다. JSON 경로는 실험 파일 기준 상대 경로(선두 `..` 한 단계까지)이고,
    CLI 경로는 쓰인 철자 그대로(`resolve` 없이) 열어 최종 심볼릭 링크를 거부한다.
    기준표 항목은 정산·종료 코드·워커 입력에 영향을 주지 않는다.
    timeouts.request_s는 두 역할이 공유하는 상한이며,
    역할별 타임아웃은 provider의 timeout_s로 정한다.
"""

from __future__ import annotations

import argparse
import copy
import dataclasses
import hashlib
import importlib.util
import json
import math
import os
import re
import sqlite3
import ssl
import sys
import tempfile
from collections.abc import Callable, Mapping, Sequence
from contextlib import suppress
from dataclasses import dataclass
from pathlib import Path
from types import MappingProxyType
from typing import Any
from urllib.parse import urlsplit
from uuid import uuid4

try:  # POSIX only; on other platforms a run simply publishes no liveness lock.
    import fcntl
except ImportError:  # pragma: no cover - exercised only off POSIX
    fcntl = None  # type: ignore[assignment]

from base_harness import worker_profiles
from base_harness.app import Harness
from base_harness.auth_contract import canonical_http_origin
from base_harness.checklist_pdf import ChecklistCatalog, ChecklistPdfError, parse_checklist_pdf
from base_harness.config import (
    Approval,
    HarnessConfig,
    LoopLimits,
    ModelConfig,
    PentestOracleSettings,
    PolicyConfig,
    ToolLimits,
    read_experiment_env,
    url_path_is_ambiguous,
)
from base_harness.contracts import ContractCatalog, ContractCatalogError, parse_catalog
from base_harness.engine.checkpoint import RecoveryRefused
from base_harness.engine.manager import RunManager
from base_harness.errors import ConfigError, _CancellationClosed
from base_harness.planner.frontier import (
    DEFAULT_TOP_K,
    MAX_STAGNANT_ROUNDS,
    MAX_TOP_K,
    FrontierCoverageGate,
)
from base_harness.planner.iterative import (
    FILE_DOWNLOAD_METADATA_KEY,
    FILE_DOWNLOAD_METADATA_VALUE,
)
from base_harness.policy.write_policy import (
    WritePolicy,
    WritePolicyError,
    check_write_policy_accounts,
    parse_write_policy,
)
from base_harness.protocols import ModelClient
from base_harness.redaction import is_sensitive_name
from base_harness.run_db import NAME, RunDB
from base_harness.scan_selection import (
    SCAN_PROFILE_IDS,
    encode_scan_profiles,
    selected_objective,
    validate_scan_profiles,
)
from base_harness.settlement import (
    CONTRACT_CRITERIA_UNSUPPORTED,
    CONTRACT_PRODUCER,
    COVERAGE_COLUMNS,
    COVERAGE_CRITERIA_UNSUPPORTED,
    COVERAGE_PRODUCER,
    COVERAGE_SCOPE_METADATA_KEY,
    FILE_DOWNLOAD_VERIFICATION_ARTIFACT,
    FILE_DOWNLOAD_VERIFICATION_COLUMNS,
    Criteria,
    Rule,
    canonical,
    coverage_scope_attempt,
    digest,
    normalize_coverage_scope,
    validate_coverage_scope,
)
from base_harness.tools.auth import AuthContextError, AuthContextStore
from base_harness.tools.builtin.auth.token_tamper import (
    MAX_TAMPERED_REQUESTS_PER_ACCOUNT,
    AuthTokenTamperSettings,
)
from base_harness.tools.builtin.file_download.observed import TraversalProfile
from base_harness.tools.builtin.oracle.catalog import (
    ORACLE_BUNDLES,
    kinds_for_bundles,
    replay_count,
    require_pinned_version,
)
from base_harness.tools.builtin.oracle.runner_process import installed_ptai_version
from base_harness.tools.builtin.xss.browser_runtime import (
    STATIC_ASSET_SUFFIXES,
    normalize_external_static_origin,
)
from base_harness.traffic.proxy import ProxyConfig, ProxyConfigError
from base_harness.types import (
    CONTEXT_MODES,
    LLM_ADMISSION_MODES,
    MAX_FINAL_REVIEW_SWEEP_ROUNDS,
    MAX_RETRY_CAP,
    ORACLE_KINDS_METADATA_KEY,
    PLANNER_GUIDANCE_FAMILIES,
    PLANNER_GUIDANCE_METADATA_KEY,
    PLANNER_GUIDANCE_PROFILE,
    REQUIRED_WORK_UNSUPPORTED,
    REVIEW_PROFILE_ID,
    WORKER_PROFILE_ID_RE,
    ObjectiveOutcome,
    ObjectiveSpec,
    RunConstraints,
    RunSnapshot,
    ScopeSpec,
    objective_exit_code,
)
from base_harness.worker_profiles import (
    AUTH_TAMPER_PROFILE_ID,
    AUTH_TOKEN_TAMPER_TOOL,
    GROUP_PROVIDER_PREFIX,
    HOST_VERIFIER_TOOLS,
    PENTEST_ORACLE_TOOL,
    expand_group_provider_files,
    expand_worker_profile_selectors,
    has_group_selector,
)

SCHEMA_VERSION = "experiment-1"
CONFIG_ERROR_EXIT = 64  # 설정 오류(EX_USAGE). argparse 사용법 오류는 2, 목표 INCOMPLETE도 2다.
EFFECTIVE_CONFIG_NAME = "experiment.effective.json"
MAX_WORKER_PROFILE_PROVIDERS = 32
_NAME_RE = re.compile(r"[A-Za-z0-9][A-Za-z0-9_.-]{0,63}")
_PLACEHOLDER = "{base_url}"
_ENV_PLACEHOLDER = re.compile(r"\{\{ENV:([A-Z][A-Z0-9_]*)\}\}")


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

    @property
    def scan_profiles(self) -> tuple[str, ...] | None:
        """The selected scan families of a scan-only run: worker_profiles without general.

        A selection that includes general only limits which profiles the planner may choose.
        One without general also scopes tools to the selected families and requires a scan
        tool result for each of them.
        """
        if self.worker_profiles is None or "general" in self.worker_profiles:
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
                    **({"local_signer_status": True} if self.xss_browser.local_signer_status else {}),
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


# --------------------------------------------------------------------------- 검증 도우미
class _Reader:
    """한 파일에 대한 검증 도우미. 오류는 `<파일>: <JSON 경로>: <이유>` 형식이다."""

    def __init__(self, source: Path) -> None:
        self.source = source

    def fail(self, path: str, why: str) -> ExperimentError:
        return ExperimentError(f"{self.source}: {path}: {why}")

    def obj(
        self, value: Any, path: str, *, required: Sequence[str] = (), optional: Sequence[str] = ()
    ) -> dict[str, Any]:
        if not isinstance(value, dict):
            raise self.fail(path, f"must be an object, got {_kind(value)}")
        allowed = set(required) | set(optional)
        unknown = sorted(set(value) - allowed)
        if unknown:
            raise self.fail(
                path, f"unknown field(s) {unknown}; allowed: {sorted(allowed)} (no silent ignore)"
            )
        missing = [k for k in required if k not in value]
        if missing:
            raise self.fail(path, f"missing required field(s) {missing}")
        return value

    def string(
        self, value: Any, path: str, *, max_len: int = 4000, pattern: re.Pattern | None = None
    ) -> str:
        if not isinstance(value, str):
            raise self.fail(path, f"must be a string, got {_kind(value)}")
        if not value.strip():
            raise self.fail(path, "must not be blank")
        if len(value) > max_len:
            raise self.fail(path, f"must be at most {max_len} characters")
        if pattern is not None and not pattern.fullmatch(value):
            raise self.fail(path, f"{value!r} must match {pattern.pattern}")
        return value

    def integer(self, value: Any, path: str, lo: int, hi: int | None) -> int:
        if type(value) is not int:  # bool은 int의 하위 클래스이므로 type()으로 비교한다
            raise self.fail(path, f"must be an integer, got {_kind(value)}")
        if hi is None:  # 하한만 있는 항목
            if value < lo:
                raise self.fail(path, f"{value} is out of range (must be >= {lo})")
            return value
        if not lo <= value <= hi:
            raise self.fail(path, f"{value} is out of range [{lo}, {hi}]")
        return value

    def number(self, value: Any, path: str, lo: float, hi: float) -> float:
        if type(value) not in (int, float) or not math.isfinite(value):
            raise self.fail(path, f"must be a finite number, got {_kind(value)}")
        if not lo < value <= hi:
            raise self.fail(path, f"{value} is out of range ({lo}, {hi}]")
        return float(value)

    def boolean(self, value: Any, path: str) -> bool:
        if type(value) is not bool:
            raise self.fail(path, f"must be true or false, got {_kind(value)}")
        return value

    def strings(self, value: Any, path: str, *, min_items: int = 1) -> tuple[str, ...]:
        if not isinstance(value, list) or len(value) < min_items or len(value) > 50:
            raise self.fail(path, f"must be an array of {min_items}..50 strings")
        return tuple(self.string(v, f"{path}[{i}]", max_len=253) for i, v in enumerate(value))


def _kind(value: Any) -> str:
    return "null" if value is None else type(value).__name__


def _no_duplicates(pairs: list[tuple[str, Any]]) -> dict[str, Any]:
    result: dict[str, Any] = {}
    for key, value in pairs:
        if key in result:
            raise ValueError(f"duplicate key {key!r}")
        result[key] = value
    return result


def _reject_constant(name: str) -> Any:
    raise ValueError(f"non-finite number {name} is not allowed")


# --------------------------------------------------------------------------- 로더
# 상한이 None 인 항목은 하한만 검사한다. 인텐트 개수는 실험 작성자가 정하는 값이라
# 코드가 상한으로 막지 않는다(사용자 결정, 2026-12-03).
_BUDGET_RANGES: dict[str, tuple[int, int | None]] = {
    "max_rounds": (1, 100),
    "max_intents_per_round": (1, None),
    "max_total_intents": (1, None),
    # Sized for a 24-hour run: about 440 steps and 525 tool calls an hour were observed.
    "max_total_steps": (1, 100_000),
    "max_total_tool_calls": (1, 100_000),
    "min_intent_steps": (0, 200),
    "min_intent_tool_calls": (0, 1000),
    "max_concurrency": (1, 16),
    "max_no_progress_rounds": (1, 100),
    "max_planner_steps_per_round": (1, 100),
    "max_planner_tool_calls_per_round": (0, 100),
    "max_permission_revisions": (0, 1),
    "max_consecutive_planner_errors": (0, 10),
    "max_retries_per_reason": (0, MAX_RETRY_CAP),
    "max_retries_per_target": (0, MAX_RETRY_CAP),
    "max_final_review_sweep_rounds": (0, MAX_FINAL_REVIEW_SWEEP_ROUNDS),
}
_TIME_FIELDS: dict[str, str] = {  # timeouts JSON 키 -> RunConstraints 필드 (모두 초)
    "run_s": "max_run_seconds",
    "planner_round_s": "planner_round_timeout_s",
    "request_s": "request_timeout_s",
    "finalize_reserve_s": "finalize_reserve_s",
}
_NULLABLE_TIMES = frozenset({"run_s", "planner_round_s", "request_s"})
_TIME_MAX_S = 86_400
WAIT_GRACE_S = 60.0  # 파생 run_wait_s = run_s + 이 값(엔진이 run_s 안에 끝내고 남는 여유)
CANCEL_WAIT_TIMEOUT_S = 15.0  # 취소 요청 후 정상 종료를 추가로 기다리는 상한(초)
_LOOP_RANGES: dict[str, tuple[int, int]] = {
    "max_steps": (1, 200),
    "max_tool_calls": (1, 1000),
    "repeat_call_limit": (1, 50),
    "max_truncated_retries": (0, 20),
    "stop_after_findings": (0, 100),
}


def load_experiment(
    path: str | Path,
    *,
    llm_admission: str | None = None,
    pentest_oracle_python: str | None = None,
    context_mode: str | None = None,
) -> ExperimentConfig:
    """JSON을 읽고 완전히 검증한다. 파일 읽기 외의 부작용(서버·네트워크·환경 읽기)은 없다.

    The keyword arguments are the command-line overrides (`--llm-admission`,
    `--pentest-oracle-python`, `--context-mode`); each replaces the JSON value before
    validation.
    """
    return _validate_experiment(
        *_read_experiment(path),
        llm_admission=llm_admission, pentest_oracle_python=pentest_oracle_python,
        context_mode=context_mode,
    )


def load_experiment_snapshot(path: str | Path) -> tuple[ExperimentConfig, Any]:
    """`load_experiment` plus the parsed raw document from the SAME single read of the file.

    Callers that also need the declarations as written (e.g. un-resolved provider routes) use
    this so the raw view and the validated configuration can never come from two revisions.
    """
    source, data = _read_experiment(path)
    raw = copy.deepcopy(data)
    return _validate_experiment(source, data), raw


def _read_experiment(path: str | Path) -> tuple[Path, Any]:
    """Read the file once and parse it: `(resolved source, parsed document)`."""
    source = Path(path).expanduser()
    try:
        text = source.read_text(encoding="utf-8")
    except FileNotFoundError:
        raise ExperimentError(f"{source}: experiment file not found") from None
    except (OSError, UnicodeDecodeError) as exc:
        raise ExperimentError(f"{source}: cannot read experiment file: {exc}") from None
    source = source.resolve()
    return source, _parse_experiment_json(source, text)


def _parse_experiment_json(source: Path, text: str) -> Any:
    try:
        return json.loads(text, object_pairs_hook=_no_duplicates, parse_constant=_reject_constant)
    except ValueError as exc:  # JSONDecodeError 포함
        raise ExperimentError(f"{source}: invalid JSON: {exc}") from None


def _approval_url(r: _Reader, value: Any, path: str, target: TargetConfig) -> str:
    """An approval URL pattern of a private tool: the target origin, no query."""
    approval_url = r.string(value, path)
    parsed_approval = urlsplit(approval_url)
    parsed_target = urlsplit(target.base_url)
    if (parsed_approval.scheme != parsed_target.scheme
            or parsed_approval.netloc != parsed_target.netloc
            or parsed_approval.username or parsed_approval.password
            or parsed_approval.query or parsed_approval.fragment
            or "*" in parsed_approval.netloc
            or not parsed_approval.path.startswith("/")):
        raise r.fail(path, "must stay on target origin without query")
    return approval_url


def _load_private_oracle(
    r: _Reader, value: Any, target: TargetConfig, python_override: str | None
) -> PrivateOracleConfig:
    """`$.private_tools.pentest_oracle` (design 9.1). Reads no environment variable and starts
    no process; the interpreter is only looked at as a file."""
    prefix = f"$.private_tools.{PENTEST_ORACLE_TOOL}"
    raw = r.obj(
        value, prefix,
        required=("python", "ptai_version", "approval_url", "bundles"),
        optional=("methods", "intensity", "max_requests", "timeout_s", "max_calls"),
    )
    python = r.string(raw["python"], f"{prefix}.python", max_len=1024)
    python_path = f"{prefix}.python"
    if python_override is not None:
        python, python_path = python_override, "--pentest-oracle-python"
    # Used exactly as written: no PATH lookup, no "~" and no variable expansion.
    if not python.strip() or not os.path.isabs(python) or "~" in python or "$" in python:
        raise r.fail(python_path, "must be an absolute path without ~ or variable expansion")
    if not os.path.isfile(python) or not os.access(python, os.X_OK):
        raise r.fail(python_path, "must be an existing executable regular file")
    version = r.string(raw["ptai_version"], f"{prefix}.ptai_version", max_len=32)
    try:
        require_pinned_version(version)
    except ValueError as exc:
        raise r.fail(f"{prefix}.ptai_version", str(exc)) from None
    approval_url = _approval_url(r, raw["approval_url"], f"{prefix}.approval_url", target)
    bundles = r.strings(raw["bundles"], f"{prefix}.bundles")
    try:
        kinds = kinds_for_bundles(bundles)
    except ValueError as exc:
        raise r.fail(
            f"{prefix}.bundles", f"{exc}; bundles: {', '.join(ORACLE_BUNDLES)}"
        ) from None
    methods = r.strings(raw.get("methods", ["GET"]), f"{prefix}.methods")
    # As for sqlmap_sqli_scan: one approval record per method. POST admits recorded JSON and
    # form bodies as baselines (`location` json_body / form_body).
    if not methods or len(set(methods)) != len(methods) or set(methods) - {"GET", "POST"}:
        raise r.fail(f"{prefix}.methods", "only unique GET and POST are supported")
    intensity = r.string(raw.get("intensity", "normal"), f"{prefix}.intensity", max_len=16)
    try:
        replays = replay_count(intensity)
    except ValueError:
        raise r.fail(f"{prefix}.intensity", 'must be "safe" or "normal"') from None
    max_requests = r.integer(raw.get("max_requests", 40), f"{prefix}.max_requests", 1, 100)
    # A run without a signal must fit: the largest enabled kind plus the baseline replay.
    needed = max(spec.max_requests(replays) for spec in kinds) + 1
    if max_requests < needed:
        raise r.fail(
            f"{prefix}.max_requests",
            f"{max_requests} is less than the {needed} requests the enabled kinds need at "
            f"intensity {intensity!r}",
        )
    timeout_s = r.number(raw.get("timeout_s", 120), f"{prefix}.timeout_s", 0, 600)
    if timeout_s < 10:
        raise r.fail(f"{prefix}.timeout_s", f"{timeout_s:g} is out of range [10, 600]")
    return PrivateOracleConfig(
        settings=PentestOracleSettings(
            python=python, ptai_version=version, bundles=bundles, intensity=intensity,
            max_requests=max_requests, timeout_s=timeout_s,
        ),
        approval_url=approval_url,
        methods=methods,
        max_calls=r.integer(raw.get("max_calls", 5), f"{prefix}.max_calls", 1, None),
    )


def _validate_experiment(
    source: Path,
    data: Any,
    *,
    llm_admission: str | None = None,
    pentest_oracle_python: str | None = None,
    context_mode: str | None = None,
) -> ExperimentConfig:
    r = _Reader(source)
    base = source.parent

    if isinstance(data, dict) and "required_work" in data:
        raise r.fail("$.required_work", REQUIRED_WORK_UNSUPPORTED)
    top = r.obj(
        data,
        "$",
        required=("schema_version", "name", "objective", "target"),
        optional=(
            "budgets",
            "loop",
            "timeouts",
            "provider_file",
            "planner_provider_file",
            "worker_provider_file",
            "judge_provider_file",
            "worker_profile_provider_files",
            "output",
            "file_download",
            "auth_header",
            "criteria",
            "auto_criteria",
            "coverage_checks",
            "archive_coverage_report",
            "frontier_coverage_gate",
            "bola_read_attestation",
            "contract_checks",
            "checklist_pdf",
            "private_tools",
            "llm_admission",
            "worker_profiles",
            "scan_profiles",
            "planner_guidance",
            "xss_browser",
            "write_policy",
            "passive_http_verify",
        ),
    )
    if top["schema_version"] != SCHEMA_VERSION:
        raise r.fail(
            "$.schema_version", f"must be {SCHEMA_VERSION!r}, got {top['schema_version']!r}"
        )
    name = r.string(top["name"], "$.name", max_len=64, pattern=_NAME_RE)
    objective = r.string(top["objective"], "$.objective")
    if "scan_profiles" in top:
        # Legacy name written by earlier scan-launch jobs: the same list, read as worker_profiles.
        if "worker_profiles" in top:
            raise r.fail("$.scan_profiles", "is the legacy name of worker_profiles; use one")
        top = {**top, "worker_profiles": top["scan_profiles"]}

    report_config = r.obj(top.get("archive_coverage_report", {"enabled": False}),
                          "$.archive_coverage_report", required=("enabled",))
    coverage_enabled = r.boolean(report_config["enabled"], "$.archive_coverage_report.enabled")
    frontier_gate = (
        _load_frontier_coverage_gate(r, top["frontier_coverage_gate"])
        if "frontier_coverage_gate" in top else None
    )
    bola_read_attestation = r.boolean(
        top.get("bola_read_attestation", True), "$.bola_read_attestation"
    )
    target = _load_target(r, top["target"])
    xss_browser = _load_xss_browser(r, top["xss_browser"], target) if "xss_browser" in top else None
    private_sqlmap = None
    private_oracle = None
    private: dict[str, Any] = {}
    if "private_tools" in top:
        private = r.obj(top["private_tools"], "$.private_tools",
                        optional=("sqlmap_sqli_scan", PENTEST_ORACLE_TOOL,
                                  AUTH_TOKEN_TAMPER_TOOL))
        if not private:
            raise r.fail(
                "$.private_tools",
                f"must declare sqlmap_sqli_scan or {PENTEST_ORACLE_TOOL} (or both), or "
                f"{AUTH_TOKEN_TAMPER_TOOL}",
            )
    auth_token_tamper = (
        _load_auth_token_tamper(r, private[AUTH_TOKEN_TAMPER_TOOL])
        if AUTH_TOKEN_TAMPER_TOOL in private else None
    )
    passive_http_verify = False
    if "passive_http_verify" in top:
        raw_passive = r.obj(top["passive_http_verify"], "$.passive_http_verify",
                            required=("enabled",))
        passive_http_verify = r.boolean(raw_passive["enabled"], "$.passive_http_verify.enabled")
    write_policy = None
    if "write_policy" in top:
        try:
            write_policy = parse_write_policy(top["write_policy"], target_base_url=target.base_url)
        except WritePolicyError as exc:
            raise r.fail(exc.path, exc.why) from None
    if PENTEST_ORACLE_TOOL in private:
        private_oracle = _load_private_oracle(
            r, private[PENTEST_ORACLE_TOOL], target, pentest_oracle_python
        )
    elif pentest_oracle_python is not None:
        raise r.fail(
            "--pentest-oracle-python", f"requires private_tools.{PENTEST_ORACLE_TOOL}"
        )
    declared_admission = llm_admission
    admission_path = "--llm-admission"
    if declared_admission is None and "llm_admission" in top:
        declared_admission, admission_path = top["llm_admission"], "$.llm_admission"
    if declared_admission is not None and declared_admission not in LLM_ADMISSION_MODES:
        raise r.fail(admission_path, f"must be one of {list(LLM_ADMISSION_MODES)}")
    if private_oracle is not None and declared_admission is None:
        # No silent default beside a host verifier: the operator states how findings that no
        # verifier attested are admitted.
        raise r.fail(
            "$.llm_admission",
            f"llm_admission_required: private_tools.{PENTEST_ORACLE_TOOL} needs an explicit "
            f"llm_admission ({' or '.join(LLM_ADMISSION_MODES)})",
        )
    if "sqlmap_sqli_scan" in private:
        raw_scan = r.obj(
            private["sqlmap_sqli_scan"], "$.private_tools.sqlmap_sqli_scan",
            required=("executable", "approval_url", "methods"),
            optional=("max_requests", "timeout_s", "max_calls"),
        )
        prefix = "$.private_tools.sqlmap_sqli_scan"
        executable = _resolve(base, r.string(raw_scan["executable"], f"{prefix}.executable"))
        if not executable.is_file() or executable.name != "sqlmap.py":
            raise r.fail(f"{prefix}.executable", "must point to an existing sqlmap.py")
        approval_url = _approval_url(r, raw_scan["approval_url"], f"{prefix}.approval_url", target)
        methods = r.strings(raw_scan["methods"], f"{prefix}.methods")
        if len(set(methods)) != len(methods) or set(methods) - {"GET", "POST"}:
            raise r.fail(f"{prefix}.methods", "only unique GET and POST are supported")
        private_sqlmap = PrivateSqlmapConfig(
            executable=executable,
            # Per-job cap with no global ceiling, as for max_calls: the job's value is the scan
            # tool's schema maximum and gateway request budget for every call in this run.
            max_requests=r.integer(raw_scan.get("max_requests", 40),
                                   f"{prefix}.max_requests", 1, None),
            timeout_s=r.number(raw_scan.get("timeout_s", 540),
                               f"{prefix}.timeout_s", 0, 600),
            approval_url=approval_url,
            methods=methods,
            # No upper bound, as for pentest_oracle: the experiment author sets the call count.
            max_calls=r.integer(raw_scan.get("max_calls", 1), f"{prefix}.max_calls", 1, None),
        )
    auth_header = None
    if "auth_header" in top:
        raw = r.obj(top["auth_header"], "$.auth_header", required=("name", "value_env"))
        # Only the public field name reaches the model. Never resolve the reference.
        if not isinstance(raw["name"], str) or not re.fullmatch(
            r"[A-Za-z][A-Za-z0-9-]{0,63}", raw["name"]
        ):
            raise r.fail("$.auth_header.name", "expected an ASCII header name")
        if (
            not is_sensitive_name(raw["name"])
            or raw["name"].lower() == "proxy-authorization"
            or raw["name"].lower().startswith(("x-harness-", "x-base-harness-"))
        ):
            raise r.fail("$.auth_header.name", "expected a credential header name")
        if not isinstance(raw["value_env"], str) or not re.fullmatch(
            r"[A-Z_][A-Z0-9_]{0,127}", raw["value_env"]
        ):
            raise r.fail("$.auth_header.value_env", "expected an environment variable name")
        auth_header = AuthHeaderDeclaration(raw["name"], raw["value_env"])
    file_download = None
    if "file_download" in top:
        raw_download = r.obj(
            top["file_download"],
            "$.file_download",
            required=("target_path",),
            optional=("max_depth", "expected_markers"),
        )
        try:
            file_download = TraversalProfile(
                target_path=r.string(raw_download["target_path"], "$.file_download.target_path"),
                max_depth=r.integer(
                    raw_download.get("max_depth", 4), "$.file_download.max_depth", 1, 6
                ),
                expected_markers=tuple(
                    r.strings(
                        raw_download.get("expected_markers", []),
                        "$.file_download.expected_markers",
                        min_items=0,
                    )
                ),
            )
        except ValueError as exc:
            raise r.fail("$.file_download", str(exc)) from None

    b = r.obj(
        top.get("budgets", {}),
        "$.budgets",
        optional=(*_BUDGET_RANGES, "stop_on_worker_failure", "context_mode"),
    )
    budget: dict[str, Any] = {
        k: r.integer(v, f"$.budgets.{k}", *_BUDGET_RANGES[k])
        for k, v in b.items()
        if k in _BUDGET_RANGES and not (k == "max_rounds" and type(v) is int and v == 0)
    }
    if "max_rounds" in b and type(b["max_rounds"]) is int and b["max_rounds"] == 0:
        budget["max_rounds"] = 0
    if "stop_on_worker_failure" in b:
        budget["stop_on_worker_failure"] = r.boolean(
            b["stop_on_worker_failure"], "$.budgets.stop_on_worker_failure"
        )
    # `--context-mode` replaces the JSON value before validation, like `--llm-admission`.
    has_mode, mode_value, mode_path = context_mode is not None, context_mode, "--context-mode"
    if not has_mode and "context_mode" in b:
        # A JSON null is a declared value and is refused below, not read as "absent".
        has_mode, mode_value, mode_path = True, b["context_mode"], "$.budgets.context_mode"
    if has_mode:
        # RFC v6 section 8: an enum string only; the fixed message never echoes the value.
        if type(mode_value) is not str or mode_value not in CONTEXT_MODES:
            raise r.fail(mode_path, "must be one of " + ", ".join(CONTEXT_MODES))
        budget["context_mode"] = mode_value
    lp = r.obj(top.get("loop", {}), "$.loop", optional=tuple(_LOOP_RANGES))
    loop_kwargs = {k: r.integer(v, f"$.loop.{k}", *_LOOP_RANGES[k]) for k, v in lp.items()}

    t = r.obj(
        top.get("timeouts", {}),
        "$.timeouts",
        optional=("run_wait_s", "tool_s", *_TIME_FIELDS),
    )
    defaults = RunConstraints()
    times: dict[str, float | None] = {}
    for key, attr in _TIME_FIELDS.items():
        if key not in t:
            times[key] = getattr(defaults, attr)
        elif t[key] is None:
            if key not in _NULLABLE_TIMES:
                raise r.fail(f"$.timeouts.{key}", "must be a number (null is not allowed)")
            times[key] = None
        else:
            times[key] = r.number(t[key], f"$.timeouts.{key}", 0, _TIME_MAX_S)
    run_s, round_s, request_s = times["run_s"], times["planner_round_s"], times["request_s"]
    reserve_s = times["finalize_reserve_s"]
    assert reserve_s is not None
    if run_s is not None:
        if reserve_s >= run_s:
            raise r.fail(
                "$.timeouts.finalize_reserve_s",
                f"{reserve_s:g} must be less than run_s ({run_s:g})",
            )
        for key, value in (("planner_round_s", round_s), ("request_s", request_s)):
            if value is not None and value > run_s:
                raise r.fail(f"$.timeouts.{key}", f"{value:g} must not exceed run_s ({run_s:g})")
    tool_s = r.number(t.get("tool_s", ToolLimits().timeout_s), "$.timeouts.tool_s", 0, 600)
    derived_wait = float(_TIME_MAX_S) if run_s is None else run_s + WAIT_GRACE_S
    if "run_wait_s" in t:
        wait_s = r.number(t["run_wait_s"], "$.timeouts.run_wait_s", 0, 2 * _TIME_MAX_S)
        if run_s is not None and wait_s < run_s + 1.0:
            raise r.fail(
                "$.timeouts.run_wait_s",
                f"{wait_s:g} must be >= run_s + 1 ({run_s + 1.0:g}) so the engine can finish "
                "and synthesize before the manager cancels (omit it to derive run_s + "
                f"{WAIT_GRACE_S:g})",
            )
    else:
        wait_s = derived_wait

    provider: Path | None = None
    if (raw := top.get("provider_file")) is not None:
        provider = _resolve(base, r.string(raw, "$.provider_file", max_len=1024))
    role_providers: dict[str, Path | None] = {}
    for role_key in ("planner_provider_file", "worker_provider_file", "judge_provider_file"):
        role_raw = top.get(role_key)
        role_providers[role_key] = (
            _resolve(base, r.string(role_raw, f"$.{role_key}", max_len=1024))
            if role_raw is not None
            else None
        )
    worker_profile_files = _load_worker_profile_provider_files(
        r, base, top.get("worker_profile_provider_files")
    )
    out = r.obj(top.get("output", {}), "$.output", optional=("dir",))
    out_raw = out.get("dir")
    output_dir = (
        _resolve(base, r.string(out_raw, "$.output.dir", max_len=1024))
        if out_raw is not None
        else Path("runs/experiments").resolve() / name
    )
    try:
        criteria = Criteria.parse(top.get("criteria", {}))
        if any(rule.producer == COVERAGE_PRODUCER for rule in criteria.rules):
            # A coverage rule is bound to a scope pinned in the objective metadata, which an
            # experiment file cannot carry; there is no declaration field for it yet.
            raise r.fail("$.criteria", COVERAGE_CRITERIA_UNSUPPORTED)
        if any(rule.producer == CONTRACT_PRODUCER for rule in criteria.rules):
            # Only contract_checks may declare the contract receipts (bound to its digest).
            raise r.fail("$.criteria", CONTRACT_CRITERIA_UNSUPPORTED)
        auto_criteria = (
            r.boolean(top["auto_criteria"], "$.auto_criteria")
            if "auto_criteria" in top
            else False
        )
        if auto_criteria and "criteria" in top:
            raise r.fail("$.auto_criteria", "cannot be true when criteria is explicitly set")
        coverage_checks = _load_coverage_checks(
            r, top, criteria=criteria, auto_criteria=auto_criteria,
            private_sqlmap=private_sqlmap is not None,
        )
        selected_profiles, declared_profiles = _load_worker_profiles(
            r, top, coverage_checks=coverage_checks, private_sqlmap=private_sqlmap is not None,
            private_oracle=private_oracle is not None,
            file_download=file_download is not None,
            profile_files={
                pid: p for pid, p in worker_profile_files.items()
                if not pid.startswith(GROUP_PROVIDER_PREFIX)
            },
        )
        declared_profile_files: Mapping[str, Path] | None = None
        if any(pid.startswith(GROUP_PROVIDER_PREFIX) for pid in worker_profile_files):
            declared_profile_files = worker_profile_files
            worker_profile_files = _expand_group_provider_files(
                r, worker_profile_files, selected_profiles
            )
        if (xss_browser is not None and selected_profiles is not None
                and "xss_proof" not in selected_profiles):
            raise r.fail("$.xss_browser", "requires xss_proof in worker_profiles")
        # The tamper tool is served to its bound profile only (HOST_VERIFIER_TOOLS).
        if (auth_token_tamper is not None and selected_profiles is not None
                and AUTH_TAMPER_PROFILE_ID not in selected_profiles):
            raise r.fail(
                f"$.private_tools.{AUTH_TOKEN_TAMPER_TOOL}",
                f"requires {AUTH_TAMPER_PROFILE_ID} in worker_profiles",
            )
        # Only an explicit `true` is a declaration; the built-in default needs no bola_idor.
        if (top.get("bola_read_attestation") is True and selected_profiles is not None
                and "bola_idor" not in selected_profiles):
            raise r.fail("$.bola_read_attestation", "requires bola_idor in worker_profiles")
        planner_guidance = _load_planner_guidance(r, top, selected_profiles=selected_profiles)
        contract_checks = _load_contract_checks(
            r, top, criteria=criteria, auto_criteria=auto_criteria,
            coverage_checks=coverage_checks, selected_profiles=selected_profiles,
        )
        checklist_pdf = _load_checklist_spec(r, top)
        constraints = RunConstraints(
            **budget,
            max_run_seconds=run_s,
            planner_round_timeout_s=round_s,
            request_timeout_s=request_s,
            finalize_reserve_s=reserve_s,
        )
        loop = LoopLimits(**loop_kwargs)
        # An omitted floor takes the RunConstraints default, bounded by this loop's per-worker
        # limits; only an explicitly configured floor above them is a configuration error.
        implicit_floors = {
            key: min(getattr(constraints, key), getattr(loop, limit))
            for key, limit in (
                ("min_intent_steps", "max_steps"),
                ("min_intent_tool_calls", "max_tool_calls"),
            )
            if key not in budget
        }
        if implicit_floors:
            constraints = dataclasses.replace(constraints, **implicit_floors)
        if constraints.min_intent_steps > loop.max_steps:
            raise ValueError("min_intent_steps must not exceed loop.max_steps")
        if constraints.min_intent_tool_calls > loop.max_tool_calls:
            raise ValueError("min_intent_tool_calls must not exceed loop.max_tool_calls")
    except ValueError as exc:  # 방어용: 범위 검사를 통과했는데 라이브러리가 거부하는 경우
        raise ExperimentError(f"{source}: {exc}") from None
    return ExperimentConfig(
        archive_coverage_report=coverage_enabled,
        frontier_coverage_gate=frontier_gate,
        bola_read_attestation=bola_read_attestation,
        name=name,
        objective=objective,
        criteria=criteria,
        criteria_declared="criteria" in top,
        auto_criteria=auto_criteria,
        target=target,
        constraints=constraints,
        loop=loop,
        tool_timeout_s=tool_s,
        wait_timeout_s=wait_s,
        output_dir=output_dir,
        provider_file=provider,
        planner_provider_file=role_providers["planner_provider_file"],
        worker_provider_file=role_providers["worker_provider_file"],
        judge_provider_file=role_providers["judge_provider_file"],
        worker_profile_provider_files=worker_profile_files,
        worker_profile_provider_declared=declared_profile_files,
        source=source,
        file_download=file_download,
        private_sqlmap=private_sqlmap,
        private_oracle=private_oracle,
        llm_admission_declared=declared_admission,
        auth_header=auth_header,
        xss_browser=xss_browser,
        coverage_checks=coverage_checks,
        worker_profiles=selected_profiles,
        worker_profiles_declared=declared_profiles,
        planner_guidance=planner_guidance,
        contract_checks=contract_checks,
        checklist_pdf=checklist_pdf,
        write_policy=write_policy,
        passive_http_verify=passive_http_verify,
        auth_token_tamper=auth_token_tamper,
    )


def _load_auth_token_tamper(r: _Reader, raw: Any) -> AuthTokenTamperSettings:
    """`$.private_tools.auth_token_tamper_verify` (Coverage Unlock RFC section 3.1). Shape only;
    the tool checks each account against the run's declared logins."""
    prefix = f"$.private_tools.{AUTH_TOKEN_TAMPER_TOOL}"
    fields = r.obj(raw, prefix, required=("accounts",),
                   optional=("max_tampered_requests_per_account",))
    accounts = r.strings(fields["accounts"], f"{prefix}.accounts")
    if not accounts or len(set(accounts)) != len(accounts) or not all(
        item.strip() for item in accounts
    ):
        raise r.fail(f"{prefix}.accounts", "must list unique, nonblank account ids")
    cap = r.integer(
        fields.get("max_tampered_requests_per_account", MAX_TAMPERED_REQUESTS_PER_ACCOUNT),
        f"{prefix}.max_tampered_requests_per_account", 1, MAX_TAMPERED_REQUESTS_PER_ACCOUNT,
    )
    return AuthTokenTamperSettings(
        accounts=tuple(accounts), max_tampered_requests_per_account=cap,
    )


def _load_checklist_spec(r: _Reader, top: dict[str, Any]) -> ChecklistPdfSpec | None:
    """Validate `$.checklist_pdf` (string or `{"path", "target_kind"}`) without opening it."""
    if "checklist_pdf" not in top:
        return None
    raw = top["checklist_pdf"]
    where, declared, target = "$.checklist_pdf", raw, "web"
    if isinstance(raw, dict):
        fields = r.obj(raw, where, required=("path",), optional=("target_kind",))
        where, declared = "$.checklist_pdf.path", fields["path"]
        target = fields.get("target_kind", "web")
        if not isinstance(target, str) or target not in CHECKLIST_TARGET_KINDS:
            raise r.fail(
                "$.checklist_pdf.target_kind",
                f"must be one of {list(CHECKLIST_TARGET_KINDS)}",
            )
    try:
        checklist_path_parts(declared)
    except ChecklistPdfError as exc:
        raise r.fail(where, f"{exc.code}: {exc}") from None
    return ChecklistPdfSpec(declared, target, isinstance(raw, dict))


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


def _load_contract_checks(
    r: _Reader, top: dict[str, Any], *, criteria: Criteria, auto_criteria: bool,
    coverage_checks: Mapping[str, Any] | None, selected_profiles: tuple[str, ...] | None,
) -> ContractCatalog | None:
    """Validate `$.contract_checks` (v1). `advisory` needs a run with no harness-written
    `incomplete`: no coverage_checks and a worker_profiles list without bola_idor."""
    if "contract_checks" not in top:
        return None
    try:
        catalog = parse_catalog(top["contract_checks"])
    except ContractCatalogError as exc:
        text = str(exc)
        path, _, why = text.partition(": ")
        raise r.fail(path, why or "invalid contract_checks") from None
    if auto_criteria:
        raise r.fail("$.contract_checks", "cannot be combined with auto_criteria")
    if any(rule.artifact in ("contract_ledger", "contract_samples") for rule in criteria.rules):
        raise r.fail("$.contract_checks", "criteria already declares a contract receipt artifact")
    if catalog.planner_claim == "advisory":
        if coverage_checks is not None:
            raise r.fail(
                "$.contract_checks.planner_claim",
                "advisory cannot be combined with coverage_checks",
            )
        if selected_profiles is None or "bola_idor" in selected_profiles:
            raise r.fail(
                "$.contract_checks.planner_claim",
                "advisory requires worker_profiles that exclude bola_idor",
            )
    return catalog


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


def _load_planner_guidance(
    r: _Reader,
    top: dict[str, Any],
    *,
    selected_profiles: tuple[str, ...] | None,
) -> tuple[str, ...]:
    """Validate optional `$.planner_guidance` family list against `worker_profiles`."""
    if "planner_guidance" not in top:
        return ()
    path = "$.planner_guidance"
    selected = r.strings(top["planner_guidance"], path)
    allowed = set(PLANNER_GUIDANCE_FAMILIES)
    for index, family in enumerate(selected):
        if family not in allowed:
            allowed_text = ", ".join(PLANNER_GUIDANCE_FAMILIES)
            raise r.fail(
                f"{path}[{index}]",
                f"unknown planner guidance {family!r}; allowed: {allowed_text}",
            )
    if len(set(selected)) != len(selected):
        raise r.fail(path, "must not repeat a guidance family")
    # Omitted worker_profiles permits any family. Once worker_profiles is given, each declared
    # guidance family requires its matching profile: general no longer carries specialist tools.
    if selected_profiles is not None:
        for family in selected:
            needed = PLANNER_GUIDANCE_PROFILE[family]
            if needed not in selected_profiles:
                raise r.fail(
                    "$.worker_profiles",
                    f"must include {needed} because planner_guidance includes {family}",
                )
    return selected


def _load_worker_profiles(
    r: _Reader, top: dict[str, Any], *, coverage_checks: Mapping[str, Any] | None,
    private_sqlmap: bool, file_download: bool, profile_files: Mapping[str, Path],
    private_oracle: bool = False,
) -> tuple[tuple[str, ...] | None, tuple[str, ...] | None]:
    """Syntax and cross-field check of `$.worker_profiles`.

    Returns `(leaf ids, declaration)`: the declaration is None unless it holds a
    `group:<id>` selector, which is expanded against the profile snapshot (the only case that
    reads it). Every cross-field rule below checks the expanded leaf ids.
    """
    if "worker_profiles" not in top:
        return None, None
    path = "$.worker_profiles"
    declared = r.strings(top["worker_profiles"], path)
    for index, item in enumerate(declared):
        group_id = item.removeprefix(GROUP_PROVIDER_PREFIX)
        if not WORKER_PROFILE_ID_RE.fullmatch(group_id):
            raise r.fail(
                f"{path}[{index}]",
                "must be a worker profile id or group:<group id>"
                if group_id != item else "must be a worker profile id",
            )
    if len(set(declared)) != len(declared):
        raise r.fail(path, "must not repeat a profile")
    selected = declared
    declaration: tuple[str, ...] | None = None
    if has_group_selector(declared):
        try:
            snapshot = worker_profiles.load_snapshot()
        except (OSError, ValueError) as exc:
            raise r.fail(path, f"cannot load worker profiles: {exc}") from None
        try:
            selected = expand_worker_profile_selectors(declared, snapshot)
        except ValueError as exc:
            raise r.fail(path, str(exc)) from None
        declaration = tuple(declared)
    scan_only = "general" not in selected
    if scan_only:
        # Without general the run is a scan-only run over the scan families.
        try:
            validate_scan_profiles(list(selected))
        except ValueError as exc:
            raise r.fail(
                path,
                f"without general, {exc}; scan profiles: {', '.join(SCAN_PROFILE_IDS)}",
            ) from None
    needed = (
        ("bola_idor", coverage_checks is not None and "bola" in coverage_checks,
         "coverage_checks.bola"),
        ("sqli_proof", coverage_checks is not None and "sqli" in coverage_checks,
         "coverage_checks.sqli"),
        # A scan-only run may declare these and leave the family unselected: they stay unused.
        ("sqli_proof", private_sqlmap and not scan_only, "private_tools.sqlmap_sqli_scan"),
        ("file_download_proof", file_download and not scan_only, "file_download"),
        # The oracle tool is registered for this profile only, so a selection without it
        # could never use the declaration.
        (ORACLE_PROFILE_ID, private_oracle, f"private_tools.{PENTEST_ORACLE_TOOL}"),
    )
    for profile_id, declared, field_name in needed:
        if declared and profile_id not in selected:
            raise r.fail(path, f"must include {profile_id} because {field_name} is declared")
    extra = sorted(set(profile_files) - set(selected))
    if extra:
        raise r.fail(
            path, f"must include the profiles of worker_profile_provider_files: {', '.join(extra)}"
        )
    return tuple(selected), declaration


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


# The coverage checks an experiment can declare, each with its only accepted value. BOLA is
# read-only: `methods` is required so that leaving POST candidates out is written down.
_COVERAGE_CHECKS = {"bola": {"methods": ["GET"]}}
_SQLI_COVERAGE_CHECK = "sqli"
COVERAGE_CHECKS_APPROVAL = "auto_proposed:coverage-ledger-v1"


def _load_coverage_checks(
    r: _Reader, top: dict[str, Any], *, criteria: Criteria, auto_criteria: bool,
    private_sqlmap: bool,
) -> Mapping[str, Any] | None:
    if "coverage_checks" not in top:
        return None
    raw = top["coverage_checks"]
    if not isinstance(raw, dict) or not raw:
        raise r.fail("$.coverage_checks", "must be a nonempty object of coverage checks")
    for check, value in raw.items():
        if check == _SQLI_COVERAGE_CHECK:
            # Validated against the settlement grammar after sorting into canonical order, so
            # the order of a config file does not change the pinned scope hash.
            try:
                validate_coverage_scope(check, normalize_coverage_scope(check, value))
            except ValueError as exc:
                raise r.fail(f"$.coverage_checks.{check}", str(exc)) from None
            continue
        if check not in _COVERAGE_CHECKS:
            raise r.fail(f"$.coverage_checks.{check}", "coverage check is not supported yet")
        expected = _COVERAGE_CHECKS[check]
        if not isinstance(value, dict) or set(value) != set(expected):
            raise r.fail(
                f"$.coverage_checks.{check}",
                f"must be exactly {json.dumps(expected, separators=(',', ':'))}",
            )
        methods = value["methods"]
        if (
            not isinstance(methods, list)
            or any(type(item) is not str for item in methods)
            or methods != expected["methods"]
        ):
            raise r.fail(
                f"$.coverage_checks.{check}.methods",
                f"must be exactly {json.dumps(expected['methods'])}",
            )
    if auto_criteria:
        raise r.fail("$.coverage_checks", "cannot be combined with auto_criteria")
    if any(rule.artifact in {f"coverage_{check}" for check in raw} for rule in criteria.rules):
        raise r.fail("$.coverage_checks", "criteria already declares the same coverage artifact")
    if private_sqlmap:
        # A sqlmap scan marks the run's secret coverage incomplete, after which every
        # api_inventory is partial and the BOLA ledger can never close.
        raise r.fail(
            "$.coverage_checks", "cannot be combined with private_tools.sqlmap_sqli_scan"
        )
    return json.loads(canonical({
        check: normalize_coverage_scope(check, value) for check, value in raw.items()
    }))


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


def _load_worker_profile_provider_files(
    r: _Reader, base: Path, raw: Any
) -> Mapping[str, Path]:
    """Syntax-only check of `$.worker_profile_provider_files` (no profile snapshot I/O).

    Keys are leaf profile ids or `group:<group_id>`; group ids are checked against the
    snapshot by `_expand_group_provider_files`.
    """
    path = "$.worker_profile_provider_files"
    if raw is None:
        return MappingProxyType({})
    if not isinstance(raw, dict):
        raise r.fail(path, f"must be an object, got {_kind(raw)}")
    if len(raw) > MAX_WORKER_PROFILE_PROVIDERS:
        raise r.fail(path, f"must have at most {MAX_WORKER_PROFILE_PROVIDERS} entries")
    resolved: dict[str, Path] = {}
    for profile_id in sorted(raw):
        group_id = profile_id.removeprefix(GROUP_PROVIDER_PREFIX)
        if group_id != profile_id:
            if not WORKER_PROFILE_ID_RE.fullmatch(group_id):
                raise r.fail(f"{path}.{profile_id[:64]}", "invalid worker group id")
            value = r.string(raw[profile_id], f"{path}.{profile_id}", max_len=1024)
            resolved[profile_id] = _resolve(base, value)
            continue
        if not WORKER_PROFILE_ID_RE.fullmatch(profile_id):
            raise r.fail(f"{path}.{profile_id[:64]}", "invalid worker profile id")
        if profile_id == REVIEW_PROFILE_ID:
            raise r.fail(
                f"{path}.{profile_id}", "reserved for private retrospective review"
            )
        value = r.string(raw[profile_id], f"{path}.{profile_id}", max_len=1024)
        resolved[profile_id] = _resolve(base, value)
    return MappingProxyType(resolved)


def _expand_group_provider_files(
    r: _Reader, declared: Mapping[str, Path], selected: tuple[str, ...] | None
) -> Mapping[str, Path]:
    """Leaf routes for a declaration holding `group:<id>` keys (reads the profile snapshot)."""
    path = "$.worker_profile_provider_files"
    try:
        snapshot = worker_profiles.load_snapshot()
    except (OSError, ValueError) as exc:
        raise r.fail(path, f"cannot load worker profiles: {exc}") from None
    for key in declared:
        group_id = key.removeprefix(GROUP_PROVIDER_PREFIX)
        if group_id != key and group_id not in snapshot.groups:
            known = ", ".join(sorted(snapshot.groups)) or "none"
            raise r.fail(f"{path}.{key}", f"unknown worker group {group_id!r}; known: {known}")
    try:
        expanded = expand_group_provider_files(declared, snapshot, selected)
    except ValueError as exc:
        raise r.fail(path, str(exc)) from None
    return MappingProxyType(dict(sorted(expanded.items())))


def _resolve(base: Path, value: str) -> Path:
    p = Path(value).expanduser()
    return p if p.is_absolute() else (base / p).resolve()


def _runtime_objective(
    cfg: ExperimentConfig, base_url: str, *, secrets: set[str] | None = None,
) -> str:
    """Resolve named secrets only for the model input, never for the effective config."""
    def replace(match: re.Match[str]) -> str:
        name = match.group(1)
        value = read_experiment_env(name)
        if not value:
            raise ExperimentError(f"{cfg.source}: objective environment variable {name} is missing")
        if secrets is not None:
            secrets.add(value)
        return value

    objective = _ENV_PLACEHOLDER.sub(replace, cfg.objective.replace(_PLACEHOLDER, base_url))
    return selected_objective(objective, cfg.scan_profiles)


def _load_target(r: _Reader, raw: Any) -> TargetConfig:
    if not isinstance(raw, dict):
        raise r.fail("$.target", f"must be an object, got {_kind(raw)}")
    t = r.obj(raw, "$.target", required=("base_url", "allowed_hosts"))
    base_url = r.string(t["base_url"], "$.target.base_url", max_len=2048)
    parts = urlsplit(base_url)
    if parts.scheme not in ("http", "https") or not parts.hostname:
        raise r.fail("$.target.base_url", "must be an absolute http(s) URL with a host")
    if parts.username or parts.password or parts.query or parts.fragment:
        raise r.fail("$.target.base_url", "must not contain credentials, query or fragment")
    hosts = r.strings(t["allowed_hosts"], "$.target.allowed_hosts")
    if parts.hostname not in hosts and parts.netloc not in hosts:
        raise r.fail(
            "$.target.allowed_hosts",
            f"must include the target host {parts.hostname!r} (or {parts.netloc!r})",
        )
    return TargetConfig(base_url, hosts)


def _load_frontier_coverage_gate(r: _Reader, raw: Any) -> FrontierCoverageGate | None:
    """`{"enabled": bool, "max_stagnant_rounds"?: 1..20, "top_k"?: 1..50}`; disabled -> None."""
    path = "$.frontier_coverage_gate"
    value = r.obj(raw, path, required=("enabled",), optional=("max_stagnant_rounds", "top_k"))
    enabled = r.boolean(value["enabled"], f"{path}.enabled")
    stagnant = r.integer(
        value.get("max_stagnant_rounds", 2), f"{path}.max_stagnant_rounds", 1, MAX_STAGNANT_ROUNDS
    )
    top_k = r.integer(value.get("top_k", DEFAULT_TOP_K), f"{path}.top_k", 1, MAX_TOP_K)
    if not enabled:
        return None
    return FrontierCoverageGate(enabled=True, max_stagnant_rounds=stagnant, top_k=top_k)


def _load_xss_browser(
    r: _Reader, raw: Any, target: TargetConfig,
) -> XssBrowserConfig:
    path = "$.xss_browser"
    value = r.obj(
        raw, path,
        required=("enabled", "repeat_safe_get_confirmed", "target_urls"),
        optional=(
            "static_paths", "repeat_safe_query_paths", "external_static_origins",
            "local_signer_status", "customer_target_urls", "scope_mode",
        ),
    )
    if not r.boolean(value["enabled"], f"{path}.enabled"):
        raise r.fail(f"{path}.enabled", "must be true; omit xss_browser to disable it")
    if not r.boolean(value["repeat_safe_get_confirmed"], f"{path}.repeat_safe_get_confirmed"):
        raise r.fail(
            f"{path}.repeat_safe_get_confirmed",
            "must explicitly confirm that every target URL is a repeat-safe GET",
        )
    local_signer_status = r.boolean(
        value.get("local_signer_status", False), f"{path}.local_signer_status"
    )
    scope_mode = value.get("scope_mode", XSS_SCOPE_MODE_EXACT)
    if type(scope_mode) is not str or scope_mode not in XSS_SCOPE_MODES:
        raise r.fail(f"{path}.scope_mode", f"must be one of {list(XSS_SCOPE_MODES)}")
    urls = value["target_urls"]
    if type(urls) is not list or not 1 <= len(urls) <= 16:
        raise r.fail(f"{path}.target_urls", "must contain 1..16 exact URLs")
    base = urlsplit(target.base_url)
    try:
        if scope_mode == XSS_SCOPE_MODE_ORIGIN:
            canonical_http_origin(target.base_url)
        base_origin = (
            base.scheme, base.hostname,
            base.port or (443 if base.scheme == "https" else 80),
        )
    except ValueError:
        raise r.fail("$.target.base_url", "has an invalid port") from None
    parsed_urls: list[str] = []
    for index, url in enumerate(urls):
        field = f"{path}.target_urls[{index}]"
        if type(url) is not str or not 1 <= len(url) <= 2048:
            raise r.fail(field, "must be an exact absolute URL")
        try:
            parts = urlsplit(url)
            if scope_mode == XSS_SCOPE_MODE_ORIGIN:
                canonical_http_origin(url)
                if url_path_is_ambiguous(parts.path):
                    raise ValueError
            origin = (
                parts.scheme, parts.hostname,
                parts.port or (443 if parts.scheme == "https" else 80),
            )
        except ValueError:
            raise r.fail(field, "must be an exact absolute URL") from None
        if (
            origin != base_origin
            or parts.username is not None or parts.password is not None
            or not parts.path.startswith("/")
            or parts.query or parts.fragment
            or "?" in url or "#" in url or "*" in url or "\\" in url
            or any(ord(char) <= 32 or ord(char) == 127 for char in url)
            or any(segment in {".", ".."} for segment in parts.path.split("/"))
            or url != f"{parts.scheme}://{parts.netloc}{parts.path}"
        ):
            raise r.fail(field, "must be a queryless, same-origin, exact GET URL")
        if url in parsed_urls:
            raise r.fail(field, "duplicate target URL")
        parsed_urls.append(url)

    raw_customer_urls = value.get("customer_target_urls", [])
    if type(raw_customer_urls) is not list or len(raw_customer_urls) > 16:
        raise r.fail(f"{path}.customer_target_urls", "must contain at most 16 exact URLs")
    customer_urls: list[str] = []
    customer_origin: tuple[str, str | None, int] | None = None
    host_policy = PolicyConfig(allowed_hosts=target.allowed_hosts)
    for index, url in enumerate(raw_customer_urls):
        field = f"{path}.customer_target_urls[{index}]"
        if type(url) is not str or not 1 <= len(url) <= 2048:
            raise r.fail(field, "must be an exact absolute URL")
        try:
            parts = urlsplit(url)
            origin = (parts.scheme, parts.hostname, parts.port or 443)
            valid = (
                parts.scheme == "https" and bool(parts.hostname)
                and origin != base_origin
                and (customer_origin is None or customer_origin == origin)
                and parts.username is None and parts.password is None
                and parts.path.startswith("/") and not parts.query and not parts.fragment
                and url == f"{parts.scheme}://{parts.netloc}{parts.path}"
                and not any(char in url for char in "?#*\\;%")
                and not any(ord(char) <= 32 or ord(char) == 127 for char in url)
                and "//" not in parts.path
                and all(segment not in {".", ".."} for segment in parts.path.split("/"))
                and host_policy.url_scope_error("customer target", url) is None
                and url not in customer_urls
            )
        except ValueError:
            valid = False
        if not valid:
            raise r.fail(field, "must be one queryless, in-scope customer GET origin")
        customer_origin = origin
        customer_urls.append(url)

    raw_static = value.get("static_paths", [])
    if type(raw_static) is not list or len(raw_static) > 64:
        raise r.fail(f"{path}.static_paths", "must contain at most 64 exact static paths")
    static_paths: list[str] = []
    for index, static in enumerate(raw_static):
        field = f"{path}.static_paths[{index}]"
        if (
            type(static) is not str or not 1 <= len(static) <= 256
            or not static.startswith("/") or "//" in static
            or any(char in static for char in "?#*%\\;")
            or any(ord(char) <= 32 or ord(char) == 127 for char in static)
            or any(segment in {".", ".."} for segment in static.split("/"))
            or urlsplit(static).path != static
            or Path(static).suffix.lower() not in STATIC_ASSET_SUFFIXES
        ):
            raise r.fail(field, "must be an exact queryless static asset path")
        if static in static_paths:
            raise r.fail(field, "duplicate static path")
        static_paths.append(static)
    raw_query_paths = value.get("repeat_safe_query_paths", [])
    if type(raw_query_paths) is not list or len(raw_query_paths) > 16:
        raise r.fail(f"{path}.repeat_safe_query_paths", "must contain at most 16 exact paths")
    query_paths: list[XssBrowserQueryPath] = []
    for index, item in enumerate(raw_query_paths):
        field = f"{path}.repeat_safe_query_paths[{index}]"
        entry = r.obj(item, field, required=("path", "parameter_names"))
        query_path = entry["path"]
        if (
            type(query_path) is not str or not 1 <= len(query_path) <= 256
            or not query_path.startswith("/") or "//" in query_path
            or any(char in query_path for char in "?#*%\\;")
            or any(ord(char) <= 32 or ord(char) == 127 for char in query_path)
            or any(segment in {".", ".."} for segment in query_path.split("/"))
            or urlsplit(query_path).path != query_path
        ):
            raise r.fail(field, "must be an exact queryless same-origin path")
        names = entry["parameter_names"]
        if type(names) is not list or not 1 <= len(names) <= 8:
            raise r.fail(f"{field}.parameter_names", "must contain 1..8 exact names")
        if any(
            type(name) is not str
            or re.fullmatch(r"[A-Za-z_][A-Za-z0-9_.-]{0,63}", name) is None
            for name in names
        ) or len(set(names)) != len(names):
            raise r.fail(f"{field}.parameter_names", "must contain unique plain parameter names")
        if any(entry.path == query_path for entry in query_paths):
            raise r.fail(field, "duplicate query path")
        query_paths.append(XssBrowserQueryPath(query_path, tuple(names)))
    raw_external = value.get("external_static_origins", [])
    if type(raw_external) is not list or len(raw_external) > 4:
        raise r.fail(f"{path}.external_static_origins", "must contain at most 4 exact HTTPS origins")
    external_origins: list[str] = []
    for index, origin in enumerate(raw_external):
        field = f"{path}.external_static_origins[{index}]"
        try:
            normalized = normalize_external_static_origin(origin)
        except ValueError:
            raise r.fail(field, "must be an exact HTTPS origin") from None
        if normalized != origin or origin in external_origins:
            raise r.fail(field, "must be a unique canonical HTTPS origin")
        if base_origin == ("https", urlsplit(origin).hostname, 443):
            raise r.fail(field, "must differ from the target origin")
        external_origins.append(origin)
    if scope_mode == XSS_SCOPE_MODE_ORIGIN and customer_urls:
        raise r.fail(
            f"{path}.customer_target_urls",
            "is a second origin and cannot be combined with scope_mode 'origin'",
        )
    return XssBrowserConfig(
        target_urls=tuple(parsed_urls), customer_target_urls=tuple(customer_urls),
        static_paths=tuple(static_paths), repeat_safe_query_paths=tuple(query_paths),
        external_static_origins=tuple(external_origins),
        local_signer_status=local_signer_status,
        scope_mode=scope_mode,
    )


# --------------------------------------------------------------------------- 유효 설정(비밀 없음)
def _cli_path(value: str | Path | None) -> Path | None:
    if value is None or not str(value).strip():
        return None
    return Path(value).expanduser().resolve()


def resolve_provider_selections(
    cfg: ExperimentConfig,
    *,
    provider_file: str | Path | None = None,
    planner_provider_file: str | Path | None = None,
    worker_provider_file: str | Path | None = None,
    judge_provider_file: str | Path | None = None,
) -> ProviderSelections:
    """역할별 provider 선택의 유일한 해석기(`ProviderSelections`).

    역할 R마다 계층 우선(CLI > JSON > ENV), 같은 계층 안에서는 역할 지정 우선:
    `("cli", --R-provider-file) > ("cli", --provider-file) > ("config", $.R_provider_file)
    > ("config", $.provider_file) > ("env", None)`. env는 실행 시점에
    `HarnessConfig.from_env`가 `LLM_<R>_PROVIDER_FILE > LLM_PROVIDER_FILE` 순으로 읽는다.
    워커 프로필 오버라이드(`$.worker_profile_provider_files`)는 CLI 워커 오버라이드
    (`--provider-file` 또는 `--worker-provider-file`)가 없을 때만 활성이다. 있으면
    `worker_profiles`는 비고, 무효화된 프로필 ID(정렬)가 `overridden_worker_profiles`에 남는다
    (덮어쓰인 파일은 열지 않는다).
    Judge(opt-in)는 `("cli", --judge-provider-file) > ("config", $.judge_provider_file)
    > ("disabled", None)`만 따른다. `--provider-file`·역할 CLI·`$.provider_file`·환경 변수는
    judge를 선택하거나 덮어쓰지 않는다.
    순수 함수: 환경 변수·파일을 읽지 않는다.
    """
    shared_cli = _cli_path(provider_file)
    role_cli = {
        "planner": _cli_path(planner_provider_file),
        "worker": _cli_path(worker_provider_file),
    }
    role_cfg = {"planner": cfg.planner_provider_file, "worker": cfg.worker_provider_file}
    selections: dict[str, tuple[str, Path | None]] = {}
    for role in ("planner", "worker"):
        if role_cli[role] is not None:
            selections[role] = ("cli", role_cli[role])
        elif shared_cli is not None:
            selections[role] = ("cli", shared_cli)
        elif role_cfg[role] is not None:
            selections[role] = ("config", role_cfg[role])
        elif cfg.provider_file is not None:
            selections[role] = ("config", cfg.provider_file)
        else:
            selections[role] = ("env", None)
    judge_cli = _cli_path(judge_provider_file)
    judge: tuple[str, Path | None] = (
        ("cli", judge_cli) if judge_cli is not None
        else ("config", cfg.judge_provider_file) if cfg.judge_provider_file is not None
        else ("disabled", None)
    )
    declared = sorted(cfg.worker_profile_provider_files.items())
    if role_cli["worker"] is not None or shared_cli is not None:
        return ProviderSelections(
            planner=selections["planner"],
            worker=selections["worker"],
            overridden_worker_profiles=tuple(pid for pid, _ in declared),
            judge=judge,
        )
    return ProviderSelections(
        planner=selections["planner"],
        worker=selections["worker"],
        judge=judge,
        worker_profiles=MappingProxyType({pid: ("config", path) for pid, path in declared}),
    )


@dataclass(frozen=True, slots=True)
class ProviderSelections:
    """`resolve_provider_selections`의 결과. 각 항목은 `(출처, 경로)`다."""

    planner: tuple[str, Path | None]
    worker: tuple[str, Path | None]
    # 활성 워커 프로필 오버라이드 `{profile_id: ("config", path)}`(키 정렬).
    worker_profiles: Mapping[str, tuple[str, Path]] = dataclasses.field(
        default_factory=lambda: MappingProxyType({})
    )
    # CLI 워커 오버라이드가 무효화한 JSON 프로필 ID(정렬). 그 외에는 빈 튜플.
    overridden_worker_profiles: tuple[str, ...] = ()
    # Opt-in judge: ("cli" | "config", path), or ("disabled", None) when not configured.
    judge: tuple[str, Path | None] = ("disabled", None)

    @property
    def judge_enabled(self) -> bool:
        return self.judge[1] is not None

    def __getitem__(self, role: str) -> tuple[str, Path | None]:
        """Keep the role lookup used by the UI compatible with earlier selections."""
        if role == "planner":
            return self.planner
        if role == "worker":
            return self.worker
        if role == "judge":
            return self.judge
        raise KeyError(role)


def unknown_worker_profile_ids(selections: ProviderSelections) -> tuple[str, ...]:
    """스냅샷에 없는 활성 프로필 ID(정렬). 오버라이드가 없으면 스냅샷을 읽지 않는다.

    스냅샷 로드 실패는 `OSError`/`ValueError`로 그대로 전파한다(호출자가 감싼다).
    """
    if not selections.worker_profiles:
        return ()
    known = worker_profiles.load_snapshot().profiles
    return tuple(sorted(set(selections.worker_profiles) - set(known)))


def harness_config_for_selections(
    selections: ProviderSelections,
    *,
    api_key_override: str | None = None,
    planner_api_key_override: str | None = None,
    worker_api_key_override: str | None = None,
    worker_profile_api_key_overrides: Mapping[str, str] | None = None,
    judge_api_key_override: str | None = None,
) -> HarnessConfig:
    """역할별 선택으로 `HarnessConfig.from_env`를 호출한다(같은 경로면 단일 provider 호출).

    Judge는 선택된 경우에만 `judge_provider_file`로 전달한다(비활성이면 `judge_model=None`).
    """
    planner_path, worker_path = selections.planner[1], selections.worker[1]
    profile_files = {pid: path for pid, (_, path) in selections.worker_profiles.items()}
    provider_args: dict[str, Any] = (
        {"provider_file": planner_path}
        if planner_path == worker_path
        else {"planner_provider_file": planner_path, "worker_provider_file": worker_path}
    )
    if profile_files:
        provider_args["worker_profile_provider_files"] = profile_files
    if worker_profile_api_key_overrides:
        provider_args["worker_profile_api_key_overrides"] = dict(
            worker_profile_api_key_overrides
        )
    if selections.judge[1] is not None:
        provider_args["judge_provider_file"] = selections.judge[1]
        if judge_api_key_override is not None:
            provider_args["judge_api_key_override"] = judge_api_key_override
    for name, value in (
        ("api_key_override", api_key_override),
        ("planner_api_key_override", planner_api_key_override),
        ("worker_api_key_override", worker_api_key_override),
    ):
        if value is not None:
            provider_args[name] = value
    return HarnessConfig.from_env(**provider_args)


def _record_model(entry: dict[str, Any], model_cfg: ModelConfig) -> None:
    """Fill one selection entry; a failover chain adds its fallback models, in order."""
    entry["model"] = model_cfg.model
    entry["file"] = model_cfg.provider_file or entry["file"]
    if model_cfg.fallbacks:
        entry["fallback_models"] = [fallback.model for fallback in model_cfg.fallbacks]


def backfill_provider_models(record: dict[str, Any], base_config: HarnessConfig) -> None:
    """실행 시점에 확정된 모델·파일을 두 역할 항목에 채우고 레거시 키를 worker와 맞춘다."""
    selections = record["provider_selections"]
    for role, model_cfg in (
        ("planner", base_config.effective_planner_model),
        ("worker", base_config.model),
    ):
        entry = selections[role]
        _record_model(entry, model_cfg)
    record["provider_selection"] = dict(selections["worker"])
    record["provider_file"] = selections["worker"]["file"]
    record["planner_provider_file"] = selections["planner"]["file"]
    record["worker_provider_file"] = selections["worker"]["file"]
    judge_entry = selections.get("judge")
    if judge_entry is not None and base_config.judge_model is not None:
        _record_model(judge_entry, base_config.judge_model)
        record["judge_provider_file"] = judge_entry["file"]
    for profile_id, entry in record["worker_profile_provider_selections"].items():
        model_cfg = base_config.worker_profile_models.get(profile_id)
        if model_cfg is None:  # e.g. a substituted from_env: never guess a value
            continue
        _record_model(entry, model_cfg)
        record["worker_profile_provider_files"][profile_id] = entry["file"]


def effective_config(
    cfg: ExperimentConfig,
    *,
    out_dir: str | Path | None = None,
    provider_file: str | Path | None = None,
    planner_provider_file: str | Path | None = None,
    worker_provider_file: str | Path | None = None,
    judge_provider_file: str | Path | None = None,
    checklist: BoundChecklist | None = None,
) -> dict[str, Any]:
    """CLI 덮어쓰기를 반영한 설정. 키 값·.env는 읽지 않는다(provider는 경로만 기록).

    `checklist`(바인딩된 기준표)를 주면 `checklist_pdf`는 선언 대신 그 요약(이름·해시·개수·
    선택 출처)으로 기록한다. 주지 않으면 선언된 값이 그대로 남는다.

    Judge는 선택된 경우에만 `provider_selections.judge`와 `judge_provider_file`을 기록한다.
    비활성이면 두 키 모두 없다(기존 유효 설정과 같은 모양).
    """
    data = cfg.to_dict()
    if out_dir is not None:
        data["output"] = {"dir": str(Path(out_dir).expanduser().resolve())}
    chosen = resolve_provider_selections(
        cfg,
        provider_file=provider_file,
        planner_provider_file=planner_provider_file,
        worker_provider_file=worker_provider_file,
        judge_provider_file=judge_provider_file,
    )
    entries: dict[str, dict[str, Any]] = {}
    for role, (source, path) in (("planner", chosen.planner), ("worker", chosen.worker)):
        entries[role] = {
            "source": source,
            "file": str(path) if path else None,
            "exists": path.is_file() if path else None,
            "note": (
                f"source=env: LLM_{role.upper()}_PROVIDER_FILE / LLM_PROVIDER_FILE "
                "is read at run time"
            )
            if source == "env"
            else "api key is resolved at run time from the provider env var or a one-time UI input",
        }
    judge_source, judge_path = chosen.judge
    data.pop("judge_provider_file", None)
    if judge_path is not None:
        entries["judge"] = {
            "source": judge_source,
            "file": str(judge_path),
            "exists": judge_path.is_file(),
            "note": (
                "api key is resolved at run time from the env var named in the provider JSON "
                "or an in-memory override for this run (e.g. a UI runtime key); "
                "no key value is recorded"
            ),
        }
    data["provider_selections"] = entries
    data["provider_selection"] = dict(entries["worker"])
    data["provider_file"] = entries["worker"]["file"]
    data["planner_provider_file"] = entries["planner"]["file"]
    data["worker_provider_file"] = entries["worker"]["file"]
    if judge_path is not None:
        data["judge_provider_file"] = str(judge_path)
    # Active per-profile overrides only (paths + existence; never base_url or key names).
    data["worker_profile_provider_files"] = {
        pid: str(path) for pid, (_, path) in chosen.worker_profiles.items()
    }
    data["worker_profile_provider_selections"] = {
        pid: {
            "source": source,
            "file": str(path),
            "exists": path.is_file(),
            "note": "api key is read from the env var named in the provider JSON at run time",
        }
        for pid, (source, path) in chosen.worker_profiles.items()
    }
    data["worker_profile_provider_overridden_by_cli"] = list(
        chosen.overridden_worker_profiles
    )
    if checklist is not None:
        data["checklist_pdf"] = checklist.summary()
    data["source"] = str(cfg.source)
    return data


# --------------------------------------------------------------------------- 러너
def _review_permissions(
    requests: tuple[Approval, ...],
    review_details: Mapping[str, Any] | None = None,
) -> bool | str:
    """Require an explicit terminal confirmation for each planner proposal batch."""
    if not sys.stdin.isatty():
        print("권한 승인에는 대화형 터미널이 필요합니다.", file=sys.stderr)
        return False
    if review_details is not None:
        print(json.dumps(review_details, ensure_ascii=True, indent=2), file=sys.stderr)
        for request in requests:
            print(
                json.dumps(
                    {
                        "tool": request.tool,
                        "method": request.method,
                        "url": request.url,
                        "max_calls": request.max_calls,
                    },
                    ensure_ascii=True,
                ),
                file=sys.stderr,
            )
    else:
        for request in requests:
            print(
                json.dumps(dataclasses.asdict(request), ensure_ascii=True, indent=2),
                file=sys.stderr,
            )
    print(
        "위 권한 요청을 승인합니까? [y/N] "
        if review_details is not None
        else "위 권한 요청을 승인합니까? (수정 신청: r) [y/r/N] ",
        end="",
        file=sys.stderr,
        flush=True,
    )
    try:
        answer = sys.stdin.readline().strip().lower()
        return "request_revision" if answer == "r" and review_details is None else answer == "y"
    except KeyboardInterrupt:
        return False


def _materialize_markdown_report(
    run_dir: Path, run_id: str, appendix: bytes = b""
) -> Path | None:
    """Write the published head Markdown report from run.sqlite3 to run_dir/report.md.

    The published bytes always come first and unchanged. `appendix` is text that is not part
    of the publication (the Layer 3 judge section) and is written after them.
    """
    db_path = run_dir / NAME
    if not db_path.is_file():
        return None
    try:
        markdown_bytes = RunDB(db_path).report(run_id, "markdown")
    except (OSError, sqlite3.Error, KeyError, ValueError):
        return None
    if appendix and not markdown_bytes.endswith(b"\n"):
        appendix = b"\n" + appendix
    target = run_dir / "report.md"
    if target.is_symlink():
        raise ConfigError(f"refusing to overwrite symlink: {target}")
    tmp_path = run_dir / f".report.{os.getpid()}.{uuid4().hex[:8]}.md.tmp"
    fd = os.open(tmp_path, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW, 0o600)
    try:
        with os.fdopen(fd, "wb") as stream:
            stream.write(markdown_bytes + appendix)
        os.replace(tmp_path, target)
    except Exception:
        try:
            tmp_path.unlink(missing_ok=True)
        except OSError:
            pass
        raise
    return target


def publish_post_run_judge(
    run_dir: Path, run_id: str, provider: Path | ModelConfig,
) -> dict[str, str]:
    """Publish the detached assessment and append its section to the materialized report."""
    from base_harness.judge_post_run import run_post_commit_judge

    judged = run_post_commit_judge(run_dir, run_id, provider)
    reports = {}
    if judged.json_path is not None and judged.markdown_path is not None:
        reports["judge_json"] = str(judged.json_path)
        reports["judge_markdown"] = str(judged.markdown_path)
    else:
        print(f"run-plan: Layer 3 judge unavailable ({judged.error})", file=sys.stderr)
    try:
        _materialize_markdown_report(
            run_dir, run_id, judged.section.encode("utf-8")
        )
    except (ConfigError, OSError) as exc:
        print(
            f"run-plan: Layer 3 judge section not written to report.md ({type(exc).__name__})",
            file=sys.stderr,
        )
    return reports


def _attach_post_run_judge(result: ExperimentResult, provider_file: Path) -> ExperimentResult:
    reports = publish_post_run_judge(result.run_dir, result.run_id, provider_file)
    return dataclasses.replace(result, reports={**result.reports, **reports})


def _run_lifecycle(
    manager: RunManager, spec: ObjectiveSpec, run_id: str, wait_timeout_s: float,
    documents: Mapping[str, bytes] | None = None,
) -> RunSnapshot:
    """Start the run and select the latest snapshot after a bounded cancellation wait."""
    manager.start_run(
        spec, run_id=run_id, background=True,
        **({"documents": documents} if documents is not None else {}),
    )
    return _await_lifecycle(manager, run_id, wait_timeout_s)


def _recover_lifecycle(
    manager: RunManager, spec: ObjectiveSpec, run_id: str, wait_timeout_s: float,
    recovery_binding: str,
) -> RunSnapshot:
    """ENH-06: continue a crashed run (`--resume-run`), then wait like `_run_lifecycle`."""
    manager.recover_run(run_id, spec, recovery_binding, background=True)
    return _await_lifecycle(manager, run_id, wait_timeout_s)


def _await_lifecycle(manager: RunManager, run_id: str, wait_timeout_s: float) -> RunSnapshot:
    try:
        return manager.wait(run_id, timeout_s=wait_timeout_s)
    except (TimeoutError, KeyboardInterrupt) as exc:
        with suppress(_CancellationClosed):
            manager.cancel_run(run_id, reason=f"{type(exc).__name__}: stop requested")
        try:
            return manager.wait(run_id, timeout_s=CANCEL_WAIT_TIMEOUT_S)
        except TimeoutError:
            # Cancellation is still settling. The caller reports this non-terminal snapshot.
            return manager.get_snapshot(run_id)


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


XSS_BROWSER_CLI_FLAG = "--enable-xss-browser"


def xss_browser_metadata(cfg: ExperimentConfig) -> dict[str, str]:
    """Spec metadata that binds an operator-declared xss_browser block to one run.

    The same keys the UI jobs server writes; every downstream gate (exact-origin browser
    policy, confirmed repeat-safe GETs, bounded observer, local signer server opt-in) reads
    only these keys, so a CLI run receives no wider capability than a UI run.
    """
    browser = cfg.xss_browser
    if browser is None:
        return {}
    return {
        "xss_browser": "enabled",
        "xss_repeat_safe_get": "confirmed",
        **(
            {"xss_customer_get_targets": json.dumps(list(browser.customer_target_urls))}
            if browser.customer_target_urls else {}
        ),
        "xss_static_paths": json.dumps(list(browser.static_paths)),
        "xss_repeat_safe_query_paths": json.dumps(
            [
                {"path": item.path, "parameter_names": list(item.parameter_names)}
                for item in browser.repeat_safe_query_paths
            ]
        ),
        "xss_external_static_origins": json.dumps(list(browser.external_static_origins)),
        **({"xss_local_signer_status": "enabled"} if browser.local_signer_status else {}),
        # Absent means exact: only an explicit operator opt-in widens to the target origin.
        **(
            {"xss_scope_mode": XSS_SCOPE_MODE_ORIGIN}
            if browser.scope_mode == XSS_SCOPE_MODE_ORIGIN else {}
        ),
    }


def cli_xss_browser_observer(
    cfg: ExperimentConfig, enabled: bool
) -> Callable[..., Any] | None:
    """The CLI browser observer, only when the experiment and the operator both opt in.

    Default off: an experiment with an xss_browser block still fails without the explicit CLI
    flag, and the flag without a block is a configuration error rather than a silent no-op.
    Checked before any provider, directory, server or thread exists.
    """
    if not enabled:
        if cfg.xss_browser is not None:
            raise ExperimentError(
                "xss_browser is UI-only unless the CLI run passes "
                f"{XSS_BROWSER_CLI_FLAG} to bind a browser observer"
            )
        return None
    if cfg.xss_browser is None:
        raise ExperimentError(f"{XSS_BROWSER_CLI_FLAG} requires an xss_browser block")
    if not cfg.scan_enabled("xss_proof"):
        raise ExperimentError(f"{XSS_BROWSER_CLI_FLAG} requires the xss_proof scan profile")
    if importlib.util.find_spec("playwright") is None:
        raise ExperimentError(f"{XSS_BROWSER_CLI_FLAG} requires Playwright to be installed")
    from base_harness.tools.builtin.xss.browser_runtime import playwright_browser_observer

    return playwright_browser_observer


# Liveness marker for the jobs UI (`run-jobs-server --cli-runs-dir`). While a run-plan process
# is alive it holds an exclusive flock on `<run_dir>/.run.lock`; the kernel drops the lock when
# the process exits for any reason (SIGKILL included), so a reader that can take the lock knows
# the writer is gone without PID files or PID-reuse races. The file itself is left in place.
RUN_LOCK_NAME = ".run.lock"


def _acquire_run_lock(run_dir: Path) -> int | None:
    """Hold the run's liveness lock; None when this platform or filesystem cannot provide one.

    The lock is taken on a private temporary name and only then hard-linked to `.run.lock`, so
    the published name never exists unlocked while the writer lives, and it is never unlinked
    or replaced: unlinking or swapping an flock file breaks inode identity for anyone holding
    or probing it. A lock that cannot be taken never fails the run; no `.run.lock` appears
    and the UI falls back to its legacy freshness check. An existing `.run.lock` (or anything
    else at that name) is left untouched.
    """
    if fcntl is None:
        return None
    path = run_dir / RUN_LOCK_NAME
    temp = run_dir / f"{RUN_LOCK_NAME}.{os.getpid()}.{uuid4().hex[:8]}.tmp"
    flags = (
        os.O_RDWR | os.O_CREAT | os.O_EXCL
        | getattr(os, "O_NOFOLLOW", 0) | getattr(os, "O_CLOEXEC", 0)
    )
    try:
        fd = os.open(temp, flags, 0o600)
    except OSError:
        return None
    try:
        try:
            fcntl.flock(fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
            os.link(temp, path)  # EEXIST: never clobber another lock file's identity
        except OSError:
            os.close(fd)
            return None
        return fd
    finally:
        # Only the private name goes; the published name keeps the same (locked) inode.
        with suppress(OSError):
            temp.unlink()


def _release_run_lock(fd: int | None) -> None:
    if fd is None:
        return
    # Unlock and close only: the 0-byte `.run.lock` stays, so its inode identity never changes.
    with suppress(OSError):
        fcntl.flock(fd, fcntl.LOCK_UN)
    with suppress(OSError):
        os.close(fd)


def run_experiment(
    cfg: ExperimentConfig,
    *,
    model: ModelClient | None = None,  # 테스트 전용 주입 지점(문서화하지 않는 비공개 용도)
    capture_model_exchanges: bool | None = None,
    out_dir: str | Path | None = None,
    provider_file: str | Path | None = None,
    planner_provider_file: str | Path | None = None,
    worker_provider_file: str | Path | None = None,
    judge_provider_file: str | Path | None = None,
    checklist_pdf: str | os.PathLike[str] | None = None,
    permission_reviewer: Callable[[tuple[Approval, ...]], bool] | None = None,
    auto_approve_in_scope: bool = False,
    documents: Mapping[str, bytes] | None = None,
    bola_operator_review_dir: str | Path | None = None,
    operator_review_prompt: Callable[[str], str] | None = None,
    bola_use_http_proxy: bool = False,
    bola_proxy_upstream_ca_file: str | Path | None = None,
    xss_browser_enabled: bool = False,
    resume_run: str | None = None,
    resume_check: bool = False,
) -> ExperimentResult:
    """실험을 끝까지 실행한다(매니저는 항상 finally에서 정리). 대상은 시작하지 않는다.

    모델은 provider JSON(`HarnessConfig.from_env(provider_file=...)`)에서만 온다. 모든 설정·
    provider 선택 검증은 어떤 스레드·네트워크 활동보다 먼저 끝난다.
    """
    if resume_run is not None:
        # ENH-06 (5.3): the same configuration, flags and environment rebuild the run; the
        # effective record is rendered again and only its digest is compared (row 15).
        if not re.fullmatch(r"[A-Za-z0-9][A-Za-z0-9_.-]{0,127}", resume_run):
            raise ExperimentError("--resume-run needs a run identifier")
        if documents or bola_operator_review_dir is not None:
            raise ExperimentError(
                "--resume-run does not take --document or --bola-operator-review-dir"
            )
    elif resume_check:
        raise ExperimentError("--resume-check needs --resume-run")
    cfg = apply_coverage_checks(cfg)
    xss_observer = cli_xss_browser_observer(cfg, xss_browser_enabled)
    require_oracle_profile(cfg)
    cfg = apply_contract_checks(cfg)
    # The checklist PDF is read, pinned and parsed here, before any provider, directory, server
    # or thread exists. It adds no criteria: the settlement below is the same with or without it.
    checklist = bind_checklist(cfg, checklist_pdf)
    cfg, auto_criteria = apply_auto_criteria(cfg)
    criteria_approval = auto_criteria_approval(cfg, auto_criteria)
    if (bola_use_http_proxy or bola_proxy_upstream_ca_file is not None) and (
        bola_operator_review_dir is None
    ):
        raise ExperimentError("BOLA proxy requires --bola-operator-review-dir")
    if bola_proxy_upstream_ca_file is not None and not bola_use_http_proxy:
        raise ExperimentError("BOLA upstream CA requires --bola-use-http-proxy")
    if (bola_use_http_proxy and cfg.oracle_settings() is not None
            and cfg.private_oracle is not None and "POST" in cfg.private_oracle.methods):
        # The proxy holds no approval for the oracle's POST requests: each call would spend
        # its approval and be refused, or spend an http_send approval mirrored to the proxy.
        raise ExperimentError(
            f"private_tools.{PENTEST_ORACLE_TOOL}.methods POST cannot run with "
            "--bola-use-http-proxy"
        )
    proxy_config = None
    ca_file = None
    if bola_use_http_proxy and bola_proxy_upstream_ca_file is not None:
        try:
            path = Path(bola_proxy_upstream_ca_file).expanduser().resolve(strict=True)
            if not path.is_file():
                raise ValueError("not a regular file")
            ssl.create_default_context(cafile=str(path))
            ca_file = str(path)
        except (OSError, ValueError, ssl.SSLError) as exc:
            raise ExperimentError(f"invalid BOLA upstream CA file: {exc}") from exc
    base_dir = Path(out_dir).expanduser().resolve() if out_dir is not None else cfg.output_dir
    selections = resolve_provider_selections(
        cfg,
        provider_file=provider_file,
        planner_provider_file=planner_provider_file,
        worker_provider_file=worker_provider_file,
        judge_provider_file=judge_provider_file,
    )
    try:
        unknown_selected = unknown_selected_profile_ids(cfg)
    except (OSError, ValueError) as exc:
        raise ExperimentError(
            f"{cfg.source}: $.worker_profiles: cannot load worker profiles: {exc}"
        ) from exc
    if unknown_selected:
        raise ExperimentError(
            f"{cfg.source}: $.worker_profiles: "
            f"unknown worker profile id(s): {', '.join(unknown_selected)}"
        )
    # 스냅샷에 없는 프로필 ID는 model 주입 여부와 무관하게, 어떤 디렉터리·설정 생성 전에 거부한다.
    try:
        unknown = unknown_worker_profile_ids(selections)
    except (OSError, ValueError) as exc:
        raise ExperimentError(
            f"{cfg.source}: $.worker_profile_provider_files: cannot load worker profiles: {exc}"
        ) from exc
    if unknown:
        raise ExperimentError(
            f"{cfg.source}: $.worker_profile_provider_files: "
            f"unknown worker profile id(s): {', '.join(unknown)}"
        )
    if _cli_path(provider_file) is not None:
        overridden = [
            f"{role}_provider_file"
            for role, cli_role in (
                ("planner", planner_provider_file),
                ("worker", worker_provider_file),
            )
            if getattr(cfg, f"{role}_provider_file") is not None and _cli_path(cli_role) is None
        ]
        if selections.overridden_worker_profiles and _cli_path(worker_provider_file) is None:
            overridden.append("worker_profile_provider_files")  # --provider-file만 준 경우
        if overridden:
            print(
                f"run-plan: --provider-file overrides {', '.join(overridden)} "
                "from the experiment JSON",
                file=sys.stderr,
            )
    if selections.overridden_worker_profiles and _cli_path(worker_provider_file) is not None:
        print(
            "run-plan: --worker-provider-file overrides worker_profile_provider_files "
            "from the experiment JSON",
            file=sys.stderr,
        )

    worker_auth: tuple[str, str, str] | None = None
    if cfg.auth_header is not None:
        value = read_experiment_env(cfg.auth_header.value_env)
        if not value or any(ord(char) < 32 or ord(char) > 126 for char in value):
            raise ExperimentError(
                f"{cfg.source}: $.auth_header.value_env: environment value is missing or invalid"
            )
        parts = urlsplit(cfg.target.base_url)
        origin = f"{parts.scheme}://{parts.netloc}"
        try:
            preflight = AuthContextStore()
            preflight.register(
                "experiment_auth", origin=origin, headers={cfg.auth_header.name: value}
            )
        except AuthContextError:
            raise ExperimentError(
                f"{cfg.source}: $.auth_header: invalid worker authentication"
            ) from None
        worker_auth = (cfg.auth_header.name, value, origin)

    # 1) 서버·스레드 이전에 모델/provider 선택을 확정한다(없으면 ConfigError, 대체 없음).
    # The judge provider is not loaded here: its credential is read only by the post-run
    # judge, so a missing or broken judge provider can never stop the run before settlement.
    base_config = (
        HarnessConfig() if model is not None else harness_config_for_selections(
            dataclasses.replace(selections, judge=("disabled", None))
        )
    )
    if bola_use_http_proxy:
        try:
            proxy_config = ProxyConfig(
                bind_host="127.0.0.1", bind_port=0, allow_non_loopback=False,
                upstream_ca_file=ca_file,
                # api_inventory accepts at most 1 MiB of text. The generic
                # 256 KiB proxy cap truncates ordinary JavaScript bundles.
                max_response_body_bytes=min(base_config.tools.max_response_bytes, 1_000_000),
            )
        except ProxyConfigError as exc:
            raise ExperimentError(f"invalid BOLA proxy configuration: {exc}") from exc
    if capture_model_exchanges is not None:
        base_config = dataclasses.replace(
            base_config, capture_model_exchanges=capture_model_exchanges
        )
    objective_secrets: set[str] = set()
    objective = _runtime_objective(
        cfg, cfg.target.base_url.rstrip("/"), secrets=objective_secrets,
    )
    sqlmap_approvals = tuple(
        Approval(
            approval_ref=f"EXPERIMENT-SQLMAP-{method}", tool="sqlmap_sqli_scan",
            method=method, url=cfg.private_sqlmap.approval_url,
            max_calls=cfg.private_sqlmap.max_calls,
        ) for method in cfg.private_sqlmap.methods
    ) if cfg.private_sqlmap is not None and cfg.scan_enabled("sqli_proof") else ()
    if (sqlmap_approvals and not auto_approve_in_scope
            and (permission_reviewer is None or not permission_reviewer(sqlmap_approvals))):
        raise ExperimentError("private sqlmap approval was not granted")
    oracle_approvals = cfg.oracle_approvals()
    if (oracle_approvals and not auto_approve_in_scope
            and (permission_reviewer is None or not permission_reviewer(oracle_approvals))):
        raise ExperimentError("private pentest_oracle approval was not granted")
    # The only child process before the run: nothing is created when it fails.
    require_ptai_install(cfg)
    run_id = resume_run if resume_run is not None else f"{cfg.name}-{uuid4().hex[:8]}"
    run_dir = base_dir / run_id
    record = effective_config(
        cfg,
        out_dir=out_dir,
        provider_file=provider_file,
        planner_provider_file=planner_provider_file,
        worker_provider_file=worker_provider_file,
        judge_provider_file=judge_provider_file,
        checklist=checklist,
    )
    if bola_operator_review_dir is not None:
        record["bola_operator_review"] = "interactive_exact_manifest"
    if bola_use_http_proxy:
        record["bola_proxy"] = {
            "bind_host": "127.0.0.1", "bind_port": "ephemeral",
            "upstream_ca_file": proxy_config.upstream_ca_file if proxy_config else None,
        }
    if auto_approve_in_scope:
        record["permission_approval"] = "auto_in_scope"
    elif permission_reviewer is not None:
        record["permission_approval"] = "interactive"
    else:
        record["permission_approval"] = "none"
    if criteria_approval:
        record["criteria_approval"] = criteria_approval
    if model is None:
        backfill_provider_models(record, base_config)
    effective_bytes = (
        json.dumps({**record, "run_id": run_id}, ensure_ascii=False, indent=2) + "\n"
    ).encode("utf-8")
    recovery_binding = hashlib.sha256(effective_bytes).hexdigest()
    if resume_run is not None and not run_dir.is_dir():
        raise ExperimentError(f"--resume-run: no run directory for {run_id}")
    # Owner-only whatever the umask: the run directory is where the archive and the judge
    # output are published, and nobody else may add or swap entries in it.
    run_dir.mkdir(mode=0o700, parents=True, exist_ok=True)
    review_session = None
    if bola_operator_review_dir is not None:
        from base_harness.bola_operator_cli import OperatorReviewSession

        try:
            review_session = OperatorReviewSession(
                Path(bola_operator_review_dir), run_dir, run_id,
                prompt=operator_review_prompt,
            )
        except (OSError, ValueError) as exc:
            raise ExperimentError(f"invalid BOLA operator review directory: {exc}") from exc
    effective_path = run_dir / EFFECTIVE_CONFIG_NAME
    # A recovery writes nothing before its admission (5.3): the record and catalogs are there.
    if resume_run is None:
        effective_path.write_bytes(effective_bytes)
    if cfg.contract_checks is not None and resume_run is None:
        # The canonical catalog text whose SHA-256 the contract rules pin, kept for replay.
        (run_dir / CONTRACT_CATALOG_FILE).write_text(
            cfg.contract_checks.canonical_text() + "\n", encoding="utf-8"
        )
    if checklist is not None and resume_run is None:
        # The parsed catalog whose digest the effective config records. The PDF is not copied.
        (run_dir / CHECKLIST_CATALOG_FILE).write_text(
            json.dumps(checklist.catalog.to_dict(), ensure_ascii=False, sort_keys=True,
                       separators=(",", ":")) + "\n",
            encoding="utf-8",
        )

    base_url, hosts = cfg.target.base_url.rstrip("/"), cfg.target.allowed_hosts
    if cfg.write_policy is not None:
        # The declared accounts are known only now, from the run's login credentials.
        try:
            check_write_policy_accounts(
                cfg.write_policy, target_base_url=cfg.target.base_url,
                account_origins={
                    credential_id: reference.origin
                    for credential_id, reference in base_config.login_credentials.items()
                },
            )
        except WritePolicyError as exc:
            raise ExperimentError(f"{cfg.source}: {exc}") from None
    harness_config = dataclasses.replace(
        base_config,
        loop=cfg.loop,
        tools=dataclasses.replace(base_config.tools, timeout_s=cfg.tool_timeout_s),
        policy=PolicyConfig(
            allowed_hosts=hosts, approvals=(*sqlmap_approvals, *oracle_approvals),
            write_policy=cfg.write_policy,
        ),
        log_dir=base_dir,
        file_download_profile=(
            cfg.file_download if cfg.scan_enabled("file_download_proof") else None
        ),
    )
    harness = Harness(
        harness_config, model=model,
        use_http_proxy=bola_use_http_proxy,
        proxy_config=proxy_config,
        private_sqlmap=(
            (cfg.private_sqlmap.executable, cfg.private_sqlmap.max_requests,
             cfg.private_sqlmap.timeout_s)
            if cfg.private_sqlmap is not None and cfg.scan_enabled("sqli_proof") else None
        ),
        private_oracle=cfg.oracle_settings(),
        llm_admission=cfg.llm_admission,
        passive_http_verify=cfg.passive_http_verify,
        auth_token_tamper=cfg.auth_token_tamper,
        # A scan-only selection is applied through spec metadata (scoped snapshot) instead.
        worker_profile_ids=cfg.worker_profiles if cfg.scan_profiles is None else None,
        worker_auth_header=worker_auth,
        objective_secrets=tuple(objective_secrets),
        operator_read_proof_provider=(
            review_session.read_proof if review_session is not None else None
        ),
        operator_post_review_provider=(
            review_session.post_book if review_session is not None else None
        ),
        operator_normal_flow_approval_provider=(
            review_session.normal_flow_provider if review_session is not None else None
        ),
        operator_family_source_reviewer=(
            review_session.family_source_reviewer if review_session is not None else None
        ),
        operator_family_source_pinner=(
            review_session.family_source_pinner if review_session is not None else None
        ),
        operator_family_role_provider=(
            review_session.family_role_provider if review_session is not None else None
        ),
        observed_post_source_pinner=(
            review_session.observed_post_source_pinner if review_session is not None else None
        ),
        operator_normal_preview_read_reviewer=(
            review_session.review_preview_read if review_session is not None else None
        ),
        operator_trusted_principal_binder=(
            review_session.trusted_principal_binder if review_session is not None else None
        ),
        operator_post_preview_bundle_provider=(
            review_session.post_preview_bundle_provider if review_session is not None else None
        ),
        contract_catalog=cfg.contract_checks,
        checklist_catalog=checklist.catalog if checklist is not None else None,
        frontier_coverage_gate=cfg.frontier_coverage_gate,
        bola_read_attestation=cfg.bola_read_attestation,
        xss_browser_observer=xss_observer,
    )
    spec = ObjectiveSpec(
        objective=objective,
        scope=ScopeSpec(
            allowed_hosts=hosts,
            target_urls=(
                cfg.xss_browser.target_urls
                if xss_observer is not None and cfg.xss_browser is not None
                else (f"{base_url}/",)
            ),
        ),
        constraints=cfg.constraints,
        metadata={
            "experiment": cfg.name,
            **(
                {"scan_profiles": encode_scan_profiles(cfg.scan_profiles)}
                if cfg.scan_profiles is not None else {}
            ),
            **(
                {PLANNER_GUIDANCE_METADATA_KEY: ",".join(cfg.planner_guidance)}
                if cfg.planner_guidance else {}
            ),
            **cfg.oracle_metadata(),
            **({"criteria_approval": criteria_approval} if criteria_approval else {}),
            **coverage_metadata(cfg),
            **(
                {FILE_DOWNLOAD_METADATA_KEY: FILE_DOWNLOAD_METADATA_VALUE}
                if cfg.file_download is not None and cfg.scan_enabled("file_download_proof")
                else {}
            ),
            **({"declared_auth_header": cfg.auth_header.name,
                "auth_header_status": "declared_only"} if cfg.auth_header else {}),
            **(xss_browser_metadata(cfg) if xss_observer is not None else {}),
        },
        criteria=cfg.criteria,
    )
    reviewer = (lambda _requests: True) if auto_approve_in_scope else permission_reviewer
    # ENH-06 (5.1): the manager owns the liveness lock now. It takes `.run.lock` before it
    # creates run.sqlite3 and releases it after the run's last archive write.
    manager = harness.create_manager(
        out_dir=base_dir,
        permission_reviewer=reviewer,
        permission_approval_mode="auto_in_scope" if auto_approve_in_scope else "interactive",
    )
    try:
        if resume_check:
            check = manager.recovery_preflight(run_id, spec, recovery_binding)
            return ExperimentResult(
                run_id=run_id, run_dir=run_dir, objective_outcome=None,
                exit_code=0 if check["recoverable"] else CONFIG_ERROR_EXIT,
                status="recovery_check", stop_reason=str(check["code"]),
                effective_config_path=effective_path, events_path="", reports={},
                target_base_url=base_url, recovery=check,
            )
        try:
            if resume_run is not None:
                snapshot = _recover_lifecycle(
                    manager, spec, run_id, cfg.wait_timeout_s, recovery_binding
                )
            else:
                # The effective record's digest binds the run's checkpoint store (3.6). A manager
                # without the hook (a test double) starts the run without a store.
                bind = getattr(manager, "bind_recovery", None)
                if callable(bind):
                    bind(run_id, recovery_binding)
                snapshot = _run_lifecycle(manager, spec, run_id, cfg.wait_timeout_s, documents)
        except RecoveryRefused as exc:
            raise ExperimentError(f"recovery refused: {exc.code}") from None
        result = manager.get_result(run_id)
        outcome = result.objective_outcome if result is not None else None
        artifacts = manager.get_artifacts(run_id)
        reports = dict(artifacts.get("reports", {}) or {})
        markdown_path = _materialize_markdown_report(run_dir, run_id)
        if markdown_path is not None:
            reports["markdown"] = str(markdown_path)
        experiment = ExperimentResult(
            run_id=run_id,
            run_dir=run_dir,
            objective_outcome=outcome,
            exit_code=objective_exit_code(outcome),
            status=snapshot.status.value,
            stop_reason=result.stop_reason.value if result is not None else "",
            effective_config_path=effective_path,
            events_path=str(artifacts.get("events_path", "")),
            reports=reports,
            target_base_url=base_url,
            settlement=result.settlement if result else None,
        )
    finally:
        try:
            manager.shutdown()
        finally:
            harness.close()
    # Layer 3 is opt-in and post-commit: the archive is closed, and nothing below alters it,
    # the settlement, the outcome or the exit code.
    judge_provider = selections.judge[1]
    if judge_provider is not None:
        from base_harness.judge_post_run import should_run_post_run_judge

        if should_run_post_run_judge(result, judge_provider):
            experiment = _attach_post_run_judge(experiment, judge_provider)
    return experiment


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


def _write_new_json(output: Path, data: bytes) -> None:
    # Publish only a complete file. link() fails atomically for any existing destination.
    with tempfile.NamedTemporaryFile(dir=output.parent) as temporary:
        temporary.write(data)
        temporary.flush()
        os.link(temporary.name, output)


def _criteria_error(code: str, message: str) -> int:
    print(f"{code}: {message}", file=sys.stderr)
    return CONFIG_ERROR_EXIT


def _draft_or_adopt_criteria(config: Path, output: Path, proposal: Path | None) -> int:
    try:
        source = config.expanduser().resolve()
        raw = source.read_bytes()
        data = _parse_experiment_json(source, raw.decode("utf-8"))
        cfg = _validate_experiment(source, data)
    except (OSError, ConfigError, ValueError, OverflowError, RuntimeError) as exc:
        return _criteria_error("invalid_config", str(exc))

    if "criteria" in data:
        return _criteria_error("criteria_already_present", "the source has explicit criteria")
    if cfg.objective != _INVENTORY_OBJECTIVE:
        return _criteria_error(
            "unrepresentable", f"supported objective: {_INVENTORY_OBJECTIVE}"
        )

    criteria = _inventory_criteria()
    draft = {
        "schema_version": "criteria-proposal-1",
        "template": "evidence-inventory-v1",
        "source_sha256": digest(raw),
        "objective": cfg.objective,
        "scope": (
            "Requires at least one snapshot ID from this run. "
            "Snapshot content, coverage and findings are outside this criterion."
        ),
        "criteria": criteria,
    }
    payload = (json.dumps(draft, indent=2) + "\n").encode("utf-8")
    status = "proposed"
    if proposal is not None:
        try:
            with proposal.expanduser().open("rb") as stream:
                matches = stream.read(len(payload) + 1) == payload
        except (OSError, RuntimeError) as exc:
            return _criteria_error("invalid_proposal", str(exc))
        if not matches:
            return _criteria_error(
                "invalid_proposal", "the proposal differs from a fresh draft for this source"
            )
        payload = (json.dumps({**data, "criteria": criteria}, indent=2) + "\n").encode("utf-8")
        status = "adopted"

    try:
        output = output.expanduser()
        directory = output.parent.resolve()
        if proposal is not None and directory != source.parent:
            return _criteria_error("invalid_output", "use the source config's directory")
        output = directory / output.name
    except (OSError, RuntimeError) as exc:
        return _criteria_error("invalid_output", str(exc))
    try:
        _write_new_json(output, payload)
    except FileExistsError:
        return _criteria_error("output_exists", str(output))
    except OSError as exc:
        return _criteria_error("output_error", str(exc))
    print(f"{status}: {output}")
    return 0


# --------------------------------------------------------------------------- CLI
def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="run-plan", description="experiment-1 JSON 설정 검증/실행"
    )
    sub = parser.add_subparsers(dest="command", required=True)
    auth = sub.add_parser("auth", help="Manage local OpenAI credentials")
    auth_commands = auth.add_subparsers(dest="auth_command", required=True)
    login = auth_commands.add_parser(
        "openai-login", help="Sign in with ChatGPT and save the OAuth credentials locally"
    )
    login.add_argument(
        "--no-browser", action="store_true", help="Print the sign-in address without opening it"
    )
    login.add_argument(
        "--port", type=int, default=None, metavar="N",
        help="Loopback callback port (default: 1455, or any free port if it is taken)",
    )
    auth_commands.add_parser("openai-status", help="Show local OAuth credential status")
    logout = auth_commands.add_parser(
        "openai-logout", help="End the ChatGPT session and clear its local tokens"
    )
    logout.add_argument(
        "--forget-registration", action="store_true",
        help="Also drop the issued client ID, so the next login registers anew "
        "(use to switch ChatGPT account or workspace)",
    )
    status = sub.add_parser("status", help="Read a settled run without starting any work")
    status.add_argument("run_dir", type=Path)
    propose = sub.add_parser("propose-criteria", help="Draft offline structural reporting criteria")
    adopt = sub.add_parser(
        "adopt-criteria", help="Copy reviewed criteria to a new experiment config"
    )
    for command in (propose, adopt):
        command.add_argument("config", type=Path, metavar="SOURCE")
        command.add_argument("--output", type=Path, required=True)
    adopt.add_argument("proposal", type=Path, metavar="PROPOSAL")
    for name, help_ in (
        ("check", "검증하고 유효 설정만 출력(모델·네트워크·서버 없음)"),
        ("run", "live 실험을 실행(provider 필요)"),
    ):
        p = sub.add_parser(name, help=help_)
        p.add_argument("config", type=Path, help="experiments/*.json")
        p.add_argument("--provider-file", help=("provider-1 JSON (JSON provider_file보다 우선; "
                  "JSON worker_profile_provider_files 전체를 무효화)"))
        p.add_argument(
            "--planner-provider-file", help="planner 전용 provider JSON (--provider-file보다 우선)"
        )
        p.add_argument(
            "--worker-provider-file", help=("worker 전용 provider JSON (--provider-file보다 우선; "
                  "JSON worker_profile_provider_files 전체를 무효화)")
        )
        p.add_argument(
            "--judge-provider-file", help=("Layer 3 judge 전용 provider JSON (JSON "
                  "judge_provider_file보다 우선; 다른 provider 옵션은 judge를 바꾸지 않음)")
        )
        p.add_argument(
            "--checklist-pdf", default=None, metavar="PDF",
            help=("점검 기준표 PDF (JSON checklist_pdf보다 우선; 쓰인 경로 그대로 열며 "
                  "심볼릭 링크·'..'·'~'는 거부; 환경 변수 없음)"),
        )
        p.add_argument("--out-dir", type=Path, help="output.dir 덮어쓰기(CWD 기준)")
        p.add_argument(
            "--llm-admission", choices=LLM_ADMISSION_MODES, default=None,
            help=("검증기가 증명하지 않은 판정의 반영 방식 (JSON llm_admission보다 우선; "
                  "private_tools.pentest_oracle 선언 시 JSON이나 이 옵션으로 명시; "
                  "환경 변수 없음)"),
        )
        p.add_argument(
            "--context-mode", choices=CONTEXT_MODES, default=None,
            help=("플래너·워커 컨텍스트 구성 방식 (JSON budgets.context_mode보다 우선; "
                  "생략 시 JSON 값 또는 legacy; 환경 변수 없음)"),
        )
        p.add_argument(
            "--pentest-oracle-python", default=None, metavar="PATH",
            help=("ptai가 설치된 Python 인터프리터의 절대 경로 (JSON "
                  "private_tools.pentest_oracle.python보다 우선; PATH 탐색·'~'·환경 변수 없음)"),
        )
        if name == "run":
            p.add_argument(
                "--resume-run", default=None, metavar="RUN_ID",
                help=("continue a crashed run from its last round checkpoint (ENH-06); the same "
                      "config, flags and environment must rebuild the same effective record"),
            )
            p.add_argument(
                "--resume-check", action="store_true",
                help="with --resume-run: print whether the run is recoverable and write nothing",
            )
            p.add_argument(
                "--document", action="append", default=[], metavar="ID=PATH",
                help="pin UTF-8 input for document intents (max 20, 1 MiB each)",
            )
            p.add_argument(
                "--auto-approve-in-scope",
                action="store_true",
                help="allowed_hosts 안의 유효한 HTTP 권한 요청을 자동 승인",
            )
            p.add_argument(
                "--bola-operator-review-dir", type=Path, metavar="DIR",
                help=("BOLA 운영자 검토용 실행별 비공개 패킷 디렉터리; "
                      "명시한 경우에만 각 증거 파일 SHA-256을 대화형으로 확인"),
            )
            p.add_argument(
                "--bola-use-http-proxy", action="store_true",
                help="BOLA 영수증을 위해 로컬 루프백 HTTP 프록시 사용(운영자 검토 옵션 필요)",
            )
            p.add_argument(
                "--bola-proxy-upstream-ca-file", type=Path, metavar="PEM",
                help="로컬 프록시의 업스트림 HTTPS 검증용 PEM CA 파일",
            )
            p.add_argument(
                XSS_BROWSER_CLI_FLAG, action="store_true", dest="enable_xss_browser",
                help=("실험의 xss_browser 블록을 이 CLI 실행에 바인딩해 Playwright 브라우저 "
                      "관찰을 허용(기본 꺼짐; 반복 안전 GET 확인과 정확한 대상 범위 검사는 동일)"),
            )
    return parser


def _warn_unknown_worker_profiles(cfg: ExperimentConfig, **cli: Any) -> None:
    """check 전용 경고(종료 코드·stdout 불변). 프로필 맵이 없으면 스냅샷을 읽지 않는다."""
    try:
        unknown = (
            *unknown_worker_profile_ids(resolve_provider_selections(cfg, **cli)),
            *unknown_selected_profile_ids(cfg),
        )
    except (OSError, ValueError) as exc:
        print(f"run-plan: warning: cannot load worker profiles: {exc}", file=sys.stderr)
        return
    if unknown:
        print(
            f"run-plan: warning: unknown worker profile id(s): {', '.join(unknown)} "
            "(run will be rejected)",
            file=sys.stderr,
        )


def main(argv: Sequence[str] | None = None) -> int:
    args = build_parser().parse_args(argv)
    if args.command == "auth":
        from base_harness.model import openai_oauth

        try:
            if args.auth_command == "openai-login":
                openai_oauth.login(open_browser=not args.no_browser, port=args.port)
                print("Signed in with ChatGPT.")
            elif args.auth_command == "openai-status":
                print(json.dumps(openai_oauth.credential_status()))
            elif openai_oauth.logout(forget_registration=args.forget_registration):
                print("Signed out.")
            else:
                print(
                    "Signed out locally, but OpenAI did not confirm ending the session. "
                    "Disconnect the app in ChatGPT Settings to be sure."
                )
            return 0
        except openai_oauth.OAuthError as exc:
            print(str(exc), file=sys.stderr)
            return CONFIG_ERROR_EXIT
        except KeyboardInterrupt:
            print("Cancelled; nothing was saved.", file=sys.stderr)
            return 130
    if args.command in ("propose-criteria", "adopt-criteria"):
        try:
            return _draft_or_adopt_criteria(
                args.config, args.output, getattr(args, "proposal", None)
            )
        except KeyboardInterrupt:
            print("interrupted: criteria preparation cancelled", file=sys.stderr)
            return 130
    if args.command == "status":
        from base_harness.errors import RevisionReadError

        try:
            directory = args.run_dir.resolve()
            database = directory / NAME if directory.is_dir() else directory
            archive = RunDB(database)
            decision = archive.outcome(archive.run_id())
            if decision is None:
                raise ValueError("no published decision")
            code = objective_exit_code(ObjectiveOutcome(decision["objective_outcome"]))
            print(json.dumps(decision, ensure_ascii=True))
            return code
        except (sqlite3.Error, ValueError, KeyError, TypeError, RevisionReadError) as exc:
            print(f"error: {exc}", file=sys.stderr)
            return CONFIG_ERROR_EXIT
    try:
        cfg = load_experiment(
            args.config,
            llm_admission=args.llm_admission,
            pentest_oracle_python=args.pentest_oracle_python,
            context_mode=args.context_mode,
        )
        if args.command == "check":
            require_oracle_profile(cfg)
            _warn_unknown_worker_profiles(
                cfg,
                provider_file=args.provider_file,
                planner_provider_file=args.planner_provider_file,
                worker_provider_file=args.worker_provider_file,
                judge_provider_file=args.judge_provider_file,
            )
            print(
                json.dumps(
                    effective_config(
                        cfg,
                        out_dir=args.out_dir,
                        provider_file=args.provider_file,
                        planner_provider_file=args.planner_provider_file,
                        worker_provider_file=args.worker_provider_file,
                        judge_provider_file=args.judge_provider_file,
                        checklist=bind_checklist(cfg, args.checklist_pdf),
                    ),
                    ensure_ascii=False,
                    indent=2,
                )
            )
            return 0
        documents: dict[str, bytes] = {}
        for entry in args.document:
            identifier, separator, raw_path = entry.partition("=")
            if (not separator or not re.fullmatch(r"[A-Za-z0-9_-]{1,64}", identifier)
                    or not raw_path or identifier in documents or len(documents) >= 20):
                raise ConfigError("--document must use unique ID=PATH (max 20)")
            try:
                path = Path(raw_path).expanduser()
                if path.stat().st_size > 1 << 20:
                    raise ConfigError("--document exceeds 1 MiB")
                data = path.read_bytes()
                data.decode("utf-8")
            except (OSError, UnicodeDecodeError) as exc:
                raise ConfigError(f"invalid --document {identifier}: {exc}") from exc
            if len(data) > 1 << 20:
                raise ConfigError("--document exceeds 1 MiB")
            documents[identifier] = data
        result = run_experiment(
            cfg,
            out_dir=args.out_dir,
            provider_file=args.provider_file,
            planner_provider_file=args.planner_provider_file,
            worker_provider_file=args.worker_provider_file,
            judge_provider_file=args.judge_provider_file,
            checklist_pdf=args.checklist_pdf,
            permission_reviewer=_review_permissions,
            auto_approve_in_scope=args.auto_approve_in_scope,
            documents=documents or None,
            bola_operator_review_dir=args.bola_operator_review_dir,
            bola_use_http_proxy=args.bola_use_http_proxy,
            bola_proxy_upstream_ca_file=args.bola_proxy_upstream_ca_file,
            xss_browser_enabled=args.enable_xss_browser,
            resume_run=args.resume_run,
            resume_check=args.resume_check,
        )
    except ConfigError as exc:
        print(f"error: {exc}", file=sys.stderr)
        return CONFIG_ERROR_EXIT
    if result.recovery is not None:
        print(json.dumps(dict(result.recovery), ensure_ascii=True, sort_keys=True))
        return result.exit_code
    outcome = result.objective_outcome.value if result.objective_outcome else "none"
    print(f"run_id={result.run_id} status={result.status} stop_reason={result.stop_reason}")
    print(f"objective_outcome={outcome} exit_code={result.exit_code}")
    if result.settlement:
        print(f"decision_id={result.settlement['id']} assessment={result.settlement['assessment']}")
    print(f"run_dir={result.run_dir}")
    print(f"effective_config={result.effective_config_path}")
    print(f"events={result.events_path}")
    if markdown_report := result.reports.get("markdown"):
        print(f"report_md={markdown_report}")
    if judge_report := result.reports.get("judge_markdown"):
        print(f"judge_md={judge_report}")
    return result.exit_code


if __name__ == "__main__":
    raise SystemExit(main())
