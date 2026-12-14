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
import dataclasses
import hashlib
import importlib.util
import json
import os
import re
import signal
import sqlite3
import ssl
import sys
import tempfile
import threading
from collections.abc import Callable, Mapping, Sequence
from contextlib import suppress
from pathlib import Path
from typing import Any
from urllib.parse import urlsplit
from uuid import uuid4

from base_harness.app import Harness
from base_harness.config import (
    Approval,
    HarnessConfig,
    ModelConfig,
    PolicyConfig,
    read_experiment_env,
)
from base_harness.engine.checkpoint import RecoveryRefused
from base_harness.engine.manager import RunManager
from base_harness.errors import ConfigError, _CancellationClosed
from base_harness.experiment_io import _kind as _kind
from base_harness.experiment_io import _no_duplicates as _no_duplicates
from base_harness.experiment_io import _parse_experiment_json, load_experiment
from base_harness.experiment_io import _read_experiment as _read_experiment
from base_harness.experiment_io import _Reader as _Reader
from base_harness.experiment_io import _reject_constant as _reject_constant
from base_harness.experiment_io import load_experiment_snapshot as load_experiment_snapshot
from base_harness.experiment_options import (
    _INVENTORY_OBJECTIVE,
    CONTRACT_CATALOG_FILE,
    _inventory_criteria,
    apply_auto_criteria,
    apply_contract_checks,
    apply_coverage_checks,
    auto_criteria_approval,
    bind_checklist,
    coverage_metadata,
    require_oracle_profile,
    require_ptai_install,
    unknown_selected_profile_ids,
)
from base_harness.experiment_options import COVERAGE_CHECKS_APPROVAL as COVERAGE_CHECKS_APPROVAL
from base_harness.experiment_options import _file_download_criteria as _file_download_criteria
from base_harness.experiment_options import _require_installed_profile as _require_installed_profile
from base_harness.experiment_providers import ProviderSelections as ProviderSelections
from base_harness.experiment_providers import (
    _cli_path,
    harness_config_for_selections,
    resolve_provider_selections,
    unknown_worker_profile_ids,
)
from base_harness.experiment_providers import select_declared_routes as select_declared_routes
from base_harness.experiment_record import (
    EFFECTIVE_CONFIG_NAME,
    backfill_provider_models,
    effective_config,
)
from base_harness.experiment_record import _record_model as _record_model
from base_harness.experiment_types import _CATALOG_TARGETS as _CATALOG_TARGETS
from base_harness.experiment_types import _PUBLIC_TARGETS as _PUBLIC_TARGETS
from base_harness.experiment_types import (
    CHECKLIST_CATALOG_FILE,
    XSS_SCOPE_MODE_ORIGIN,
    ExperimentConfig,
    ExperimentError,
    ExperimentResult,
)
from base_harness.experiment_types import CHECKLIST_TARGET_KINDS as CHECKLIST_TARGET_KINDS
from base_harness.experiment_types import ORACLE_PROFILE_ID as ORACLE_PROFILE_ID
from base_harness.experiment_types import SCHEMA_VERSION as SCHEMA_VERSION
from base_harness.experiment_types import XSS_SCOPE_MODE_EXACT as XSS_SCOPE_MODE_EXACT
from base_harness.experiment_types import XSS_SCOPE_MODES as XSS_SCOPE_MODES
from base_harness.experiment_types import AuthHeaderDeclaration as AuthHeaderDeclaration
from base_harness.experiment_types import BoundChecklist as BoundChecklist
from base_harness.experiment_types import ChecklistPdfSpec as ChecklistPdfSpec
from base_harness.experiment_types import PrivateOracleConfig as PrivateOracleConfig
from base_harness.experiment_types import PrivateSqlmapConfig as PrivateSqlmapConfig
from base_harness.experiment_types import TargetConfig as TargetConfig
from base_harness.experiment_types import XssBrowserConfig as XssBrowserConfig
from base_harness.experiment_types import XssBrowserQueryPath as XssBrowserQueryPath
from base_harness.experiment_types import checklist_path_parts as checklist_path_parts
from base_harness.experiment_validation import _BUDGET_RANGES as _BUDGET_RANGES
from base_harness.experiment_validation import _COVERAGE_CHECKS as _COVERAGE_CHECKS
from base_harness.experiment_validation import _LOOP_RANGES as _LOOP_RANGES
from base_harness.experiment_validation import _NAME_RE as _NAME_RE
from base_harness.experiment_validation import _NULLABLE_TIMES as _NULLABLE_TIMES
from base_harness.experiment_validation import _SQLI_COVERAGE_CHECK as _SQLI_COVERAGE_CHECK
from base_harness.experiment_validation import _TIME_FIELDS as _TIME_FIELDS
from base_harness.experiment_validation import _TIME_MAX_S as _TIME_MAX_S
from base_harness.experiment_validation import (
    MAX_WORKER_PROFILE_PROVIDERS as MAX_WORKER_PROFILE_PROVIDERS,
)
from base_harness.experiment_validation import WAIT_GRACE_S as WAIT_GRACE_S
from base_harness.experiment_validation import _approval_url as _approval_url
from base_harness.experiment_validation import (
    _expand_group_provider_files as _expand_group_provider_files,
)
from base_harness.experiment_validation import _load_auth_token_tamper as _load_auth_token_tamper
from base_harness.experiment_validation import _load_checklist_spec as _load_checklist_spec
from base_harness.experiment_validation import _load_contract_checks as _load_contract_checks
from base_harness.experiment_validation import _load_coverage_checks as _load_coverage_checks
from base_harness.experiment_validation import (
    _load_frontier_coverage_gate as _load_frontier_coverage_gate,
)
from base_harness.experiment_validation import _load_planner_guidance as _load_planner_guidance
from base_harness.experiment_validation import _load_private_oracle as _load_private_oracle
from base_harness.experiment_validation import _load_target as _load_target
from base_harness.experiment_validation import (
    _load_worker_profile_provider_files as _load_worker_profile_provider_files,
)
from base_harness.experiment_validation import _load_worker_profiles as _load_worker_profiles
from base_harness.experiment_validation import _load_xss_browser as _load_xss_browser
from base_harness.experiment_validation import _resolve as _resolve
from base_harness.experiment_validation import _validate_experiment
from base_harness.planner.iterative import (
    FILE_DOWNLOAD_METADATA_KEY,
    FILE_DOWNLOAD_METADATA_VALUE,
)
from base_harness.policy.write_policy import (
    WritePolicyError,
    check_write_policy_accounts,
)
from base_harness.protocols import ModelClient
from base_harness.run_db import NAME, RunDB
from base_harness.scan_selection import (
    encode_scan_profiles,
    selected_objective,
)
from base_harness.settlement import digest
from base_harness.tools.auth import AuthContextError, AuthContextStore
from base_harness.traffic.proxy import ProxyConfig, ProxyConfigError
from base_harness.types import (
    CONTEXT_MODES,
    LLM_ADMISSION_MODES,
    PLANNER_GUIDANCE_METADATA_KEY,
    ObjectiveOutcome,
    ObjectiveSpec,
    RunSnapshot,
    ScopeSpec,
    objective_exit_code,
)
from base_harness.worker_profiles import PENTEST_ORACLE_TOOL, SANDBOX_PROXY_PROFILE_IDS

CONFIG_ERROR_EXIT = 64  # 설정 오류(EX_USAGE). argparse 사용법 오류는 2, 목표 INCOMPLETE도 2다.
_PLACEHOLDER = "{base_url}"
_ENV_PLACEHOLDER = re.compile(r"\{\{ENV:([A-Z][A-Z0-9_]*)\}\}")
CANCEL_WAIT_TIMEOUT_S = 15.0  # 취소 요청 후 정상 종료를 추가로 기다리는 상한(초)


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
    install_sigterm = (
        threading.current_thread() is threading.main_thread()
        and hasattr(signal, "SIGTERM")
    )
    prev_sigterm = None
    if install_sigterm:
        def _on_sigterm(_signum: int, _frame: Any) -> None:
            raise KeyboardInterrupt("SIGTERM: stop requested")

        prev_sigterm = signal.getsignal(signal.SIGTERM)
        signal.signal(signal.SIGTERM, _on_sigterm)
    try:
        return manager.wait(run_id, timeout_s=wait_timeout_s)
    except (TimeoutError, KeyboardInterrupt) as exc:
        reason = str(exc) if isinstance(exc, KeyboardInterrupt) and str(exc) else (
            f"{type(exc).__name__}: stop requested"
        )
        with suppress(_CancellationClosed):
            manager.cancel_run(run_id, reason=reason)
        try:
            return manager.wait(run_id, timeout_s=CANCEL_WAIT_TIMEOUT_S)
        except (TimeoutError, KeyboardInterrupt):
            # Cancellation is still settling. The caller reports this non-terminal snapshot.
            return manager.get_snapshot(run_id)
    finally:
        if install_sigterm and prev_sigterm is not None:
            signal.signal(signal.SIGTERM, prev_sigterm)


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
    judge_on_cancel: bool = False,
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
    oracle_cfg = cfg.oracle_settings()
    has_post_oracle = oracle_cfg is not None and any(
        m.upper() != "GET" for m in oracle_cfg.methods
    )
    needs_sandbox_proxy = (
        cfg.worker_profiles is not None
        and any(p in SANDBOX_PROXY_PROFILE_IDS for p in cfg.worker_profiles)
    ) or (
        not has_post_oracle
        and (
            cfg.worker_profiles is None
            or any(p in {"general", "group:recon_auth"} for p in cfg.worker_profiles)
        )
    )
    use_http_proxy = bola_use_http_proxy or needs_sandbox_proxy
    if use_http_proxy:
        try:
            proxy_config = ProxyConfig(
                bind_host="127.0.0.1", bind_port=0, allow_non_loopback=False,
                upstream_ca_file=ca_file,
                # api_inventory accepts at most 1 MiB of text. The generic
                # 256 KiB proxy cap truncates ordinary JavaScript bundles.
                max_response_body_bytes=min(base_config.tools.max_response_bytes, 1_000_000),
                allow_sandbox_in_scope_post=bool(needs_sandbox_proxy and auto_approve_in_scope),
            )
        except ProxyConfigError as exc:
            raise ExperimentError(f"invalid HTTP proxy configuration: {exc}") from exc
    if capture_model_exchanges is not None:
        base_config = dataclasses.replace(
            base_config, capture_model_exchanges=capture_model_exchanges
        )
    objective_secrets: set[str] = set()
    objective = _runtime_objective(
        cfg, cfg.target.base_url.rstrip("/"), secrets=objective_secrets,
    )
    # private_tools.sqlmap_sqli_scan is attached by the experiment, outside profile files.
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
    elif needs_sandbox_proxy:
        record["sandbox_proxy"] = {
            "bind_host": "127.0.0.1", "bind_port": "ephemeral",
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
        use_http_proxy=use_http_proxy,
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
        **cfg.objective_options(),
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

        if should_run_post_run_judge(result, judge_provider, allow_cancelled=judge_on_cancel):
            experiment = _attach_post_run_judge(experiment, judge_provider)
    return experiment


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
            p.add_argument(
                "--judge-on-cancel", action="store_true", default=False,
                help=("SIGINT/SIGTERM 등으로 정상 취소·게시된 런에도 기록된 근거가 있으면 "
                      "Detached Layer 3 Judge를 실행(기본 꺼짐)"),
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
            judge_on_cancel=args.judge_on_cancel,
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
