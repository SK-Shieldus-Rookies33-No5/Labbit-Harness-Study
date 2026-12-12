"""역할별 제공자 경로 선택과 실행 설정 구성."""

from __future__ import annotations

import dataclasses
from collections.abc import Mapping
from dataclasses import dataclass
from pathlib import Path
from types import MappingProxyType
from typing import Any

from base_harness import worker_profiles
from base_harness.config import HarnessConfig
from base_harness.experiment_types import ExperimentConfig


def _cli_path(value: str | Path | None) -> Path | None:
    if value is None or not str(value).strip():
        return None
    return Path(value).expanduser().resolve()


def select_declared_routes[T](
    *, provider_file: T | None, planner_provider_file: T | None, worker_provider_file: T | None,
) -> dict[str, T | None]:
    """Prefer each role's declaration over the common one without resolving paths."""
    return {
        "planner": planner_provider_file if planner_provider_file is not None else provider_file,
        "worker": worker_provider_file if worker_provider_file is not None else provider_file,
    }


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
    role_cli = select_declared_routes(
        provider_file=shared_cli,
        planner_provider_file=_cli_path(planner_provider_file),
        worker_provider_file=_cli_path(worker_provider_file),
    )
    role_cfg = select_declared_routes(
        provider_file=cfg.provider_file,
        planner_provider_file=cfg.planner_provider_file,
        worker_provider_file=cfg.worker_provider_file,
    )
    selections: dict[str, tuple[str, Path | None]] = {}
    for role in ("planner", "worker"):
        if role_cli[role] is not None:
            selections[role] = ("cli", role_cli[role])
        elif role_cfg[role] is not None:
            selections[role] = ("config", role_cfg[role])
        else:
            selections[role] = ("env", None)
    judge_cli = _cli_path(judge_provider_file)
    judge: tuple[str, Path | None] = (
        ("cli", judge_cli) if judge_cli is not None
        else ("config", cfg.judge_provider_file) if cfg.judge_provider_file is not None
        else ("disabled", None)
    )
    declared = sorted(cfg.worker_profile_provider_files.items())
    if role_cli["worker"] is not None:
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
