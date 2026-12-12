"""비밀값을 제외한 유효 설정 기록과 모델 정보 보완."""

from __future__ import annotations

from pathlib import Path
from typing import Any

from base_harness.config import (
    HarnessConfig,
    ModelConfig,
)
from base_harness.experiment_providers import resolve_provider_selections
from base_harness.experiment_types import BoundChecklist, ExperimentConfig

EFFECTIVE_CONFIG_NAME = "experiment.effective.json"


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
