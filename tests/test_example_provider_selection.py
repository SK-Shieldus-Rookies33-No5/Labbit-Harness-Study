"""Examples select their model only through a provider-1 JSON (flag > LLM_PROVIDER_FILE)."""

from __future__ import annotations

import importlib.util
import json
import re
import sys
from pathlib import Path
from types import ModuleType
from typing import Any

import pytest

from base_harness.config import (
    LEGACY_MODEL_ENV,
    ConfigError,
    HarnessConfig,
    load_model_config,
)

ROOT = Path(__file__).resolve().parent.parent
EXAMPLES = ROOT / "examples"
KEY = "dummy-example-key"


class Stop(Exception):
    """Raised by fakes right after the effective config was captured."""


@pytest.fixture(autouse=True)
def isolated(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.syspath_prepend(str(EXAMPLES))
    monkeypatch.setattr("base_harness.config.load_dotenv", lambda *a, **k: False)
    for name in (*LEGACY_MODEL_ENV, "LLM_PROVIDER_FILE"):
        monkeypatch.delenv(name, raising=False)
    monkeypatch.setenv("BASALT_API_KEY", KEY)


def load_example(name: str) -> ModuleType:
    spec = importlib.util.spec_from_file_location(f"{name}_example_test", EXAMPLES / f"{name}.py")
    assert spec is not None and spec.loader is not None
    module = importlib.util.module_from_spec(spec)
    sys.modules[spec.name] = module
    try:
        spec.loader.exec_module(module)
    finally:
        sys.modules.pop(spec.name, None)
    return module


def provider(path: Path, model: str, **extra: Any) -> str:
    payload = {
        "schema_version": "provider-1",
        "base_url": "http://127.0.0.1:9/v1",
        "model": model,
        "api_key_env": "BASALT_API_KEY",
        "timeout_s": 33,
        "temperature": 0.25,
        "max_tokens": 777,
        "reasoning_effort": "none",
        "max_retries": 5,
        **extra,
    }
    path.write_text(json.dumps(payload), encoding="utf-8")
    return str(path)


@pytest.fixture
def files(tmp_path: Path) -> tuple[str, str]:
    return provider(tmp_path / "a.json", "model-a"), provider(tmp_path / "b.json", "model-b")


def fake_harness(module: ModuleType, monkeypatch: pytest.MonkeyPatch) -> list[HarnessConfig]:
    seen: list[HarnessConfig] = []

    class FakeHarness:
        def __init__(self, config: HarnessConfig, *args: Any, **kwargs: Any) -> None:
            seen.append(config)
            raise Stop

    monkeypatch.setattr(module, "Harness", FakeHarness)
    return seen


def day2_dir(tmp_path: Path) -> Path:
    root = tmp_path / "day2"
    (root / "data" / "inputs").mkdir(parents=True, exist_ok=True)
    (root / "evaluator").mkdir(exist_ok=True)
    (root / "evaluator" / "labels.json").write_text("[]", encoding="utf-8")
    (root / "system_prompt.txt").write_text("policy", encoding="utf-8")
    return root


def live_argv(name: str, tmp_path: Path) -> list[str]:
    if name in {"run_scan", "run_sqli_check"}:
        return ["--live", "--out", str(tmp_path / "out")]
    if name in {"run_planner", "run_iterative"}:
        return ["--live", "--out-dir", str(tmp_path / "out")]
    assert name == "run_day2_dataset"
    return [str(day2_dir(tmp_path)), str(tmp_path / "out")]


FROM_ENV_EXAMPLES = [
    "run_scan",
    "run_sqli_check",
    "run_planner",
    "run_iterative",
    "run_day2_dataset",
]


@pytest.mark.parametrize("name", FROM_ENV_EXAMPLES)
def test_live_flag_selects_provider_file(
    name: str, tmp_path: Path, files: tuple[str, str], monkeypatch: pytest.MonkeyPatch
) -> None:
    module = load_example(name)
    seen = fake_harness(module, monkeypatch)
    with pytest.raises(Stop):
        module.main([*live_argv(name, tmp_path), "--provider-file", files[0]])
    model = seen[0].model
    assert (model.model, model.provider_file, model.api_key) == ("model-a", files[0], KEY)
    assert (model.timeout_s, model.max_tokens, model.max_retries) == (33, 777, 5)


@pytest.mark.parametrize("name", FROM_ENV_EXAMPLES)
def test_live_flag_wins_over_env_selector(
    name: str, tmp_path: Path, files: tuple[str, str], monkeypatch: pytest.MonkeyPatch
) -> None:
    module = load_example(name)
    seen = fake_harness(module, monkeypatch)
    monkeypatch.setenv("LLM_PROVIDER_FILE", files[1])
    with pytest.raises(Stop):
        module.main([*live_argv(name, tmp_path), "--provider-file", files[0]])
    assert seen[0].model.model == "model-a"
    with pytest.raises(Stop):
        module.main(live_argv(name, tmp_path))
    assert seen[1].model.model == "model-b"


@pytest.mark.parametrize("name", FROM_ENV_EXAMPLES)
def test_live_without_selection_errors_without_fallback(
    name: str, tmp_path: Path, files: tuple[str, str], monkeypatch: pytest.MonkeyPatch
) -> None:
    module = load_example(name)
    seen = fake_harness(module, monkeypatch)
    monkeypatch.chdir(tmp_path)  # a stray provider file in the CWD must not be picked up
    monkeypatch.setenv("LLM_API_KEY", KEY)
    with pytest.raises(ConfigError, match="no model provider file selected"):
        module.main(live_argv(name, tmp_path))
    assert seen == []


@pytest.mark.parametrize("name", ["run_scan", "run_sqli_check", "run_planner", "run_iterative"])
def test_offline_modes_never_read_provider_file(
    name: str, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    module = load_example(name)

    def boom(*args: Any, **kwargs: Any) -> None:
        raise AssertionError("offline mode must not call from_env")

    monkeypatch.setattr(HarnessConfig, "from_env", boom)
    monkeypatch.setenv("LLM_PROVIDER_FILE", str(tmp_path / "does-not-exist.json"))
    argv = (
        ["--out", str(tmp_path / "out")]
        if name in {"run_scan", "run_sqli_check"}
        else [
            "--out-dir",
            str(tmp_path / "out"),
        ]
    )
    result = module.main(argv)
    assert result in (None, 0)


def key_file(tmp_path: Path, value: str = KEY) -> Path:
    path = tmp_path / "keys.env"
    path.write_text(f"BASALT_API_KEY={value}\n", encoding="utf-8")
    return path


def test_remote_smoke_flag_wins_and_uses_isolated_env(
    tmp_path: Path, files: tuple[str, str], monkeypatch: pytest.MonkeyPatch
) -> None:
    import run_scan  # the module run_remote_smoke patches; restore its Harness afterwards

    monkeypatch.setattr(run_scan, "Harness", run_scan.Harness)
    module = load_example("run_remote_smoke")
    seen: list[Any] = []

    def fake_curl_model(model: Any, archive: Path) -> None:
        seen.append(model)
        raise Stop

    monkeypatch.setattr(module, "curl_model", fake_curl_model)
    monkeypatch.setenv("BASALT_API_KEY", "process-env-key-must-not-win")
    monkeypatch.setenv("LLM_PROVIDER_FILE", files[1])
    argv = [str(tmp_path / "dest"), "--key-file", str(key_file(tmp_path))]
    with pytest.raises(Stop):
        module.main([*argv, "--provider-file", files[0]])
    assert (seen[0].model, seen[0].api_key, seen[0].provider_file) == ("model-a", KEY, files[0])
    with pytest.raises(Stop):
        module.main(argv)
    assert seen[1].model == "model-b"
    monkeypatch.delenv("LLM_PROVIDER_FILE")
    with pytest.raises(ConfigError, match="no model provider file selected"):
        module.main(argv)
    assert len(seen) == 2


def test_owasp_flag_wins_and_missing_selection_errors(
    tmp_path: Path, files: tuple[str, str], monkeypatch: pytest.MonkeyPatch
) -> None:
    module = load_example("run_owasp")
    base = [
        "--experiment",
        str(tmp_path / "exp"),
        "--plan",
        str(tmp_path / "plan.json"),
        "--key-file",
        str(key_file(tmp_path)),
    ]
    monkeypatch.setenv("BASALT_API_KEY", "process-env-key-must-not-win")
    monkeypatch.setenv("LLM_PROVIDER_FILE", files[1])
    args = module.parse_args([*base, "--provider-file", files[0]])
    secret, config = module.load_base(args)
    assert (secret, config.model.model, config.model.api_key) == (KEY, "model-a", KEY)
    assert config.model.provider_file == files[0]
    assert module.load_base(module.parse_args(base))[1].model.model == "model-b"
    monkeypatch.delenv("LLM_PROVIDER_FILE")
    with pytest.raises(ConfigError, match="no model provider file selected"):
        module.load_base(module.parse_args(base))


def test_owasp_main_stops_on_config_error_before_running(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    module = load_example("run_owasp")
    exp = tmp_path / "exp"
    (exp / "plans").mkdir(parents=True)
    (exp / "plans" / "cases.json").write_text("[]", encoding="utf-8")
    (tmp_path / "plan.json").write_text("[]", encoding="utf-8")
    with pytest.raises(ConfigError):
        module.main(
            [
                "--experiment",
                str(exp),
                "--plan",
                str(tmp_path / "plan.json"),
                "--key-file",
                str(key_file(tmp_path)),
            ]
        )
    assert not (exp / "runs").exists()


def sqlmap_argv(tmp_path: Path, *extra: str) -> list[str]:
    cases = tmp_path / "cases.json"
    cases.write_text("[]", encoding="utf-8")
    return [
        "--experiment",
        str(tmp_path / "exp"),
        "--cases",
        str(cases),
        "--sqlmap",
        str(tmp_path / "sqlmap" / "sqlmap.py"),
        "--ca-bundle",
        str(tmp_path / "ca.pem"),
        "--key-file",
        str(key_file(tmp_path)),
        *extra,
    ]


def test_sqlmap_agent_rejects_removed_model_flags(tmp_path: Path) -> None:
    module = load_example("run_sqlmap_agent")
    for flag in ("--base-url", "--model", "--model-timeout"):
        with pytest.raises(SystemExit):
            module.options([*sqlmap_argv(tmp_path), flag, "x"])


def test_sqlmap_agent_records_effective_values_and_flag_wins(
    tmp_path: Path, files: tuple[str, str], monkeypatch: pytest.MonkeyPatch
) -> None:
    module = load_example("run_sqlmap_agent")
    monkeypatch.setattr(module.subprocess, "check_output", lambda *a, **k: "abc123\n")
    monkeypatch.setenv("BASALT_API_KEY", "process-env-key-must-not-win")
    monkeypatch.setenv("LLM_PROVIDER_FILE", files[1])
    module.main(sqlmap_argv(tmp_path, "--provider-file", files[0]))
    text = (tmp_path / "exp" / "runner-config.json").read_text(encoding="utf-8")
    recorded = json.loads(text)
    assert recorded["model_id"] == "model-a"
    assert recorded["provider_file"] == files[0]
    assert recorded["base_url"] == "http://127.0.0.1:9/v1"
    assert recorded["model_timeout_s"] == 33
    assert (recorded["temperature"], recorded["max_tokens"]) == (0.25, 777)
    assert (recorded["reasoning_effort"], recorded["max_retries"]) == ("none", 5)
    assert KEY not in text


def test_sqlmap_agent_without_selection_errors_before_creating_anything(
    tmp_path: Path,
) -> None:
    module = load_example("run_sqlmap_agent")
    with pytest.raises(ConfigError, match="no model provider file selected"):
        module.main(sqlmap_argv(tmp_path))
    assert not (tmp_path / "exp").exists()


def test_sqlmap_agent_env_selector_without_flag(
    tmp_path: Path, files: tuple[str, str], monkeypatch: pytest.MonkeyPatch
) -> None:
    module = load_example("run_sqlmap_agent")
    monkeypatch.setenv("LLM_PROVIDER_FILE", files[1])
    args = module.options(sqlmap_argv(tmp_path))
    assert module.load_model(args).model == "model-b"


def test_all_example_provider_files_are_secret_free_and_parse() -> None:
    paths = sorted((ROOT / "providers").glob("*.example.json"))
    assert {p.name for p in paths} >= {
        "basalt.example.json",
        "basalt-lan.example.json",
        "spark-qwen3.8-27b.example.json",
    }
    for path in paths:
        raw = json.loads(path.read_text(encoding="utf-8"))
        assert "api_key" not in raw
        env_name = raw["api_key_env"]
        assert re.fullmatch(r"[A-Z][A-Z0-9_]*", env_name), path
        model = load_model_config(path, {env_name: "dummy"})
        assert model.api_key == "dummy"
        assert model.provider_file == str(path)


def test_lan_example_matches_documented_values() -> None:
    raw = json.loads((ROOT / "providers" / "basalt-lan.example.json").read_text(encoding="utf-8"))
    assert raw == {
        "schema_version": "provider-1",
        "base_url": "http://192.168.50.199:8080/v1",
        "model": "qwen3.8-flash-next",
        "api_key_env": "BASALT_API_KEY",
        "timeout_s": 600,
        "temperature": 0,
        "max_tokens": 4096,
        "reasoning_effort": "none",
        "max_retries": 2,
    }
