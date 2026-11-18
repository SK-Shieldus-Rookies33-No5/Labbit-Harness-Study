"""The planner example selects its model only via a provider-1 JSON (flag > LLM_PROVIDER_FILE)."""

from __future__ import annotations

import importlib.util
import json
import re
import sys
from pathlib import Path
from types import ModuleType, SimpleNamespace
from typing import Any

import pytest

from base_harness.config import (
    LEGACY_MODEL_ENV,
    ConfigError,
    HarnessConfig,
    PolicyConfig,
    load_model_config,
)
from base_harness.model import ScriptedClient
from base_harness.types import FinishReason, Message, ModelResponse, ToolCall

ROOT = Path(__file__).resolve().parent.parent
EXAMPLES = ROOT / "examples"
KEY = "dummy-example-key"


class Stop(Exception):
    """Raised by fakes right after the effective config was captured."""


@pytest.fixture(autouse=True)
def isolated(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr("base_harness.config.load_dotenv", lambda *a, **k: False)
    for name in (*LEGACY_MODEL_ENV, "LLM_PROVIDER_FILE"):
        monkeypatch.delenv(name, raising=False)
    monkeypatch.setenv("BASALT_API_KEY", KEY)


def provider(path: Path, model: str, **extra: Any) -> str:
    payload = {
        "schema_version": "provider-1",
        "base_url": "http://127.0.0.1:9/v1",
        "model": model,
        "api_key_env": "BASALT_API_KEY",
        "timeout_s": 33,
        "temperature": 0.25,
        "max_output_tokens": 777,
        "reasoning": {"effort": "none"},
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


SCRIPT = EXAMPLES / "03_planner" / "planner_rounds.py"
TARGET = ["--target", "http://127.0.0.1:9/"]  # never contacted: Harness is replaced by a fake


def load_example(name: str = "planner_rounds") -> ModuleType:
    spec = importlib.util.spec_from_file_location(f"{name}_example_test", SCRIPT)
    assert spec is not None and spec.loader is not None
    module = importlib.util.module_from_spec(spec)
    sys.modules[spec.name] = module
    try:
        spec.loader.exec_module(module)
    finally:
        sys.modules.pop(spec.name, None)
    return module


def argv(tmp_path: Path, *extra: str) -> list[str]:
    return [*TARGET, "--out-dir", str(tmp_path / "out"), *extra]


def test_flag_selects_provider_file(
    tmp_path: Path, files: tuple[str, str], monkeypatch: pytest.MonkeyPatch
) -> None:
    module = load_example()
    seen = fake_harness(module, monkeypatch)
    with pytest.raises(Stop):
        module.main(argv(tmp_path, "--provider-file", files[0]))
    model = seen[0].model
    assert (model.model, model.provider_file, model.api_key) == ("model-a", files[0], KEY)
    assert (model.timeout_s, model.max_output_tokens, model.max_retries) == (33, 777, 5)
    assert model.reasoning_effort == "none"
    assert seen[0].policy.allowed_hosts == ("127.0.0.1:9",)  # --target host only


def test_flag_wins_over_env_selector(
    tmp_path: Path, files: tuple[str, str], monkeypatch: pytest.MonkeyPatch
) -> None:
    module = load_example()
    seen = fake_harness(module, monkeypatch)
    monkeypatch.setenv("LLM_PROVIDER_FILE", files[1])
    with pytest.raises(Stop):
        module.main(argv(tmp_path, "--provider-file", files[0]))
    assert seen[0].model.model == "model-a"
    with pytest.raises(Stop):
        module.main(argv(tmp_path))
    assert seen[1].model.model == "model-b"


def test_without_selection_errors_without_fallback(
    tmp_path: Path, files: tuple[str, str], monkeypatch: pytest.MonkeyPatch
) -> None:
    module = load_example()
    seen = fake_harness(module, monkeypatch)
    monkeypatch.chdir(tmp_path)  # a stray provider file in the CWD must not be picked up
    monkeypatch.setenv("LLM_API_KEY", KEY)
    with pytest.raises(ConfigError, match="no model provider file selected"):
        module.main(argv(tmp_path))
    assert seen == []


def test_invalid_target_fails_before_any_provider_or_network_use(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    module = load_example()

    def boom(*args: Any, **kwargs: Any) -> None:
        raise AssertionError("must not reach provider loading")

    monkeypatch.setattr(HarnessConfig, "from_env", boom)
    with pytest.raises(SystemExit) as exc:
        module.main(["--target", "ftp://example.invalid/", "--out-dir", str(tmp_path)])
    assert exc.value.code == 2


def test_all_project_provider_files_are_secret_free_and_parse() -> None:
    paths = sorted((ROOT / "providers").glob("*.json"))
    assert {p.name for p in paths} >= {
        "basalt.json",
        "spark-vllm-27b.json",
        "spark-qwen3.8-27b.json",
        "openai-gpt-6-luna.json",
    }
    for path in paths:
        raw = json.loads(path.read_text(encoding="utf-8"))
        assert "api_key" not in raw
        assert not {"api_mode", "max_tokens", "reasoning_effort"} & raw.keys()
        if raw.get("reasoning", {}).get("effort") != "none":
            assert "temperature" not in raw
        env_name = raw["api_key_env"]
        assert re.fullmatch(r"[A-Z][A-Z0-9_]*", env_name), path
        model = load_model_config(path, {env_name: "dummy"})
        assert model.api_key == "dummy"
        assert model.provider_file == str(path)


def load_legacy_planner() -> ModuleType:
    path = EXAMPLES / "run_planner.py"
    spec = importlib.util.spec_from_file_location("legacy_planner_example_test", path)
    assert spec is not None and spec.loader is not None
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


def test_live_planner_selects_bola_tools_without_worker_profile(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    module = load_legacy_planner()
    objective = "허가된 https://bank.example 에서 BOLA/IDOR를 진단해줘"
    plan = {
        "tasks": [{
            "id": "bola_read",
            "task": "Collect and verify object-level access evidence",
            "instructions": "Use OWNER and REQUESTER auth_context_id references.",
            "tools": ["http_request", "bola_find_candidates", "bola_plan", "bola_verify"],
            "max_steps": 3,
            "max_tool_calls": 2,
        }]
    }
    model = ScriptedClient([
        ModelResponse(Message("assistant", json.dumps(plan)), FinishReason.STOP),
        ModelResponse(Message("assistant", tool_calls=(ToolCall(
            "plan-read", "bola_plan", {
                "operation": "read",
                "owner_url": "https://bank.example/accounts/owner",
                "requester_own_url": "https://bank.example/accounts/requester",
                "owner_context_id": "OWNER",
                "requester_context_id": "REQUESTER",
            },
        ),)), FinishReason.TOOL_CALLS),
        ModelResponse(Message("assistant", "REVIEW: no HTTP evidence"), FinishReason.STOP),
    ])
    monkeypatch.setattr("base_harness.app.OpenAICompatClient", lambda config: model)
    monkeypatch.setattr(
        module.HarnessConfig,
        "from_env",
        lambda **kwargs: HarnessConfig(
            log_dir=tmp_path, policy=PolicyConfig(allowed_hosts=("bank.example",))
        ),
    )
    monkeypatch.setattr(module.sys, "stdin", SimpleNamespace(isatty=lambda: True))
    answers = iter(("y", "bearer"))
    monkeypatch.setattr("builtins.input", lambda prompt: next(answers))
    secrets = iter(("owner-test-secret", "requester-test-secret"))
    monkeypatch.setattr(module, "getpass", lambda prompt: next(secrets))

    assert module.main(["--live", "--objective", objective, "--out-dir", str(tmp_path)]) == 0
    output = capsys.readouterr().out
    assert "planned bola_read: tools=" in output
    assert "http_request,bola_find_candidates,bola_plan,bola_verify" in output
    assert "report (json):" in output
    assert "owner-test-secret" not in output
    assert "requester-test-secret" not in output
    planner_prompt = model.calls[0][0][0].content
    assert "bola_find_candidates" in planner_prompt
    assert "bola_register_inventory" in planner_prompt
    assert "worker_profile" not in planner_prompt
    assert "same HTTP transaction IDs in one task" in planner_prompt
    assert any(
        message.role == "tool" and "owner_baseline" in message.content
        for message in model.calls[2][0]
    )
    artifacts = "\n".join(
        path.read_text(encoding="utf-8")
        for path in tmp_path.rglob("*") if path.is_file()
    )
    assert "owner-test-secret" not in artifacts
    assert "requester-test-secret" not in artifacts
