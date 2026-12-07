import json
import secrets
import subprocess
import sys
from pathlib import Path

import pytest

from base_harness.config import LEGACY_MODEL_ENV
from base_harness.run_worker import main

PROVIDER = {
    "schema_version": "provider-1",
    "base_url": "https://provider.example.invalid/v1",
    "model": "open-model",
    "api_key_env": "PROVIDER_API_KEY",
}


def test_plan_check_without_posix_export_primitives(tmp_path):
    provider = tmp_path / "provider.json"
    provider.write_text(json.dumps({"provider": "openai", "model": "stub"}), encoding="utf-8")
    exp_path = tmp_path / "local-baseline.json"
    exp_path.write_text(
        json.dumps({
            "schema_version": "experiment-1",
            "name": "local-baseline",
            "provider_file": str(provider),
            "target": {"base_url": "http://127.0.0.1:8080/", "allowed_hosts": ["127.0.0.1:8080"]},
            "budgets": {"max_rounds": 3, "max_intents_per_round": 1, "max_concurrency": 1},
            "output": {"dir": str(tmp_path / "out")},
            "objective": "Baseline check.",
        }),
        encoding="utf-8",
    )
    # Start a new interpreter so already imported report modules cannot mask the regression.
    script = f"""
import os
import runpy
import sys

sys.modules["fcntl"] = None
for flag in ("O_DIRECTORY", "O_NOFOLLOW"):
    if hasattr(os, flag):
        delattr(os, flag)
sys.argv = ["app.py", "check", {str(exp_path)!r}]
runpy.run_path("app.py", run_name="__main__")
"""
    result = subprocess.run(
        [sys.executable, "-c", script], cwd=Path(__file__).resolve().parents[1],
        capture_output=True, check=True,
    )
    assert json.loads(result.stdout)["name"] == "local-baseline"


@pytest.fixture
def key(monkeypatch):
    for name in (
        "LLM_PROVIDER_FILE",
        "LLM_PLANNER_PROVIDER_FILE",
        "LLM_WORKER_PROVIDER_FILE",
        *LEGACY_MODEL_ENV,
    ):
        monkeypatch.delenv(name, raising=False)
    value = secrets.token_urlsafe()
    monkeypatch.setenv("PROVIDER_API_KEY", value)
    return value


@pytest.fixture
def no_client(monkeypatch):
    def boom(*args, **kwargs):
        raise AssertionError("model client must not be built")

    monkeypatch.setattr("openai.OpenAI", boom)
    monkeypatch.setattr("base_harness.model.openai_compat.OpenAICompatClient", boom)


def _write(tmp_path: Path, name: str = "p.json") -> Path:
    path = tmp_path / name
    path.write_text(json.dumps(PROVIDER), encoding="utf-8")
    return path


def test_preflight_with_provider_file_flag(tmp_path, key, no_client, capsys, monkeypatch):
    monkeypatch.setenv("LLM_PROVIDER_FILE", str(tmp_path / "ignored.json"))
    path = _write(tmp_path)
    assert main(["--provider-file", str(path), "--provider-preflight"]) == 0
    raw = capsys.readouterr().out
    assert key not in raw
    provider = json.loads(raw)["provider"]
    assert json.loads(raw)["network_contacted"] is False
    assert provider["source"] == "provider_json"
    assert provider["selected_by"] == "argument"
    assert provider["provider_file"] == str(path)


def test_preflight_with_env_selector_and_relative_path(
    tmp_path, key, no_client, capsys, monkeypatch
):
    _write(tmp_path)
    monkeypatch.chdir(tmp_path)
    monkeypatch.setenv("LLM_PROVIDER_FILE", "p.json")
    assert main(["--provider-preflight"]) == 0
    raw = capsys.readouterr().out
    assert key not in raw
    result = json.loads(raw)
    assert result["network_contacted"] is False
    assert result["provider"]["selected_by"] == "LLM_PROVIDER_FILE"
    assert result["provider"]["provider_file"] == "p.json"


def test_no_provider_selected_exits_2(key, capsys):
    assert main(["--provider-preflight"]) == 2
    captured = capsys.readouterr()
    assert captured.out == ""
    assert captured.err.startswith("error: no model provider file selected")
    assert "--provider-file" in captured.err and "LLM_PROVIDER_FILE" in captured.err


def test_legacy_env_exits_2_and_missing_file_exits_2(tmp_path, key, capsys, monkeypatch):
    path = _write(tmp_path)
    monkeypatch.setenv("LLM_MODEL", "legacy")
    assert main(["--provider-file", str(path), "--provider-preflight"]) == 2
    assert "LLM_MODEL" in capsys.readouterr().err
    monkeypatch.delenv("LLM_MODEL")
    assert main(["--provider-file", str(tmp_path / "nope.json"), "--provider-preflight"]) == 2
    assert "not found" in capsys.readouterr().err


@pytest.fixture
def isolated(key, monkeypatch):
    """No real .env and no inherited selectors: only what each test sets is visible."""
    monkeypatch.setattr("base_harness.config.load_dotenv", lambda *a, **k: False)
    for name in ("LLM_PLANNER_PROVIDER_FILE", "LLM_WORKER_PROVIDER_FILE", "LLM_PROVIDER_FILE"):
        monkeypatch.delenv(name, raising=False)
    return key


def _preflight(capsys, *argv):
    assert main([*argv, "--provider-preflight"]) == 0
    raw = capsys.readouterr().out
    return json.loads(raw)["provider"], raw


def test_preflight_selected_by_reports_each_worker_selection_source(
    tmp_path, isolated, no_client, capsys, monkeypatch
):
    shared = _write(tmp_path, "shared.json")
    worker = _write(tmp_path, "worker.json")
    argument = _write(tmp_path, "argument.json")
    monkeypatch.setenv("LLM_PROVIDER_FILE", str(shared))
    provider, raw = _preflight(capsys)
    assert provider["selected_by"] == "LLM_PROVIDER_FILE"
    assert provider["provider_file"] == str(shared)
    assert isolated not in raw

    monkeypatch.setenv("LLM_WORKER_PROVIDER_FILE", str(worker))
    provider, _ = _preflight(capsys)
    assert provider["selected_by"] == "LLM_WORKER_PROVIDER_FILE"
    assert provider["provider_file"] == str(worker)

    provider, _ = _preflight(capsys, "--provider-file", str(argument))
    assert provider["selected_by"] == "argument"
    assert provider["provider_file"] == str(argument)


def test_worker_preflight_needs_only_planner_and_worker_env_and_ignores_planner_file(
    tmp_path, isolated, no_client, capsys, monkeypatch
):
    worker = _write(tmp_path, "worker.json")
    monkeypatch.setenv("LLM_WORKER_PROVIDER_FILE", str(worker))
    monkeypatch.setenv("LLM_PLANNER_PROVIDER_FILE", str(tmp_path / "missing-planner.json"))
    provider, raw = _preflight(capsys)
    assert provider["selected_by"] == "LLM_WORKER_PROVIDER_FILE"
    assert provider["provider_file"] == str(worker)
    assert isolated not in raw

    (tmp_path / "broken.json").write_text("{not json", encoding="utf-8")
    monkeypatch.setenv("LLM_PLANNER_PROVIDER_FILE", str(tmp_path / "broken.json"))
    provider, _ = _preflight(capsys)
    assert provider["provider_file"] == str(worker)


def test_worker_preflight_with_only_a_planner_selector_exits_2(
    tmp_path, isolated, capsys, monkeypatch
):
    monkeypatch.setenv("LLM_PLANNER_PROVIDER_FILE", str(_write(tmp_path)))
    assert main(["--provider-preflight"]) == 2
    captured = capsys.readouterr()
    assert captured.out == ""
    assert captured.err.startswith("error: no model provider file selected")
    assert "LLM_PROVIDER_FILE" in captured.err
