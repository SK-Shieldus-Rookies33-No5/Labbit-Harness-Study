import json
import secrets
from pathlib import Path
from unittest.mock import patch

import pytest

from base_harness.cli import main
from base_harness.config import HarnessConfig
from base_harness.errors import ConfigError

PROVIDER = {
    "schema_version": "provider-1",
    "base_url": "https://provider.example.invalid/v1",
    "model": "open-model",
    "api_key_env": "PROVIDER_API_KEY",
}


def test_defaults_when_env_empty():
    config = HarnessConfig.from_env({})
    assert config.loop.max_steps == 12
    assert config.policy.allowed_hosts == ("127.0.0.1", "localhost")
    assert config.policy.approvals == ()


def test_env_overrides():
    config = HarnessConfig.from_env(
        {
            "LLM_MODEL": "m",
            "HARNESS_MAX_STEPS": "3",
            "HARNESS_STOP_AFTER_FINDINGS": "1",
            "HARNESS_ALLOWED_HOSTS": "a.test, b.test:8080 ,",
        }
    )
    assert config.model.model == "m"
    assert config.loop.max_steps == 3
    assert config.loop.stop_after_findings == 1
    assert config.policy.allowed_hosts == ("a.test", "b.test:8080")


def test_empty_allowlist_is_explicit():
    assert HarnessConfig.from_env({"HARNESS_ALLOWED_HOSTS": ""}).policy.allowed_hosts == ()


def _provider_file(tmp_path: Path, payload: object = PROVIDER) -> Path:
    path = tmp_path / "provider.json"
    path.write_text(json.dumps(payload), encoding="utf-8")
    return path


def test_provider_file_loads_key_from_named_environment_and_wins_precedence(tmp_path):
    runtime_key = secrets.token_urlsafe()
    path = _provider_file(
        tmp_path,
        {
            **PROVIDER,
            "timeout_s": 12.5,
            "temperature": 0.25,
            "max_tokens": 512,
            "max_retries": 0,
        },
    )
    config = HarnessConfig.from_env(
        {
            "LLM_PROVIDER_FILE": str(path),
            "PROVIDER_API_KEY": runtime_key,
            "LLM_BASE_URL": "https://ignored.example.invalid/v1",
            "LLM_MODEL": "ignored",
            "LLM_REASONING_EFFORT": "ignored",
        }
    )

    assert config.model.base_url == PROVIDER["base_url"]
    assert config.model.model == "open-model"
    assert config.model.api_key == runtime_key
    assert runtime_key not in repr(config)
    assert config.model.api_key_env == "PROVIDER_API_KEY"
    assert config.model.provider_file == str(path)
    assert config.model.timeout_s == 12.5
    assert config.model.temperature == 0.25
    assert config.model.max_tokens == 512
    assert config.model.max_retries == 0
    assert config.model.reasoning_effort == ""


def test_provider_reasoning_effort_is_explicit_opt_in(tmp_path):
    path = _provider_file(tmp_path, {**PROVIDER, "reasoning_effort": "high"})
    config = HarnessConfig.from_env(
        {"LLM_PROVIDER_FILE": str(path), "PROVIDER_API_KEY": secrets.token_urlsafe()}
    )
    assert config.model.reasoning_effort == "high"


@pytest.mark.parametrize(
    ("payload", "match"),
    [
        ([], "one JSON object"),
        ({key: value for key, value in PROVIDER.items() if key != "model"}, "missing"),
        ({**PROVIDER, "extra": True}, "unknown"),
        ({**PROVIDER, "api_key": None}, "api_key.*forbidden"),
        ({**PROVIDER, "schema_version": "provider-2"}, "schema_version"),
        ({**PROVIDER, "base_url": 3}, "base_url must be a nonempty string"),
        ({**PROVIDER, "base_url": "https://user@provider.example.invalid/v1"}, "base_url"),
        ({**PROVIDER, "api_key_env": "NOT-AN-ENV-NAME"}, "environment variable name"),
        ({**PROVIDER, "timeout_s": True}, "timeout_s must be a finite number"),
        ({**PROVIDER, "timeout_s": 0}, "timeout_s must be > 0"),
        ({**PROVIDER, "temperature": -1}, "temperature must be >= 0"),
        ({**PROVIDER, "max_tokens": 1.5}, "max_tokens must be an integer"),
        ({**PROVIDER, "max_retries": -1}, "max_retries must be an integer"),
        ({**PROVIDER, "reasoning_effort": ""}, "reasoning_effort must be a nonempty string"),
    ],
)
def test_provider_file_validation_is_strict(tmp_path, payload, match):
    path = _provider_file(tmp_path, payload)
    with pytest.raises(ConfigError, match=match):
        HarnessConfig.from_env(
            {"LLM_PROVIDER_FILE": str(path), "PROVIDER_API_KEY": secrets.token_urlsafe()}
        )


def test_provider_rejects_duplicate_fields(tmp_path):
    path = tmp_path / "provider.json"
    path.write_text(
        '{"schema_version":"provider-1","base_url":"https://one.example.invalid/v1",'
        '"base_url":"https://two.example.invalid/v1","model":"m",'
        '"api_key_env":"PROVIDER_API_KEY"}',
        encoding="utf-8",
    )
    with pytest.raises(ConfigError, match="duplicate field 'base_url'"):
        HarnessConfig.from_env(
            {"LLM_PROVIDER_FILE": str(path), "PROVIDER_API_KEY": secrets.token_urlsafe()}
        )


def test_provider_requires_named_environment_value(tmp_path):
    path = _provider_file(tmp_path)
    with pytest.raises(ConfigError, match="PROVIDER_API_KEY.*missing or empty"):
        HarnessConfig.from_env({"LLM_PROVIDER_FILE": str(path)})


def test_example_provider_files_are_secret_free_and_spark_omits_reasoning_effort():
    examples = Path(__file__).resolve().parent.parent / "examples" / "providers"
    basalt = json.loads((examples / "basalt.example.json").read_text(encoding="utf-8"))
    spark = json.loads((examples / "spark-qwen3.8-27b.example.json").read_text(encoding="utf-8"))
    assert "api_key" not in basalt and "api_key" not in spark
    assert basalt["api_key_env"] == "BASALT_API_KEY"
    assert spark["api_key_env"] == "SPARK_API_KEY"
    assert "reasoning_effort" not in spark


def test_provider_preflight_is_network_free_and_never_prints_key(tmp_path, monkeypatch, capsys):
    runtime_key = secrets.token_urlsafe()
    path = _provider_file(tmp_path)
    monkeypatch.setenv("LLM_PROVIDER_FILE", str(path))
    monkeypatch.setenv("PROVIDER_API_KEY", runtime_key)

    with patch("base_harness.model.openai_compat.openai.OpenAI") as constructor:
        assert main(["--provider-preflight"]) == 0
    constructor.assert_not_called()
    raw = capsys.readouterr().out
    assert runtime_key not in raw
    result = json.loads(raw)
    assert result["network_contacted"] is False
    assert result["provider"]["source"] == "provider_json"
    assert result["compatibility"]["tool_calling"]["provider_verified"] is False
    assert result["compatibility"]["json_output"]["native_response_format"] == "not_requested"
    assert result["compatibility"]["reasoning"]["accepted_response_fields"] == [
        "reasoning_content",
        "reasoning",
    ]
    assert result["compatibility"]["reasoning_effort"]["request_field"] == "omitted"


@pytest.mark.parametrize(
    "env",
    [
        {"HARNESS_MAX_STEPS": "0"},
        {"HARNESS_MAX_STEPS": "x"},
        {"HARNESS_APPROVALS_FILE": "/nonexistent/approvals.json"},
        {"HARNESS_TOOL_TIMEOUT": "-1"},
        {"HARNESS_STOP_AFTER_FINDINGS": "-1"},
    ],
)
def test_invalid_values_fail_loud(env):
    with pytest.raises(ConfigError):
        HarnessConfig.from_env(env)


def _approvals_file(tmp_path, payload):
    path = tmp_path / "approvals.json"
    path.write_text(json.dumps(payload), encoding="utf-8")
    return {"HARNESS_APPROVALS_FILE": str(path)}


def test_approvals_file_is_loaded(tmp_path):
    record = {
        "approval_ref": "A-1",
        "tool": "http_send",
        "method": "post",
        "url": "http://127.0.0.1:8080/login",
        "max_calls": 3,
        "expires_at": "2030-01-01T00:00:00+00:00",
    }
    (approval,) = HarnessConfig.from_env(_approvals_file(tmp_path, [record])).policy.approvals
    assert (approval.approval_ref, approval.method, approval.max_calls) == ("A-1", "POST", 3)


BASE = {"approval_ref": "A", "tool": "t", "method": "POST", "url": "u"}


@pytest.mark.parametrize(
    "payload",
    [
        {"not": "a list"},
        [{k: v for k, v in BASE.items() if k != "url"}],
        [{**BASE, "scope": "*"}],
        [{**BASE, "max_calls": 0}],
        [{**BASE, "expires_at": "2030-01-01T00:00:00"}],
    ],
)
def test_malformed_approvals_fail_loud(tmp_path, payload):
    with pytest.raises(ConfigError):
        HarnessConfig.from_env(_approvals_file(tmp_path, payload))
