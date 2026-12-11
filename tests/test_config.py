import json
import os
import secrets
from dataclasses import fields, replace
from pathlib import Path
from types import MappingProxyType
from unittest.mock import patch

import pytest

from base_harness.config import (
    LEGACY_MODEL_ENV,
    HarnessConfig,
    ModelConfig,
    RoleProviderConfigError,
    load_model_config,
    resolve_provider_file,
    resolve_role_provider_files,
    selected_role_provider_file,
)
from base_harness.errors import ConfigError
from base_harness.run_worker import main

PROVIDER = {
    "schema_version": "provider-1",
    "base_url": "https://provider.example.invalid/v1",
    "model": "open-model",
    "api_key_env": "PROVIDER_API_KEY",
}


def _env(tmp_path: Path, **extra: str) -> dict[str, str]:
    """HARNESS_*만 검증하는 테스트용: provider-1 파일과 키를 갖춘 격리 env."""
    return {
        "LLM_PROVIDER_FILE": str(_provider_file(tmp_path)),
        "PROVIDER_API_KEY": secrets.token_urlsafe(),
        **extra,
    }


def test_defaults_when_env_empty(tmp_path):
    config = HarnessConfig.from_env(_env(tmp_path))
    assert config.tools.max_output_chars is None and config.tools.public_output_chars == 20_000
    assert config.loop.max_steps == 12
    assert config.policy.allowed_hosts == ("127.0.0.1", "localhost")
    assert config.policy.approvals == ()


def test_env_overrides(tmp_path):
    config = HarnessConfig.from_env(
        _env(
            tmp_path,
            HARNESS_MAX_STEPS="3",
            HARNESS_MAX_TOOL_OUTPUT_CHARS="20000",
            HARNESS_STOP_AFTER_FINDINGS="1",
            HARNESS_ALLOWED_HOSTS="a.test, b.test:8080 ,",
        )
    )
    assert config.model.model == "open-model"
    assert config.tools.max_output_chars == 20_000
    assert config.loop.max_steps == 3
    assert config.loop.stop_after_findings == 1
    assert config.policy.allowed_hosts == ("a.test", "b.test:8080")


def test_empty_allowlist_is_explicit(tmp_path):
    config = HarnessConfig.from_env(_env(tmp_path, HARNESS_ALLOWED_HOSTS=""))
    assert config.policy.allowed_hosts == ()


def test_xss_fire_collector_settings_are_explicit_and_shared(tmp_path):
    db_path = tmp_path / "fire-events.sqlite3"
    config = HarnessConfig.from_env(
        _env(
            tmp_path,
            LABBIT_XSS_FIRE_PUBLIC_BASE_URL="http://127.0.0.1:8787/",
            LABBIT_XSS_FIRE_DB=str(db_path),
        )
    )
    assert config.xss_fire_public_base_url == "http://127.0.0.1:8787"
    assert config.xss_fire_db_path == db_path


@pytest.mark.parametrize(
    "value",
    [
        "http://collector.example.invalid",
        "https://collector.example.invalid/path",
        "https://user:pass@collector.example.invalid",
        "https://collector.example.invalid?x=1",
        "https://collector.example.invalid\n.evil.invalid",
    ],
)
def test_xss_fire_collector_rejects_non_origin_or_cleartext_remote_url(tmp_path, value):
    with pytest.raises(ConfigError, match="LABBIT_XSS_FIRE_PUBLIC_BASE_URL"):
        HarnessConfig.from_env(_env(tmp_path, LABBIT_XSS_FIRE_PUBLIC_BASE_URL=value))


def test_xss_fire_collector_rejects_empty_database_path(tmp_path):
    with pytest.raises(ConfigError, match="LABBIT_XSS_FIRE_DB"):
        HarnessConfig.from_env(_env(tmp_path, LABBIT_XSS_FIRE_DB=""))


def _provider_file(tmp_path: Path, payload: object = PROVIDER) -> Path:
    path = tmp_path / "provider.json"
    path.write_text(json.dumps(payload), encoding="utf-8")
    return path


def test_provider_file_loads_key_from_named_environment(tmp_path):
    runtime_key = secrets.token_urlsafe()
    path = _provider_file(
        tmp_path,
        {
            **PROVIDER,
            "timeout_s": 12.5,
            "temperature": 0.25,
            "max_output_tokens": 512,
            "max_retries": 0,
        },
    )
    config = HarnessConfig.from_env(
        {
            "LLM_PROVIDER_FILE": str(path),
            "PROVIDER_API_KEY": runtime_key,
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
    assert config.model.max_output_tokens == 512
    assert config.model.max_retries == 0
    assert config.model.reasoning_effort == ""


def test_provider_omitted_output_limit_uses_model_default(tmp_path):
    config = load_model_config(
        _provider_file(tmp_path), {"PROVIDER_API_KEY": "test-only"}
    )
    assert config.max_output_tokens is None
    assert ModelConfig().max_output_tokens is None


@pytest.mark.parametrize(
    ("settings", "window", "reserve"),
    [
        ({}, None, None),
        ({"context_window_tokens": None, "context_output_reserve_tokens": None}, None, None),
        ({"context_window_tokens": 1, "max_output_tokens": 0}, 1, None),
        (
            {
                "context_window_tokens": 8192,
                "context_output_reserve_tokens": 512,
                "max_output_tokens": 8191,
            },
            8192,
            512,
        ),
    ],
)
def test_provider_context_budget_loads(tmp_path, settings, window, reserve):
    config = load_model_config(
        _provider_file(tmp_path, {**PROVIDER, **settings}), {"PROVIDER_API_KEY": "test-only"}
    )
    assert config.context_window_tokens == window
    assert config.context_output_reserve_tokens == reserve
    assert config.max_output_tokens == (settings.get("max_output_tokens") or None)


@pytest.mark.parametrize("value", [True, False, 0, -1, 1.0, "1024"])
@pytest.mark.parametrize("field", ["context_window_tokens", "context_output_reserve_tokens"])
def test_provider_context_budget_rejects_non_positive_integers(tmp_path, field, value):
    settings = {"context_window_tokens": 8192, field: value}
    with pytest.raises(ConfigError, match=rf"{field} must be a positive integer"):
        ModelConfig(**settings)
    with pytest.raises(ConfigError, match=rf"{field} must be a positive integer"):
        load_model_config(
            _provider_file(tmp_path, {**PROVIDER, **settings}), {"PROVIDER_API_KEY": "test-only"}
        )


@pytest.mark.parametrize(
    ("settings", "match"),
    [
        ({"context_output_reserve_tokens": 1}, "requires context_window_tokens"),
        ({"context_window_tokens": 8, "context_output_reserve_tokens": 8}, "must be less than"),
        ({"context_window_tokens": 8, "context_output_reserve_tokens": 9}, "must be less than"),
        (
            {
                "context_window_tokens": 8,
                "context_output_reserve_tokens": 1,
                "max_output_tokens": 8,
            },
            "must be less than",
        ),
        ({"context_window_tokens": 8, "max_output_tokens": 9}, "must be less than"),
    ],
)
def test_provider_context_budget_requires_room_for_input(tmp_path, settings, match):
    with pytest.raises(ConfigError, match=match):
        ModelConfig(**settings)
    with pytest.raises(ConfigError, match=match):
        load_model_config(
            _provider_file(tmp_path, {**PROVIDER, **settings}), {"PROVIDER_API_KEY": "test-only"}
        )


def test_provider_reasoning_is_explicit_opt_in(tmp_path):
    path = _provider_file(tmp_path, {**PROVIDER, "reasoning": {"effort": "high"}})
    config = HarnessConfig.from_env(
        {"LLM_PROVIDER_FILE": str(path), "PROVIDER_API_KEY": secrets.token_urlsafe()}
    )
    assert config.model.reasoning_effort == "high"


@pytest.mark.parametrize("key", ["api_mode", "max_tokens", "reasoning_effort"])
def test_provider_rejects_legacy_settings(tmp_path, key):
    with pytest.raises(ConfigError, match="unknown"):
        load_model_config(
            _provider_file(tmp_path, {**PROVIDER, key: "legacy"}),
            {"PROVIDER_API_KEY": "test-only"},
        )


def test_luna_provider_selects_medium_responses():
    path = Path(__file__).resolve().parent.parent / "providers" / "openai-gpt-6-luna.json"
    document = json.loads(path.read_text(encoding="utf-8"))
    config = load_model_config(path, {document["api_key_env"]: "test-only"})
    assert config.model == "gpt-6-luna"
    assert config.reasoning_effort == "medium"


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
        ({**PROVIDER, "max_output_tokens": None}, "max_output_tokens must be an integer"),
        ({**PROVIDER, "max_output_tokens": True}, "max_output_tokens must be an integer"),
        ({**PROVIDER, "max_output_tokens": 1.5}, "max_output_tokens must be an integer"),
        ({**PROVIDER, "max_retries": -1}, "max_retries must be an integer"),
        ({**PROVIDER, "reasoning": {"effort": ""}}, "reasoning must contain"),
        ({**PROVIDER, "reasoning": {"effort": None}}, "reasoning must contain"),
        ({**PROVIDER, "reasoning": "medium"}, "reasoning must contain"),
        ({**PROVIDER, "reasoning": {}}, "reasoning must contain"),
        ({**PROVIDER, "reasoning": {"effort": "medium", "other": 1}}, "reasoning must contain"),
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


def test_project_provider_files_are_secret_free():
    providers = Path(__file__).resolve().parent.parent / "providers"
    for path in sorted(providers.glob("*.json")):
        document = json.loads(path.read_text(encoding="utf-8"))
        assert "api_key" not in document, path.name
        assert document["schema_version"] == "provider-1", path.name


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
    assert result["provider"]["selected_by"] == "LLM_PROVIDER_FILE"
    assert result["provider"]["provider_file"] == str(path)
    assert result["compatibility"]["tool_calling"]["provider_verified"] is False
    assert result["compatibility"]["json_output"]["native_response_format"] == "not_requested"
    assert result["compatibility"]["reasoning"]["accepted_response_fields"] == [
        "summary",
        "content",
    ]
    assert result["compatibility"]["reasoning"]["request_field"] == "omitted"


@pytest.mark.parametrize(
    "extra",
    [
        {"HARNESS_MAX_STEPS": "0"},
        {"HARNESS_MAX_STEPS": "x"},
        {"HARNESS_APPROVALS_FILE": "/nonexistent/approvals.json"},
        {"HARNESS_TOOL_TIMEOUT": "-1"},
        {"HARNESS_STOP_AFTER_FINDINGS": "-1"},
    ],
)
def test_invalid_values_fail_loud(tmp_path, extra):
    with pytest.raises(ConfigError):
        HarnessConfig.from_env(_env(tmp_path, **extra))


def _approvals_file(tmp_path, payload):
    path = tmp_path / "approvals.json"
    path.write_text(json.dumps(payload), encoding="utf-8")
    return _env(tmp_path, HARNESS_APPROVALS_FILE=str(path))


@pytest.mark.parametrize(
    "expiry", [{}, {"expires_at": ""}, {"expires_at": "2030-01-01T09:00:00+09:00"}]
)
def test_approvals_file_is_loaded(tmp_path, expiry):
    record = {
        "approval_ref": " A-1 ",
        "tool": "http_send",
        "method": "post",
        "url": "http://127.0.0.1:8080/login",
        "max_calls": 3,
        **expiry,
    }
    (approval,) = HarnessConfig.from_env(_approvals_file(tmp_path, [record])).policy.approvals
    assert (approval.approval_ref, approval.method, approval.max_calls) == (" A-1 ", "POST", 3)
    assert approval.expires_at == expiry.get("expires_at", "")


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


@pytest.mark.parametrize(
    ("field", "value"),
    [
        ("approval_ref", ""),
        ("approval_ref", "  "),
        ("expires_at", False),
        ("expires_at", None),
        ("expires_at", 0),
        ("expires_at", []),
    ],
)
def test_invalid_approval_ref_or_expiry_fails_at_config_load(tmp_path, field, value):
    with pytest.raises(ConfigError, match=field):
        HarnessConfig.from_env(_approvals_file(tmp_path, [{**BASE, field: value}]))


def test_from_env_without_provider_selection_fails(tmp_path):
    with pytest.raises(ConfigError, match="no model provider file selected"):
        HarnessConfig.from_env({})
    with pytest.raises(ConfigError, match="no model provider file selected"):
        HarnessConfig.from_env({"LLM_PROVIDER_FILE": "  "})


def test_explicit_provider_file_wins_over_env_selector(tmp_path):
    explicit = _provider_file(tmp_path, {**PROVIDER, "model": "explicit-model"})
    config = HarnessConfig.from_env(
        {
            "LLM_PROVIDER_FILE": str(tmp_path / "missing.json"),
            "PROVIDER_API_KEY": secrets.token_urlsafe(),
        },
        provider_file=explicit,
    )
    assert config.model.model == "explicit-model"
    assert resolve_provider_file({"LLM_PROVIDER_FILE": "a.json"}, "b.json") == Path("b.json")
    assert resolve_provider_file({"LLM_PROVIDER_FILE": " a.json "}, "") == Path("a.json")


def test_relative_provider_path_resolves_against_cwd(tmp_path, monkeypatch):
    _provider_file(tmp_path)
    monkeypatch.chdir(tmp_path)
    key = secrets.token_urlsafe()
    for config in (
        HarnessConfig.from_env({"LLM_PROVIDER_FILE": "provider.json", "PROVIDER_API_KEY": key}),
        HarnessConfig.from_env({"PROVIDER_API_KEY": key}, provider_file="provider.json"),
    ):
        assert config.model.model == "open-model"
        assert config.model.provider_file == "provider.json"


def test_missing_and_invalid_json_errors_are_clear(tmp_path):
    env = {"PROVIDER_API_KEY": secrets.token_urlsafe()}
    missing = tmp_path / "nope.json"
    with pytest.raises(ConfigError, match=r"provider file .*nope\.json.* not found"):
        load_model_config(missing, env)
    bad = tmp_path / "bad.json"
    bad.write_text("{not json", encoding="utf-8")
    with pytest.raises(ConfigError, match=r"provider file .*bad\.json.* not valid strict JSON"):
        load_model_config(bad, env)
    with pytest.raises(ConfigError, match="cannot be read"):
        load_model_config(tmp_path, env)  # 디렉터리


@pytest.mark.parametrize("literal", ["NaN", "Infinity", "-Infinity"])
def test_non_finite_numbers_rejected(tmp_path, literal):
    path = tmp_path / "provider.json"
    path.write_text(json.dumps(PROVIDER)[:-1] + f', "temperature": {literal}}}', encoding="utf-8")
    with pytest.raises(ConfigError, match="non-finite"):
        load_model_config(path, {"PROVIDER_API_KEY": secrets.token_urlsafe()})


def test_literal_api_key_field_rejected_without_leaking_it(tmp_path):
    literal = secrets.token_urlsafe()
    path = _provider_file(tmp_path, {**PROVIDER, "api_key": literal})
    with pytest.raises(ConfigError, match="api_key.*forbidden") as info:
        load_model_config(path, {"PROVIDER_API_KEY": secrets.token_urlsafe()})
    assert literal not in str(info.value)


@pytest.mark.parametrize("name", LEGACY_MODEL_ENV)
def test_nonempty_legacy_model_env_is_rejected_and_never_overrides(tmp_path, name):
    env = _env(tmp_path, **{name: "https://ignored.example.invalid/v1"})
    with pytest.raises(ConfigError, match=name) as info:
        HarnessConfig.from_env(env)
    assert "provider-1 JSON" in str(info.value)


def test_legacy_error_lists_all_names_and_empty_values_are_ignored(tmp_path):
    env = _env(tmp_path, LLM_MODEL="x", LLM_BASE_URL="http://x/v1", LLM_TIMEOUT="")
    with pytest.raises(ConfigError) as info:
        HarnessConfig.from_env(env)
    assert "LLM_MODEL" in str(info.value) and "LLM_BASE_URL" in str(info.value)
    assert "LLM_TIMEOUT" not in str(info.value)

    empty = _env(tmp_path, **{name: "" for name in LEGACY_MODEL_ENV})
    config = HarnessConfig.from_env(empty)
    assert config.model.model == "open-model"
    assert config.model.base_url == PROVIDER["base_url"]


def test_llm_api_key_is_an_ordinary_secret_usable_via_api_key_env(tmp_path):
    key = secrets.token_urlsafe()
    path = _provider_file(tmp_path, {**PROVIDER, "api_key_env": "LLM_API_KEY"})
    config = HarnessConfig.from_env({"LLM_PROVIDER_FILE": str(path), "LLM_API_KEY": key})
    assert config.model.api_key == key
    assert config.model.api_key_env == "LLM_API_KEY"


def test_run_api_key_override_uses_selected_provider_without_environment_mutation(
    tmp_path, monkeypatch
):
    path = _provider_file(tmp_path)
    monkeypatch.delenv("PROVIDER_API_KEY", raising=False)
    key = secrets.token_urlsafe()
    config = HarnessConfig.from_env(
        {"LLM_PROVIDER_FILE": str(path)}, api_key_override=key
    )
    assert config.model.api_key == key
    assert config.model.api_key_env == PROVIDER["api_key_env"]
    assert config.model.model == PROVIDER["model"]
    assert config.model.base_url == PROVIDER["base_url"]
    assert "PROVIDER_API_KEY" not in os.environ
    assert key not in repr(config)
    with pytest.raises(ConfigError):
        HarnessConfig.from_env({"LLM_PROVIDER_FILE": str(path)})


def test_explicit_env_mapping_is_isolated_from_os_environ_and_dotenv(tmp_path, monkeypatch):
    path = _provider_file(tmp_path)
    dotenv = tmp_path / ".env"
    dotenv.write_text("PROVIDER_API_KEY=dotenv-key\nLLM_MODEL=from-dotenv\n", encoding="utf-8")
    monkeypatch.setenv("PROVIDER_API_KEY", "process-key")
    monkeypatch.setenv("LLM_MODEL", "from-process")
    monkeypatch.setenv("HARNESS_MAX_STEPS", "99")
    mapping_key = secrets.token_urlsafe()
    config = HarnessConfig.from_env(
        {"LLM_PROVIDER_FILE": str(path), "PROVIDER_API_KEY": mapping_key},
        dotenv_path=dotenv,
    )
    assert config.model.api_key == mapping_key
    assert config.loop.max_steps == 12
    # .env는 읽히지 않았으므로 os.environ도 오염되지 않는다
    assert os.environ["PROVIDER_API_KEY"] == "process-key"


def test_process_env_beats_dotenv_when_env_is_none(tmp_path, monkeypatch):
    path = _provider_file(tmp_path)
    dotenv = tmp_path / ".env"
    dotenv.write_text(
        f"LLM_PROVIDER_FILE={path}\nPROVIDER_API_KEY=dotenv-key\nHARNESS_MAX_STEPS=7\n",
        encoding="utf-8",
    )
    # load_dotenv가 os.environ에 쓰는 이름은 먼저 monkeypatch에 등록해 테스트 뒤 원복한다.
    for name in ("LLM_PROVIDER_FILE", "HARNESS_MAX_STEPS", *LEGACY_MODEL_ENV):
        monkeypatch.setenv(name, "")
        monkeypatch.delenv(name)
    monkeypatch.setenv("PROVIDER_API_KEY", "process-key")
    config = HarnessConfig.from_env(dotenv_path=dotenv)
    assert config.model.api_key == "process-key"
    assert config.loop.max_steps == 7  # process에 없으면 .env 값을 쓴다
    assert config.model.provider_file == str(path)


def test_harness_settings_still_read_from_env(tmp_path):
    config = HarnessConfig.from_env(
        _env(
            tmp_path,
            HARNESS_MAX_TOOL_CALLS="5",
            HARNESS_TOOL_TIMEOUT="2.5",
            HARNESS_LOG_DIR="logs-x",
            HARNESS_ALLOWED_PATHS="/a, /b",
        )
    )
    assert config.loop.max_tool_calls == 5
    assert config.tools.timeout_s == 2.5
    assert config.log_dir == Path("logs-x")
    assert config.policy.allowed_paths == ("/a", "/b")


def test_model_cache_options_default_off_and_validate():
    defaults = ModelConfig()
    assert defaults.prompt_cache_key is None
    assert defaults.supports_tool_choice_none is False
    configured = ModelConfig(prompt_cache_key="planner:v1.2_a-b", supports_tool_choice_none=True)
    assert configured.prompt_cache_key == "planner:v1.2_a-b"
    assert configured.supports_tool_choice_none is True
    for key in ("", " x", "a/b", "x" * 65, "키", "-lead"):
        with pytest.raises(ConfigError, match="prompt_cache_key"):
            ModelConfig(prompt_cache_key=key)
    with pytest.raises(ConfigError, match="prompt_cache_key must not be a secret"):
        ModelConfig(api_key="sk-test-only", prompt_cache_key="sk-test-only")
    with pytest.raises(ConfigError, match="supports_tool_choice_none must be a boolean"):
        ModelConfig(supports_tool_choice_none=1)  # type: ignore[arg-type]


def test_provider_cache_options_are_optional(tmp_path):
    env = {"PROVIDER_API_KEY": "test-only"}
    plain = load_model_config(_provider_file(tmp_path), env)
    assert plain.prompt_cache_key is None and plain.supports_tool_choice_none is False
    path = _provider_file(
        tmp_path,
        {**PROVIDER, "prompt_cache_key": "scanner-planner", "supports_tool_choice_none": True},
    )
    loaded = load_model_config(path, env)
    assert loaded.prompt_cache_key == "scanner-planner"
    assert loaded.supports_tool_choice_none is True


@pytest.mark.parametrize(
    ("settings", "match"),
    [
        ({"prompt_cache_key": ""}, "prompt_cache_key must be"),
        ({"prompt_cache_key": None}, "prompt_cache_key must be"),
        ({"prompt_cache_key": "has space"}, "prompt_cache_key must be"),
        ({"prompt_cache_key": "test-only"}, "prompt_cache_key must not be a secret"),
        ({"supports_tool_choice_none": "true"}, "supports_tool_choice_none must be a boolean"),
        ({"supports_tool_choice_none": 1}, "supports_tool_choice_none must be a boolean"),
        ({"supports_tool_choice_none": None}, "supports_tool_choice_none must be a boolean"),
    ],
)
def test_provider_cache_options_are_strict(tmp_path, settings, match):
    path = _provider_file(tmp_path, {**PROVIDER, **settings})
    with pytest.raises(ConfigError, match=match):
        load_model_config(path, {"PROVIDER_API_KEY": "test-only"})


# --- planner/worker provider split -------------------------------------------------------


def _role_file(tmp_path: Path, name: str, *, model: str, key_env: str, **extra: object) -> Path:
    path = tmp_path / name
    path.write_text(
        json.dumps({**PROVIDER, "model": model, "api_key_env": key_env, **extra}),
        encoding="utf-8",
    )
    return path


@pytest.fixture
def roles(tmp_path):
    """Three distinct provider files (shared/planner/worker) and a key env for each."""
    files = {
        "shared": _role_file(tmp_path, "shared.json", model="shared-model", key_env="KEY_S"),
        "planner": _role_file(tmp_path, "planner.json", model="planner-model", key_env="KEY_P"),
        "worker": _role_file(tmp_path, "worker.json", model="worker-model", key_env="KEY_W"),
    }
    keys = {"KEY_S": "key-shared", "KEY_P": "key-planner", "KEY_W": "key-worker"}
    return files, keys


def _load(roles, *, args=(), envs=(), role="both"):
    files, keys = roles
    env = dict(keys)
    kwargs: dict[str, object] = {}
    names = {
        "shared": ("provider_file", "LLM_PROVIDER_FILE"),
        "planner": ("planner_provider_file", "LLM_PLANNER_PROVIDER_FILE"),
        "worker": ("worker_provider_file", "LLM_WORKER_PROVIDER_FILE"),
    }
    for name in args:
        kwargs[names[name][0]] = files[name]
    for name in envs:
        env[names[name][1]] = str(files[name])
    return HarnessConfig.from_env(env, role=role, **kwargs)  # type: ignore[arg-type]


@pytest.mark.parametrize(
    ("args", "envs", "planner", "worker"),
    [
        (("shared",), (), None, "shared-model"),
        (("shared", "planner"), (), "planner-model", "shared-model"),
        (("shared", "worker"), (), "shared-model", "worker-model"),
        (("shared", "planner", "worker"), (), "planner-model", "worker-model"),
        (("planner", "worker"), (), "planner-model", "worker-model"),
        ((), ("shared",), None, "shared-model"),
        ((), ("shared", "planner"), "planner-model", "shared-model"),
        ((), ("shared", "worker"), "shared-model", "worker-model"),
        ((), ("planner", "worker"), "planner-model", "worker-model"),
        (("planner",), ("shared", "worker"), "planner-model", "worker-model"),
        (("shared",), ("planner", "worker"), "shared-model", "shared-model"),
    ],
)
def test_role_selection_matrix(roles, args, envs, planner, worker):
    config = _load(roles, args=args, envs=envs)
    assert config.model.model == worker
    expected_planner = planner if planner != worker else None
    assert (
        config.planner_model.model if config.planner_model is not None else None
    ) == expected_planner
    assert config.effective_planner_model.model == (planner or worker)


def test_planner_only_selection_fails_naming_the_worker(roles):
    for kwargs in ({"args": ("planner",)}, {"envs": ("planner",)}):
        with pytest.raises(RoleProviderConfigError) as raised:
            _load(roles, **kwargs)
        assert raised.value.role == "worker"
        assert "worker provider: no model provider file selected" in str(raised.value)
        assert "LLM_WORKER_PROVIDER_FILE" in str(raised.value)


def test_worker_only_selection_fails_naming_the_planner(roles):
    for kwargs in ({"args": ("worker",)}, {"envs": ("worker",)}):
        with pytest.raises(RoleProviderConfigError) as raised:
            _load(roles, **kwargs)
        assert raised.value.role == "planner"
        assert "planner provider: no model provider file selected" in str(raised.value)
        assert "LLM_PLANNER_PROVIDER_FILE" in str(raised.value)


def test_no_selection_fails_once_for_both_roles(roles):
    with pytest.raises(RoleProviderConfigError, match="no model provider file selected") as raised:
        _load(roles)
    assert raised.value.role == "both"
    assert not str(raised.value).startswith(("planner provider", "worker provider"))
    assert isinstance(raised.value, ConfigError)


def test_different_api_key_envs_are_loaded_simultaneously(roles):
    config = _load(roles, args=("planner", "worker"))
    assert config.model.api_key == "key-worker" and config.model.api_key_env == "KEY_W"
    planner = config.effective_planner_model
    assert planner.api_key == "key-planner" and planner.api_key_env == "KEY_P"
    assert "key-planner" not in repr(config) and "key-worker" not in repr(config)


def test_split_changes_only_the_worker_when_model_is_replaced(roles):
    split = _load(roles, args=("planner", "worker"))
    swapped = replace(split, model=replace(split.model, model="other-worker"))
    assert swapped.model.model == "other-worker"
    assert swapped.effective_planner_model.model == "planner-model"

    shared = _load(roles, args=("shared",))
    assert shared.planner_model is None
    swapped = replace(shared, model=replace(shared.model, model="other"))
    assert swapped.effective_planner_model.model == "other"
    assert swapped.effective_planner_model is swapped.model


def test_harness_config_has_no_worker_alias_and_planner_model_is_last_field():
    assert not hasattr(HarnessConfig(), "worker_model")
    assert not hasattr(HarnessConfig(), "effective_worker_model")
    names = [f.name for f in fields(HarnessConfig)]
    # worker_profile_models is intentionally the last field (spec D-2); planner_model precedes it.
    assert names[-2:] == ["planner_model", "worker_profile_models"]
    assert HarnessConfig().planner_model is None
    default = HarnessConfig()
    assert default.effective_planner_model is default.model


def test_worker_role_ignores_a_broken_planner_selection(roles, tmp_path):
    files, keys = roles
    env = {
        **keys,
        "LLM_WORKER_PROVIDER_FILE": str(files["worker"]),
        "LLM_PLANNER_PROVIDER_FILE": str(tmp_path / "missing.json"),
    }
    config = HarnessConfig.from_env(env, role="worker")
    assert config.model.model == "worker-model" and config.planner_model is None
    # A planner provider whose key is missing does not matter either.
    env.pop("KEY_P")
    env["LLM_PLANNER_PROVIDER_FILE"] = str(files["planner"])
    assert HarnessConfig.from_env(env, role="worker").model.model == "worker-model"
    explicit = HarnessConfig.from_env(env, provider_file=files["worker"], role="worker")
    assert explicit.model.model == "worker-model"


def test_planner_role_loads_only_the_planner_selection(roles, tmp_path):
    files, keys = roles
    env = {**keys, "LLM_PLANNER_PROVIDER_FILE": str(files["planner"])}
    config = HarnessConfig.from_env(env, role="planner")
    assert config.model.model == "planner-model" and config.planner_model is None
    env["LLM_WORKER_PROVIDER_FILE"] = str(tmp_path / "missing.json")
    env.pop("KEY_W")
    assert HarnessConfig.from_env(env, role="planner").model.model == "planner-model"
    with pytest.raises(RoleProviderConfigError) as raised:
        HarnessConfig.from_env({**keys}, role="planner")
    assert raised.value.role == "planner"


def test_same_file_by_any_spelling_is_not_a_split(tmp_path, monkeypatch):
    monkeypatch.chdir(tmp_path)
    path = _role_file(tmp_path, "p.json", model="one", key_env="KEY_ONE")
    link = tmp_path / "link.json"
    link.symlink_to(path)
    env = {"KEY_ONE": "k"}
    for planner, worker in (("./p.json", "p.json"), ("p.json", str(path)), (str(link), "p.json")):
        config = HarnessConfig.from_env(
            env, planner_provider_file=planner, worker_provider_file=worker
        )
        assert config.planner_model is None
        assert config.effective_planner_model == config.model


def test_identical_content_in_different_files_is_not_a_split(tmp_path):
    first = _role_file(tmp_path, "a.json", model="same", key_env="KEY_ONE")
    second = _role_file(tmp_path, "b.json", model="same", key_env="KEY_ONE")
    config = HarnessConfig.from_env(
        {"KEY_ONE": "k"}, planner_provider_file=first, worker_provider_file=second
    )
    assert config.planner_model is None
    # A wire-relevant difference does make it a split.
    third = _role_file(tmp_path, "c.json", model="same", key_env="KEY_ONE", temperature=0.5)
    config = HarnessConfig.from_env(
        {"KEY_ONE": "k"}, planner_provider_file=third, worker_provider_file=second
    )
    assert config.planner_model is not None and config.planner_model.temperature == 0.5


def test_role_argument_beats_shared_argument_beats_role_env_beats_shared_env(roles):
    files, keys = roles
    env = {
        **keys,
        "LLM_PROVIDER_FILE": str(files["shared"]),
        "LLM_PLANNER_PROVIDER_FILE": str(files["planner"]),
    }
    # T11: an env role selector never beats the shared argument.
    config = HarnessConfig.from_env(env, provider_file=files["worker"])
    assert config.model.model == "worker-model" and config.planner_model is None
    config = HarnessConfig.from_env(
        env, provider_file=files["worker"], planner_provider_file=files["shared"]
    )
    assert config.model.model == "worker-model"
    assert config.effective_planner_model.model == "shared-model"
    # Without arguments the role env selector beats the shared env selector.
    config = HarnessConfig.from_env(env)
    assert config.model.model == "shared-model"
    assert config.effective_planner_model.model == "planner-model"


def test_role_errors_name_the_role_and_path(roles, tmp_path):
    files, keys = roles
    missing = tmp_path / "gone.json"
    with pytest.raises(RoleProviderConfigError) as raised:
        HarnessConfig.from_env(
            keys, planner_provider_file=missing, worker_provider_file=files["worker"]
        )
    assert raised.value.role == "planner"
    assert str(raised.value).startswith("planner provider: ")
    assert str(missing) in str(raised.value) and "not found" in str(raised.value)

    with pytest.raises(RoleProviderConfigError) as raised:
        HarnessConfig.from_env(
            keys, planner_provider_file=files["planner"], worker_provider_file=missing
        )
    assert raised.value.role == "worker"
    assert str(raised.value).startswith("worker provider: ") and str(missing) in str(raised.value)

    without_key = {k: v for k, v in keys.items() if k != "KEY_W"}
    with pytest.raises(RoleProviderConfigError, match="KEY_W") as raised:
        HarnessConfig.from_env(
            without_key,
            planner_provider_file=files["planner"],
            worker_provider_file=files["worker"],
        )
    assert raised.value.role == "worker"


def test_same_broken_path_is_reported_once_without_role_prefix(tmp_path):
    missing = tmp_path / "gone.json"
    with pytest.raises(RoleProviderConfigError) as raised:
        HarnessConfig.from_env({}, provider_file=missing)
    error = raised.value
    assert error.role == "both"
    assert str(missing) in str(error) and "not found" in str(error)
    assert not str(error).startswith(("planner provider", "worker provider"))
    assert str(error).count(str(missing)) == 1


def test_blank_arguments_and_env_values_count_as_unset(roles):
    files, keys = roles
    env = {
        **keys,
        "LLM_PROVIDER_FILE": str(files["shared"]),
        "LLM_PLANNER_PROVIDER_FILE": "   ",
        "LLM_WORKER_PROVIDER_FILE": "",
    }
    config = HarnessConfig.from_env(
        env, provider_file="", planner_provider_file="  ", worker_provider_file=""
    )
    assert config.model.model == "shared-model" and config.planner_model is None
    with pytest.raises(RoleProviderConfigError) as raised:
        HarnessConfig.from_env({"LLM_PLANNER_PROVIDER_FILE": " "}, provider_file="  ")
    assert raised.value.role == "both"


def test_resolve_role_provider_files_reports_sources(tmp_path):
    env = {
        "LLM_PROVIDER_FILE": "shared.json",
        "LLM_PLANNER_PROVIDER_FILE": "planner.json",
    }
    resolved = resolve_role_provider_files(env)
    assert resolved == {
        "planner": (Path("planner.json"), "LLM_PLANNER_PROVIDER_FILE"),
        "worker": (Path("shared.json"), "LLM_PROVIDER_FILE"),
    }
    resolved = resolve_role_provider_files(env, worker_provider_file="w.json")
    assert resolved["worker"] == (Path("w.json"), "argument")
    assert resolved["planner"][1] == "LLM_PLANNER_PROVIDER_FILE"
    resolved = resolve_role_provider_files(env, provider_file="arg.json")
    assert resolved == {
        "planner": (Path("arg.json"), "argument"),
        "worker": (Path("arg.json"), "argument"),
    }
    assert resolve_role_provider_files(env, role="worker") == {
        "worker": (Path("shared.json"), "LLM_PROVIDER_FILE")
    }
    assert selected_role_provider_file("planner", env) == (
        Path("planner.json"),
        "LLM_PLANNER_PROVIDER_FILE",
    )
    assert selected_role_provider_file("worker", env, provider_file="x.json") == (
        Path("x.json"),
        "argument",
    )


def test_credential_reference_normalization_freezing_and_warnings(tmp_path, caplog):
    import logging
    from types import MappingProxyType

    from base_harness.config import CredentialReference
    from base_harness.tools.builtin.common.credential_refs import resolve_login_credentials

    # N-4 + N-7: weak lowercase-alphanumeric <12 char password warns (ID only, not excluded),
    # unpaired _USER/_ORIGIN warns (ID part only), _ORIGIN normalizes host case & default ports.
    env = _env(
        tmp_path,
        HARNESS_CREDENTIAL_WEAK="password123",
        HARNESS_CREDENTIAL_WEAK_USER="u_weak",
        HARNESS_CREDENTIAL_WEAK_ORIGIN="https://BANK.TEST:443",
        HARNESS_CREDENTIAL_STRONG="StrongSecret1",
        HARNESS_CREDENTIAL_STRONG_USER="u_strong",
        HARNESS_CREDENTIAL_STRONG_ORIGIN="http://LOCAL.TEST:80",
        HARNESS_CREDENTIAL_PORTED="PortedSecret1",
        HARNESS_CREDENTIAL_PORTED_USER="u_ported",
        HARNESS_CREDENTIAL_PORTED_ORIGIN="https://BANK.TEST:8443",
        HARNESS_CREDENTIAL_FOO_USER="orphan",
    )
    with caplog.at_level(logging.WARNING, logger="base_harness.config"):
        cfg = HarnessConfig.from_env(env)

    assert "weak" in cfg.login_credentials
    assert cfg.login_credentials["weak"].origin == "https://bank.test"
    assert cfg.login_credentials["strong"].origin == "http://local.test"
    assert cfg.login_credentials["ported"].origin == "https://bank.test:8443"

    log_text = caplog.text
    assert "password123" not in log_text
    assert "11" not in log_text
    assert "'weak'" in log_text
    assert "'strong'" not in log_text
    assert "foo_user" in log_text

    # Origin normalization matches on resolve_login_credentials
    resolved = resolve_login_credentials(
        {"credential_id": "weak"},
        cfg.login_credentials,
        login_url="https://bank.test/api/login",
        page_url="https://BANK.TEST:443/login",
    )
    assert resolved.user_id == "u_weak"

    # HarnessConfig.__post_init__ freezes mutable login_credentials dict
    mutable = {"x": CredentialReference("x", "ux", "SecretValue!99", "https://bank.test")}
    direct_cfg = HarnessConfig(login_credentials=mutable)
    mutable["y"] = CredentialReference("y", "uy", "OtherValue!99", None)
    assert isinstance(direct_cfg.login_credentials, MappingProxyType)
    assert list(direct_cfg.login_credentials) == ["x"]


# --- Phase 2: per-worker-profile model routing -------------------------------


def _profile_setup(tmp_path):
    worker = _role_file(tmp_path, "worker.json", model="worker-model", key_env="KEY_W")
    a = _role_file(tmp_path, "a.json", model="model-a", key_env="KEY_A")
    b = _role_file(tmp_path, "b.json", model="model-b", key_env="KEY_B")
    env = {"KEY_W": "kw", "KEY_A": "ka", "KEY_B": "kb"}
    return worker, a, b, env


def test_from_env_loads_worker_profile_models_with_distinct_keys(tmp_path):
    worker, a, b, env = _profile_setup(tmp_path)
    cfg = HarnessConfig.from_env(
        env,
        provider_file=worker,
        worker_profile_provider_files={"prof_b": b, "prof_a": a},
    )
    assert list(cfg.worker_profile_models) == ["prof_a", "prof_b"]
    assert cfg.worker_model_for("prof_a").model == "model-a"
    assert cfg.worker_model_for("prof_a").api_key_env == "KEY_A"
    assert cfg.worker_model_for("prof_b").api_key_env == "KEY_B"
    assert cfg.worker_model_for("unknown") is cfg.model
    assert cfg.model.model == "worker-model"


def test_runtime_profile_key_is_scoped_and_not_persisted_in_config_repr(tmp_path):
    worker, a, b, env = _profile_setup(tmp_path)
    original_env = dict(env)
    cfg = HarnessConfig.from_env(
        env,
        provider_file=worker,
        worker_profile_provider_files={"prof_a": a, "prof_b": b},
        worker_profile_api_key_overrides={"prof_a": "runtime-only-a"},
    )
    assert cfg.worker_model_for("prof_a").api_key == "runtime-only-a"
    assert cfg.worker_model_for("prof_b").api_key == "kb"
    assert cfg.model.api_key == "kw"
    assert env == original_env
    assert "runtime-only-a" not in repr(cfg)


def test_same_profile_provider_file_keeps_distinct_runtime_keys(tmp_path):
    worker, a, _, env = _profile_setup(tmp_path)
    cfg = HarnessConfig.from_env(
        env,
        provider_file=worker,
        worker_profile_provider_files={"prof_a": a, "prof_b": a},
        worker_profile_api_key_overrides={"prof_a": "runtime-a", "prof_b": "runtime-b"},
    )
    assert cfg.worker_model_for("prof_a").api_key == "runtime-a"
    assert cfg.worker_model_for("prof_b").api_key == "runtime-b"
    with pytest.raises(ConfigError, match="unselected profile"):
        HarnessConfig.from_env(
            env,
            provider_file=worker,
            worker_profile_provider_files={"prof_a": a},
            worker_profile_api_key_overrides={"prof_b": "must-not-be-used"},
        )


def test_identical_profile_provider_is_kept_with_its_own_provider_file(tmp_path):
    worker, _, _, env = _profile_setup(tmp_path)
    twin = _role_file(tmp_path, "twin.json", model="worker-model", key_env="KEY_W")
    cfg = HarnessConfig.from_env(
        env, provider_file=worker, worker_profile_provider_files={"twin": twin}
    )
    assert "twin" in cfg.worker_profile_models
    assert Path(cfg.worker_model_for("twin").provider_file) == twin.resolve()
    assert Path(cfg.worker_model_for("twin").provider_file) != Path(cfg.model.provider_file)


def test_replace_model_keeps_declared_profiles_and_config_stays_hashable(tmp_path):
    worker, a, _, env = _profile_setup(tmp_path)
    cfg = HarnessConfig.from_env(
        env, provider_file=worker, worker_profile_provider_files={"prof_a": a}
    )
    other = replace(cfg.model, model="x-model")
    swapped = replace(cfg, model=other)
    assert swapped.worker_model_for("prof_a") == cfg.worker_model_for("prof_a")
    assert swapped.worker_model_for("undeclared") is other
    assert isinstance(hash(cfg), int)
    with pytest.raises(TypeError):
        cfg.worker_profile_models["prof_a"] = other  # type: ignore[index]
    unsorted = HarnessConfig(
        worker_profile_models={"z_p": other, "a_p": cfg.model}  # type: ignore[arg-type]
    )
    assert isinstance(unsorted.worker_profile_models, MappingProxyType)
    assert list(unsorted.worker_profile_models) == ["a_p", "z_p"]
    same = HarnessConfig(worker_profile_models={"a_p": cfg.model, "z_p": other})
    assert same == unsorted
    assert HarnessConfig(worker_profile_models={"a_p": cfg.model}) != unsorted


@pytest.mark.parametrize("role", ["planner", "worker"])
def test_profile_files_require_role_both(tmp_path, role):
    worker, a, _, env = _profile_setup(tmp_path)
    with pytest.raises(ConfigError, match="requires role='both'"):
        HarnessConfig.from_env(
            env,
            provider_file=worker,
            role=role,
            worker_profile_provider_files={"prof_a": a},
        )


@pytest.mark.parametrize("empty", [{}, None])
@pytest.mark.parametrize("role", ["planner", "worker"])
def test_empty_profile_files_pass_for_any_role(tmp_path, role, empty):
    worker, _, _, env = _profile_setup(tmp_path)
    cfg = HarnessConfig.from_env(
        env,
        provider_file=worker,
        role=role,
        worker_profile_provider_files=empty,
    )
    assert dict(cfg.worker_profile_models) == {}


def test_broken_profile_file_reports_profile_error(tmp_path):
    worker, a, _, env = _profile_setup(tmp_path)
    broken = tmp_path / "broken.json"
    broken.write_text("{not json", encoding="utf-8")
    with pytest.raises(RoleProviderConfigError) as err:
        HarnessConfig.from_env(
            env,
            provider_file=worker,
            worker_profile_provider_files={"prof_a": a, "prof_bad": broken},
        )
    assert err.value.role == "worker_profile"
    assert err.value.profile_id == "prof_bad"
    assert "worker profile 'prof_bad' provider" in str(err.value)


def test_harness_config_validates_worker_profile_models():
    m = HarnessConfig().model
    with pytest.raises(ConfigError):
        HarnessConfig(worker_profile_models={"reporting_audit": m})
    for bad in ("", "has space", "a/b", "x" * 65):
        with pytest.raises(ConfigError):
            HarnessConfig(worker_profile_models={bad: m})
    with pytest.raises(ConfigError):
        HarnessConfig(worker_profile_models={"ok": "not-a-model"})  # type: ignore[dict-item]
    with pytest.raises(ConfigError):
        HarnessConfig(worker_profile_models=[("ok", m)])  # type: ignore[arg-type]


def test_invalid_profile_id_error_precedes_file_access(tmp_path):
    worker, _, _, env = _profile_setup(tmp_path)
    missing = tmp_path / "nonexistent.json"
    with pytest.raises(ConfigError) as err:
        HarnessConfig.from_env(
            env,
            provider_file=worker,
            worker_profile_provider_files={"reporting_audit": missing},
        )
    assert "reporting_audit" in str(err.value)
    assert "nonexistent" not in str(err.value)
    long_key = "k" * 200
    with pytest.raises(ConfigError) as err:
        HarnessConfig.from_env(
            env,
            provider_file=worker,
            worker_profile_provider_files={long_key: missing},
        )
    assert long_key not in str(err.value)
    assert len(str(err.value)) < 200


# --- planner transcript replay (Iter42 slice 3) ------------------------------------------


def test_cross_round_delta_defaults_off_and_validates_on_the_dataclass():
    defaults = ModelConfig()
    assert defaults.cross_round_delta is False and defaults.cross_round_delta_rounds == 4
    on = ModelConfig(cross_round_delta=True, cross_round_delta_rounds=8)
    assert on.cross_round_delta is True and on.cross_round_delta_rounds == 8
    assert ModelConfig(cross_round_delta_rounds=1).cross_round_delta_rounds == 1
    for value in (0, 9, -1, True, 4.0, "4", None):
        with pytest.raises(ConfigError, match="cross_round_delta_rounds must be an integer"):
            ModelConfig(cross_round_delta_rounds=value)  # type: ignore[arg-type]
    for value in (1, "true", None):
        with pytest.raises(ConfigError, match="cross_round_delta must be a boolean"):
            ModelConfig(cross_round_delta=value)  # type: ignore[arg-type]
    for api_format in ("anthropic", "claude_cli"):
        other = {"api_format": api_format, "base_url": "https://provider.example.invalid/v1",
                 **({"api_key": ""} if api_format == "claude_cli" else {})}
        ModelConfig(**other)  # the defaults are valid for every format
        for settings in ({"cross_round_delta": True}, {"cross_round_delta_rounds": 2}):
            with pytest.raises(ConfigError, match="requires api_format 'openai_responses'"):
                ModelConfig(**other, **settings)


def test_provider_cross_round_delta_keys_parse_and_absent_keys_change_nothing(tmp_path):
    env = {"PROVIDER_API_KEY": "test-only"}
    plain = load_model_config(_provider_file(tmp_path), env)
    # An absent key leaves the config equal to one built before the keys existed.
    assert plain == replace(plain, cross_round_delta=False, cross_round_delta_rounds=4)
    assert (plain.cross_round_delta, plain.cross_round_delta_rounds) == (False, 4)
    on = load_model_config(_provider_file(tmp_path, {**PROVIDER, "cross_round_delta": True}), env)
    assert (on.cross_round_delta, on.cross_round_delta_rounds) == (True, 4)
    assert on == replace(plain, cross_round_delta=True)
    bounded = load_model_config(
        _provider_file(
            tmp_path, {**PROVIDER, "cross_round_delta": True, "cross_round_delta_rounds": 8}
        ),
        env,
    )
    assert (bounded.cross_round_delta, bounded.cross_round_delta_rounds) == (True, 8)


@pytest.mark.parametrize(
    ("settings", "match"),
    [
        ({"cross_round_delta": "true"}, "cross_round_delta must be a boolean"),
        ({"cross_round_delta": 1}, "cross_round_delta must be a boolean"),
        ({"cross_round_delta": None}, "cross_round_delta must be a boolean"),
        ({"cross_round_delta_rounds": 0}, "cross_round_delta_rounds must be an integer"),
        ({"cross_round_delta_rounds": 9}, "cross_round_delta_rounds must be an integer"),
        ({"cross_round_delta_rounds": 4.0}, "cross_round_delta_rounds must be an integer"),
        ({"cross_round_delta_rounds": True}, "cross_round_delta_rounds must be an integer"),
        ({"cross_round_delta": True, "api_format": "anthropic"},
         "cross_round_delta requires api_format 'openai_responses'"),
        ({"cross_round_delta_rounds": 2, "api_format": "anthropic"},
         "cross_round_delta requires api_format 'openai_responses'"),
    ],
)
def test_provider_cross_round_delta_keys_are_strict(tmp_path, settings, match):
    path = _provider_file(tmp_path, {**PROVIDER, **settings})
    with pytest.raises(ConfigError, match=match):
        load_model_config(path, {"PROVIDER_API_KEY": "test-only"})


def test_a_claude_cli_provider_file_rejects_cross_round_delta(tmp_path):
    document = {"schema_version": "provider-1", "api_format": "claude_cli", "model": "opus",
                "cross_round_delta": True}
    with pytest.raises(ConfigError, match="cross_round_delta"):
        load_model_config(_provider_file(tmp_path, document), {})
