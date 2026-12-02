import json
import os
import secrets
from pathlib import Path
from unittest.mock import patch

import pytest

from base_harness.config import (
    LEGACY_MODEL_ENV,
    HarnessConfig,
    ModelConfig,
    load_model_config,
    resolve_provider_file,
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
