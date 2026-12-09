"""ModelConfig 숫자 필드의 범위·유한성 계약.

보호하는 계약: 잘못되었거나 극단적인 숫자 설정은 직접 생성(`ModelConfig(...)`)과
provider-1 JSON(`load_model_config`) 두 경로에서 같은 `ConfigError`로 닫힌다. 깨지면
운영자는 실행 시작 시점의 설정 오류 대신 모델 호출 중의 `OverflowError`, 끝나지 않는
재시도 대기, 제공자 400 응답을 보게 된다. 각 거부 사례는 같은 필드의 허용 경계값과 짝을
이뤄, 항상 거부하는 구현도 잡는다.
"""

from __future__ import annotations

import json
import math
from pathlib import Path

import pytest

from base_harness.config import (
    MODEL_MAX_RETRIES_MAX,
    MODEL_RETRY_BACKOFF_MAX_S,
    MODEL_TEMPERATURE_MAX,
    MODEL_TIMEOUT_MAX_S,
    MODEL_TOKEN_COUNT_MAX,
    HarnessConfig,
    ModelConfig,
    load_model_config,
)
from base_harness.errors import ConfigError

PROVIDER = {
    "schema_version": "provider-1",
    "base_url": "https://provider.example.invalid/v1",
    "model": "open-model",
    "api_key_env": "PROVIDER_API_KEY",
}
ENV = {"PROVIDER_API_KEY": "test-only"}
HUGE = 10**400  # float()로 바꾸면 OverflowError가 나는 정수
FLOAT_FIELDS = ("timeout_s", "temperature", "retry_backoff_base_s", "retry_backoff_max_s")
INT_FIELDS = (
    "max_output_tokens",
    "max_retries",
    "context_window_tokens",
    "context_output_reserve_tokens",
)


def _write(tmp_path: Path, settings: dict[str, object]) -> Path:
    path = tmp_path / "provider.json"
    path.write_text(json.dumps({**PROVIDER, **settings}), encoding="utf-8")
    return path


def _load(tmp_path: Path, settings: dict[str, object]) -> ModelConfig:
    return load_model_config(_write(tmp_path, settings), ENV)


def _with_context(field: str, value: object) -> dict[str, object]:
    """reserve는 window가 있어야 하므로, 검사 대상 필드만 문제가 되게 나머지를 채운다."""
    if field == "context_output_reserve_tokens":
        return {"context_window_tokens": MODEL_TOKEN_COUNT_MAX, field: value}
    return {field: value}


def _assert_both_reject(tmp_path: Path, settings: dict[str, object], match: str) -> None:
    with pytest.raises(ConfigError, match=match):
        ModelConfig(**settings)
    with pytest.raises(ConfigError, match=match) as caught:
        _load(tmp_path, settings)
    assert "provider.json" in str(caught.value)


def test_bounds_are_the_documented_values():
    assert MODEL_TIMEOUT_MAX_S == 86_400.0
    assert MODEL_TEMPERATURE_MAX == 2.0
    assert MODEL_MAX_RETRIES_MAX == 20
    assert MODEL_RETRY_BACKOFF_MAX_S == 3_600.0
    assert MODEL_TOKEN_COUNT_MAX == 2**53 - 1


@pytest.mark.parametrize(
    "settings",
    [
        {"timeout_s": 1e-9},
        {"timeout_s": MODEL_TIMEOUT_MAX_S},
        {"timeout_s": 86_400},
        {"temperature": 0},
        {"temperature": 0.0},
        {"temperature": MODEL_TEMPERATURE_MAX},
        {"max_retries": 0},
        {"max_retries": MODEL_MAX_RETRIES_MAX},
        {"retry_backoff_base_s": 1e-9, "retry_backoff_max_s": 1e-9},
        {
            "retry_backoff_base_s": MODEL_RETRY_BACKOFF_MAX_S,
            "retry_backoff_max_s": MODEL_RETRY_BACKOFF_MAX_S,
        },
        {"max_output_tokens": 1},
        {"max_output_tokens": MODEL_TOKEN_COUNT_MAX},
        {"context_window_tokens": 1},
        {"context_window_tokens": MODEL_TOKEN_COUNT_MAX},
        {
            "context_window_tokens": MODEL_TOKEN_COUNT_MAX,
            "context_output_reserve_tokens": MODEL_TOKEN_COUNT_MAX - 1,
            "max_output_tokens": MODEL_TOKEN_COUNT_MAX - 1,
        },
    ],
)
def test_boundary_values_load_identically_from_both_paths(tmp_path, settings):
    direct = ModelConfig(**settings)
    loaded = _load(tmp_path, settings)
    for key, value in settings.items():
        assert getattr(direct, key) == value
        assert getattr(loaded, key) == value
    for key in FLOAT_FIELDS:
        assert type(getattr(loaded, key)) is float


@pytest.mark.parametrize(
    ("settings", "match"),
    [
        ({"timeout_s": 0}, r"timeout_s must be > 0"),
        ({"timeout_s": 0.0}, r"timeout_s must be > 0"),
        ({"timeout_s": -1}, r"timeout_s must be > 0"),
        ({"timeout_s": 86_400.001}, r"timeout_s must be <= 86400"),
        ({"timeout_s": 86_401}, r"timeout_s must be <= 86400"),
        ({"temperature": -0.001}, r"temperature must be >= 0"),
        ({"temperature": 2.001}, r"temperature must be <= 2"),
        ({"temperature": 3}, r"temperature must be <= 2"),
        ({"max_retries": -1}, r"max_retries must be an integer >= 0"),
        ({"max_retries": 21}, r"max_retries must be <= 20"),
        ({"max_retries": 2.0}, r"max_retries must be an integer >= 0"),
        ({"max_retries": None}, r"max_retries must be an integer >= 0"),
        ({"retry_backoff_base_s": 0}, r"retry_backoff_base_s must be > 0"),
        ({"retry_backoff_base_s": -5.0}, r"retry_backoff_base_s must be > 0"),
        ({"retry_backoff_max_s": 0.0}, r"retry_backoff_max_s must be > 0"),
        ({"retry_backoff_max_s": 3_600.5}, r"retry_backoff_max_s must be <= 3600"),
        (
            {"retry_backoff_base_s": 3_601, "retry_backoff_max_s": 3_600},
            r"retry_backoff_base_s must be <= 3600",
        ),
        ({"max_output_tokens": -1}, r"max_output_tokens must be an integer >= 0"),
        ({"max_output_tokens": 1.0}, r"max_output_tokens must be an integer >= 0"),
        ({"max_output_tokens": "8192"}, r"max_output_tokens must be an integer >= 0"),
        ({"max_output_tokens": 2**53}, r"max_output_tokens must be <= 9007199254740991"),
        ({"context_window_tokens": 0}, r"context_window_tokens must be a positive integer"),
        ({"context_window_tokens": 2**53}, r"context_window_tokens must be <= 9007199254740991"),
        (
            {"context_window_tokens": 8192, "context_output_reserve_tokens": 2**53},
            r"context_output_reserve_tokens must be <= 9007199254740991",
        ),
    ],
)
def test_out_of_range_values_fail_closed_on_both_paths(tmp_path, settings, match):
    _assert_both_reject(tmp_path, settings, match)


@pytest.mark.parametrize("value", [True, False])
@pytest.mark.parametrize("field", FLOAT_FIELDS)
def test_bool_is_not_a_number(tmp_path, field, value):
    _assert_both_reject(tmp_path, {field: value}, rf"{field} must be a finite number")


@pytest.mark.parametrize("value", [True, False])
@pytest.mark.parametrize("field", INT_FIELDS)
def test_bool_is_not_an_integer(tmp_path, field, value):
    _assert_both_reject(tmp_path, _with_context(field, value), rf"{field} must be ")


@pytest.mark.parametrize("value", ["600", None, [1], {"s": 1}])
@pytest.mark.parametrize("field", FLOAT_FIELDS)
def test_non_numeric_types_are_rejected(tmp_path, field, value):
    _assert_both_reject(tmp_path, {field: value}, rf"{field} must be a finite number")


@pytest.mark.parametrize("value", [math.nan, math.inf, -math.inf])
@pytest.mark.parametrize("field", FLOAT_FIELDS)
def test_direct_construction_rejects_non_finite_floats(field, value):
    with pytest.raises(ConfigError, match=rf"{field} must be a finite number"):
        ModelConfig(**{field: value})


@pytest.mark.parametrize("value", [math.nan, math.inf, -math.inf, 1.5])
@pytest.mark.parametrize("field", INT_FIELDS)
def test_direct_construction_rejects_floats_in_integer_fields(field, value):
    with pytest.raises(ConfigError, match=rf"{field} must be "):
        ModelConfig(**_with_context(field, value))


@pytest.mark.parametrize("literal", ["NaN", "Infinity", "-Infinity"])
@pytest.mark.parametrize("field", FLOAT_FIELDS + INT_FIELDS)
def test_json_non_finite_literals_are_rejected(tmp_path, field, literal):
    path = tmp_path / "provider.json"
    path.write_text(json.dumps(PROVIDER)[:-1] + f', "{field}": {literal}}}', encoding="utf-8")
    with pytest.raises(ConfigError, match="non-finite"):
        load_model_config(path, ENV)


@pytest.mark.parametrize("literal", ["1e400", "-1e400"])
@pytest.mark.parametrize("field", FLOAT_FIELDS)
def test_json_float_overflowing_to_infinity_is_rejected(tmp_path, field, literal):
    # json은 1e400을 오류 없이 inf로 읽는다. 상수 리터럴 검사만으로는 막히지 않는다.
    path = tmp_path / "provider.json"
    path.write_text(json.dumps(PROVIDER)[:-1] + f', "{field}": {literal}}}', encoding="utf-8")
    with pytest.raises(ConfigError, match=rf"{field} must be a finite number"):
        load_model_config(path, ENV)


@pytest.mark.parametrize("value", [HUGE, -HUGE])
@pytest.mark.parametrize("field", FLOAT_FIELDS + INT_FIELDS)
def test_huge_integers_raise_config_error_not_overflow_error(tmp_path, field, value):
    _assert_both_reject(tmp_path, _with_context(field, value), rf"{field} must be ")


def test_integer_literal_beyond_the_interpreter_digit_limit_is_a_config_error(tmp_path):
    path = tmp_path / "provider.json"
    digits = "9" * 5000
    path.write_text(json.dumps(PROVIDER)[:-1] + f', "timeout_s": {digits}}}', encoding="utf-8")
    with pytest.raises(ConfigError, match="not valid strict JSON"):
        load_model_config(path, ENV)


def test_retry_backoff_cap_must_not_be_below_base(tmp_path):
    equal = {"retry_backoff_base_s": 5.0, "retry_backoff_max_s": 5.0}
    assert ModelConfig(**equal).retry_backoff_max_s == 5.0
    assert _load(tmp_path, equal).retry_backoff_max_s == 5.0
    _assert_both_reject(
        tmp_path,
        {"retry_backoff_base_s": 5.0, "retry_backoff_max_s": 4.999},
        "retry_backoff_max_s must be greater than or equal to retry_backoff_base_s",
    )
    # 기본 상한(60초)보다 큰 base만 지정해도 같은 불변식에 걸린다.
    _assert_both_reject(
        tmp_path, {"retry_backoff_base_s": 61.0}, "retry_backoff_max_s must be greater than"
    )


@pytest.mark.parametrize(
    ("settings", "match"),
    [
        ({"context_output_reserve_tokens": 1}, "requires context_window_tokens"),
        ({"context_window_tokens": 100, "context_output_reserve_tokens": 100}, "must be less"),
        ({"context_window_tokens": 100, "max_output_tokens": 100}, "must be less than"),
    ],
)
def test_context_budget_cross_field_invariants_hold(tmp_path, settings, match):
    _assert_both_reject(tmp_path, settings, match)
    allowed = {"context_window_tokens": 100, "context_output_reserve_tokens": 99}
    assert ModelConfig(**allowed).context_output_reserve_tokens == 99
    assert _load(tmp_path, allowed).context_output_reserve_tokens == 99


def test_zero_output_limit_still_means_provider_default(tmp_path):
    assert ModelConfig(max_output_tokens=0).max_output_tokens is None
    assert _load(tmp_path, {"max_output_tokens": 0}).max_output_tokens is None
    assert _load(tmp_path, {}).max_output_tokens is None


def test_integer_valued_floats_compare_equal_without_changing_defaults():
    assert ModelConfig(timeout_s=600, retry_backoff_base_s=1) == ModelConfig()
    defaults = ModelConfig()
    assert (defaults.timeout_s, defaults.temperature, defaults.max_retries) == (600.0, 0.0, 2)
    assert (defaults.retry_backoff_base_s, defaults.retry_backoff_max_s) == (1.0, 60.0)


def test_json_round_trip_matches_direct_construction(tmp_path):
    settings = {
        "timeout_s": 900,
        "temperature": 0.7,
        "max_output_tokens": 32_000,
        "max_retries": 5,
        "retry_backoff_base_s": 5.0,
        "retry_backoff_max_s": 60.0,
        "context_window_tokens": 1_000_000,
        "context_output_reserve_tokens": 32_768,
    }
    path = _write(tmp_path, settings)
    loaded = load_model_config(path, ENV)
    direct = ModelConfig(
        base_url=PROVIDER["base_url"],
        model=PROVIDER["model"],
        api_key=ENV["PROVIDER_API_KEY"],
        reasoning_effort="",
        **settings,
    )
    assert loaded == direct
    # 읽은 값을 다시 써도 같은 설정으로 읽힌다.
    again = tmp_path / "again.json"
    again.write_text(
        json.dumps({**PROVIDER, **{key: getattr(loaded, key) for key in settings}}),
        encoding="utf-8",
    )
    assert load_model_config(again, ENV) == loaded


@pytest.mark.parametrize("raw", ["nan", "inf", "-inf", "Infinity"])
def test_env_float_settings_reject_non_finite_values(tmp_path, raw):
    env = {**ENV, "LLM_PROVIDER_FILE": str(_write(tmp_path, {}))}
    assert HarnessConfig.from_env({**env, "HARNESS_TOOL_TIMEOUT": "2.5"}).tools.timeout_s == 2.5
    with pytest.raises(ConfigError, match="HARNESS_TOOL_TIMEOUT must be"):
        HarnessConfig.from_env({**env, "HARNESS_TOOL_TIMEOUT": raw})
