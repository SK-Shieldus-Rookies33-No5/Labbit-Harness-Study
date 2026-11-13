import pytest

from base_harness.config import HarnessConfig
from base_harness.errors import ConfigError


def test_defaults_when_env_empty():
    config = HarnessConfig.from_env({})
    assert config.loop.max_steps == 12
    assert config.policy.allowed_hosts == ("127.0.0.1", "localhost")
    assert config.policy.allow_mutating is False


def test_env_overrides():
    config = HarnessConfig.from_env(
        {
            "LLM_MODEL": "m",
            "HARNESS_MAX_STEPS": "3",
            "HARNESS_ALLOWED_HOSTS": "a.test, b.test:8080 ,",
            "HARNESS_ALLOW_MUTATING": "yes",
        }
    )
    assert config.model.model == "m"
    assert config.loop.max_steps == 3
    assert config.policy.allowed_hosts == ("a.test", "b.test:8080")
    assert config.policy.allow_mutating is True


def test_empty_allowlist_is_explicit():
    assert HarnessConfig.from_env({"HARNESS_ALLOWED_HOSTS": ""}).policy.allowed_hosts == ()


@pytest.mark.parametrize(
    "env",
    [
        {"HARNESS_MAX_STEPS": "0"},
        {"HARNESS_MAX_STEPS": "x"},
        {"HARNESS_ALLOW_MUTATING": "maybe"},
        {"HARNESS_TOOL_TIMEOUT": "-1"},
    ],
)
def test_invalid_values_fail_loud(env):
    with pytest.raises(ConfigError):
        HarnessConfig.from_env(env)
