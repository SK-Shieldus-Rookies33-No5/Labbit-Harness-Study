import json

import pytest

from base_harness.config import HarnessConfig
from base_harness.errors import ConfigError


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
