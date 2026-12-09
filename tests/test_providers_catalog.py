"""Every checked-in `providers/*.json` is a loadable provider-1 file the Web UI lists.

Contract owners: `config.load_model_config` (the one strict provider-1 parser) and
`ui_jobs.list_providers` (the secret-free catalog behind the provider picker). A file that
fails either is one an operator can select by path but not run, or cannot select at all;
`list_providers` skips such a file silently, so only this comparison shows it.

No test here reads the host's credential environment: `load_model_config` gets an explicit
mapping, and `list_providers`, which takes none, has its one environment reader replaced by
an isolated mapping (`catalog_env`), with the named variables also removed from the process
environment for the test so a read that bypassed the reader would see nothing.

Expected values are read from each file as checked in. The two Anthropic rows also pin the
model and output limit the provider stewardship report fixed for them; reasoning effort is
the operator's to tune, so it is only required to be a level the Messages API accepts.
"""

from __future__ import annotations

import json
from pathlib import Path

import pytest

from base_harness import ui_jobs
from base_harness.config import ModelConfig, load_model_config
from base_harness.errors import ConfigError

PROVIDERS_DIR = Path(__file__).resolve().parents[1] / "providers"
PROVIDER_FILES = sorted(PROVIDERS_DIR.glob("*.json"))
PLACEHOLDER_KEY = "catalog-test-placeholder"
# provider_id -> (model, max_output_tokens)
PINNED = {
    "anthropic-claude-opus-5-5": ("claude-opus-5-5", 32000),
    "anthropic-claude-mythos-5-2": ("claude-mythos-5-2", 32000),
}
ANTHROPIC_EFFORTS = {"low", "medium", "high", "xhigh", "max"}


def _raw(path: Path) -> dict:
    return json.loads(path.read_text(encoding="utf-8"))


def _key_env(path: Path) -> str:
    """The key variable the file names; "" for a keyless `claude_cli` file."""
    return _raw(path).get("api_key_env", "")


def _load(path: Path) -> ModelConfig:
    key_env = _key_env(path)
    return load_model_config(path, {key_env: PLACEHOLDER_KEY} if key_env else {})


KEY_ENVS = sorted({_key_env(path) for path in PROVIDER_FILES} - {""})


@pytest.fixture(autouse=True)
def catalog_env(monkeypatch: pytest.MonkeyPatch) -> dict[str, str]:
    """The only environment `ui_jobs` can see: empty unless a test fills it."""
    env: dict[str, str] = {}
    monkeypatch.setattr(ui_jobs, "read_experiment_env", env.get)
    for name in KEY_ENVS:
        monkeypatch.delenv(name, raising=False)
    return env


def _listed() -> dict[str, dict]:
    return {item["provider_id"]: item for item in ui_jobs.list_providers(PROVIDERS_DIR)}


def test_catalog_is_discovered() -> None:
    # An empty glob would make every parametrized case below vanish instead of fail.
    assert PROVIDER_FILES
    assert set(PINNED) <= {path.stem for path in PROVIDER_FILES}


@pytest.mark.parametrize("path", PROVIDER_FILES, ids=lambda path: path.stem)
def test_provider_file_loads_with_a_placeholder_key(path: Path) -> None:
    raw = _raw(path)
    cfg = _load(path)
    assert cfg.provider_file == str(path)
    assert (cfg.model, cfg.base_url) == (raw["model"], raw.get("base_url", ""))
    key_env = _key_env(path)
    # A CLI or OAuth file names no key that is read: auth comes from the local CLI or saved sign-in.
    expected_key = (
        "" if (not key_env or raw.get("auth_mode") == "openai_oauth") else PLACEHOLDER_KEY
    )
    assert (cfg.api_key_env, cfg.api_key) == (key_env, expected_key)
    assert cfg.api_format == raw.get("api_format", "openai_responses")
    # The file's own reasoning effort is what the run sends; 0 output tokens means "unset".
    assert cfg.reasoning_effort == raw.get("reasoning", {}).get("effort", cfg.reasoning_effort)
    assert cfg.max_output_tokens == (raw.get("max_output_tokens") or None)


def test_provider_file_without_its_key_is_refused() -> None:
    # Paired with the load above: the placeholder is what makes it pass, not a lax parser.
    with pytest.raises(ConfigError):
        load_model_config(PROVIDER_FILES[0], {})


@pytest.mark.parametrize("path", PROVIDER_FILES, ids=lambda path: path.stem)
def test_provider_file_is_listed_by_the_ui_catalog(path: Path) -> None:
    raw = _raw(path)
    listed = _listed()
    assert path.stem in listed
    item = listed[path.stem]
    assert (item["model"], item["base_url"]) == (raw["model"], raw.get("base_url", ""))
    assert item["api_key_env"] == _key_env(path)
    assert item["max_output_tokens"] == _load(path).max_output_tokens
    assert PLACEHOLDER_KEY not in json.dumps(item) and "api_key" not in item


def test_ui_catalog_lists_exactly_the_provider_files() -> None:
    assert sorted(_listed()) == sorted(path.stem for path in PROVIDER_FILES)


@pytest.mark.parametrize("provider_id", sorted(PINNED))
def test_pinned_anthropic_provider_values(provider_id: str) -> None:
    model, max_output_tokens = PINNED[provider_id]
    cfg = _load(PROVIDERS_DIR / f"{provider_id}.json")
    assert (cfg.api_format, cfg.model) == ("anthropic", model)
    assert cfg.reasoning_effort in ANTHROPIC_EFFORTS
    assert cfg.max_output_tokens == max_output_tokens
    item = _listed()[provider_id]
    assert item["reasoning_effort"] == cfg.reasoning_effort
    assert item["max_output_tokens"] == max_output_tokens
    assert (item["api_format"], item["model"]) == ("anthropic", model)


def test_ui_catalog_reads_key_presence_from_the_isolated_environment_only(
    catalog_env: dict[str, str], monkeypatch: pytest.MonkeyPatch
) -> None:
    assert KEY_ENVS
    # Nothing configured: every row is listed, none reports a key.
    assert {item["env_configured"] for item in _listed().values()} == {False}
    # One variable configured in the isolated mapping: exactly its rows report a key, and
    # the value never reaches the catalog.
    configured = KEY_ENVS[0]
    catalog_env[configured] = PLACEHOLDER_KEY
    listed = _listed()
    assert {pid for pid, item in listed.items() if item["env_configured"]} == {
        path.stem for path in PROVIDER_FILES if _key_env(path) == configured
    }
    assert PLACEHOLDER_KEY not in json.dumps(listed)
    # A key present only in the process environment is not what the catalog reports.
    catalog_env.clear()
    monkeypatch.setenv(configured, PLACEHOLDER_KEY)
    assert {item["env_configured"] for item in _listed().values()} == {False}
