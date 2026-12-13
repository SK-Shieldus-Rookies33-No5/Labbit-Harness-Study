"""Web UI provider edits keep every provider-1 setting the editor form does not send.

Contract owner: `ui_jobs.save_provider` (write) and `config.load_model_config` (the only
strict provider-1 parser). A broken contract is observable as a provider file that silently
loses settings after an operator presses save in the Web UI.
"""

from __future__ import annotations

import json
from http import HTTPStatus
from pathlib import Path
from typing import Any

import pytest

from base_harness import config, ui_jobs
from base_harness.config import load_model_config

ENV = {"EXAMPLE_MODEL_KEY": "validation-placeholder"}
REQUIRED = {
    "schema_version": "provider-1",
    "base_url": "https://provider.example.invalid/v1",
    "model": "sample",
    "api_key_env": "EXAMPLE_MODEL_KEY",
}
# Fields the editor form always submits; a blank input intentionally removes them.
# "reasoning" is not one of them: the form sends it only when the operator changes the effort.
FORM_OWNED = ("timeout_s", "temperature", "max_output_tokens", "max_retries")
# Anthropic and OpenAI-only settings need separate valid provider documents.
OPTIONAL_VALUES: dict[str, Any] = {
    "timeout_s": 900,
    "temperature": 0.2,
    "max_output_tokens": 32000,
    "context_window_tokens": 1_000_000,
    "context_output_reserve_tokens": 32768,
    "reasoning": {"effort": "medium"},
    "max_retries": 5,
    "retry_backoff_base_s": 5.0,
    "retry_backoff_max_s": 60.0,
    "prompt_cache_key": "sample-cache-key",
    "supports_tool_choice_none": True,
    "api_format": "anthropic",
    "anthropic_version": "2023-06-01",
    "prompt_cache_ttl": "1h",
}
OAUTH_VALUES = {"auth_mode": "openai_oauth", "access_programs": {"cyber": "daybreak_blue"}}
# Planner transcript replay (Iter42): an OpenAI Responses-only opt-in kept in the file alone.
REPLAY_VALUES = {"cross_round_delta": True, "cross_round_delta_rounds": 2}
# Model failover chain (ENH-11): file-only as well; the fallback names its own key variable.
FAILOVER_VALUES = {"fallback_provider_files": ["fallback.json"], "failover_cooldown_s": 30}
CATALOG = Path(__file__).resolve().parents[1] / "providers"


def _write(providers: Path, document: dict[str, Any], provider_id: str = "sample") -> Path:
    providers.mkdir(parents=True, exist_ok=True)
    path = providers / f"{provider_id}.json"
    path.write_text(json.dumps(document, indent=2) + "\n", encoding="utf-8")
    return path


def _edit(providers: Path, payload: dict[str, Any], provider_id: str = "sample") -> dict[str, Any]:
    return ui_jobs.save_provider(providers, provider_id, payload, create_only=False)


def test_every_optional_provider_field_has_a_fixture_value() -> None:
    assert set(OPTIONAL_VALUES) | set(OAUTH_VALUES) | set(REPLAY_VALUES) | set(
        FAILOVER_VALUES
    ) == set(config._PROVIDER_OPTIONAL)


def test_unrelated_provider_edit_preserves_the_stored_failover_chain(tmp_path: Path) -> None:
    _write(tmp_path, {**REQUIRED, "api_key_env": "FALLBACK_MODEL_KEY"}, "fallback")
    path = _write(tmp_path, {**REQUIRED, **FAILOVER_VALUES})

    # Saved although FALLBACK_MODEL_KEY is unset here: validation needs no real key.
    _edit(tmp_path, {**REQUIRED, "model": "edited"})
    assert json.loads(path.read_text()) == {**REQUIRED, **FAILOVER_VALUES, "model": "edited"}
    loaded = load_model_config(path, {**ENV, "FALLBACK_MODEL_KEY": "fallback-key"})
    assert [f.api_key for f in loaded.fallbacks] == ["fallback-key"]
    assert loaded.failover_cooldown_s == 30.0

    saved = path.read_bytes()
    for key, value in FAILOVER_VALUES.items():
        with pytest.raises(ui_jobs.UiJobApiError) as rejected:
            _edit(tmp_path, {**REQUIRED, key: value})
        assert rejected.value.code == "invalid_provider_config"
        assert path.read_bytes() == saved


def test_unrelated_provider_edit_preserves_the_stored_replay_opt_in(tmp_path: Path) -> None:
    path = _write(tmp_path, {**REQUIRED, **REPLAY_VALUES})

    _edit(tmp_path, {**REQUIRED, "model": "edited"})
    assert json.loads(path.read_text()) == {**REQUIRED, **REPLAY_VALUES, "model": "edited"}
    loaded = load_model_config(path, ENV)
    assert (loaded.cross_round_delta, loaded.cross_round_delta_rounds) == (True, 2)

    # The form cannot set it: only the provider file does.
    saved = path.read_bytes()
    for key, value in REPLAY_VALUES.items():
        with pytest.raises(ui_jobs.UiJobApiError) as rejected:
            _edit(tmp_path, {**REQUIRED, key: value})
        assert rejected.value.code == "invalid_provider_config"
        assert path.read_bytes() == saved

    # Switching to another API format drops it, since only the Responses client replays.
    _edit(tmp_path, {**REQUIRED, "api_format": "anthropic"})
    stored = json.loads(path.read_text())
    assert not set(REPLAY_VALUES) & stored.keys() and stored["api_format"] == "anthropic"
    assert load_model_config(path, ENV).cross_round_delta is False


def test_unrelated_provider_edit_preserves_stored_oauth_settings(tmp_path: Path) -> None:
    form = {**REQUIRED, "base_url": config.OPENAI_OAUTH_BASE_URL}
    path = _write(tmp_path, {**form, **OAUTH_VALUES})

    _edit(tmp_path, {**form, "model": "edited"})
    assert json.loads(path.read_text()) == {**form, **OAUTH_VALUES, "model": "edited"}
    loaded = load_model_config(path, {})
    assert loaded.auth_mode == "openai_oauth"
    assert loaded.access_programs_cyber == "daybreak_blue"

    saved = path.read_bytes()
    for invalid in (
        {"auth_mode": "api_key"},
        {"access_programs": None},
        {"base_url": "https://other.example.invalid/v1"},
    ):
        with pytest.raises(ui_jobs.UiJobApiError) as rejected:
            _edit(tmp_path, {**form, **invalid})
        assert rejected.value.status == HTTPStatus.BAD_REQUEST
        assert rejected.value.code == "invalid_provider_config"
        assert path.read_bytes() == saved


def test_edit_that_omits_optional_fields_keeps_every_setting_the_form_does_not_send(
    tmp_path: Path,
) -> None:
    original = {**REQUIRED, **OPTIONAL_VALUES}
    path = _write(tmp_path, original)
    form = {**REQUIRED, "model": "edited", **{key: OPTIONAL_VALUES[key] for key in FORM_OWNED}}

    summary = _edit(tmp_path, form)

    expected = {**original, "model": "edited"}
    assert json.loads(path.read_text(encoding="utf-8")) == expected
    loaded = load_model_config(path, ENV)
    assert (loaded.retry_backoff_base_s, loaded.retry_backoff_max_s) == (5.0, 60.0)
    assert (loaded.context_window_tokens, loaded.context_output_reserve_tokens) == (
        1_000_000,
        32768,
    )
    assert loaded.supports_tool_choice_none is True
    assert loaded.prompt_cache_ttl == "1h"
    for key in (
        "retry_backoff_base_s",
        "retry_backoff_max_s",
        "context_window_tokens",
        "context_output_reserve_tokens",
        "supports_tool_choice_none",
        "prompt_cache_ttl",
    ):
        assert summary[key] == OPTIONAL_VALUES[key], key
    assert ui_jobs.get_provider(tmp_path, "sample") == summary
    assert ui_jobs.list_providers(tmp_path) == [summary]


@pytest.mark.parametrize(
    "name",
    [
        "anthropic-claude-opus-5-5",
        "anthropic-claude-mythos-5-2",
        "anthropic-claude",
        "basalt-qwen4",
    ],
)
def test_editing_a_catalog_provider_changes_only_the_edited_field(
    tmp_path: Path, name: str
) -> None:
    original = json.loads((CATALOG / f"{name}.json").read_text(encoding="utf-8"))
    assert {"retry_backoff_base_s", "retry_backoff_max_s"} <= set(original)
    path = _write(tmp_path, original, name)
    form = {key: original[key] for key in (*REQUIRED, *FORM_OWNED) if key in original}

    _edit(tmp_path, {**form, "model": "edited-model"}, name)

    expected = {**original, "model": "edited-model"}
    if expected.get("max_output_tokens") == 0:
        # 0 means "send no output limit"; save_provider stores that as an absent field.
        del expected["max_output_tokens"]
    assert json.loads(path.read_text(encoding="utf-8")) == expected
    before = load_model_config(CATALOG / f"{name}.json", {original["api_key_env"]: "placeholder"})
    after = load_model_config(path, {original["api_key_env"]: "placeholder"})
    assert after.max_output_tokens == before.max_output_tokens
    assert (after.retry_backoff_base_s, after.retry_backoff_max_s) == (
        before.retry_backoff_base_s,
        before.retry_backoff_max_s,
    )


def test_retry_backoff_can_be_changed_cleared_and_is_validated(tmp_path: Path) -> None:
    path = _write(tmp_path, {**REQUIRED, "retry_backoff_base_s": 5.0, "retry_backoff_max_s": 60.0})

    changed = _edit(tmp_path, {**REQUIRED, "retry_backoff_base_s": 2.5})
    assert (changed["retry_backoff_base_s"], changed["retry_backoff_max_s"]) == (2.5, 60.0)
    assert load_model_config(path, ENV).retry_backoff_base_s == 2.5

    saved = path.read_bytes()
    with pytest.raises(ui_jobs.UiJobApiError) as rejected:
        _edit(tmp_path, {**REQUIRED, "retry_backoff_base_s": 120.0})
    assert rejected.value.status == HTTPStatus.BAD_REQUEST
    assert rejected.value.code == "invalid_provider_config"
    assert path.read_bytes() == saved
    assert sorted(item.name for item in tmp_path.iterdir()) == [".locks", "sample.json"]

    cleared = _edit(tmp_path, {**REQUIRED, "retry_backoff_base_s": None, "retry_backoff_max_s": ""})
    assert cleared["retry_backoff_base_s"] is None
    assert cleared["retry_backoff_max_s"] is None
    assert json.loads(path.read_text(encoding="utf-8")) == REQUIRED
    defaults = config.ModelConfig()
    loaded = load_model_config(path, ENV)
    assert (loaded.retry_backoff_base_s, loaded.retry_backoff_max_s) == (
        defaults.retry_backoff_base_s,
        defaults.retry_backoff_max_s,
    )


@pytest.mark.parametrize(
    ("field", "valid"),
    [
        ("retry_backoff_base_s", 30),
        ("retry_backoff_max_s", 30),
        ("timeout_s", 30),
        ("temperature", 1),
    ],
)
@pytest.mark.parametrize("huge", [10**400, -(10**400)], ids=["huge", "negative-huge"])
def test_number_beyond_float_range_is_rejected_as_invalid_config(
    tmp_path: Path, field: str, valid: int, huge: int
) -> None:
    # An integer no float can hold used to escape save_provider as OverflowError (HTTP 500).
    path = _write(tmp_path, {**REQUIRED, "retry_backoff_base_s": 5.0, "retry_backoff_max_s": 60.0})
    saved = path.read_bytes()

    with pytest.raises(ui_jobs.UiJobApiError) as rejected:
        _edit(tmp_path, {**REQUIRED, field: huge})

    assert rejected.value.status == HTTPStatus.BAD_REQUEST
    assert rejected.value.code == "invalid_provider_config"
    assert path.read_bytes() == saved
    assert sorted(item.name for item in tmp_path.iterdir()) == [".locks", "sample.json"]
    # The same field still accepts an in-range value afterwards (not an always-reject guard).
    _edit(tmp_path, {**REQUIRED, field: valid})
    assert json.loads(path.read_text(encoding="utf-8"))[field] == valid


def test_unstorable_provider_text_is_rejected_as_invalid_config(tmp_path: Path) -> None:
    # A lone surrogate is valid in a JSON request body ("\ud800") but cannot be written as UTF-8.
    path = _write(tmp_path, REQUIRED)
    saved = path.read_bytes()

    with pytest.raises(ui_jobs.UiJobApiError) as rejected:
        _edit(tmp_path, {**REQUIRED, "prompt_cache_key": "\ud800"})

    assert rejected.value.status == HTTPStatus.BAD_REQUEST
    assert rejected.value.code == "invalid_provider_config"
    assert "\\ud800" not in str(rejected.value) and "codec" not in str(rejected.value)
    assert path.read_bytes() == saved
    assert sorted(item.name for item in tmp_path.iterdir()) == [".locks", "sample.json"]
    _edit(tmp_path, {**REQUIRED, "prompt_cache_key": "sample-cache-key"})
    assert json.loads(path.read_text(encoding="utf-8"))["prompt_cache_key"] == "sample-cache-key"


@pytest.mark.parametrize("effort", ["xhigh", "max"])
def test_context_budget_and_effort_update_round_trips(tmp_path: Path, effort: str) -> None:
    original = {
        **REQUIRED,
        "api_format": "anthropic",
        "max_output_tokens": 32000,
        "context_window_tokens": 200_000,
        "context_output_reserve_tokens": 32000,
        "reasoning": {"effort": "medium"},
        "retry_backoff_base_s": 5.0,
        "retry_backoff_max_s": 60.0,
    }
    path = _write(tmp_path, original)
    update = {
        **REQUIRED,
        "api_format": "anthropic",
        "max_output_tokens": 32000,
        "context_window_tokens": 1_000_000,
        "context_output_reserve_tokens": 32768,
        "reasoning": {"effort": effort},
    }

    summary = _edit(tmp_path, update)

    assert summary["context_window_tokens"] == 1_000_000
    assert summary["context_output_reserve_tokens"] == 32768
    assert summary["reasoning_effort"] == effort
    assert json.loads(path.read_text(encoding="utf-8")) == {
        **update,
        "retry_backoff_base_s": 5.0,
        "retry_backoff_max_s": 60.0,
    }
    loaded = load_model_config(path, ENV)
    assert loaded.context_window_tokens == 1_000_000
    assert loaded.context_output_reserve_tokens == 32768
    assert loaded.reasoning_effort == effort
    assert ui_jobs.get_provider(tmp_path, "sample") == summary


def test_edit_that_omits_reasoning_keeps_the_stored_object_and_null_clears_it(
    tmp_path: Path,
) -> None:
    # The summary exposes only a sanitized `reasoning_effort`; the stored object must survive an
    # edit that never touched it, byte for byte, and only an explicit null may remove it.
    stored_reasoning = {"effort": " xhigh "}
    path = _write(tmp_path, {**REQUIRED, "reasoning": stored_reasoning, "max_retries": 5})

    kept = _edit(tmp_path, {**REQUIRED, "model": "edited", "max_retries": 5})

    assert json.loads(path.read_text(encoding="utf-8")) == {
        **REQUIRED,
        "model": "edited",
        "reasoning": stored_reasoning,
        "max_retries": 5,
    }
    assert '"effort": " xhigh "' in path.read_text(encoding="utf-8")
    assert kept["reasoning_effort"] == " xhigh "
    assert load_model_config(path, ENV).reasoning_effort == "xhigh"

    # A changed effort replaces the stored object (omission is not an always-keep guard).
    changed = _edit(tmp_path, {**REQUIRED, "reasoning": {"effort": "low"}})
    assert changed["reasoning_effort"] == "low"
    assert json.loads(path.read_text(encoding="utf-8"))["reasoning"] == {"effort": "low"}

    cleared = _edit(tmp_path, {**REQUIRED, "reasoning": None})
    assert cleared["reasoning_effort"] is None
    assert json.loads(path.read_text(encoding="utf-8")) == REQUIRED
    assert load_model_config(path, ENV).reasoning_effort == ""

    # Nothing to keep: omitting the field on a provider without one does not invent it.
    _edit(tmp_path, {**REQUIRED, "model": "edited-again"})
    assert "reasoning" not in json.loads(path.read_text(encoding="utf-8"))


def test_invalid_reasoning_edit_is_rejected_and_leaves_the_stored_object(tmp_path: Path) -> None:
    path = _write(tmp_path, {**REQUIRED, "reasoning": {"effort": "high"}})
    saved = path.read_bytes()

    with pytest.raises(ui_jobs.UiJobApiError) as rejected:
        _edit(tmp_path, {**REQUIRED, "reasoning": {"effort": "high", "summary": "auto"}})

    assert rejected.value.status == HTTPStatus.BAD_REQUEST
    assert rejected.value.code == "invalid_provider_config"
    assert path.read_bytes() == saved
    assert sorted(item.name for item in tmp_path.iterdir()) == [".locks", "sample.json"]
