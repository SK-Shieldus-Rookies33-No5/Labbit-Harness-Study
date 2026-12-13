import fcntl
import json
import os
import pty
import re
import select
import subprocess
import sys
import termios
import time

import httpx
import pytest

from base_harness import ui_jobs


def test_terminal_approval_accepts_carriage_return_and_restores_terminal():
    master, slave = pty.openpty()
    child = """
import fcntl
import termios
from base_harness.ui_jobs import _confirm_provider_probe

fcntl.ioctl(0, termios.TIOCSCTTY, 0)
print(f"approved={_confirm_provider_probe('https://provider.invalid/v1', 'TEST_KEY')}", flush=True)
"""
    try:
        original = termios.tcgetattr(slave)
        original[0] &= ~termios.ICRNL
        termios.tcsetattr(slave, termios.TCSANOW, original)
        os.write(master, b"prior-attempt\r")
        with subprocess.Popen(
            [sys.executable, "-c", child],
            stdin=slave,
            stdout=slave,
            stderr=slave,
            start_new_session=True,
        ) as process:
            try:
                transcript = b""
                deadline = time.monotonic() + 5
                challenge = None
                while time.monotonic() < deadline and select.select([master], [], [], 1)[0]:
                    transcript += os.read(master, 4096)
                    challenge = re.search(rb"Type ([a-f0-9]{8}) to approve", transcript)
                    if challenge:
                        break
                assert challenge is not None, transcript
                os.write(master, challenge[1] + b"\r")
                assert process.wait(timeout=5) == 0
                while select.select([master], [], [], 0)[0]:
                    transcript += os.read(master, 4096)
                assert b"approved=True" in transcript
                assert termios.tcgetattr(slave) == original
            finally:
                if process.poll() is None:
                    process.kill()
    finally:
        os.close(master)
        os.close(slave)


def test_tailscale_http_probe_requires_exact_approval_but_public_http_is_invalid(
    monkeypatch, tmp_path
):
    approvals = tmp_path / ".provider-probes.json"
    base = "http://100.71.231.96:11434/v1"
    payload = {"base_url": base, "api_key_env": "VLLM_API_KEY"}
    monkeypatch.setattr(
        ui_jobs, "read_experiment_env", lambda *_: pytest.fail("unexpected secret read")
    )
    with pytest.raises(ui_jobs.UiJobApiError) as denied:
        ui_jobs._provider_models(payload, approvals)
    assert denied.value.code == "provider_probe_not_allowed"

    public = "http://8.8.8.8:11434/v1"
    approvals.write_text(json.dumps({public: "VLLM_API_KEY"}))
    with pytest.raises(ui_jobs.UiJobApiError) as invalid:
        ui_jobs._provider_models({**payload, "base_url": public}, approvals)
    assert invalid.value.code == "invalid_probe_url"

    monkeypatch.setattr(
        ui_jobs,
        "_confirm_provider_probe",
        lambda url, key_name: (url, key_name) == (base, "VLLM_API_KEY"),
    )
    assert ui_jobs._approve_provider_probe(payload, approvals) == {"approved": True}
    monkeypatch.setattr(ui_jobs, "read_experiment_env", lambda _: "fixture-only")

    def respond(request):
        assert str(request.url) == f"{base}/models"
        assert request.headers["Authorization"] == "Bearer fixture-only"
        return httpx.Response(200, json={"data": [{"id": "fixture-model"}]})

    with httpx.Client(transport=httpx.MockTransport(respond)) as client:
        monkeypatch.setattr(
            ui_jobs.httpx,
            "stream",
            lambda *args, trust_env, **kwargs: client.stream(*args, **kwargs),
        )
        assert ui_jobs._provider_models(payload, approvals) == {"models": ["fixture-model"]}


def test_model_probe_only_sends_the_approved_key_to_the_approved_endpoint(monkeypatch, tmp_path):
    base = "https://provider.invalid/v1"
    approvals = tmp_path / ".provider-probes.json"
    monkeypatch.setenv("TEST_PROVIDER_KEY", "probe-secret-sentinel")
    calls = []

    def respond(request):
        calls.append(request)
        return httpx.Response(
            200,
            json={"data": [{"id": "b"}, {"id": "a"}, {"id": "a"}, {"id": "probe-secret-sentinel"}]},
        )

    with httpx.Client(transport=httpx.MockTransport(respond)) as client:
        monkeypatch.setattr(
            ui_jobs.httpx, "stream",
            lambda *args, trust_env, **kwargs: client.stream(*args, **kwargs),
        )
        with pytest.raises(ui_jobs.UiJobApiError) as denied:
            ui_jobs._provider_models(
                {"base_url": base, "api_key_env": "TEST_PROVIDER_KEY"}, approvals
            )
        assert denied.value.status == 403
        approvals.write_text(json.dumps({base: "TEST_PROVIDER_KEY"}))
        for url, env in ((base, "OTHER_KEY"), ("https://other.invalid/v1", "TEST_PROVIDER_KEY")):
            with pytest.raises(ui_jobs.UiJobApiError) as denied:
                ui_jobs._provider_models({"base_url": url, "api_key_env": env}, approvals)
            assert denied.value.status == 403
        assert calls == []
        result = ui_jobs._provider_models(
            {"base_url": f"{base}/", "api_key_env": "TEST_PROVIDER_KEY"}, approvals
        )

    assert result == {"models": ["a", "b"]}
    assert len(calls) == 1
    assert calls[0].method == "GET"
    assert str(calls[0].url) == f"{base}/models"
    assert calls[0].headers["Authorization"] == "Bearer probe-secret-sentinel"


def test_default_model_probe_needs_only_the_key_and_does_not_follow_redirects(
    monkeypatch, tmp_path
):
    base = "https://api.openai.com/v1"
    monkeypatch.setenv("OPENAI_API_KEY", "probe-secret-sentinel")
    urls = []

    def respond(request):
        urls.append(str(request.url))
        return httpx.Response(302, headers={"Location": "https://other.invalid/v1/models"})

    with httpx.Client(transport=httpx.MockTransport(respond), follow_redirects=True) as client:
        monkeypatch.setattr(
            ui_jobs.httpx, "stream",
            lambda *args, trust_env, **kwargs: client.stream(*args, **kwargs),
        )
        with pytest.raises(ui_jobs.UiJobApiError) as failure:
            ui_jobs._provider_models(
                {"base_url": base, "api_key_env": "OPENAI_API_KEY"}, tmp_path / "missing.json"
            )
    assert failure.value.status == 502
    assert urls == [f"{base}/models"]


def test_custom_approval_persists_only_after_operator_confirmation_and_reads_dotenv(
    monkeypatch, tmp_path
):
    approvals = tmp_path / ".provider-probes.json"
    base = "https://provider.invalid/v1"
    payload = {"base_url": base, "api_key_env": "DOTENV_PROBE_TOKEN"}
    monkeypatch.setattr(ui_jobs, "_confirm_provider_probe", lambda *_: False)
    with pytest.raises(ui_jobs.UiJobApiError) as denied:
        ui_jobs._approve_provider_probe(payload, approvals)
    assert denied.value.code == "provider_approval_denied"
    assert not approvals.exists()

    monkeypatch.setattr(
        ui_jobs,
        "_confirm_provider_probe",
        lambda url, env: (url, env) == (base, "DOTENV_PROBE_TOKEN"),
    )
    assert ui_jobs._approve_provider_probe(payload, approvals) == {"approved": True}
    assert json.loads(approvals.read_text()) == {base: "DOTENV_PROBE_TOKEN"}
    assert approvals.stat().st_mode & 0o777 == 0o600
    monkeypatch.delenv("DOTENV_PROBE_TOKEN", raising=False)
    (tmp_path / ".env").write_text("DOTENV_PROBE_TOKEN=fixture-only\n")

    def respond(request):
        assert request.headers["Authorization"] == "Bearer fixture-only"
        return httpx.Response(200, json={"data": [{"id": "model-a"}]})

    with httpx.Client(transport=httpx.MockTransport(respond)) as client:
        monkeypatch.setattr(
            ui_jobs.httpx, "stream",
            lambda *args, trust_env, **kwargs: client.stream(*args, **kwargs),
        )
        assert ui_jobs._provider_models(payload, approvals) == {"models": ["model-a"]}


def test_custom_approval_rejects_symlink_and_writable_mode_before_reading_key(
    monkeypatch, tmp_path
):
    base = "https://provider.invalid/v1"
    payload = {"base_url": base, "api_key_env": "PROBE_TOKEN"}
    target = tmp_path / "other.json"
    target.write_text(json.dumps({base: "PROBE_TOKEN"}))
    approvals = tmp_path / ".provider-probes.json"
    approvals.symlink_to(target)
    monkeypatch.setattr(ui_jobs, "read_experiment_env", lambda *_: pytest.fail("secret read"))
    with pytest.raises(ui_jobs.UiJobApiError) as denied:
        ui_jobs._provider_models(payload, approvals)
    assert denied.value.code == "invalid_probe_configuration"
    approvals.unlink()
    target.rename(approvals)
    approvals.chmod(0o666)
    with pytest.raises(ui_jobs.UiJobApiError) as denied:
        ui_jobs._provider_models(payload, approvals)
    assert denied.value.code == "invalid_probe_configuration"


def test_concurrent_approval_is_rejected_and_later_save_preserves_other_pairs(
    monkeypatch, tmp_path
):
    approvals = tmp_path / ".provider-probes.json"
    base = "https://fixture.invalid/v1"
    approvals.write_text(json.dumps({"https://other.invalid/v1": "OTHER_KEY"}))
    with approvals.with_suffix(".lock").open("w") as competing:
        fcntl.flock(competing, fcntl.LOCK_EX)
        monkeypatch.setattr(
            ui_jobs, "_confirm_provider_probe", lambda *_: pytest.fail("prompted during contention")
        )
        with pytest.raises(ui_jobs.UiJobApiError) as busy:
            ui_jobs._approve_provider_probe({"base_url": base, "api_key_env": "NEW_KEY"}, approvals)
        assert busy.value.code == "provider_approval_pending"
    monkeypatch.setattr(ui_jobs, "_confirm_provider_probe", lambda *_: True)
    assert ui_jobs._approve_provider_probe(
        {"base_url": base, "api_key_env": "NEW_KEY"}, approvals
    ) == {"approved": True}
    assert json.loads(approvals.read_text()) == {
        "https://other.invalid/v1": "OTHER_KEY",
        base: "NEW_KEY",
    }


def test_full_approval_file_keeps_original_bytes_and_existing_probe(monkeypatch, tmp_path):
    approvals = tmp_path / ".provider-probes.json"
    base = "https://fixture.invalid/v1"
    original = {base: "TEST_PROVIDER_KEY", "https://fixture.invalid/" + "가" * 21_800: "OTHER_KEY"}
    content = (json.dumps(original, ensure_ascii=False, indent=2) + "\n").encode()
    content += b" " * (65_536 - len(content))
    assert len(content) == 65_536
    approvals.write_bytes(content)
    monkeypatch.setattr(ui_jobs, "_confirm_provider_probe", lambda *_: True)
    with pytest.raises(ui_jobs.UiJobApiError) as full:
        ui_jobs._approve_provider_probe(
            {"base_url": "https://new.invalid/" + "가" * 45, "api_key_env": "NEW_KEY"}, approvals,
        )
    assert full.value.code == "provider_approval_limit"
    assert approvals.read_bytes() == content

    monkeypatch.setenv("TEST_PROVIDER_KEY", "fixture-only")
    with httpx.Client(transport=httpx.MockTransport(
        lambda _: httpx.Response(200, json={"data": [{"id": "existing-model"}]}),
    )) as client:
        monkeypatch.setattr(
            ui_jobs.httpx, "stream",
            lambda *args, trust_env, **kwargs: client.stream(*args, **kwargs),
        )
        assert ui_jobs._provider_models(
            {"base_url": base, "api_key_env": "TEST_PROVIDER_KEY"}, approvals,
        ) == {"models": ["existing-model"]}


ANTHROPIC_PROVIDER = {
    "base_url": "https://api.anthropic.com/v1",
    "model": "claude-sonnet-4-6",
    "api_key_env": "ANTHROPIC_API_KEY",
}
# What the web form sends for fields it always owns (no API-format fields: an older client).
LEGACY_EDIT = {**ANTHROPIC_PROVIDER, "schema_version": "provider-1", "model": "claude-opus-4-6"}


def _create_anthropic(providers_dir, **extra):
    return ui_jobs.save_provider(
        providers_dir,
        "claude",
        {
            **ANTHROPIC_PROVIDER,
            "api_format": "anthropic",
            "anthropic_version": "2024-01-01",
            "prompt_cache_ttl": "1h",
            **extra,
        },
        create_only=True,
    )


def test_provider_editor_saves_and_lists_anthropic_api_fields(tmp_path):
    providers_dir = tmp_path / "providers"
    created = _create_anthropic(providers_dir)
    assert (created["api_format"], created["anthropic_version"], created["prompt_cache_ttl"]) == (
        "anthropic", "2024-01-01", "1h",
    )
    on_disk = json.loads((providers_dir / "claude.json").read_text())
    assert on_disk["api_format"] == "anthropic"
    assert on_disk["prompt_cache_ttl"] == "1h"
    (listed,) = ui_jobs.list_providers(providers_dir)
    assert (listed["api_format"], listed["anthropic_version"], listed["prompt_cache_ttl"]) == (
        "anthropic", "2024-01-01", "1h",
    )


def test_provider_edit_without_api_fields_keeps_anthropic_format(tmp_path):
    providers_dir = tmp_path / "providers"
    _create_anthropic(providers_dir)
    updated = ui_jobs.save_provider(providers_dir, "claude", LEGACY_EDIT, create_only=False)
    assert updated["model"] == "claude-opus-4-6"
    assert (updated["api_format"], updated["anthropic_version"], updated["prompt_cache_ttl"]) == (
        "anthropic", "2024-01-01", "1h",
    )
    from base_harness.config import load_model_config

    cfg = load_model_config(providers_dir / "claude.json", {"ANTHROPIC_API_KEY": "fixture"})
    assert (cfg.api_format, cfg.prompt_cache_ttl) == ("anthropic", "1h")


def test_provider_edit_updates_and_clears_anthropic_fields(tmp_path):
    providers_dir = tmp_path / "providers"
    _create_anthropic(providers_dir)
    updated = ui_jobs.save_provider(
        providers_dir,
        "claude",
        {
            **LEGACY_EDIT,
            "api_format": "anthropic",
            "anthropic_version": None,
            "prompt_cache_ttl": "5m",
        },
        create_only=False,
    )
    assert (updated["api_format"], updated["anthropic_version"], updated["prompt_cache_ttl"]) == (
        "anthropic", None, "5m",
    )
    assert "anthropic_version" not in json.loads((providers_dir / "claude.json").read_text())


def test_provider_switch_to_openai_drops_carried_anthropic_fields(tmp_path):
    providers_dir = tmp_path / "providers"
    _create_anthropic(providers_dir)
    updated = ui_jobs.save_provider(
        providers_dir,
        "claude",
        {**LEGACY_EDIT, "api_format": "openai_responses"},
        create_only=False,
    )
    assert updated["api_format"] == "openai_responses"
    on_disk = json.loads((providers_dir / "claude.json").read_text())
    assert not {"anthropic_version", "prompt_cache_ttl"} & set(on_disk)


@pytest.mark.parametrize(
    "fields",
    [
        {"api_format": "anthropic_messages"},
        {"api_format": "anthropic", "prompt_cache_ttl": "2h"},
        {"api_format": "anthropic", "anthropic_version": "latest"},
        # Explicit Anthropic-only values with the OpenAI format are rejected, not dropped.
        {"api_format": "openai_responses", "prompt_cache_ttl": "1h"},
        {"api_format": "openai_responses", "anthropic_version": "2024-01-01"},
    ],
)
def test_provider_editor_rejects_invalid_api_fields_without_writing(tmp_path, fields):
    providers_dir = tmp_path / "providers"
    _create_anthropic(providers_dir)
    before = (providers_dir / "claude.json").read_bytes()
    with pytest.raises(ui_jobs.UiJobApiError) as rejected:
        ui_jobs.save_provider(providers_dir, "claude", {**LEGACY_EDIT, **fields}, create_only=False)
    assert rejected.value.status == 400
    assert (providers_dir / "claude.json").read_bytes() == before
    assert sorted(p.name for p in providers_dir.iterdir()) == [".locks", "claude.json"]


def test_openai_provider_summary_reports_default_api_format(tmp_path):
    providers_dir = tmp_path / "providers"
    ui_jobs.save_provider(
        providers_dir,
        "openai",
        {"base_url": "https://provider.invalid/v1", "model": "m", "api_key_env": "OPENAI_API_KEY"},
        create_only=True,
    )
    (listed,) = ui_jobs.list_providers(providers_dir)
    assert (listed["api_format"], listed["anthropic_version"], listed["prompt_cache_ttl"]) == (
        "openai_responses", None, None,
    )
