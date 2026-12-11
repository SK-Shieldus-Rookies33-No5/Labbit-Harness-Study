"""Operator credentials at the UI job's tool and objective boundaries."""

from pathlib import Path

import pytest
from test_ui_existing_jobs import _ScriptedModel, _write_cli_job

from base_harness import app, ui_jobs
from base_harness.config import HarnessConfig
from base_harness.run_plan import load_experiment


@pytest.mark.parametrize("allow_originless", [False, True])
def test_ui_pin_map_at_tool_construction(tmp_path: Path, monkeypatch, allow_originless: bool):
    job = _write_cli_job(tmp_path / "experiments")
    env = {
        "OPENAI_API_KEY": "fixture-only",
        "HARNESS_ENABLE_LABBIT_E2E_LOGIN": "1",
        "HARNESS_CREDENTIAL_TEST2_PIN": "1324",
        "HARNESS_CREDENTIAL_TEST2_PIN_ORIGIN": "http://127.0.0.1:18080",
        "HARNESS_CREDENTIAL_UNBOUND_PIN": "2435",
        "HARNESS_CREDENTIAL_OTHER_PIN": "3546",
        "HARNESS_CREDENTIAL_OTHER_PIN_ORIGIN": "http://elsewhere.example:18080",
        "HARNESS_CREDENTIAL_OTHER_PORT_PIN": "4657",
        "HARNESS_CREDENTIAL_OTHER_PORT_PIN_ORIGIN": "http://127.0.0.1:18081",
        "HARNESS_CREDENTIAL_BAD_PIN": "5768",
        "HARNESS_CREDENTIAL_BAD_PIN_ORIGIN": "http://127.0.0.1:18080/login",
    }
    operator = HarnessConfig.from_env(env, provider_file="providers/openai-gpt-6-luna.json")
    monkeypatch.setattr(ui_jobs, "harness_config_for_selections", lambda *args, **kwargs: operator)
    monkeypatch.setattr(app, "build_model_client", lambda *args, **kwargs: _ScriptedModel())
    offered = []
    default_tools = app.default_tools

    def capture_tools(*args, **kwargs):
        offered.append(dict(kwargs["credentials"]))
        return default_tools(*args, **kwargs)

    monkeypatch.setattr(app, "default_tools", capture_tools)
    service = ui_jobs.UiJobService(
        experiments_dir=job.parent, out_dir=tmp_path / "runs",
        allow_originless_env_credentials=allow_originless,
    )
    try:
        status, started = service.start_job("alice", job.stem, "req-pin-scope-0001")
        assert status == 201
        service.wait_run(started["run_id"], timeout_s=5)
    finally:
        service.close()
    expected = {"test2_pin": "1324"}
    if allow_originless:
        expected["unbound_pin"] = "2435"
    assert offered
    for credentials in offered:
        assert credentials == expected


def test_ui_objective_keeps_environment_placeholders_literal(tmp_path: Path, monkeypatch):
    template = (
        "Inspect {base_url} with {{ENV:HARNESS_CREDENTIAL_TEST2_PIN}}, "
        "{{ENV:PROBE_PW}} and {{ENV:ARBITRARY_NAME}}"
    )
    cfg = load_experiment(_write_cli_job(tmp_path / "experiments", objective=template))
    monkeypatch.setattr(ui_jobs, "read_experiment_env", lambda name: pytest.fail(f"read {name}"))
    assert ui_jobs._resolve_runtime_objective(cfg) == template.replace(
        "{base_url}", "http://127.0.0.1:18080"
    )
