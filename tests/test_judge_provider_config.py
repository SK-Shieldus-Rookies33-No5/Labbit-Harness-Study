"""Opt-in Layer 3 judge provider route (`judge_provider_file`).

Contract (reports/layer3-llm-judge-design.md §2): the judge provider is chosen only by
`--judge-provider-file` > `$.judge_provider_file` > disabled. Nothing else selects it: not
`provider_file`, the planner/worker role files or their CLI flags, and no environment variable
(env is for secrets only). Omitted means `judge_model is None` and an unchanged effective config.
"""

from __future__ import annotations

import hashlib
import json
from collections.abc import Iterator
from contextlib import contextmanager
from pathlib import Path
from typing import Any

import pytest

from base_harness import run_plan as exp
from base_harness.config import ConfigError, HarnessConfig, RoleProviderConfigError
from base_harness.run_plan import ExperimentError, load_experiment
from base_harness.ui_jobs import UiJobServer, UiJobService
from tests.test_experiment import BASE, mutated, write
from tests.test_ui_existing_jobs import _http_json, _ScriptedModel

PROVIDER = {
    "schema_version": "provider-1",
    "base_url": "http://127.0.0.1:18081/v1",
    "model": "fixture-model",
    "api_key_env": "FIXTURE_API_KEY",
}
JUDGE_PROVIDER = {
    "schema_version": "provider-1",
    "base_url": "http://127.0.0.1:18082/v1",
    "model": "judge-model",
    "api_key_env": "JUDGE_FIXTURE_KEY",
}
TARGET = {"base_url": "http://127.0.0.1:18080/", "allowed_hosts": ["127.0.0.1:18080"]}


def _json(path: Path, doc: Any) -> Path:
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(json.dumps(doc, indent=2) + "\n", encoding="utf-8")
    return path


# ------------------------------------------------------------------ experiment JSON parsing


def test_judge_provider_file_parses_relative_to_the_json_and_round_trips(tmp_path):
    cfg = load_experiment(write(tmp_path, mutated(judge_provider_file="j/judge.json")))
    assert cfg.judge_provider_file == (tmp_path / "j/judge.json").resolve()
    assert cfg.to_dict()["judge_provider_file"] == str(cfg.judge_provider_file)


def test_judge_provider_file_is_opt_in_and_never_falls_back(tmp_path, monkeypatch):
    # Even with every role route declared and env vars set, an omitted judge stays disabled.
    monkeypatch.setenv("LLM_JUDGE_PROVIDER_FILE", str(tmp_path / "env-judge.json"))
    monkeypatch.setenv("LLM_PROVIDER_FILE", str(tmp_path / "env-shared.json"))
    cfg = load_experiment(
        write(tmp_path, mutated(planner_provider_file="pl.json", worker_provider_file="wk.json"))
    )
    assert cfg.judge_provider_file is None
    assert "judge_provider_file" not in cfg.to_dict()
    selections = exp.resolve_provider_selections(
        cfg, provider_file=tmp_path / "cli.json", worker_provider_file=tmp_path / "w.json"
    )
    assert selections.judge == ("disabled", None)
    assert selections.judge_enabled is False
    assert selections["judge"] == ("disabled", None)


@pytest.mark.parametrize("value", [5, True, {"path": "j.json"}, ["j.json"], ""])
def test_judge_provider_file_rejects_the_same_values_as_role_files(tmp_path, value):
    for key in ("judge_provider_file", "planner_provider_file"):
        with pytest.raises(ExperimentError, match=rf"\$\.{key}"):
            load_experiment(write(tmp_path, mutated(**{key: value}), f"bad-{key}.json"))


def test_disabled_judge_leaves_the_effective_config_shape_unchanged(tmp_path):
    cfg = load_experiment(write(tmp_path, BASE))
    effective = exp.effective_config(cfg)
    assert set(effective["provider_selections"]) == {"planner", "worker"}
    assert "judge_provider_file" not in effective


# ------------------------------------------------------------------ precedence and isolation


def test_json_judge_selection_is_recorded_with_config_source(tmp_path):
    judge = _json(tmp_path / "judge.json", JUDGE_PROVIDER)
    cfg = load_experiment(write(tmp_path, mutated(judge_provider_file="judge.json")))
    selections = exp.resolve_provider_selections(cfg)
    assert selections.judge == ("config", judge.resolve())
    effective = exp.effective_config(cfg)
    entry = effective["provider_selections"]["judge"]
    assert entry["source"] == "config" and entry["file"] == str(judge.resolve())
    assert entry["exists"] is True
    assert effective["judge_provider_file"] == str(judge.resolve())
    # The worker/planner routes are untouched by the judge declaration.
    assert effective["provider_selections"]["worker"]["file"] == str(
        (tmp_path / "prov/p.json").resolve()
    )


def test_cli_judge_flag_overrides_json_judge(tmp_path):
    cfg = load_experiment(write(tmp_path, mutated(judge_provider_file="judge.json")))
    cli = tmp_path / "cli-judge.json"
    selections = exp.resolve_provider_selections(cfg, judge_provider_file=cli)
    assert selections.judge == ("cli", cli.resolve())
    entry = exp.effective_config(cfg, judge_provider_file=cli)["provider_selections"]["judge"]
    assert entry["source"] == "cli" and entry["file"] == str(cli.resolve())
    # A CLI judge also enables a judge the JSON never declared.
    plain = load_experiment(write(tmp_path, BASE, "plain.json"))
    assert exp.resolve_provider_selections(plain, judge_provider_file=cli).judge == (
        "cli", cli.resolve()
    )
    # Blank CLI values count as unset, as for the role flags.
    assert exp.resolve_provider_selections(cfg, judge_provider_file="  ").judge[0] == "config"


@pytest.mark.parametrize(
    "flags",
    [
        {"provider_file": "x.json"},
        {"planner_provider_file": "x.json"},
        {"worker_provider_file": "x.json"},
        {"provider_file": "x.json", "planner_provider_file": "y.json",
         "worker_provider_file": "z.json"},
    ],
)
def test_other_provider_flags_never_override_or_enable_the_judge(tmp_path, flags):
    judge = (tmp_path / "judge.json").resolve()
    declared = load_experiment(write(tmp_path, mutated(judge_provider_file="judge.json")))
    cli = {key: tmp_path / value for key, value in flags.items()}
    assert exp.resolve_provider_selections(declared, **cli).judge == ("config", judge)
    entry = exp.effective_config(declared, **cli)["provider_selections"]["judge"]
    assert entry["file"] == str(judge)
    plain = load_experiment(write(tmp_path, BASE, "plain.json"))
    assert exp.resolve_provider_selections(plain, **cli).judge == ("disabled", None)


def test_run_plan_check_cli_accepts_and_records_judge_flag(tmp_path, capsys):
    source = write(tmp_path, mutated(judge_provider_file="judge.json"))
    cli = tmp_path / "cli-judge.json"
    assert exp.main(["check", str(source), "--provider-file", str(tmp_path / "x.json")]) == 0
    printed = json.loads(capsys.readouterr().out)
    assert printed["provider_selections"]["judge"]["source"] == "config"
    assert exp.main(["check", str(source), "--judge-provider-file", str(cli)]) == 0
    printed = json.loads(capsys.readouterr().out)
    entry = printed["provider_selections"]["judge"]
    assert entry["source"] == "cli" and entry["file"] == str(cli.resolve())
    run_help = exp.build_parser()._subparsers._group_actions[0].choices["run"].format_help()
    assert "--judge-provider-file" in run_help


# ------------------------------------------------------------------ HarnessConfig.from_env


def test_from_env_loads_judge_model_only_when_selected(tmp_path):
    shared = _json(tmp_path / "shared.json", PROVIDER)
    judge = _json(tmp_path / "judge.json", JUDGE_PROVIDER)
    env = {"FIXTURE_API_KEY": "k", "JUDGE_FIXTURE_KEY": "jk"}
    off = HarnessConfig.from_env(env, provider_file=shared)
    assert off.judge_model is None
    on = HarnessConfig.from_env(env, provider_file=shared, judge_provider_file=judge)
    assert on.judge_model is not None
    assert on.judge_model.model == "judge-model"
    assert on.judge_model.api_key == "jk"
    assert on.model.model == "fixture-model" and on.planner_model is None
    # Blank counts as unset (no judge), like the role arguments.
    blank = HarnessConfig.from_env(env, provider_file=shared, judge_provider_file=" ")
    assert blank.judge_model is None


def test_from_env_has_no_environment_route_for_the_judge(tmp_path):
    shared = _json(tmp_path / "shared.json", PROVIDER)
    judge = _json(tmp_path / "judge.json", JUDGE_PROVIDER)
    env = {
        "FIXTURE_API_KEY": "k", "JUDGE_FIXTURE_KEY": "jk",
        "LLM_JUDGE_PROVIDER_FILE": str(judge), "LLM_PROVIDER_FILE": str(shared),
    }
    assert HarnessConfig.from_env(env).judge_model is None
    assert HarnessConfig.from_env(env, provider_file=shared).judge_model is None


def test_judge_api_key_override_is_in_memory_and_judge_only(tmp_path):
    shared = _json(tmp_path / "shared.json", PROVIDER)
    judge = _json(tmp_path / "judge.json", JUDGE_PROVIDER)
    env = {"FIXTURE_API_KEY": "k"}
    cfg = HarnessConfig.from_env(
        env, provider_file=shared, judge_provider_file=judge, judge_api_key_override="one-time"
    )
    assert cfg.judge_model.api_key == "one-time"
    assert cfg.model.api_key == "k"
    assert "JUDGE_FIXTURE_KEY" not in env
    assert "one-time" not in repr(cfg)
    # The shared override never reaches the judge provider (it may be another vendor).
    with pytest.raises(RoleProviderConfigError) as caught:
        HarnessConfig.from_env(
            env, provider_file=shared, api_key_override="shared-key", judge_provider_file=judge
        )
    assert caught.value.role == "judge"
    with pytest.raises(ConfigError, match="judge_api_key_override requires judge_provider_file"):
        HarnessConfig.from_env(env, provider_file=shared, judge_api_key_override="x")


def test_broken_judge_provider_is_attributed_to_the_judge_role(tmp_path):
    shared = _json(tmp_path / "shared.json", PROVIDER)
    broken = _json(tmp_path / "broken.json", {"schema_version": "provider-1"})
    with pytest.raises(RoleProviderConfigError) as caught:
        HarnessConfig.from_env(
            {"FIXTURE_API_KEY": "k"}, provider_file=shared, judge_provider_file=broken
        )
    assert caught.value.role == "judge"
    assert "judge provider" in str(caught.value)


def test_run_wires_judge_selection_into_from_env(tmp_path, monkeypatch):
    calls: list[dict[str, Any]] = []

    def fake(cls, *a, **k):
        calls.append(k)
        raise ConfigError("stop")

    monkeypatch.setattr(exp.HarnessConfig, "from_env", classmethod(fake))
    cfg = load_experiment(write(tmp_path, mutated(judge_provider_file="judge.json")))
    with pytest.raises(ConfigError):
        exp.run_experiment(cfg)
    assert calls[-1] == {
        "provider_file": (tmp_path / "prov/p.json").resolve(),
        "judge_provider_file": (tmp_path / "judge.json").resolve(),
    }
    cli = tmp_path / "cli-judge.json"
    with pytest.raises(ConfigError):
        exp.run_experiment(cfg, provider_file=tmp_path / "x.json", judge_provider_file=cli)
    assert calls[-1]["judge_provider_file"] == cli.resolve()
    plain = load_experiment(write(tmp_path, BASE, "plain.json"))
    with pytest.raises(ConfigError):
        exp.run_experiment(plain)
    assert "judge_provider_file" not in calls[-1]


def test_harness_config_for_selections_loads_judge_and_backfills_record(tmp_path, monkeypatch):
    _json(tmp_path / "prov/p.json", PROVIDER)
    judge = _json(tmp_path / "judge.json", JUDGE_PROVIDER)
    monkeypatch.setenv("FIXTURE_API_KEY", "k")
    monkeypatch.delenv("JUDGE_FIXTURE_KEY", raising=False)
    cfg = load_experiment(write(tmp_path, mutated(judge_provider_file="judge.json")))
    selections = exp.resolve_provider_selections(cfg)
    base = exp.harness_config_for_selections(selections, judge_api_key_override="mem")
    assert base.judge_model.model == "judge-model" and base.judge_model.api_key == "mem"
    record = exp.effective_config(cfg)
    exp.backfill_provider_models(record, base)
    assert record["provider_selections"]["judge"]["model"] == "judge-model"
    assert record["judge_provider_file"] == str(judge.resolve())
    assert "mem" not in json.dumps(record)


# ------------------------------------------------------------------ UI jobs


@contextmanager
def _server(tmp_path: Path) -> Iterator[tuple[UiJobService, UiJobServer]]:
    svc = UiJobService(
        experiments_dir=tmp_path / "experiments",
        providers_dir=tmp_path / "providers",
        out_dir=tmp_path / "runs",
        model_factory=lambda _cfg: _ScriptedModel(),
    )
    try:
        with UiJobServer(svc, port=0) as srv:
            yield svc, srv
    finally:
        svc.close()


def _providers(tmp_path: Path) -> None:
    _json(tmp_path / "providers" / "main.json", PROVIDER)
    _json(tmp_path / "providers" / "judge.json", JUDGE_PROVIDER)
    _json(tmp_path / "providers" / "other.json", {**JUDGE_PROVIDER, "model": "other-model"})


def _job_path(tmp_path: Path, job: str) -> Path:
    return tmp_path / "experiments" / f"{job}.json"


def _stored(tmp_path: Path, job: str) -> dict[str, Any]:
    return json.loads(_job_path(tmp_path, job).read_text(encoding="utf-8"))


def _sha(path: Path) -> str:
    return hashlib.sha256(path.read_bytes()).hexdigest()


def _create(srv: UiJobServer, job: str, **extra: Any) -> tuple[int, dict[str, Any]]:
    body = {"job_id": job, "name": job, "objective": "Audit {base_url}/", "target": TARGET,
            "provider_id": "main", **extra}
    return _http_json(f"{srv.url}/jobs", method="POST", body=body)


def _update(srv: UiJobServer, job: str, summary: dict[str, Any], **extra: Any):
    body = {"name": job, "objective": summary["objective"] + " edited", "target": TARGET,
            "provider_id": "main", "expected_revision": summary["revision"], **extra}
    return _http_json(f"{srv.url}/jobs/{job}", method="PUT", body=body)


def _get(srv: UiJobServer, job: str) -> dict[str, Any]:
    status, out = _http_json(f"{srv.url}/jobs/{job}")
    assert status == 200, out
    return out


def test_ui_create_with_and_without_judge_and_public_summary(tmp_path):
    _providers(tmp_path)
    with _server(tmp_path) as (_svc, srv):
        status, out = _create(srv, "judged", judge_provider_id="judge")
        assert status == 201, out
        assert _stored(tmp_path, "judged")["judge_provider_file"] == "../providers/judge.json"
        summary = _get(srv, "judged")
        assert summary["judge_provider_id"] == "judge"
        assert summary["judge_provider"] == {
            "source": "config", "file_name": "judge.json", "exists": True
        }
        assert summary["planner_provider_id"] is None and summary["worker_provider_id"] is None
        assert str(tmp_path) not in json.dumps(summary)

        status, out = _create(srv, "plain")
        assert status == 201, out
        assert "judge_provider_file" not in _stored(tmp_path, "plain")
        plain = _get(srv, "plain")
        assert plain["judge_provider_id"] is None
        assert plain["judge_provider"] == {"source": "disabled", "file_name": None, "exists": None}

        status, out = _create(srv, "bad", judge_provider_id="nope")
        assert status == 400 and "judge_provider_id" in out["error"]["message"]
        assert not _job_path(tmp_path, "bad").exists()
        status, out = _create(srv, "bad2", judge_provider_id=5)
        assert status == 400 and not _job_path(tmp_path, "bad2").exists()


def test_ui_update_keeps_replaces_and_clears_judge(tmp_path):
    _providers(tmp_path)
    with _server(tmp_path) as (_svc, srv):
        assert _create(srv, "j", judge_provider_id="judge")[0] == 201
        # Omitted on update: the stored raw route is kept (no silent removal).
        status, out = _update(srv, "j", _get(srv, "j"))
        assert status == 200, out
        assert _stored(tmp_path, "j")["judge_provider_file"] == "../providers/judge.json"
        assert out["judge_provider_id"] == "judge"
        # A catalog id replaces it.
        status, out = _update(srv, "j", _get(srv, "j"), judge_provider_id="other")
        assert status == 200, out
        assert _stored(tmp_path, "j")["judge_provider_file"] == "../providers/other.json"
        # null and "" clear it.
        for cleared in (None, ""):
            assert _update(srv, "j", _get(srv, "j"), judge_provider_id="judge")[0] == 200
            status, out = _update(srv, "j", _get(srv, "j"), judge_provider_id=cleared)
            assert status == 200, out
            assert "judge_provider_file" not in _stored(tmp_path, "j")
            assert out["judge_provider_id"] is None
        # A judge-only update never touches the other routes.
        assert _stored(tmp_path, "j")["provider_file"] == "../providers/main.json"


@pytest.mark.parametrize(
    ("value", "reason"),
    [
        ("../elsewhere/outside.json", "external"),
        ("../providers/gone.json", "missing"),
        ("../providers/broken.json", "unavailable"),
        ("../providers/alias.json", "external"),
    ],
)
def test_ui_judge_route_guard_refuses_destructive_saves(tmp_path, value, reason):
    _providers(tmp_path)
    _json(tmp_path / "elsewhere" / "outside.json", JUDGE_PROVIDER)
    _json(tmp_path / "providers" / "broken.json", {"schema_version": "provider-1"})
    (tmp_path / "providers" / "alias.json").symlink_to(tmp_path / "providers" / "judge.json")
    path = _json(_job_path(tmp_path, "j"), {
        "schema_version": "experiment-1", "name": "j", "objective": "Audit {base_url}/",
        "target": TARGET, "provider_file": "../providers/main.json",
        "judge_provider_file": value,
    })
    with _server(tmp_path) as (svc, srv):
        summary = _get(srv, "j")
        assert summary["edit_guards"]["routes"] == [
            {"field": "judge_provider_file", "reason": reason}
        ]
        assert summary["judge_provider_id"] is None
        assert "elsewhere" not in json.dumps(summary) and str(tmp_path) not in json.dumps(summary)
        listed = next(item for item in svc.list_jobs()["jobs"] if item["job_id"] == "j")
        assert listed["edit_guards"]["routes"] == summary["edit_guards"]["routes"]
        before = _sha(path)
        for extra in ({}, {"judge_provider_id": "judge"}, {"judge_provider_id": None}):
            status, out = _update(srv, "j", summary, **extra)
            assert status == 409 and out["error"]["code"] == "job_route_unrepresentable", out
            assert _sha(path) == before


def test_ui_in_catalog_judge_route_has_no_guard(tmp_path):
    _providers(tmp_path)
    _json(_job_path(tmp_path, "j"), {
        "schema_version": "experiment-1", "name": "j", "objective": "Audit {base_url}/",
        "target": TARGET, "provider_file": "../providers/main.json",
        "judge_provider_file": "../providers/judge.json",
    })
    with _server(tmp_path) as (_svc, srv):
        summary = _get(srv, "j")
        assert summary["edit_guards"]["routes"] == []
        assert summary["judge_provider_id"] == "judge"
        status, out = _update(srv, "j", summary)
        assert status == 200, out
        assert _stored(tmp_path, "j")["judge_provider_file"] == "../providers/judge.json"


def test_invalid_judge_definition_diagnostic_names_the_field(tmp_path):
    _providers(tmp_path)
    _json(_job_path(tmp_path, "j"), {
        "schema_version": "experiment-1", "name": "j", "objective": "Audit {base_url}/",
        "target": TARGET, "provider_file": "../providers/main.json", "judge_provider_file": 7,
    })
    with _server(tmp_path) as (svc, _srv):
        listed = svc.list_jobs()
        text = json.dumps(listed)
        assert "$.judge_provider_file" in text
