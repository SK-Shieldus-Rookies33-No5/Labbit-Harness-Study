"""The reviewed proxy CLI path must initialize without starting target traffic."""

from __future__ import annotations

import json
from types import SimpleNamespace

import pytest

import base_harness.run_plan as run_plan
from base_harness.app import Harness
from base_harness.config import HarnessConfig
from base_harness.model import ScriptedClient


def test_reviewed_proxy_run_initializes_real_harness_without_target_requests(
    tmp_path, monkeypatch,
):
    config_path = tmp_path / "experiment.json"
    config_path.write_text(json.dumps({
        "schema_version": "experiment-1",
        "name": "reviewed-proxy-startup",
        "objective": "Check {base_url}/",
        "target": {
            "base_url": "https://bank.test/",
            "allowed_hosts": ["bank.test"],
        },
        "budgets": {
            "max_rounds": 1,
            "max_intents_per_round": 1,
            "max_concurrency": 1,
        },
        "output": {"dir": str(tmp_path / "out")},
    }))

    class Manager:
        def get_result(self, _run_id):
            return None

        def get_artifacts(self, _run_id):
            return {}

        def shutdown(self):
            return None

    created: list[Harness] = []

    def create_manager(self: Harness, **_kwargs):
        created.append(self)
        return Manager()

    monkeypatch.setattr(Harness, "create_manager", create_manager)
    monkeypatch.setattr(
        run_plan,
        "_run_lifecycle",
        lambda *_args, **_kwargs: SimpleNamespace(
            status=SimpleNamespace(value="done")
        ),
    )

    result = run_plan.run_experiment(
        run_plan.load_experiment(config_path),
        model=ScriptedClient([]),
        auto_approve_in_scope=True,
        bola_operator_review_dir=tmp_path / "reviews",
        bola_use_http_proxy=True,
        operator_review_prompt=lambda _message: "",
    )

    assert result.status == "done"
    assert len(created) == 1
    assert created[0]._use_http_proxy is True
    assert created[0]._operator_post_review_provider is not None
    assert created[0]._observed_post_source_pinner is not None


def test_standalone_legacy_post_pinner_still_requires_explicit_gate():
    with pytest.raises(ValueError, match="exact sender/proxy gate"):
        Harness(
            HarnessConfig(capture_model_exchanges=False),
            model=ScriptedClient([]),
            observed_post_source_pinner=lambda *_args: None,
        )
