"""Run-level worker profile selection: experiment field, snapshot restriction, planner view."""

from __future__ import annotations

import json
from pathlib import Path

import pytest

from base_harness.config import LoopLimits
from base_harness.planner.iterative import decision_schema
from base_harness.run_plan import ExperimentError, load_experiment
from base_harness.tools import ToolRegistry
from base_harness.worker_profiles import (
    load_snapshot,
    planner_profile_field,
    restrict_snapshot,
)

ROOT = Path(__file__).resolve().parents[1]


def _experiment(tmp_path, **fields):
    data = {
        "schema_version": "experiment-1",
        "name": "selection",
        "objective": "Map {base_url}",
        "target": {"base_url": "http://127.0.0.1:8080/", "allowed_hosts": ["127.0.0.1:8080"]},
        **fields,
    }
    path = tmp_path / "experiment.json"
    path.write_text(json.dumps(data), encoding="utf-8")
    return path


def test_omitted_field_keeps_every_profile(tmp_path):
    cfg = load_experiment(_experiment(tmp_path))
    assert cfg.worker_profiles is None
    assert "worker_profiles" not in cfg.to_dict()
    snapshot = load_snapshot()
    # Iter67: every profile except the opt-in comparison arms; the digest is unchanged.
    default = restrict_snapshot(snapshot, None)
    assert set(default.profiles) == set(snapshot.profiles) - {"sandbox_only"}
    assert default.digest == snapshot.digest


def test_selected_profiles_are_loaded_and_recorded(tmp_path):
    cfg = load_experiment(_experiment(tmp_path, worker_profiles=["general", "sqli_proof"]))
    assert cfg.worker_profiles == ("general", "sqli_proof")
    assert cfg.to_dict()["worker_profiles"] == ["general", "sqli_proof"]


@pytest.mark.parametrize(
    ("fields", "reason"),
    [
        ({"worker_profiles": []}, "must be an array of 1..50 strings"),
        ({"worker_profiles": ["sqli_exposure"]}, "without general"),
        ({"worker_profiles": ["general", "general"]}, "must not repeat a profile"),
        ({"worker_profiles": ["general", "Not An Id"]}, "must be a worker profile id"),
        (
            {"worker_profiles": ["general"], "coverage_checks": {"bola": {"methods": ["GET"]}}},
            "must include bola_idor because coverage_checks.bola is declared",
        ),
    ],
)
def test_invalid_selection_is_rejected_with_its_json_path(tmp_path, fields, reason):
    with pytest.raises(ExperimentError, match=r"\$\.worker_profiles") as failure:
        load_experiment(_experiment(tmp_path, **fields))
    assert reason in str(failure.value)


def test_restricted_snapshot_limits_planner_cards_and_choices():
    full = load_snapshot()
    limited = restrict_snapshot(full, ("general", "sqli_proof"))
    assert sorted(limited.profiles) == ["general", "sqli_proof"]
    assert limited.digest == full.digest
    field = planner_profile_field(limited)
    assert field["enum"] == ["general", "sqli_proof"]
    assert [card["id"] for card in field["x-available_profiles"]] == ["general", "sqli_proof"]
    schema = json.dumps(decision_schema(ToolRegistry(), LoopLimits(), 3, limited))
    assert "xss_proof" not in schema and "bola_idor" not in schema
    assert len(schema) < len(json.dumps(decision_schema(ToolRegistry(), LoopLimits(), 3, full)))


@pytest.mark.parametrize(
    ("selection", "reason"),
    [
        (("general", "no_such_profile"), "unknown worker profile: no_such_profile"),
        (("sqli_proof",), "must include general"),
        # A comparison arm runs alone or next to general, never as a scan-only partner.
        (("sandbox_only", "sqli_proof"), "must include general"),
        ((), "must list at least one profile"),
    ],
)
def test_restrict_snapshot_rejects_unusable_selection(selection, reason):
    with pytest.raises(ValueError, match=reason):
        restrict_snapshot(load_snapshot(), selection)


def test_every_repository_experiment_declares_known_profiles():
    from base_harness.worker_profiles import expand_worker_profile_selectors

    snapshot = load_snapshot()
    for path in sorted((ROOT / "experiments").glob("*.json")):
        selected = json.loads(path.read_text("utf-8")).get("worker_profiles")
        assert selected, path.name
        # `group:<id>` selectors stand for their leaves; the expansion raises on any unknown
        # group or leaf id, and general must still be the first leaf the run selects.
        leaves = expand_worker_profile_selectors(selected, snapshot)
        assert leaves[0] == "general", path.name
        assert set(leaves) <= set(snapshot.profiles), path.name
