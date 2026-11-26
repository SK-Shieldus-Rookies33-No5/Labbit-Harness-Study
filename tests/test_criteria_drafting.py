"""Offline administrative CLI and existing settlement with synthetic evidence."""

import hashlib
import json
import os
import subprocess
import sys
from pathlib import Path
from types import SimpleNamespace

import pytest

import base_harness.run_plan as cli
from base_harness.run_db import RunDB
from base_harness.settlement import SettlementStore
from base_harness.types import ObjectiveOutcome, objective_exit_code

OBJECTIVE = "Produce a nonempty inventory of evidence snapshot IDs for this run."
CONFIG = {
    "schema_version": "experiment-1",
    "name": "offline",
    "objective": OBJECTIVE,
    "target": {"base_url": "https://fixture.invalid", "allowed_hosts": ["fixture.invalid"]},
    "provider_file": "missing-provider.json",
    "output": {"dir": "runs"},
    "auth_header": {"name": "Authorization", "value_env": "MISSING_TEST_AUTH"},
}
CRITERIA = {
    "rules": [
        {
            "artifact": "evidence_inventory",
            "kind": "csv",
            "required": True,
            "allow_empty": False,
            "columns": ["snapshot_id"],
            "producer": "evidence_inventory",
        }
    ]
}


def invoke(cwd, *arguments):
    env = {**os.environ, "PYTHONPATH": str(Path(cli.__file__).resolve().parents[1])}
    return subprocess.run(
        [sys.executable, "-m", "base_harness.run_plan", *map(str, arguments)],
        cwd=cwd,
        env=env,
        capture_output=True,
        text=True,
        timeout=15,
    )


@pytest.fixture
def source(tmp_path):
    path = tmp_path / "source.json"
    path.write_text(json.dumps(CONFIG, indent=3) + "\n", encoding="utf-8")
    return path


def assert_rejected(result, code):
    assert result.returncode == 64, result
    assert result.stdout == ""
    assert result.stderr.startswith(f"{code}: "), result


def assert_settlement(config, database, snapshots, *, code, reason, validation):
    store = SettlementStore(database)
    RunDB(database).initialize("job")
    criteria = cli.load_experiment(config).criteria
    store.start("job", criteria)
    store.collect_outputs("job", criteria, {}, snapshots)
    decision = store.settle("job", "completed", "planner_completed")
    assert decision["reason"] == reason
    assert decision["validations"] == validation
    assert objective_exit_code(ObjectiveOutcome(decision["objective_outcome"])) == code


def test_proposal_and_adoption_are_separate_from_run_and_settlement(tmp_path, source):
    proposal = tmp_path / "review.json"
    adopted = tmp_path / "adopted.json"
    original = source.read_bytes()
    local = SimpleNamespace(run_id="job", snapshot_id="synthetic-inventory-row")
    foreign = SimpleNamespace(run_id="another-job", snapshot_id="foreign-row")

    result = invoke(tmp_path, "propose-criteria", source, "--output", proposal)
    assert result.returncode == 0, result
    assert result.stdout.startswith("proposed: ")
    draft = json.loads(proposal.read_bytes())
    assert draft["schema_version"] == "criteria-proposal-1"
    assert draft["template"] == "evidence-inventory-v1"
    assert draft["objective"] == OBJECTIVE
    assert draft["source_sha256"] == hashlib.sha256(original).hexdigest()
    assert draft["criteria"] == CRITERIA
    assert "fixture.invalid" not in proposal.read_text()
    assert "MISSING_TEST_AUTH" not in proposal.read_text()
    assert proposal.stat().st_mode & 0o077 == 0
    assert set(tmp_path.iterdir()) == {source, proposal}
    assert source.read_bytes() == original

    checked = invoke(tmp_path, "check", source)
    assert checked.returncode == 0, checked
    assert "criteria" not in json.loads(checked.stdout)
    assert set(tmp_path.iterdir()) == {source, proposal}
    assert_settlement(
        source, tmp_path / "unadopted.sqlite3", [local],
        code=2, reason="criteria_unspecified", validation={},
    )
    paths_before_adoption = set(tmp_path.iterdir())
    draft_bytes = proposal.read_bytes()

    result = invoke(tmp_path, "adopt-criteria", source, proposal, "--output", adopted)
    assert result.returncode == 0, result
    assert result.stdout.startswith("adopted: ")
    assert set(tmp_path.iterdir()) == paths_before_adoption | {adopted}
    assert source.read_bytes() == original
    assert proposal.read_bytes() == draft_bytes
    assert json.loads(adopted.read_bytes()) == {**CONFIG, "criteria": CRITERIA}
    checked = invoke(tmp_path, "check", adopted)
    assert checked.returncode == 0, checked
    assert json.loads(checked.stdout)["criteria"]["rules"][0]["artifact"] == "evidence_inventory"
    assert cli.load_experiment(adopted).output_dir == cli.load_experiment(source).output_dir
    assert cli.load_experiment(adopted).provider_file == cli.load_experiment(source).provider_file

    assert_settlement(
        adopted, tmp_path / "with-row.sqlite3", [foreign, local],
        code=0, reason="verified", validation={"evidence_inventory": "valid"},
    )
    assert_settlement(
        adopted, tmp_path / "foreign-only.sqlite3", [foreign],
        code=2, reason="required_evidence_unverified", validation={"evidence_inventory": "invalid"},
    )


@pytest.mark.parametrize("objective", [
    "Verify that the example service has no vulnerabilities.",
    OBJECTIVE + " Verify that each record satisfies the content policy.",
    "Produce an inventory covering all pages.",
])
def test_unsupported_goal_has_no_draft(tmp_path, source, objective):
    source.write_text(json.dumps({**CONFIG, "objective": objective}))
    original = source.read_bytes()
    result = invoke(tmp_path, "propose-criteria", source, "--output", "proposal.json")
    assert_rejected(result, "unrepresentable")
    assert_rejected(
        invoke(tmp_path, "adopt-criteria", source, "missing.json", "--output", "adopted.json"),
        "unrepresentable",
    )
    assert set(tmp_path.iterdir()) == {source}
    assert source.read_bytes() == original


@pytest.mark.parametrize("existing", [{}, {"rules": [], "selection": "lowest_hash"}, CRITERIA])
def test_both_commands_preserve_explicit_criteria(tmp_path, source, existing):
    proposal = tmp_path / "review.json"
    assert invoke(tmp_path, "propose-criteria", source, "--output", proposal).returncode == 0
    source.write_text(json.dumps({**CONFIG, "criteria": existing}))
    original = source.read_bytes()
    assert_rejected(
        invoke(tmp_path, "propose-criteria", source, "--output", "draft.json"),
        "criteria_already_present",
    )
    assert_rejected(
        invoke(tmp_path, "adopt-criteria", source, proposal, "--output", "adopted.json"),
        "criteria_already_present",
    )
    assert source.read_bytes() == original
    assert set(tmp_path.iterdir()) == {source, proposal}
    criteria = cli.load_experiment(source).criteria
    assert criteria.selection == existing.get("selection", "unique")
    assert bool(criteria.rules) == bool(existing.get("rules"))


@pytest.mark.parametrize("raw", [
    b"{", b"\xff", b'{"objective":1,"objective":2}', b"[]",
    json.dumps({**CONFIG, "criteria": None}).encode(),
])
def test_malformed_config_has_no_draft(tmp_path, source, raw):
    source.write_bytes(raw)
    assert_rejected(
        invoke(tmp_path, "propose-criteria", source, "--output", "proposal.json"),
        "invalid_config",
    )
    assert source.read_bytes() == raw
    assert set(tmp_path.iterdir()) == {source}


def test_adoption_rejects_edited_proposal_and_changed_source(tmp_path, source):
    proposal = tmp_path / "review.json"
    assert invoke(tmp_path, "propose-criteria", source, "--output", proposal).returncode == 0
    draft = proposal.read_bytes()
    proposal.write_bytes(b'{"criteria":{"rules":[]}}')
    assert_rejected(
        invoke(tmp_path, "adopt-criteria", source, proposal, "--output", "adopted.json"),
        "invalid_proposal",
    )
    proposal.write_bytes(draft)
    source.write_bytes(source.read_bytes() + b" ")
    assert_rejected(
        invoke(tmp_path, "adopt-criteria", source, proposal, "--output", "adopted.json"),
        "invalid_proposal",
    )
    assert set(tmp_path.iterdir()) == {source, proposal}


def test_existing_outputs_and_relative_path_base_are_preserved(tmp_path, source):
    proposal = tmp_path / "review.json"
    assert invoke(tmp_path, "propose-criteria", source, "--output", proposal).returncode == 0
    original = source.read_bytes()
    draft = proposal.read_bytes()
    dangling = tmp_path / "dangling.json"
    dangling.symlink_to("absent.json")
    other_dir = tmp_path / "other"
    other_dir.mkdir()

    for args in (
        ("propose-criteria", source, "--output", proposal),
        ("propose-criteria", source, "--output", dangling),
        ("adopt-criteria", source, proposal, "--output", source),
        ("adopt-criteria", source, proposal, "--output", proposal),
    ):
        assert_rejected(invoke(tmp_path, *args), "output_exists")
    assert_rejected(
        invoke(tmp_path, "adopt-criteria", source, proposal, "--output", other_dir / "new.json"),
        "invalid_output",
    )
    assert_rejected(
        invoke(tmp_path, "propose-criteria", source, "--output", "missing/new.json"),
        "output_error",
    )
    assert dangling.is_symlink()
    assert source.read_bytes() == original
    assert proposal.read_bytes() == draft
    assert set(tmp_path.iterdir()) == {source, proposal, dangling, other_dir}
    assert list(other_dir.iterdir()) == []


def test_admin_dispatch_has_no_execution_dependencies(tmp_path, source, monkeypatch):
    def forbidden(*args, **kwargs):
        pytest.fail("administrative command entered an execution path")

    monkeypatch.setattr(cli, "run_experiment", forbidden)
    monkeypatch.setattr(cli, "RunDB", forbidden)
    monkeypatch.setattr(cli, "RunManager", forbidden)
    monkeypatch.setattr(cli.HarnessConfig, "from_env", forbidden)
    proposal = tmp_path / "review.json"
    adopted = tmp_path / "adopted.json"
    assert cli.main(["propose-criteria", str(source), "--output", str(proposal)]) == 0
    assert cli.main(["adopt-criteria", str(source), str(proposal), "--output", str(adopted)]) == 0
