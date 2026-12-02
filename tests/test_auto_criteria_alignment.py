"""Auto-adopted criteria: the recorded approval names the criterion the run actually settles."""

import json

import pytest

from base_harness.model.scripted import ScriptedClient
from base_harness.run_db import RunDB
from base_harness.run_plan import load_experiment, run_experiment
from base_harness.settlement import FILE_DOWNLOAD_VERIFICATION_ARTIFACT

_CASES = {
    "file_download": (
        "auto_proposed:file-download-verification-v1",
        FILE_DOWNLOAD_VERIFICATION_ARTIFACT,
        "file_download_verifier",
    ),
    "inventory": (
        "auto_proposed:evidence-inventory-v1", "evidence_inventory", "evidence_inventory",
    ),
}


@pytest.mark.parametrize("case", sorted(_CASES))
def test_auto_criteria_approval_matches_applied_and_settled_criterion(tmp_path, case):
    approval, artifact, producer = _CASES[case]
    config = {
        "schema_version": "experiment-1", "name": f"auto-{case}",
        "auto_criteria": True,
        "objective": "Inspect {base_url} with the declared capability.",
        "target": {"base_url": "https://example.test/", "allowed_hosts": ["example.test"]},
        "output": {"dir": str(tmp_path / "runs")},
    }
    if case == "file_download":
        config["file_download"] = {
            "target_path": "/etc/passwd", "max_depth": 2, "expected_markers": ["root:"],
        }
    source = tmp_path / "experiment.json"
    source.write_text(json.dumps(config), encoding="utf-8")
    result = run_experiment(
        load_experiment(source), model=ScriptedClient([]), capture_model_exchanges=False,
        auto_approve_in_scope=True,
    )
    effective = json.loads(result.effective_config_path.read_text(encoding="utf-8"))
    assert effective["criteria_approval"] == approval
    assert [rule["producer"] for rule in effective["criteria"]["rules"]] == [producer]
    assert [rule["artifact"] for rule in effective["criteria"]["rules"]] == [artifact]
    archived = RunDB(result.run_dir / "run.sqlite3")
    # The archived settlement validated exactly the applied artifact, not another template.
    decision = archived.outcome(result.run_id)
    assert set(decision["validations"]) == {artifact}
    report = json.loads(archived.report(result.run_id, "json"))
    assert report["objective"]["metadata"]["criteria_approval"] == approval
