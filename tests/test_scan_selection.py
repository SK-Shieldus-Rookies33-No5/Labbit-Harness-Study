"""Selected scan families stay validated, persisted, and isolated per run."""

from __future__ import annotations

import dataclasses
import json
import os
from pathlib import Path

import pytest

from base_harness.config import LoopLimits
from base_harness.planner.iterative import decision_schema
from base_harness.planner.planning import Planner
from base_harness.run_plan import (
    ExperimentError,
    apply_auto_criteria,
    load_experiment,
    run_experiment,
)
from base_harness.scan_selection import SCAN_PROFILE_IDS, scoped_snapshot
from base_harness.types import (
    ExplorationState,
    FinishReason,
    IntentExecutionSummary,
    IntentTask,
    Message,
    ModelResponse,
    ObjectiveSpec,
    PlannerAction,
    PlannerDecision,
    StopReason,
    ToolActivitySummary,
    ToolStatus,
)
from base_harness.worker_profiles import load_snapshot


def _job() -> dict:
    return {
        "schema_version": "experiment-1",
        "name": "selected-scans",
        "objective": "Inspect {base_url}",
        "target": {
            "base_url": "http://127.0.0.1:8080/",
            "allowed_hosts": ["127.0.0.1:8080"],
        },
    }


def _load(tmp_path: Path, selection: object = None, *, include: bool = True):
    document = _job()
    if include:
        document["worker_profiles"] = selection
    path = tmp_path / "experiment.json"
    path.write_text(json.dumps(document), encoding="utf-8")
    return load_experiment(path)


@pytest.mark.parametrize(
    "selection",
    [
        [],
        ["xss_proof", "xss_proof"],
        ["sqli_exposure"],
        ["unknown"],
        ["xss_proof", 1],
        "xss_proof",
        None,
    ],
)
def test_config_rejects_invalid_scan_selection(tmp_path: Path, selection: object) -> None:
    with pytest.raises(ExperimentError, match=r"\$\.worker_profiles"):
        _load(tmp_path, selection)


def test_selection_with_general_is_not_a_scan_only_run(tmp_path: Path) -> None:
    for selection in (["general"], ["general", *SCAN_PROFILE_IDS]):
        cfg = _load(tmp_path, selection)
        assert cfg.worker_profiles == tuple(selection)
        assert cfg.scan_profiles is None


def test_legacy_scan_profiles_name_is_read_as_worker_profiles(tmp_path: Path) -> None:
    document = _job()
    document["scan_profiles"] = ["xss_proof"]
    path = tmp_path / "experiment.json"
    path.write_text(json.dumps(document), encoding="utf-8")
    cfg = load_experiment(path)
    assert cfg.worker_profiles == cfg.scan_profiles == ("xss_proof",)
    assert cfg.to_dict()["worker_profiles"] == ["xss_proof"]
    assert "scan_profiles" not in cfg.to_dict()
    document["worker_profiles"] = ["xss_proof"]
    path.write_text(json.dumps(document), encoding="utf-8")
    with pytest.raises(ExperimentError, match=r"\$\.scan_profiles"):
        load_experiment(path)


def test_config_round_trips_selected_and_legacy_jobs(tmp_path: Path) -> None:
    selected = ["file_download_proof", "xss_proof"]
    cfg = _load(tmp_path, selected)
    assert cfg.scan_profiles == tuple(selected)
    assert cfg.to_dict()["worker_profiles"] == selected

    legacy = _load(tmp_path, include=False)
    assert legacy.scan_profiles is None
    assert "worker_profiles" not in legacy.to_dict()


@pytest.mark.skipif(os.name == "nt", reason="ui_jobs uses POSIX file locking")
def test_ui_job_persists_selection_and_exposes_it_in_summary(tmp_path: Path) -> None:
    from base_harness.ui_jobs import UiJobApiError, save_job

    experiments = tmp_path / "experiments"
    providers = tmp_path / "providers"
    payload = _job()
    payload["worker_profiles"] = ["xss_proof", "bola_idor"]

    summary = save_job(experiments, providers, "selected-scans", payload, create_only=True)
    saved = json.loads((experiments / "selected-scans.json").read_text(encoding="utf-8"))
    assert saved["worker_profiles"] == payload["worker_profiles"]
    assert summary["worker_profiles"] == payload["worker_profiles"]
    assert load_experiment(experiments / "selected-scans.json").scan_profiles == (
        "xss_proof", "bola_idor"
    )

    invalid = dict(payload, worker_profiles=[])
    with pytest.raises(UiJobApiError):
        save_job(experiments, providers, "selected-scans", invalid, create_only=False)
    assert json.loads((experiments / "selected-scans.json").read_text(encoding="utf-8")) == saved


def test_scoped_snapshot_exposes_only_selected_profiles_and_eligible_tools() -> None:
    full = load_snapshot()
    assert "general" in full.profiles

    xss = scoped_snapshot(full, ["xss_proof"])
    assert set(xss.profiles) == {"xss_proof"}
    assert "general" not in xss.profiles
    assert "sqli_proof" not in xss.profiles
    assert all("xss_proof" in tool.eligible_profiles for tool in xss.tools.values())
    assert xss.digest != full.digest

    sql = scoped_snapshot(full, ["sqli_proof"])
    assert set(sql.profiles) == {"sqli_proof", "sqli_exposure"}
    assert all(
        {"sqli_proof", "sqli_exposure"}.intersection(tool.eligible_profiles)
        for tool in sql.tools.values()
    )
    assert sql.digest != xss.digest

    all_scans = scoped_snapshot(full, SCAN_PROFILE_IDS)
    assert set(all_scans.profiles) == {*SCAN_PROFILE_IDS, "sqli_exposure"}
    assert "general" not in all_scans.profiles


def test_missing_selected_worker_fails_closed() -> None:
    from types import MappingProxyType

    from base_harness.worker_profiles import CapabilitySnapshot

    empty = CapabilitySnapshot(MappingProxyType({}), MappingProxyType({}), "empty")
    with pytest.raises(ValueError, match="missing scan worker profiles"):
        scoped_snapshot(empty, ["xss_proof"])


def test_scoped_planner_schema_requires_profile_and_hides_other_scan_tools() -> None:
    class Catalog:
        def names(self):
            return ["http_request", "xss_verify_dom", "sqli_verify"]

    snapshot = scoped_snapshot(load_snapshot(), ["xss_proof"])
    schema = decision_schema(Catalog(), LoopLimits(), None, snapshot)
    intent = schema["properties"]["intents"]["items"]
    assert "profile_id" in intent["required"]
    assert intent["properties"]["profile_id"]["enum"] == ["xss_proof"]
    # The planner selects no tools; each profile card lists what its worker has in this run.
    assert "tools" not in intent["properties"]
    cards = intent["properties"]["profile_id"]["x-available_profiles"]
    assert [card["id"] for card in cards] == ["xss_proof"]
    assert cards[0]["tools"] == ["http_request", "xss_verify_dom"]


def test_multi_scan_auto_criteria_does_not_claim_download_only_completion(tmp_path: Path) -> None:
    document = _job()
    document.update(auto_criteria=True, file_download={"target_path": "/etc/passwd"})
    path = tmp_path / "auto.json"

    document["worker_profiles"] = ["xss_proof", "file_download_proof"]
    path.write_text(json.dumps(document), encoding="utf-8")
    combined, _ = apply_auto_criteria(load_experiment(path))
    assert all(rule.producer != "file_download_verifier" for rule in combined.criteria.rules)

    document["worker_profiles"] = ["file_download_proof"]
    path.write_text(json.dumps(document), encoding="utf-8")
    download_only, _ = apply_auto_criteria(load_experiment(path))
    assert any(rule.producer == "file_download_verifier" for rule in download_only.criteria.rules)


def test_selected_complete_requires_a_tool_using_worker_for_each_profile() -> None:
    class Catalog:
        def names(self):
            return []

    planner = Planner(None, Catalog(), snapshot=scoped_snapshot(load_snapshot(), ["xss_proof"]))
    spec = ObjectiveSpec("Check XSS", metadata={"scan_profiles": "xss_proof"})
    completed = json.dumps({
        "action": "complete", "proposed_outcome": "achieved",
        "summary": "done", "intents": [],
    })
    with pytest.raises(ValueError, match="no successful category scan tool activity"):
        planner.parse_decision(spec, completed, ExplorationState("run"))

    intent = IntentTask(
        id="xss_attempt", intent="Check input", task="Check input",
        instructions="Inspect observed input", tools=("http_request", "xss_discover_inputs"),
        max_steps=2, max_tool_calls=2, profile_id="xss_proof",
    )
    prior = PlannerDecision(1, PlannerAction.CONTINUE, "started", intents=(intent,))
    summary = IntentExecutionSummary(
        intent_id=intent.id, worker_run_id="worker", round_index=1,
        intent=intent.intent, target="", stop_reason=StopReason.COMPLETED,
        final_text="observed input", steps=1, tool_calls=1,
        tool_activities=(ToolActivitySummary("call", "http_request", ToolStatus.OK),),
    )
    state = ExplorationState("run", round_index=1, decisions=(prior,), summaries=(summary,))
    with pytest.raises(ValueError, match="no successful category scan tool activity"):
        planner.parse_decision(spec, completed, state)
    summary = dataclasses.replace(
        summary,
        tool_activities=(ToolActivitySummary("scan", "xss_discover_inputs", ToolStatus.OK),),
    )
    state = dataclasses.replace(state, summaries=(summary,))
    assert planner.parse_decision(spec, completed, state).action is PlannerAction.COMPLETE


@pytest.mark.parametrize("selection", [["xss_proof"], None])
def test_run_reaches_planner_with_expected_profile_scope(
    tmp_path: Path, selection: list[str] | None
) -> None:
    class RecordingModel:
        profile_enums: list[set[str]]
        metadata: list[dict[str, str]]

        def __init__(self) -> None:
            self.profile_enums = []
            self.metadata = []

        def complete(self, messages, tools):
            try:
                state = json.loads(messages[-1].content)
            except ValueError:
                state = None
            if isinstance(state, dict) and state.get("mode") == "finalize":
                content = {"summary": "Selected run finished", "objective_outcome": "incomplete"}
            else:
                if isinstance(state, dict) and "round_index" in state:
                    self.metadata.append(state["metadata"])
                    schema_text = messages[0].content.split("\nSchema: ", 1)[1]
                    schema, _ = json.JSONDecoder().raw_decode(schema_text)
                    field = schema["properties"]["intents"]["items"]["properties"][
                        "profile_id"
                    ]
                    self.profile_enums.append(set(field["enum"]))
                content = {
                    "action": "complete", "proposed_outcome": "achieved",
                    "summary": "done", "intents": [],
                }
            return ModelResponse(Message("assistant", json.dumps(content)), FinishReason.STOP)

    model = RecordingModel()
    cfg = _load(tmp_path, selection, include=selection is not None)
    result = run_experiment(cfg, model=model, capture_model_exchanges=False)
    assert model.profile_enums
    # Iter67: an unselected run offers every profile except the opt-in comparison arms.
    expected = {"xss_proof"} if selection else set(load_snapshot().profiles) - {"sandbox_only"}
    assert all(profiles == expected for profiles in model.profile_enums)
    if selection is None:
        assert all("scan_profiles" not in item for item in model.metadata)
    else:
        assert all(item["scan_profiles"] == "xss_proof" for item in model.metadata)
        assert result.stop_reason == "planner_error"
    if selection is None:
        assert "general" in expected
