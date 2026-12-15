"""Iter81: the jobs UI API reflects the current run options and worker profiles.

Contracts protected here (owners: `ui_job_config.public_job_summary`, `UiJobService.list_jobs`,
`UiJobService.list_worker_profiles`, the profile JSON files and `experiment_validation`):

* The file-only planner/run opt-ins (Iter49-54: ledger_projection, ledger_fold_threshold_bytes,
  core_compat, planner_prompt_mode, run_notes, pi_compaction, requirements) are shown read-only
  at their effective values and survive an unrelated sheet edit byte for byte.
* Coverage Unlock declarations are summarized without accounts or paths.
* `start_refusals` predicts exactly the error code the jobs server's start answers, and an
  undeclared job predicts none (paired with a start that is not refused for that reason).
* `start_notices` warns only for sandbox-first profiles, which need run-plan's recording proxy.
* `list_jobs` names the server's own start flags (permission approval, judge on cancel, proxy).
* The profile catalog marks the comparison arm and the sandbox-first profiles, which the
  runtime names and the UI therefore cannot delete.
* A diagnostic may name every top-level field the loader accepts, not a stale subset.
"""

from __future__ import annotations

import json
from pathlib import Path
from typing import Any

import pytest

from base_harness import ui_job_config, ui_jobs, worker_profiles
from base_harness.experiment_validation import (
    EXPERIMENT_OPTIONAL_TOP_FIELDS,
    EXPERIMENT_REQUIRED_TOP_FIELDS,
)
from base_harness.run_plan import load_experiment
from base_harness.ui_jobs import UiJobService
from tests.test_ui_existing_jobs import _http_json
from tests.test_ui_job_edit_guards import _get, _output_fixture, _put, _server, _sheet_edit, _stored

RUN_OPTIONS = {
    "ledger_projection": "stable_prefix",
    "ledger_fold_threshold_bytes": 4096,
    "core_compat": True,
    "planner_prompt_mode": "compact_schema",
    "run_notes": True,
    "requirements": ["Cover every login form.", "Report every exposed header."],
}
WRITE_POLICY = {
    "mode": "test_account", "lab_confirmed": True, "accounts": ["secret-account-name"],
    "allow": [{"path": "/api/inquiries/**", "methods": ["POST"], "max_calls": 2}],
    "max_writes_total": 4, "max_writes_per_path": 2,
}


# ------------------------------------------------------------------------ run options


def test_run_options_default_when_undeclared(tmp_path: Path) -> None:
    _output_fixture(tmp_path, "j", None)
    with _server(tmp_path) as (_svc, srv):
        summary = _get(srv, "j")
    assert summary["run_options"] == {
        "ledger_projection": "sliding_window", "ledger_fold_threshold_bytes": None,
        "core_compat": False, "planner_prompt_mode": "default", "run_notes": False,
        "pi_compaction": False, "requirements": 0,
    }
    assert summary["coverage_unlock"] == {
        "passive_http_verify": False, "auth_token_tamper_verify": False, "write_policy": None,
    }
    assert summary["start_refusals"] == [] and summary["start_notices"] == []


def test_declared_run_options_are_shown_and_survive_an_unrelated_edit(tmp_path: Path) -> None:
    path = _output_fixture(tmp_path, "j", None, **RUN_OPTIONS)
    with _server(tmp_path) as (_svc, srv):
        summary = _get(srv, "j")
        assert summary["run_options"] == {
            "ledger_projection": "stable_prefix", "ledger_fold_threshold_bytes": 4096,
            "core_compat": True, "planner_prompt_mode": "compact_schema", "run_notes": True,
            "pi_compaction": False, "requirements": 2,
        }
        status, out = _put(srv, "j", _sheet_edit(tmp_path, summary))
        assert status == 200, out
        # The saved response reflects the kept options, not the payload (which omits them).
        assert out["run_options"] == summary["run_options"]

    stored = _stored(tmp_path, "j")
    assert stored["objective"].endswith("Edited.")
    for key, value in RUN_OPTIONS.items():
        assert stored[key] == value, key
    reloaded = load_experiment(path)
    assert reloaded.ledger_projection == "stable_prefix" and reloaded.run_notes is True


def test_write_policy_summary_hides_accounts_and_paths(tmp_path: Path) -> None:
    _output_fixture(tmp_path, "j", None, write_policy=WRITE_POLICY)
    with _server(tmp_path) as (_svc, srv):
        summary = _get(srv, "j")
    assert summary["coverage_unlock"]["write_policy"] == {
        "mode": "test_account", "lab_confirmed": True, "allow_rules": 1,
        "value_transfer_rules": 0, "max_writes_total": 4,
    }
    text = json.dumps(summary)
    assert "secret-account-name" not in text and "/api/inquiries" not in text


# --------------------------------------------------------------------- start refusals


def _start(srv, job: str, request_id: str) -> tuple[int, dict[str, Any]]:
    return _http_json(
        f"{srv.url}/jobs/{job}/start", method="POST", body={"start_request_id": request_id},
    )


@pytest.mark.parametrize(
    "extra",
    [
        {"write_policy": {"mode": "off"}},
        {"checklist_pdf": "checklist.pdf"},
    ],
    ids=["write_policy", "checklist_pdf"],
)
def test_start_refusals_empty_now_that_write_policy_and_checklist_are_wired(
    tmp_path: Path, extra: dict[str, Any]
) -> None:
    _output_fixture(tmp_path, "j", None, **extra)
    (tmp_path / "experiments" / "checklist.pdf").write_bytes(b"%PDF-1.4\n")
    with _server(tmp_path) as (_svc, srv):
        assert _get(srv, "j")["start_refusals"] == []
        status, out = _start(srv, "j", "req-refusal-0001")
    # write_policy mode=off starts (201); fake unparseable PDF fails closed at bind (400).
    if "write_policy" in extra:
        assert status == 201, out
    else:
        assert status == 400, out
        assert out["error"]["code"] != "checklist_pdf_unsupported"
        assert not list((tmp_path / "runs").glob("j-*"))


def test_job_without_refusals_is_not_refused_for_those_reasons(tmp_path: Path) -> None:
    # The paired allow case: an implementation that predicts a refusal for every job fails.
    _output_fixture(tmp_path, "j", None)
    with _server(tmp_path) as (_svc, srv):
        assert _get(srv, "j")["start_refusals"] == []
        status, out = _start(srv, "j", "req-allowed-0001")
    codes = {"write_policy_unsupported", "checklist_pdf_unsupported", "contract_checks_unsupported"}
    assert status != 400 or out["error"]["code"] not in codes, out


@pytest.mark.parametrize(
    ("profiles", "notices"),
    [
        (["sandbox_only"], ["sandbox_proxy_unavailable"]),
        (["general", "sandbox_recon"], ["sandbox_proxy_unavailable"]),
        (["general"], []),
        (None, []),
    ],
    ids=["comparison-arm", "sandbox-recon", "general", "unrestricted"],
)
def test_start_notices_flag_only_sandbox_first_profiles(
    tmp_path: Path, profiles: list[str] | None, notices: list[str]
) -> None:
    extra = {} if profiles is None else {"worker_profiles": profiles}
    path = _output_fixture(tmp_path, "j", None, **extra)
    cfg = load_experiment(path)
    assert ui_job_config.jobs_server_start_notices(cfg) == notices
    with _server(tmp_path) as (_svc, srv):
        assert _get(srv, "j")["start_notices"] == notices


# --------------------------------------------------------------------- server options


@pytest.mark.parametrize("flags", [{}, {"auto_approve_in_scope": True, "judge_on_cancel": True}])
def test_list_jobs_reports_server_start_options(tmp_path: Path, flags: dict[str, bool]) -> None:
    svc = UiJobService(
        experiments_dir=tmp_path / "experiments", out_dir=tmp_path / "runs", **flags
    )
    try:
        listed = svc.list_jobs()
    finally:
        svc.close()
    assert listed["server_options"] == {
        "permission_approval": "auto_in_scope" if flags else "none",
        "judge_on_cancel": bool(flags),
        "recording_proxy": False,
        "xss_browser_enabled": True,
    }


@pytest.mark.parametrize("judge_on_cancel", [False, True])
def test_judge_after_run_forwards_judge_on_cancel(monkeypatch, judge_on_cancel: bool) -> None:
    seen: list[bool] = []

    def decide(_result, _model, *, allow_cancelled: bool = False) -> bool:
        seen.append(allow_cancelled)
        return False

    monkeypatch.setattr(ui_jobs, "should_run_post_run_judge", decide)
    after = ui_jobs._judge_after_run(object(), judge_on_cancel=judge_on_cancel)["after_run"]
    after(object(), Path("unused"))
    assert seen == [judge_on_cancel]
    assert ui_jobs._judge_after_run(None, judge_on_cancel=True) == {}


# --------------------------------------------------------------------- worker profiles


def test_profile_catalog_marks_comparison_arm_and_sandbox_profiles(tmp_path: Path) -> None:
    snapshot = worker_profiles.load_snapshot()
    svc = UiJobService(experiments_dir=tmp_path / "experiments", out_dir=tmp_path / "runs")
    try:
        listed = {item["id"]: item for item in svc.list_worker_profiles()["profiles"]}
    finally:
        svc.close()
    assert set(listed) == set(snapshot.profiles)
    assert listed["sandbox_only"]["comparison_arm"] is True
    assert listed["sandbox_recon"]["comparison_arm"] is False
    assert {pid for pid, p in listed.items() if p["requires_recording_proxy"]} == {
        "sandbox_only", "sandbox_recon",
    }
    for pid in ("sandbox_only", "sandbox_recon", "general"):
        assert listed[pid]["deletable"] is False, pid
    # Profile JSON is the source of truth: the listing carries it verbatim.
    assert listed["sandbox_recon"]["group"] is None
    assert "code_sandbox" in listed["general"]["allowed_tools"]
    assert "web_search" in listed["general"]["allowed_tools"]
    assert "http_request" in listed["sandbox_recon"]["allowed_tools"]
    assert "http_send" not in listed["sandbox_recon"]["allowed_tools"]
    assert "passive_http_verify" not in listed["sandbox_recon"]["allowed_tools"]
    assert list(listed["sandbox_only"]["allowed_tools"]) == [
        "code_sandbox", "web_search", "report_finding",
    ]


# ----------------------------------------------------------------------- diagnostics


def test_diagnostic_field_vocabulary_matches_the_loader() -> None:
    accepted = {*EXPERIMENT_REQUIRED_TOP_FIELDS, *EXPERIMENT_OPTIONAL_TOP_FIELDS}
    assert accepted | {"required_work"} == set(ui_job_config._EXPERIMENT_TOP_FIELDS)


@pytest.mark.parametrize(
    ("extra", "field"),
    [
        ({"write_policy": {"mode": "nope"}}, "$.write_policy"),
        ({"frontier_coverage_gate": {"enabled": "yes"}}, "$.frontier_coverage_gate"),
        ({"ledger_projection": "rolling"}, "$.ledger_projection"),
        ({"planner_prompt_mode": "tiny"}, "$.planner_prompt_mode"),
    ],
)
def test_invalid_definition_names_its_field(
    tmp_path: Path, extra: dict[str, Any], field: str
) -> None:
    _output_fixture(tmp_path, "j", None, **extra)
    svc = UiJobService(experiments_dir=tmp_path / "experiments", out_dir=tmp_path / "runs")
    try:
        listed = svc.list_jobs()
    finally:
        svc.close()
    assert listed["jobs"] == []
    (invalid,) = listed["invalid_jobs"]
    assert invalid["field"] == field and invalid["reason"] == "invalid_definition", invalid
