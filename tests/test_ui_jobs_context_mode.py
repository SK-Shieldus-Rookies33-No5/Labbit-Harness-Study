"""UI jobs and `budgets.context_mode`: validated, stored, kept on edits and started as declared.

Contract owner: `ui_jobs.py` (`_merge_context_mode`), on top of RFC v6 section 8 owned by
`run_plan.py`. Accepted values are exactly `"legacy"`, `"intent_lineage"` and (Iter53)
`"pi_compaction"`; anything else is refused with a fixed message that never echoes the value,
and the stored file is untouched.
`"legacy"` is the default and is written by omitting the key, so legacy jobs keep their file
shape. An edit whose budgets do not name the key keeps the stored mode. If this breaks, the Artex
sheet could silently turn a lineage job back into a legacy run (or the reverse), or a malformed
mode could reach the experiment folder. Expected values are written here from section 8.
"""

from __future__ import annotations

import json
from pathlib import Path
from typing import Any

import pytest

from base_harness import ui_jobs
from base_harness.ui_jobs import UiJobServer, UiJobService
from tests.test_ui_existing_jobs import _http_json, _ScriptedModel
from tests.test_ui_job_edit_guards import (
    TARGET,
    _get,
    _output_fixture,
    _put,
    _server,
    _sha,
    _sheet_edit,
    _stored,
)

LINEAGE = "intent_lineage"
SENTINEL = "modeSENTINEL5521"
MESSAGE = "budgets.context_mode must be one of legacy, intent_lineage, pi_compaction"
INVALID = (None, 0, True, "", "LEGACY", " intent_lineage", "unknown", SENTINEL, ["legacy"],
           {"mode": LINEAGE})
BUDGETS = {"max_rounds": 2, "stop_on_worker_failure": False}


def _create(srv: UiJobServer, job: str, budgets: dict[str, Any]) -> tuple[int, dict[str, Any]]:
    return _http_json(
        f"{srv.url}/jobs", method="POST",
        body={"job_id": job, "name": job, "objective": "Audit {base_url}/", "target": TARGET,
              "budgets": budgets},
    )


def _experiment_files(tmp_path: Path) -> list[str]:
    # `.locks` holds the per-job lock files; a leftover `.tmp-*.json` would be listed.
    return sorted(p.name for p in (tmp_path / "experiments").iterdir() if p.name != ".locks")


@pytest.mark.parametrize("value", ["legacy", LINEAGE])
def test_create_accepts_each_mode_and_the_summary_shows_the_opt_in(tmp_path: Path, value) -> None:
    with _server(tmp_path) as (_svc, srv):
        status, out = _create(srv, "j", {**BUDGETS, "context_mode": value})
        assert status == 201, out
        stored = _stored(tmp_path, "j")["budgets"]
        summary = _get(srv, "j")
    if value == LINEAGE:
        assert stored == {**BUDGETS, "context_mode": LINEAGE}
        assert out["budgets"]["context_mode"] == LINEAGE
        assert summary["budgets"]["context_mode"] == LINEAGE
    else:
        # The default is written by omission: the same file a sheet without the field writes.
        assert stored == BUDGETS
        assert "context_mode" not in out["budgets"]
        assert "context_mode" not in summary["budgets"]


def test_create_without_the_key_is_a_legacy_job(tmp_path: Path) -> None:
    with _server(tmp_path) as (_svc, srv):
        status, out = _create(srv, "j", BUDGETS)
        assert status == 201, out
        assert _stored(tmp_path, "j")["budgets"] == BUDGETS
        assert "context_mode" not in _get(srv, "j")["budgets"]


@pytest.mark.parametrize("value", INVALID, ids=repr)
def test_create_refuses_other_values_without_echo_or_file(tmp_path: Path, value) -> None:
    with _server(tmp_path) as (_svc, srv):
        status, out = _create(srv, "bad", {**BUDGETS, "context_mode": value})
        assert status == 400, out
        assert out["error"]["code"] == "invalid_job_config"
        assert out["error"]["message"] == MESSAGE
        assert SENTINEL not in json.dumps(out)
        # Paired: the same request with a valid mode is written.
        status, out = _create(srv, "good", {**BUDGETS, "context_mode": LINEAGE})
        assert status == 201, out
    # Neither the refused job nor a temporary file was left behind.
    assert _experiment_files(tmp_path) == ["good.json"]


def test_an_edit_keeps_switches_and_clears_the_stored_mode(tmp_path: Path) -> None:
    _output_fixture(tmp_path, "j", None, budgets={**BUDGETS, "context_mode": LINEAGE})
    with _server(tmp_path) as (_svc, srv):
        summary = _get(srv, "j")
        assert summary["budgets"]["context_mode"] == LINEAGE
        # A client that predates the field sends budgets without the key: the mode is kept.
        status, out = _put(srv, "j", _sheet_edit(tmp_path, summary, budgets={"max_rounds": 3}))
        assert status == 200, out
        assert _stored(tmp_path, "j")["budgets"] == {"max_rounds": 3, "context_mode": LINEAGE}
        assert out["budgets"]["context_mode"] == LINEAGE
        # An explicit "legacy" switches back and is written by omission.
        summary = _get(srv, "j")
        status, out = _put(srv, "j", _sheet_edit(
            tmp_path, summary, budgets={"max_rounds": 3, "context_mode": "legacy"}))
        assert status == 200, out
        assert _stored(tmp_path, "j")["budgets"] == {"max_rounds": 3}
        assert "context_mode" not in _get(srv, "j")["budgets"]
        # A legacy job stays legacy on an edit that omits the key.
        summary = _get(srv, "j")
        status, out = _put(srv, "j", _sheet_edit(tmp_path, summary, budgets={"max_rounds": 4}))
        assert status == 200, out
        assert _stored(tmp_path, "j")["budgets"] == {"max_rounds": 4}
        # And an explicit opt-in is an ordinary edit.
        summary = _get(srv, "j")
        status, out = _put(srv, "j", _sheet_edit(
            tmp_path, summary, budgets={"max_rounds": 4, "context_mode": LINEAGE}))
        assert status == 200, out
        assert _stored(tmp_path, "j")["budgets"] == {"max_rounds": 4, "context_mode": LINEAGE}


@pytest.mark.parametrize("value", INVALID, ids=repr)
def test_an_edit_refuses_other_values_and_leaves_the_file(tmp_path: Path, value) -> None:
    path = _output_fixture(tmp_path, "j", None, budgets={**BUDGETS, "context_mode": LINEAGE})
    before = _sha(path)
    with _server(tmp_path) as (_svc, srv):
        summary = _get(srv, "j")
        status, out = _put(srv, "j", _sheet_edit(
            tmp_path, summary, budgets={**BUDGETS, "context_mode": value}))
        assert status == 400, out
        assert out["error"]["code"] == "invalid_job_config"
        assert out["error"]["message"] == MESSAGE
        assert SENTINEL not in json.dumps(out)
        assert _sha(path) == before
        assert _experiment_files(tmp_path) == ["j.json"]


def test_start_runs_with_the_declared_mode(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    cases = {"plain": {}, "legacy": {"context_mode": "legacy"},
             "lineage": {"context_mode": LINEAGE}}
    for job, extra in cases.items():
        _output_fixture(tmp_path, job, None, budgets={"max_rounds": 1, **extra})
    seen: dict[str, str] = {}
    real_spec = ui_jobs.ObjectiveSpec

    def recording_spec(*args: Any, **kwargs: Any):
        spec = real_spec(*args, **kwargs)
        seen[spec.metadata["ui_job_id"]] = spec.constraints.context_mode
        return spec

    monkeypatch.setattr(ui_jobs, "ObjectiveSpec", recording_spec)
    service = UiJobService(
        experiments_dir=tmp_path / "experiments", providers_dir=tmp_path / "providers",
        out_dir=tmp_path / "runs", model_factory=lambda _cfg: _ScriptedModel(),
        auto_approve_in_scope=True,
    )
    try:
        with UiJobServer(service, port=0) as server:
            for index, job in enumerate(cases):
                status, out = _http_json(
                    f"{server.url}/jobs/{job}/start", method="POST",
                    body={"start_request_id": f"req-context-mode-{index:04d}"},
                )
                assert status == 201, out
    finally:
        service.close()
    assert seen == {"plain": "legacy", "legacy": "legacy", "lineage": LINEAGE}
