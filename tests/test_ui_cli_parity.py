"""CLI/UI parity tests for jobs server execution and job config editing.

Contracts protected here:
- `write_policy`, `checklist_pdf`, and `contract_checks` start on `UiJobService`, write their
  sidecar catalogs, pass into `Harness` / `PolicyConfig`, and fail closed on invalid inputs.
- `core_compat`, `write_policy`, `checklist_pdf`, `contract_checks`, and CLI-only `budgets`
  subfields (`max_consecutive_planner_errors`, retry caps, sweep rounds) round-trip cleanly on
  unrelated edits and support explicit updates/removals where exposed.
- Per-start `judge_on_cancel` and `xss_browser_enabled` flags work over HTTP and validate strictly.
- `GET /checklist-pdfs` lists only regular non-symlink `.pdf` files under `experiments/` and
  `../docs/` using relative paths (never host paths).
"""

from __future__ import annotations

import json
from pathlib import Path
from typing import Any

import pytest

from base_harness import ui_jobs
from base_harness.config import CredentialReference, HarnessConfig
from base_harness.run_plan import load_experiment
from base_harness.ui_jobs import UiJobServer, UiJobService
from tests.test_checklist_pdf_wiring import FAKE, poppler  # noqa: F401
from tests.test_contracts import API_ITEM
from tests.test_contracts import catalog as contract_catalog
from tests.test_ui_existing_jobs import _http_json, _ScriptedModel
from tests.test_ui_job_edit_guards import _get, _output_fixture, _put, _server, _sheet_edit, _stored

OWNER = "local"


def _post(server: UiJobServer, path: str, body: dict[str, Any]) -> tuple[int, dict[str, Any]]:
    return _http_json(f"{server.url}{path}", method="POST", body=body)


# ------------------------------------------------------------------ write_policy start & edit


def test_write_policy_test_account_starts_with_in_scope_login_credential(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    policy = {
        "mode": "test_account",
        "lab_confirmed": True,
        "accounts": ["test1"],
        "allow": [{"path": "/api/items/**", "methods": ["POST"], "max_calls": 5}],
        "max_writes_total": 10,
        "max_writes_per_path": 5,
    }
    _output_fixture(tmp_path, "j", None, write_policy=policy)
    login_cred = CredentialReference(
        credential_id="test1",
        user_id="test1@example.test",
        password="secret-password-1234",
        origin="http://127.0.0.1:18080",
    )
    monkeypatch.setattr(
        ui_jobs,
        "HarnessConfig",
        lambda: HarnessConfig(login_credentials={"test1": login_cred}),
    )
    captured: list[Any] = []
    real_harness = ui_jobs.Harness

    def capture_harness(config, *, model, **kwargs):  # noqa: ANN001
        h = real_harness(config, model=model, **kwargs)
        captured.append(h)
        return h

    monkeypatch.setattr(ui_jobs, "Harness", capture_harness)
    svc = UiJobService(
        experiments_dir=tmp_path / "experiments",
        providers_dir=tmp_path / "providers",
        out_dir=tmp_path / "runs",
        model_factory=lambda _cfg: _ScriptedModel(),
        auto_approve_in_scope=True,
    )
    try:
        with UiJobServer(svc, port=0) as srv:
            status, out = _post(srv, "/jobs/j/start", {"start_request_id": "req-wp-ok-0001"})
            assert status == 201, out
            svc.wait_run(out["run_id"], timeout_s=10.0)
            rec = svc._authorize_run(OWNER, out["run_id"])
            prepared, binding = svc._rebuild_for_recovery(OWNER, rec, review=False)
            assert binding is None and prepared is not None
            svc._close_unregistered_harness(prepared.harness)
    finally:
        svc.close()

    assert len(captured) == 2
    for harness in captured:
        wp = harness._config.policy.write_policy
        assert wp is not None and wp.mode == "test_account" and wp.accounts == ("test1",)


def test_write_policy_edit_replace_remove_and_reject_masked(tmp_path: Path) -> None:
    initial = {
        "mode": "test_account",
        "lab_confirmed": True,
        "accounts": ["acct1"],
        "allow": [{"path": "/api/notes/**", "methods": ["POST"], "max_calls": 3}],
    }
    _output_fixture(tmp_path, "j", None, write_policy=initial)
    with _server(tmp_path) as (_svc, srv):
        # Unrelated edit keeps stored write_policy verbatim.
        summary = _get(srv, "j")
        status, out = _put(srv, "j", _sheet_edit(tmp_path, summary))
        assert status == 200, out
        assert _stored(tmp_path, "j")["write_policy"] == initial

        # Masked markers are rejected without touching the stored file.
        bad = _sheet_edit(tmp_path, out)
        bad["write_policy"] = {
            "mode": "test_account",
            "lab_confirmed": True,
            "accounts": ["[masked]"],
            "allow": [{"path": "/api/**", "methods": ["POST"]}],
        }
        status, err = _put(srv, "j", bad)
        assert status == 400 and err["error"]["code"] == "invalid_job_config"
        assert _stored(tmp_path, "j")["write_policy"] == initial

        # Valid replacement succeeds.
        replace = _sheet_edit(tmp_path, out)
        replace["write_policy"] = {"mode": "off"}
        status, updated = _put(srv, "j", replace)
        assert status == 200, updated
        assert updated["coverage_unlock"]["write_policy"]["mode"] == "off"
        assert _stored(tmp_path, "j")["write_policy"] == {"mode": "off"}

        # Explicit null removes write_policy.
        remove = _sheet_edit(tmp_path, updated)
        remove["write_policy"] = None
        status, cleared = _put(srv, "j", remove)
        assert status == 200, cleared
        assert cleared["coverage_unlock"]["write_policy"] is None
        assert "write_policy" not in _stored(tmp_path, "j")


# ------------------------------------------------------------------ checklist catalog & tamper


def test_list_checklist_pdfs_only_lists_regular_non_symlink_pdfs(tmp_path: Path) -> None:
    exp_dir = tmp_path / "experiments"
    docs_dir = tmp_path / "docs"
    outside = tmp_path / "outside"
    exp_dir.mkdir()
    docs_dir.mkdir()
    outside.mkdir()
    (exp_dir / "local.pdf").write_bytes(FAKE)
    (exp_dir / "notes.txt").write_text("ignore", encoding="utf-8")
    (docs_dir / "criteria.pdf").write_bytes(FAKE)
    (outside / "secret.pdf").write_bytes(FAKE)
    (exp_dir / "link.pdf").symlink_to(outside / "secret.pdf")
    (docs_dir / "subdir.pdf").mkdir()

    with _server(tmp_path) as (_svc, srv):
        status, body = _http_json(f"{srv.url}/checklist-pdfs")
        assert status == 200, body
        assert body == {
            "files": [
                {"path": "local.pdf", "file_name": "local.pdf"},
                {"path": "../docs/criteria.pdf", "file_name": "criteria.pdf"},
            ]
        }
        assert str(tmp_path) not in json.dumps(body)
        q_status, _ = _http_json(f"{srv.url}/checklist-pdfs?q=1")
        assert q_status == 400


def test_checklist_recovery_fails_closed_when_sidecar_is_tampered(
    tmp_path: Path, poppler: list[Any]  # noqa: F811
) -> None:
    _output_fixture(tmp_path, "j", None, checklist_pdf="criteria.pdf")
    (tmp_path / "experiments" / "criteria.pdf").write_bytes(FAKE)
    with _server(tmp_path) as (svc, srv):
        status, out = _post(srv, "/jobs/j/start", {"start_request_id": "req-cl-tamper-0001"})
        assert status == 201, out
        run_id = out["run_id"]
        svc.wait_run(run_id, timeout_s=10.0)
        run_dir = tmp_path / "runs" / run_id
        # Tamper with checklist_catalog.json -> recovery must fail closed.
        cat_path = run_dir / "checklist_catalog.json"
        cat_data = json.loads(cat_path.read_text(encoding="utf-8"))
        cat_data["source_name"] = "tampered.pdf"
        cat_path.write_text(json.dumps(cat_data), encoding="utf-8")
        rec = svc._authorize_run(OWNER, run_id)
        prepared, binding = svc._rebuild_for_recovery(OWNER, rec, review=False)
        assert prepared is None and binding is not None


# ------------------------------------------------------------------ core_compat & CLI budget extras


def test_core_compat_edit_and_cli_budget_extras_round_trip(tmp_path: Path) -> None:
    _output_fixture(
        tmp_path,
        "j",
        None,
        core_compat=True,
        budgets={
            "max_rounds": 3,
            "max_intents_per_round": 2,
            "max_concurrency": 1,
            "max_consecutive_planner_errors": 4,
            "max_retries_per_reason": 2,
            "max_retries_per_target": 5,
            "max_final_review_sweep_rounds": 2,
            "context_mode": "intent_lineage",
        },
    )
    with _server(tmp_path) as (_svc, srv):
        summary = _get(srv, "j")
        assert summary["run_options"]["core_compat"] is True
        # Unrelated edit without core_compat or extra budget fields keeps all of them.
        status, updated = _put(srv, "j", _sheet_edit(tmp_path, summary))
        assert status == 200, updated
        stored = _stored(tmp_path, "j")
        assert stored["core_compat"] is True
        assert stored["budgets"]["max_consecutive_planner_errors"] == 4
        assert stored["budgets"]["max_retries_per_reason"] == 2
        assert stored["budgets"]["max_retries_per_target"] == 5
        assert stored["budgets"]["max_final_review_sweep_rounds"] == 2
        assert stored["budgets"]["context_mode"] == "intent_lineage"

        # Explicit core_compat=False clears it; non-boolean is refused.
        bad = _sheet_edit(tmp_path, updated)
        bad["core_compat"] = "yes"
        status, err = _put(srv, "j", bad)
        assert status == 400 and err["error"]["code"] == "invalid_job_config"

        turn_off = _sheet_edit(tmp_path, updated)
        turn_off["core_compat"] = False
        status, off = _put(srv, "j", turn_off)
        assert status == 200, off
        assert off["run_options"]["core_compat"] is False
        assert "core_compat" not in _stored(tmp_path, "j")
        assert load_experiment(tmp_path / "experiments" / "j.json").core_compat is False


# ------------------------------------------------------------------ per-start runtime options


def test_start_options_judge_on_cancel_and_xss_browser_enabled(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    seen_judge_flags: list[bool] = []
    real_judge_after = ui_jobs._judge_after_run

    def spy_judge_after(judge_model: Any, *, judge_on_cancel: bool = False) -> dict[str, Any]:
        seen_judge_flags.append(judge_on_cancel)
        return real_judge_after(judge_model, judge_on_cancel=judge_on_cancel)

    monkeypatch.setattr(ui_jobs, "_judge_after_run", spy_judge_after)
    monkeypatch.setenv("HARNESS_UI_XSS_BROWSER_ENABLED", "0")

    _output_fixture(
        tmp_path,
        "j",
        None,
        worker_profiles=["xss_proof"],
        xss_browser={
            "enabled": True,
            "repeat_safe_get_confirmed": True,
            "target_urls": ["http://127.0.0.1:18080/"],
        },
    )
    _output_fixture(tmp_path, "plain", None)

    svc = UiJobService(
        experiments_dir=tmp_path / "experiments",
        providers_dir=tmp_path / "providers",
        out_dir=tmp_path / "runs",
        model_factory=lambda _cfg: _ScriptedModel(),
        auto_approve_in_scope=True,
        judge_on_cancel=False,
    )
    try:
        assert svc.server_options()["xss_browser_enabled"] is False
        with UiJobServer(svc, port=0) as srv:
            # Invalid boolean types are rejected with 400.
            st, _ = _post(
                srv, "/jobs/plain/start",
                {"start_request_id": "req-bad-bool-1", "judge_on_cancel": "yes"},
            )
            assert st == 400
            st, _ = _post(
                srv, "/jobs/plain/start",
                {"start_request_id": "req-bad-bool-2", "xss_browser_enabled": 1},
            )
            assert st == 400

            # Requesting xss_browser_enabled=True on a job without xss_browser returns 400.
            st, _ = _post(
                srv, "/jobs/plain/start",
                {"start_request_id": "req-no-xss-1", "xss_browser_enabled": True},
            )
            assert st == 400

            # Server has XSS browser disabled: default start fails with 409 xss_browser_unavailable.
            st, err = _post(srv, "/jobs/j/start", {"start_request_id": "req-xss-unavail-1"})
            assert st == 409 and err["error"]["code"] == "xss_browser_unavailable"

            # Passing xss_browser_enabled=False starts the run without the browser observer and
            # forwards judge_on_cancel=True to _judge_after_run.
            st, out = _post(
                srv,
                "/jobs/j/start",
                {
                    "start_request_id": "req-xss-off-1",
                    "xss_browser_enabled": False,
                    "judge_on_cancel": True,
                },
            )
            assert st == 201, out
            svc.wait_run(out["run_id"], timeout_s=10.0)
            eff = json.loads(
                (tmp_path / "runs" / out["run_id"] / "experiment.effective.json").read_text(
                    encoding="utf-8"
                )
            )
            assert "xss_browser" not in eff
            assert seen_judge_flags == [True]
    finally:
        svc.close()


# ------------------------------------------------------------------ contract_checks create & remove


def test_contract_checks_create_and_remove_via_ui_api(tmp_path: Path) -> None:
    cat = contract_catalog(API_ITEM, catalog_id="ui-created")
    with _server(tmp_path) as (_svc, srv):
        status, created = _post(
            srv,
            "/jobs",
            {
                "job_id": "contract-ui",
                "schema_version": "experiment-1",
                "name": "contract-ui",
                "objective": "Audit {base_url}/",
                "target": {"base_url": "http://127.0.0.1:9/", "allowed_hosts": ["127.0.0.1:9"]},
                "contract_checks": cat,
            },
        )
        assert status == 201, created
        assert created["contract_checks"]["catalog_id"] == "ui-created"
        assert created["start_refusals"] == []

        remove = _sheet_edit(tmp_path, created)
        remove["contract_checks"] = None
        status, cleared = _put(srv, "contract-ui", remove)
        assert status == 200, cleared
        assert "contract_checks" not in cleared
        assert "contract_checks" not in _stored(tmp_path, "contract-ui")
