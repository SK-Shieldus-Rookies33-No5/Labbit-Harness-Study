"""The job editor preserves offline-authored verification settings on unrelated edits."""

import ast
from pathlib import Path
from typing import Any

import pytest

from base_harness import ui_jobs
from base_harness.run_plan import load_experiment
from base_harness.ui_jobs import UiJobServer, UiJobService
from tests.test_ui_existing_jobs import _http_json, _ScriptedModel
from tests.test_ui_job_edit_guards import _get, _output_fixture, _put, _server, _sheet_edit, _stored


@pytest.mark.parametrize("passive_enabled", [True, False, None])
def test_unrelated_edit_preserves_verification_declarations(tmp_path, passive_enabled):
    frontier = {"enabled": True, "max_stagnant_rounds": 3, "top_k": 5}
    auth_tamper = {"auth_token_tamper_verify": {"accounts": ["fixture-account"]}}
    passive = (
        {"passive_http_verify": {"enabled": passive_enabled}} if passive_enabled is not None else {}
    )
    path = _output_fixture(
        tmp_path, "j", None,
        frontier_coverage_gate=frontier, private_tools=auth_tamper, **passive,
    )

    with _server(tmp_path) as (_svc, server):
        summary = _get(server, "j")
        status, result = _put(server, "j", _sheet_edit(tmp_path, summary))
        assert status == 200, result

    stored = _stored(tmp_path, "j")
    assert stored["objective"].endswith("Edited.")
    assert stored["frontier_coverage_gate"] == frontier
    assert stored["private_tools"] == auth_tamper
    if passive_enabled is None:
        assert "passive_http_verify" not in stored
    else:
        assert stored["passive_http_verify"] == {"enabled": passive_enabled}

    reloaded = load_experiment(path)
    assert reloaded.frontier_coverage_gate is not None
    assert reloaded.frontier_coverage_gate.top_k == 5
    assert reloaded.auth_token_tamper is not None
    assert reloaded.auth_token_tamper.accounts == ("fixture-account",)
    assert reloaded.passive_http_verify is (passive_enabled is True)


@pytest.mark.parametrize("edit", [False, True], ids=["original", "after-objective-edit"])
def test_ui_start_accepts_write_policy_off_and_forwards_it(tmp_path, monkeypatch, edit):
    policy = {"mode": "off"}
    _output_fixture(tmp_path, "j", None, write_policy=policy)
    service, built = _recording_service(tmp_path, monkeypatch)
    try:
        with UiJobServer(service, port=0) as server:
            if edit:
                status, result = _put(server, "j", _sheet_edit(tmp_path, _get(server, "j")))
                assert status == 200, result
                stored = _stored(tmp_path, "j")
                assert stored["objective"].endswith("Edited.")
                assert stored["write_policy"] == policy

            status, result = _http_json(
                f"{server.url}/jobs/j/start", method="POST",
                body={"start_request_id": "req-write-policy-0001"},
            )
            assert status == 201, result
            service.wait_run(result["run_id"], timeout_s=10.0)
            record = service._authorize_run(OWNER, result["run_id"])
            prepared, binding = service._rebuild_for_recovery(OWNER, record, review=False)
            assert binding is None and prepared is not None
            service._close_unregistered_harness(prepared.harness)
    finally:
        service.close()

    assert len(built) == 2
    for _kwargs, harness in built:
        assert harness._config.policy.write_policy is not None
        assert harness._config.policy.write_policy.mode == "off"


def test_ui_start_rejects_write_policy_with_undeclared_account(tmp_path):
    policy = {
        "mode": "test_account",
        "lab_confirmed": True,
        "accounts": ["missing_account"],
        "allow": [{"path": "/api/**", "methods": ["POST"], "max_calls": 2}],
    }
    _output_fixture(tmp_path, "j", None, write_policy=policy)
    with _server(tmp_path) as (_svc, server):
        status, result = _http_json(
            f"{server.url}/jobs/j/start", method="POST",
            body={"start_request_id": "req-write-policy-bad-0001"},
        )
    assert status == 400, result
    assert result["error"]["code"] == "invalid_write_policy"
    assert "missing_account" not in result["error"]["message"]
    assert not list((tmp_path / "runs").glob("j-*"))


# --------------------------------------------------------------------------- start wiring
# BUG-26 (H-1): the jobs server built its Harness without the Coverage Unlock options, so a job
# that declared them started a run that silently lacked the verifiers or the planner gate.

OWNER = "local"  # the principal of an unauthenticated jobs server
_FORWARDED = ("frontier_coverage_gate", "passive_http_verify", "auth_token_tamper")


def _declared_job(tmp_path: Path, enabled: bool) -> None:
    extra: dict[str, Any] = {}
    if enabled:
        extra = {
            "frontier_coverage_gate": {"enabled": True, "max_stagnant_rounds": 3, "top_k": 5},
            "passive_http_verify": {"enabled": True},
            "private_tools": {"auth_token_tamper_verify": {"accounts": ["fixture-account"]}},
        }
    _output_fixture(tmp_path, "j", None, **extra)


def _recording_service(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch,
) -> tuple[UiJobService, list[tuple[dict[str, Any], Any]]]:
    built: list[tuple[dict[str, Any], Any]] = []
    real_harness = ui_jobs.Harness

    def recording_harness(config, *, model, **kwargs):  # noqa: ANN001
        harness = real_harness(config, model=model, **kwargs)
        built.append((kwargs, harness))
        return harness

    monkeypatch.setattr(ui_jobs, "Harness", recording_harness)
    service = UiJobService(
        experiments_dir=tmp_path / "experiments", providers_dir=tmp_path / "providers",
        out_dir=tmp_path / "runs", model_factory=lambda _cfg: _ScriptedModel(),
        auto_approve_in_scope=True,
    )
    return service, built


def _held(harness: Any) -> dict[str, Any]:
    return {
        "frontier_coverage_gate": harness._frontier_coverage_gate,
        "passive_http_verify": harness._passive_http_verify,
        "auth_token_tamper": harness._auth_token_tamper,
    }


@pytest.mark.parametrize("enabled", [True, False], ids=["declared", "absent"])
def test_start_and_recovery_forward_coverage_unlock_options(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, enabled: bool,
) -> None:
    _declared_job(tmp_path, enabled)
    expected = load_experiment(tmp_path / "experiments" / "j.json")
    want = {key: getattr(expected, key) for key in _FORWARDED}
    # Paired: the declared case must differ from the defaults, or an always-off build passes.
    assert (want != {"frontier_coverage_gate": None, "passive_http_verify": False,
                     "auth_token_tamper": None}) is enabled

    service, built = _recording_service(tmp_path, monkeypatch)
    try:
        with UiJobServer(service, port=0) as server:
            status, out = _http_json(
                f"{server.url}/jobs/j/start", method="POST",
                body={"start_request_id": "req-bug26-fwd-0001"},
            )
            assert status == 201, out
            (run_dir,) = (tmp_path / "runs").glob("j-*")
            run_id = run_dir.name
            # The recovery path rebuilds the configuration from the run's effective record
            # (the step `/recovery` and `/recover` share), then shares `_prepare_run`.
            record = service._authorize_run(OWNER, run_id)
            prepared, binding = service._rebuild_for_recovery(OWNER, record, review=False)
            assert binding is None and prepared is not None
            service._close_unregistered_harness(prepared.harness)
    finally:
        service.close()

    assert len(built) == 2  # fresh start, then the recovery rebuild
    for kwargs, harness in built:
        assert {key: kwargs.get(key) for key in _FORWARDED} == want
        assert _held(harness) == want


# --------------------------------------------------------------------------- CLI/UI parity
_SRC = Path(ui_jobs.__file__).resolve().parent

# A Harness keyword run-plan passes that the jobs server does not, with the reason. A new
# run-plan keyword must be forwarded by ui_jobs.py or listed here; silence is not an option.
_UI_HARNESS_UNSUPPORTED = {
    # `--bola-use-http-proxy` / `--bola-proxy-upstream-ca-file` are CLI flags, not job options.
    "use_http_proxy": "cli_flag_only",
    "proxy_config": "cli_flag_only",
    # The UI objective keeps environment references literal, so it resolves no secret.
    "objective_secrets": "ui_objective_resolves_no_secret",
    # `--bola-operator-review-dir` is an interactive terminal session of run-plan.
    "operator_read_proof_provider": "cli_flag_only",
    "operator_post_review_provider": "cli_flag_only",
    "operator_normal_flow_approval_provider": "cli_flag_only",
    "operator_family_source_reviewer": "cli_flag_only",
    "operator_family_source_pinner": "cli_flag_only",
    "operator_family_role_provider": "cli_flag_only",
    "observed_post_source_pinner": "cli_flag_only",
    "operator_normal_preview_read_reviewer": "cli_flag_only",
    "operator_trusted_principal_binder": "cli_flag_only",
    "operator_post_preview_bundle_provider": "cli_flag_only",
}
# The same contract for the PolicyConfig run-plan freezes into the Harness configuration.
_UI_POLICY_UNSUPPORTED: dict[str, str] = {}
_REFUSAL_CODES: set[str] = set()


def _call_keywords(path: Path, callee: str) -> list[set[str]]:
    calls = []
    for node in ast.walk(ast.parse(path.read_text(encoding="utf-8"))):
        if (isinstance(node, ast.Call) and isinstance(node.func, ast.Name)
                and node.func.id == callee):
            assert all(kw.arg is not None for kw in node.keywords), f"{path}: **kwargs to {callee}"
            calls.append({kw.arg for kw in node.keywords if kw.arg is not None})
    return calls


def _single(path: Path, callee: str, *, containing: str) -> set[str]:
    (found,) = [kws for kws in _call_keywords(path, callee) if containing in kws]
    return found


def test_ui_harness_keywords_match_run_plan_or_are_documented_as_unsupported() -> None:
    run_plan, ui = _SRC / "run_plan.py", _SRC / "ui_jobs.py"
    (cli_harness,) = _call_keywords(run_plan, "Harness")
    (ui_harness,) = _call_keywords(ui, "Harness")

    dropped = cli_harness - ui_harness - set(_UI_HARNESS_UNSUPPORTED)
    assert not dropped, f"ui_jobs.py drops run-plan Harness keywords: {sorted(dropped)}"
    # The allowlist stays exact: an entry run-plan no longer passes, or one the UI now
    # forwards, must be removed instead of hiding the next real gap.
    assert set(_UI_HARNESS_UNSUPPORTED) <= cli_harness
    assert not set(_UI_HARNESS_UNSUPPORTED) & ui_harness
    assert set(_FORWARDED) <= ui_harness

    cli_policy = _single(run_plan, "PolicyConfig", containing="approvals")
    ui_policy = _single(ui, "PolicyConfig", containing="approvals")
    assert cli_policy - ui_policy == set(_UI_POLICY_UNSUPPORTED)
    assert not set(_UI_POLICY_UNSUPPORTED) & ui_policy

    # Every "refused" reason is a start refusal the jobs server actually raises.
    source = ui.read_text(encoding="utf-8")
    reasons = {*_UI_HARNESS_UNSUPPORTED.values(), *_UI_POLICY_UNSUPPORTED.values()}
    for code in reasons & _REFUSAL_CODES:
        assert f'"{code}"' in source, code
