"""UI jobs and the oracle declaration: shown, preserved and started, never written by a request.

Contract owner: ui_jobs.py (design 9.1). The interpreter path of `private_tools.pentest_oracle»
decides which program the host starts, so it comes from the experiment file only. If this
breaks, a UI request could choose that program, or an unrelated edit could drop the
declaration or its `llm_admission». Every refusal is checked against the stored bytes.
"""

from __future__ import annotations

from collections.abc import Iterator
from contextlib import contextmanager
from pathlib import Path
from typing import Any

import pytest
from oracle_support import fake_interpreter, install_oracle_profile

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

ORIGIN = TARGET["base_url"].rstrip("/")


def _oracle(python: Path, **changes: Any) -> dict[str, Any]:
    return {"python": str(python), "ptai_version": "1.6.2", "approval_url": f"{ORIGIN}/*",
            "bundles": ["xss", "redirect"], **changes}


def _job(tmp_path: Path, python: Path, **extra: Any) -> Path:
    return _output_fixture(
        tmp_path, "j", None, private_tools={"pentest_oracle": _oracle(python)},
        llm_admission="review_only", **extra,
    )


def test_stored_declaration_is_shown_without_the_interpreter_path(tmp_path: Path) -> None:
    python = fake_interpreter(tmp_path)
    _job(tmp_path, python)
    with _server(tmp_path) as (_svc, srv):
        summary = _get(srv, "j")
        assert summary["llm_admission"] == "review_only"
        assert summary["private_tools"] == {"pentest_oracle": {
            "ptai_version": "1.6.2", "approval_url": f"{ORIGIN}/*", "methods": ["GET"],
            "bundles": ["xss", "redirect"], "intensity": "normal", "max_requests": 40,
            "timeout_s": 120.0, "max_calls": 5,
        }}
        assert str(python) not in repr(summary)
        assert summary["edit_guards"]["private_tools_custom"] is True


def test_an_unrelated_edit_keeps_the_declaration_and_its_admission_mode(tmp_path: Path) -> None:
    python = fake_interpreter(tmp_path)
    path = _job(tmp_path, python)
    declared = _stored(tmp_path, "j")
    with _server(tmp_path) as (_svc, srv):
        summary = _get(srv, "j")
        status, out = _put(srv, "j", _sheet_edit(tmp_path, summary))
        assert status == 200, out
        stored = _stored(tmp_path, "j")
        assert stored["private_tools"] == declared["private_tools"]
        assert stored["llm_admission"] == "review_only"
        assert stored["objective"] != declared["objective"]  # the edit itself was written

        # A request cannot rewrite or remove the declaration.
        before = _sha(path)
        summary = _get(srv, "j")
        for private in ({"pentest_oracle": _oracle(tmp_path / "other")}, None):
            status, out = _put(srv, "j", _sheet_edit(tmp_path, summary, private_tools=private))
            assert status == 409, out
            assert out["error"]["code"] == "job_private_tools_unrepresentable"
        # Removing the admission mode would leave the oracle without one.
        status, out = _put(srv, "j", _sheet_edit(tmp_path, summary, llm_admission=None))
        assert status == 400 and "llm_admission_required" in out["error"]["message"], out
        assert _sha(path) == before
        # Paired: changing the mode is an ordinary edit.
        status, out = _put(srv, "j", _sheet_edit(tmp_path, summary, llm_admission="admit"))
        assert status == 200, out
        assert _stored(tmp_path, "j")["llm_admission"] == "admit"
        assert _stored(tmp_path, "j")["private_tools"] == declared["private_tools"]


def test_verification_options_are_shown_read_only_and_survive_an_unrelated_edit(
    tmp_path: Path,
) -> None:
    # The Artex job panel shows these switches; only the experiment file sets them.
    options = {
        "bola_read_attestation": True,
        "archive_coverage_report": {"enabled": True},
        "frontier_coverage_gate": {"enabled": True, "max_stagnant_rounds": 3, "top_k": 7},
    }
    _output_fixture(tmp_path, "on", None, **options)
    _output_fixture(tmp_path, "default", None)
    # BOLA read attestation is built in: only an explicit `false` turns it off.
    _output_fixture(tmp_path, "off", None, bola_read_attestation=False)
    with _server(tmp_path) as (_svc, srv):
        assert _get(srv, "on")["verification_options"] == {
            "bola_read_attestation": True,
            "archive_coverage_report": True,
            "frontier_coverage_gate": {"max_stagnant_rounds": 3, "top_k": 7},
        }
        assert _get(srv, "default")["verification_options"] == {
            "bola_read_attestation": True,
            "archive_coverage_report": False,
            "frontier_coverage_gate": None,
        }
        assert _get(srv, "off")["verification_options"] == {
            "bola_read_attestation": False,
            "archive_coverage_report": False,
            "frontier_coverage_gate": None,
        }
        status, out = _put(srv, "on", _sheet_edit(tmp_path, _get(srv, "on")))
        assert status == 200, out
        stored = _stored(tmp_path, "on")
        assert {key: stored.get(key) for key in options} == options
        # An unrelated edit keeps the explicit opt-out instead of reverting to the default.
        status, out = _put(srv, "off", _sheet_edit(tmp_path, _get(srv, "off")))
        assert status == 200, out
        assert _stored(tmp_path, "off")["bola_read_attestation"] is False
        assert _get(srv, "off")["verification_options"]["bola_read_attestation"] is False
        status, out = _put(srv, "default", _sheet_edit(tmp_path, _get(srv, "default")))
        assert status == 200, out
        assert "bola_read_attestation" not in _stored(tmp_path, "default")


def test_start_passes_the_bola_read_attestation_setting_to_the_harness(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    # The run a UI start builds must honour the experiment file: built in by default, and an
    # explicit `false` must not fall back to the Harness default.
    cases = {"default": {}, "on": {"bola_read_attestation": True},
             "off": {"bola_read_attestation": False}}
    for job, extra in cases.items():
        _output_fixture(tmp_path, job, None, **extra)
    # One model per job, so each Harness built is attributed to the job that started it.
    models = {job: _ScriptedModel() for job in cases}
    built: dict[str, tuple[Any, bool]] = {}
    real_harness = ui_jobs.Harness

    def recording_harness(config, *, model, **kwargs):  # noqa: ANN001
        harness = real_harness(config, model=model, **kwargs)
        job = next(name for name, item in models.items() if item is model)
        built[job] = (kwargs.get("bola_read_attestation"), harness._bola_read_attestation)
        return harness

    monkeypatch.setattr(ui_jobs, "Harness", recording_harness)

    def model_for(cfg):  # noqa: ANN001
        return models[cfg.name]

    service = UiJobService(
        experiments_dir=tmp_path / "experiments", providers_dir=tmp_path / "providers",
        out_dir=tmp_path / "runs", model_factory=model_for, auto_approve_in_scope=True,
    )
    try:
        with UiJobServer(service, port=0) as server:
            for index, job in enumerate(cases):
                status, out = _http_json(
                    f"{server.url}/jobs/{job}/start", method="POST",
                    body={"start_request_id": f"req-bola-attest-{index:04d}"},
                )
                assert status == 201, out
    finally:
        service.close()
    # (keyword passed by start_job, value the built Harness holds)
    assert built == {"default": (True, True), "on": (True, True), "off": (False, False)}


def test_a_request_cannot_declare_the_oracle(tmp_path: Path) -> None:
    python = fake_interpreter(tmp_path)
    path = _output_fixture(tmp_path, "plain", None)
    with _server(tmp_path) as (_svc, srv):
        summary = _get(srv, "plain")
        before = _sha(path)
        for private in (
            {"pentest_oracle": _oracle(python)},
            {"pentest_oracle": {k: v for k, v in _oracle(python).items() if k != "python"}},
        ):
            body = _sheet_edit(tmp_path, summary, private_tools=private,
                               llm_admission="review_only")
            status, out = _put(srv, "plain", body)
            assert status == 400 and out["error"]["code"] == "invalid_job_config", out
            assert "declared in the experiment file" in out["error"]["message"]
        status, out = _put(srv, "plain", _sheet_edit(tmp_path, summary, private_tools={"x": {}}))
        assert status == 400 and "must contain only sqlmap_sqli_scan" in out["error"]["message"]
        assert _sha(path) == before
        # Paired: the admission mode alone is accepted, and an unknown mode is not.
        status, out = _put(srv, "plain", _sheet_edit(tmp_path, summary, llm_admission="strict"))
        assert status == 400 and _sha(path) == before, out
        status, out = _put(
            srv, "plain", _sheet_edit(tmp_path, summary, llm_admission="review_only"))
        assert status == 200, out
        assert _stored(tmp_path, "plain")["llm_admission"] == "review_only"
        assert "private_tools" not in _stored(tmp_path, "plain")


@contextmanager
def _approving(tmp_path: Path, model: _ScriptedModel) -> Iterator[UiJobServer]:
    service = UiJobService(
        experiments_dir=tmp_path / "experiments", providers_dir=tmp_path / "providers",
        out_dir=tmp_path / "runs", model_factory=lambda _cfg: model,
        auto_approve_in_scope=True,
    )
    try:
        with UiJobServer(service, port=0) as server:
            yield server
    finally:
        service.close()


def _start(server: UiJobServer, request_id: str) -> tuple[int, dict[str, Any]]:
    return _http_json(f"{server.url}/jobs/j/start", method="POST",
                      body={"start_request_id": request_id})


def test_start_needs_the_oracle_approval(tmp_path: Path, monkeypatch) -> None:
    install_oracle_profile(tmp_path, monkeypatch)
    started = tmp_path / "started"
    _job(tmp_path, fake_interpreter(tmp_path, probe=f'echo x > "{started}"; echo 1.6.2'))
    with _server(tmp_path) as (_svc, srv):  # neither a reviewer nor auto approval
        status, out = _start(srv, "req-oracle-0001")
        assert status == 403 and out["error"]["code"] == "oracle_approval_denied", out
    assert not started.exists()


def test_start_is_refused_when_the_interpreter_lacks_the_pinned_ptai(
    tmp_path: Path, monkeypatch
) -> None:
    install_oracle_profile(tmp_path, monkeypatch)
    _job(tmp_path, fake_interpreter(tmp_path, probe="echo 1.6.1"))
    model = _ScriptedModel()
    with _approving(tmp_path, model) as server:
        status, out = _start(server, "req-oracle-0002")
        assert status == 422 and out["error"]["code"] == "pentest_oracle_unavailable", out
        assert "1.6.1" in out["error"]["message"]
    assert model.calls == 0


def test_start_is_refused_when_the_oracle_profile_is_not_installed(
    tmp_path: Path, monkeypatch
) -> None:
    install_oracle_profile(tmp_path, monkeypatch, present=False)
    started = tmp_path / "started"
    _job(tmp_path, fake_interpreter(tmp_path, probe=f'echo x > "{started}"; echo 1.6.2'))
    model = _ScriptedModel()
    with _approving(tmp_path, model) as server:
        status, out = _start(server, "req-oracle-0003")
        assert status == 422 and out["error"]["code"] == "pentest_oracle_unavailable", out
        assert "not installed" in out["error"]["message"]
    assert model.calls == 0 and not started.exists()
