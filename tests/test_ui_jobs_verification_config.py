"""The job editor preserves offline-authored verification settings on unrelated edits."""

import pytest

from base_harness.run_plan import load_experiment
from tests.test_ui_existing_jobs import _http_json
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


def test_ui_start_still_refuses_a_declared_write_policy(tmp_path):
    _output_fixture(tmp_path, "j", None, write_policy={"mode": "off"})
    with _server(tmp_path) as (_svc, server):
        status, result = _http_json(
            f"{server.url}/jobs/j/start", method="POST",
            body={"start_request_id": "req-write-policy-0001"},
        )

    assert status == 400, result
    assert result["error"]["code"] == "write_policy_unsupported"
    assert not list((tmp_path / "runs").glob("j-*"))
