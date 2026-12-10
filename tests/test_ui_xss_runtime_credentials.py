"""XSS login references entered in the UI remain private and run scoped."""

from __future__ import annotations

import json
from pathlib import Path
from urllib.error import HTTPError
from urllib.request import ProxyHandler, Request, build_opener

import pytest

from base_harness.run_db import RunDB
from base_harness.types import ModelResponse
from base_harness.ui_jobs import UiJobApiError, UiJobServer, UiJobService

_OPENER = build_opener(ProxyHandler({}))
_SECRET = "private-admin-password-20261203"
_USER = "private-admin-user-20261203"
_ORIGIN = "https://bank.example:8443"


def _request(
    url: str, method: str = "GET", body: dict | None = None, token: str = "alice-token"
) -> tuple[int, dict, bytes]:
    data = json.dumps(body).encode("utf-8") if body is not None else None
    headers = {"Authorization": f"Bearer {token}"}
    if data is not None:
        headers["Content-Type"] = "application/json"
    request = Request(url, data=data, method=method, headers=headers)
    try:
        with _OPENER.open(request, timeout=5) as response:
            raw = response.read()
            return response.status, json.loads(raw), raw
    except HTTPError as exc:
        raw = exc.read()
        return exc.code, json.loads(raw), raw


def _write_job(root: Path, *, scan_profiles: list[str] | None = None) -> Path:
    root.mkdir(parents=True, exist_ok=True)
    document = {
        "schema_version": "experiment-1",
        "name": "xss-credential-contract",
        "objective": "Check the configured target.",
        "target": {
            "base_url": "https://bank.example:8443/",
            "allowed_hosts": ["bank.example:8443"],
        },
        "budgets": {
            "max_rounds": 1,
            "max_intents_per_round": 1,
            "max_total_intents": 1,
            "max_total_steps": 2,
            "max_total_tool_calls": 2,
            "max_concurrency": 1,
            "max_no_progress_rounds": 1,
            "max_planner_steps_per_round": 1,
            "max_planner_tool_calls_per_round": 0,
        },
        "loop": {"max_steps": 1, "max_tool_calls": 1, "repeat_call_limit": 1},
        "timeouts": {
            "run_s": 30, "planner_round_s": 10, "request_s": 5,
            "finalize_reserve_s": 5, "tool_s": 5,
        },
        "output": {"dir": "../runs/credential-contract"},
    }
    if scan_profiles is not None:
        document["scan_profiles"] = scan_profiles
    target = root / "xss-credential-contract.json"
    target.write_text(json.dumps(document), encoding="utf-8")
    return target


class _FinishModel:
    def complete(self, messages, tools):  # noqa: ANN001
        return ModelResponse(text=json.dumps({
            "action": "COMPLETE", "rationale": "done", "intents": [],
            "permission_requests": [], "permission_intents": {}, "final_synthesis": "done",
        }))


def test_ui_xss_credential_private_origin_bound_owner_scoped_and_restart_empty(
    tmp_path: Path, caplog
) -> None:
    job_file = _write_job(tmp_path / "experiments", scan_profiles=["xss_proof"])
    service = UiJobService(
        experiments_dir=job_file.parent,
        out_dir=tmp_path / "runs",
        model_factory=lambda _cfg: _FinishModel(),
    )
    try:
        with pytest.raises(UiJobApiError) as failure:
            service.set_xss_credential(
                "alice", "xss-credential-contract", "admin",
                {
                    "origin": _ORIGIN + "/bad/" + _SECRET,
                    "user_id": _USER, "password": _SECRET,
                },
            )
        assert _SECRET not in str(failure.value)
        assert _USER not in str(failure.value)
        with UiJobServer(
            service, port=0,
            token_principals={"alice-token": "alice", "bob-token": "bob"},
        ) as server:
            base = f"{server.url}/jobs/xss-credential-contract/xss-credentials"
            endpoint = f"{base}/admin"
            status, created, raw = _request(endpoint, "PUT", {
                "origin": _ORIGIN, "user_id": _USER, "password": _SECRET,
            })
            assert status == 200
            assert created == {
                "credential_id": "admin", "origin": _ORIGIN, "configured": True,
            }
            assert _SECRET.encode() not in raw and _USER.encode() not in raw
            status, listing, raw = _request(base)
            assert status == 200 and listing == {"credentials": [created]}
            assert _SECRET.encode() not in raw and _USER.encode() not in raw
            assert _request(base, token="bob-token")[1] == {"credentials": []}
            assert _request(endpoint, "DELETE", token="bob-token")[1]["configured"] is False
            assert _request(base)[1] == {"credentials": [created]}

            for invalid in (
                "https://bank.example:8443/console/login",
                "https://bank.example:8443?x=1",
                "http://bank.example:8443",
                "https://bank.example:8444",
                "https://user:password@bank.example:8443",
            ):
                status, error, raw = _request(endpoint, "PUT", {
                    "origin": invalid, "user_id": _USER, "password": _SECRET,
                })
                assert status == 400
                assert error["error"]["code"] in {
                    "invalid_xss_origin", "xss_origin_out_of_scope",
                }
                assert _SECRET.encode() not in raw and _USER.encode() not in raw
                assert invalid.encode() not in raw
            assert _request(base)[1] == {"credentials": [created]}
            assert _SECRET not in caplog.text and _USER not in caplog.text

            status, started, raw = _request(
                f"{server.url}/jobs/xss-credential-contract/start", "POST",
                {"start_request_id": "req-xss-credential-0001"},
            )
            assert status == 201
            assert _SECRET.encode() not in raw and _USER.encode() not in raw
            harness = service._harnesses[started["run_id"]]
            selected = harness._config.xss_login_credentials
            assert tuple(selected) == ("admin",)
            assert selected["admin"].origin == _ORIGIN
            assert selected["admin"].user_id == _USER
            assert selected["admin"].password == _SECRET
            assert "admin" not in harness._config.login_credentials
            assert _SECRET not in repr(harness._config)
            assert _USER not in repr(selected["admin"])
            status, removed, raw = _request(endpoint, "DELETE")
            assert status == 200 and removed["configured"] is False
            assert _SECRET.encode() not in raw and _USER.encode() not in raw
            assert _request(base)[1] == {"credentials": []}
            # A started run keeps its immutable selection after the UI value is cleared.
            assert harness._config.xss_login_credentials["admin"].password == _SECRET
    finally:
        service.close()
    for path in tmp_path.rglob("*"):
        if path.is_file():
            content = path.read_bytes()
            assert _SECRET.encode() not in content
            assert _USER.encode() not in content
    restarted = UiJobService(
        experiments_dir=job_file.parent,
        out_dir=tmp_path / "runs",
        model_factory=lambda _cfg: _FinishModel(),
    )
    try:
        assert restarted.list_xss_credentials("alice", "xss-credential-contract") == {
            "credentials": []
        }
    finally:
        restarted.close()


def test_ui_xss_credential_rejects_job_without_xss(tmp_path: Path) -> None:
    job_file = _write_job(tmp_path / "experiments", scan_profiles=["sqli_proof"])
    service = UiJobService(experiments_dir=job_file.parent, out_dir=tmp_path / "runs")
    try:
        with pytest.raises(UiJobApiError) as failure:
            service.set_xss_credential(
                "alice", "xss-credential-contract", "admin",
                {"origin": _ORIGIN, "user_id": _USER, "password": _SECRET},
            )
        assert failure.value.code == "xss_not_selected"
        assert service.list_xss_credentials("alice", "xss-credential-contract") == {
            "credentials": []
        }
    finally:
        service.close()


def test_ui_xss_credential_accepts_existing_short_password_without_disclosure(
    tmp_path: Path, caplog, monkeypatch,
) -> None:
    monkeypatch.setenv("HARNESS_CREDENTIAL_OPERATOR", "private-env-password-canary")
    monkeypatch.setenv("HARNESS_CREDENTIAL_OPERATOR_USER", "private-env-user-canary")
    job_file = _write_job(tmp_path / "experiments", scan_profiles=["xss_proof"])
    service = UiJobService(experiments_dir=job_file.parent, out_dir=tmp_path / "runs")
    short_secret = "p4ss"
    try:
        with UiJobServer(
            service, port=0, token_principals={"alice-token": "alice"},
        ) as server:
            listing_url = f"{server.url}/jobs/xss-credential-contract/xss-credentials"
            endpoint = f"{listing_url}/admin"
            status, listing, _ = _request(listing_url)
            assert status == 200 and listing == {"credentials": []}
            for invalid in ("", " ", "x" * 4097):
                status, error, raw = _request(endpoint, "PUT", {
                    "origin": _ORIGIN, "user_id": _USER, "password": invalid,
                })
                assert status == 400
                assert error["error"]["code"] == "invalid_xss_credential"
                assert _USER.encode() not in raw
                if len(invalid) > 4096:
                    assert invalid.encode() not in raw

            status, created, raw = _request(endpoint, "PUT", {
                "kind": "admin_cookie", "origin": _ORIGIN,
                "user_id": _USER, "password": short_secret,
            })
            assert status == 200
            assert created == {
                "credential_id": "admin", "origin": _ORIGIN, "configured": True,
            }
            status, listing, _ = _request(listing_url)
            assert status == 200 and listing == {"credentials": [created]}
            assert short_secret.encode() not in raw
            assert _USER.encode() not in raw
            stored = service._xss_credentials[
                ("alice", "xss-credential-contract", "admin")
            ]
            assert stored.password == short_secret
            assert short_secret not in caplog.text
    finally:
        service.close()
    for path in tmp_path.rglob("*"):
        if path.is_file():
            assert short_secret.encode() not in path.read_bytes()


def test_ui_xss_customer_bearer_reference_is_separate_from_admin_cookie(
    tmp_path: Path,
) -> None:
    job_file = _write_job(tmp_path / "experiments", scan_profiles=["xss_proof"])
    document = json.loads(job_file.read_text(encoding="utf-8"))
    document["target"] = {
        "base_url": "https://bank.example/",
        "allowed_hosts": ["bank.example", "bank.example:8443"],
    }
    job_file.write_text(json.dumps(document), encoding="utf-8")
    service = UiJobService(
        experiments_dir=job_file.parent,
        out_dir=tmp_path / "runs",
        model_factory=lambda _cfg: _FinishModel(),
    )
    customer_secret = "private-customer-password-20261204"
    try:
        with UiJobServer(
            service, port=0, token_principals={"alice-token": "alice"},
        ) as server:
            base = f"{server.url}/jobs/xss-credential-contract/xss-credentials"
            admin = _request(base + "/admin", "PUT", {
                "origin": _ORIGIN, "user_id": _USER, "password": _SECRET,
            })[1]
            customer = _request(base + "/customer", "PUT", {
                "kind": "customer_bearer", "origin": "https://bank.example",
                "user_id": "test1", "password": customer_secret,
            })[1]
            assert customer == {
                "credential_id": "customer", "origin": "https://bank.example",
                "configured": True, "kind": "customer_bearer",
            }
            assert _request(base)[1] == {"credentials": [admin, customer]}
            conflict = _request(base + "/admin", "PUT", {
                "kind": "customer_bearer", "origin": "https://bank.example",
                "user_id": "test1", "password": customer_secret,
            })
            assert conflict[0] == 409
            assert conflict[1]["error"]["code"] == "xss_credential_id_conflict"
            status, started, raw = _request(
                f"{server.url}/jobs/xss-credential-contract/start", "POST",
                {"start_request_id": "req-xss-bearer-0001"},
            )
            assert status == 201
            harness = service._harnesses[started["run_id"]]
            assert tuple(harness._config.xss_login_credentials) == ("admin",)
            assert tuple(harness._config.login_credentials) == ("customer",)
            assert harness._config.login_credentials["customer"].password == customer_secret
            assert customer_secret.encode() not in raw
            assert _request(base + "/customer", "DELETE")[1]["configured"] is False
            assert harness._config.login_credentials["customer"].password == customer_secret
    finally:
        service.close()
    for path in tmp_path.rglob("*"):
        if path.is_file():
            assert customer_secret.encode() not in path.read_bytes()


def test_ui_xss_customer_get_scope_metadata_is_exact(tmp_path: Path, monkeypatch) -> None:
    job_file = _write_job(tmp_path / "experiments", scan_profiles=["xss_proof"])
    document = json.loads(job_file.read_text(encoding="utf-8"))
    document["target"]["allowed_hosts"].append("bank.example:443")
    customer = "https://bank.example/support/inquiry"
    document["xss_browser"] = {
        "enabled": True, "repeat_safe_get_confirmed": True,
        "target_urls": [_ORIGIN + "/console/login"],
        "customer_target_urls": [customer],
    }
    job_file.write_text(json.dumps(document), encoding="utf-8")
    monkeypatch.setenv("HARNESS_UI_XSS_BROWSER_ENABLED", "1")
    service = UiJobService(
        experiments_dir=job_file.parent, out_dir=tmp_path / "runs",
        model_factory=lambda _cfg: _FinishModel(),
    )
    try:
        status, started = service.start_job(
            "alice", "xss-credential-contract", "req-xss-customer-scope-001",
        )
        assert status == 201
        service.wait_run(started["run_id"], timeout_s=5.0)
        report = json.loads(RunDB(
            tmp_path / "runs" / started["run_id"] / "run.sqlite3"
        ).report(started["run_id"], "json"))
        metadata = report["objective"]["metadata"]
        assert json.loads(metadata["xss_customer_get_targets"]) == [customer]
        assert "xss_customer_get_origin" not in metadata
    finally:
        service.close()
