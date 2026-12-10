"""XSS login references entered in the UI remain private and run scoped."""

from __future__ import annotations

import json
from pathlib import Path
from urllib.error import HTTPError
from urllib.request import ProxyHandler, Request, build_opener

import pytest

from base_harness import ui_jobs
from base_harness.config import CredentialReference, HarnessConfig
from base_harness.run_db import RunDB
from base_harness.tools.auth import AuthContextStore
from base_harness.tools.builtin.common.browser_login import browser_login_tool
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


_ENV_SECRETS = {
    "TEST1": "env-password-canary-test1",
    "TEST2": "env-password-canary-test2",
    "TEST3": "env-password-canary-test3",
    "CUSTOMER": "env-password-canary-customer",
}


def _operator_env(provider: Path) -> dict[str, str]:
    """The operator's `.env` as `HarnessConfig.from_env` reads it (no real `.env` is read)."""
    provider.parent.mkdir(parents=True, exist_ok=True)
    provider.write_text(json.dumps({
        "schema_version": "provider-1", "base_url": "https://api.example.com/v1",
        "model": "m", "api_key_env": "FIXTURE_PROVIDER_KEY",
    }), encoding="utf-8")
    env = {"LLM_PROVIDER_FILE": str(provider), "FIXTURE_PROVIDER_KEY": "fixture-only"}
    for raw_id, password in _ENV_SECRETS.items():
        env[f"HARNESS_CREDENTIAL_{raw_id}"] = password
        env[f"HARNESS_CREDENTIAL_{raw_id}_USER"] = raw_id.lower()
    env["HARNESS_CREDENTIAL_TEST2_ORIGIN"] = _ORIGIN  # in job scope
    env["HARNESS_CREDENTIAL_TEST3_ORIGIN"] = "https://elsewhere.example"  # out of job scope
    return env


@pytest.mark.parametrize("scan_profiles", [["xss_proof"], ["sqli_proof"]])
def test_ui_job_keeps_operator_env_login_credentials_in_scope_and_private(
    tmp_path: Path, monkeypatch, caplog, scan_profiles: list[str],
) -> None:
    """A UI-started run offers the operator's env login references to browser_login.

    Before the fix the job's bearer map (empty unless entered in the UI) replaced them, so
    browser_login had no credential_id and authenticated login could not run.
    """
    env = _operator_env(tmp_path / "providers" / "fixture.json")
    xss = scan_profiles == ["xss_proof"]
    job_secret = "job-bearer-password-canary"
    job_file = _write_job(tmp_path / "experiments", scan_profiles=scan_profiles)
    monkeypatch.setattr(
        ui_jobs, "harness_config_for_selections",
        lambda _selections, **_kwargs: HarnessConfig.from_env(env=env),
    )
    real_harness = ui_jobs.Harness
    monkeypatch.setattr(
        ui_jobs, "Harness",
        lambda config, *, model, **kwargs: real_harness(config, model=_FinishModel(), **kwargs),
    )
    service = UiJobService(experiments_dir=job_file.parent, out_dir=tmp_path / "runs")
    try:
        with UiJobServer(service, port=0, token_principals={"alice-token": "alice"}) as server:
            listing_url = f"{server.url}/jobs/xss-credential-contract/xss-credentials"
            status, listing, raw = _request(listing_url)
            assert status == 200 and listing == {"credentials": []}
            # A job-scoped bearer reference with an env credential's ID overrides it.
            status, created, put_raw = _request(listing_url + "/customer", "PUT", {
                "kind": "customer_bearer", "origin": _ORIGIN,
                "user_id": "job-customer", "password": job_secret,
            })
            assert status == (200 if xss else 409)
            status, listing, raw = _request(listing_url)
            assert status == 200
            assert listing == {"credentials": [created] if xss else []}
            status, started, start_raw = _request(
                f"{server.url}/jobs/xss-credential-contract/start", "POST",
                {"start_request_id": f"req-env-login-{scan_profiles[0][:4]}-01"},
            )
            assert status == 201
            harness = service._harnesses[started["run_id"]]
            for body in (raw, put_raw, start_raw):
                assert not any(secret.encode() in body for secret in _ENV_SECRETS.values())
            service.wait_run(started["run_id"], timeout_s=5.0)
    finally:
        service.close()
    login = harness._config.login_credentials
    # Unbound and in-scope references survive; the out-of-scope one is dropped.
    assert sorted(login) == ["customer", "test1", "test2"]
    assert (login["test1"].user_id, login["test1"].origin) == ("test1", None)
    assert (login["customer"].user_id, login["customer"].password) == (
        ("job-customer", job_secret) if xss else ("customer", _ENV_SECRETS["CUSTOMER"])
    )
    assert login["test1"].password == _ENV_SECRETS["TEST1"]
    assert login["test2"].origin == _ORIGIN
    assert dict(harness._config.xss_login_credentials) == {}
    tool = browser_login_tool(
        AuthContextStore(), harness._config.policy, login_credentials=login
    )
    assert tool.parameters["properties"]["credential_id"]["enum"] == [
        "customer", "test1", "test2",
    ]
    # Every offered password is registered for redaction by the Harness.
    assert {ref.password for ref in login.values()} <= set(harness._literal_secret_raw)
    assert not any(secret in repr(harness._config) for secret in _ENV_SECRETS.values())
    secrets = (*_ENV_SECRETS.values(), job_secret)
    assert not any(secret in caplog.text for secret in secrets)
    for path in tmp_path.rglob("*"):
        if path.is_file():
            content = path.read_bytes()
            assert not any(secret.encode() in content for secret in secrets), path


def test_job_login_credentials_scope_and_job_precedence() -> None:
    def ref(credential_id: str, origin: str | None, password: str) -> CredentialReference:
        return CredentialReference(credential_id, credential_id, password, origin)

    operator = {
        "unbound": ref("unbound", None, "operator-unbound-pw"),
        "in_scope": ref("in_scope", _ORIGIN, "operator-in-scope-pw"),
        "other_port": ref("other_port", "https://bank.example:8444", "operator-port-pw"),
        "other_host": ref("other_host", "https://elsewhere.example", "operator-host-pw"),
        "customer": ref("customer", None, "operator-customer-pw"),
    }
    job = {"customer": ref("customer", _ORIGIN, "job-customer-pw")}
    merged = ui_jobs._job_login_credentials(operator, job, ("bank.example:8443",))
    assert sorted(merged) == ["customer", "in_scope", "unbound"]
    assert merged["customer"] is job["customer"]
    assert merged["unbound"] is operator["unbound"]
    # The job map alone, and operator references alone, pass through unchanged.
    assert ui_jobs._job_login_credentials({}, job, ("bank.example:8443",)) == job
    assert ui_jobs._job_login_credentials(
        {"unbound": operator["unbound"]}, {}, ("bank.example:8443",)
    ) == {"unbound": operator["unbound"]}
