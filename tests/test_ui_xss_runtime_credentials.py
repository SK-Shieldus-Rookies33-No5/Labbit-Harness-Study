"""XSS login references entered in the UI remain private and run scoped."""

from __future__ import annotations

import json
import sqlite3
from contextlib import closing
from pathlib import Path
from urllib.error import HTTPError
from urllib.request import ProxyHandler, Request, build_opener

import pytest

from base_harness import ui_jobs
from base_harness.config import CredentialReference, HarnessConfig
from base_harness.engine.runtime import mask_public_event_secrets
from base_harness.model.scripted import ScriptedClient
from base_harness.redaction import MASK
from base_harness.run_db import RunDB
from base_harness.tools.auth import AuthContextStore
from base_harness.tools.builtin.common.browser_login import browser_login_tool
from base_harness.types import FinishReason, Message, ModelResponse, RunLifecycleStatus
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


_JOB_SECRET = "job-bearer-password-canary"


def _run_env_login_job(
    tmp_path: Path, monkeypatch, *, with_bearer: bool, allow_originless: bool,
    echoed_password: str = _ENV_SECRETS["TEST2"], bearer_password: str = _JOB_SECRET,
) -> dict:
    """Start one UI job on the production config path and run it to a terminal state."""
    env = _operator_env(tmp_path / "providers" / "fixture.json")
    # No scan_profiles: every profile (XSS included) is enabled, and the planner may
    # complete without a category scan, so the run ends in a clean terminal state.
    job_file = _write_job(tmp_path / "experiments")
    monkeypatch.setattr(
        ui_jobs, "harness_config_for_selections",
        lambda _selections, **_kwargs: HarnessConfig.from_env(env=env),
    )
    real_harness = ui_jobs.Harness
    models: list[ScriptedClient] = []

    def scripted_harness(config, *, model, **kwargs):  # noqa: ANN001
        assert model is None  # the production path: no model_factory
        models.append(_scripted_complete(echoed_password))
        return real_harness(config, model=models[-1], **kwargs)

    monkeypatch.setattr(ui_jobs, "Harness", scripted_harness)
    service = UiJobService(
        experiments_dir=job_file.parent, out_dir=tmp_path / "runs",
        allow_originless_env_credentials=allow_originless,
    )
    out: dict = {"models": models, "raw": []}
    try:
        with UiJobServer(service, port=0, token_principals={"alice-token": "alice"}) as server:
            listing_url = f"{server.url}/jobs/xss-credential-contract/xss-credentials"
            status, listing, raw = _request(listing_url)
            assert status == 200 and listing == {"credentials": []}
            out["raw"].append(raw)
            created = None
            if with_bearer:
                # A job-scoped bearer reference with an env credential's ID overrides it.
                status, created, raw = _request(listing_url + "/customer", "PUT", {
                    "kind": "customer_bearer", "origin": _ORIGIN,
                    "user_id": "job-customer", "password": bearer_password,
                })
                assert status == 200
                out["raw"].append(raw)
            status, listing, raw = _request(listing_url)
            assert status == 200
            # The listing shows only UI-entered references, never the operator's env ones.
            assert listing == {"credentials": [created] if with_bearer else []}
            out["raw"].append(raw)
            status, started, raw = _request(
                f"{server.url}/jobs/xss-credential-contract/start", "POST",
                {"start_request_id": (
                    f"req-env-login-{int(with_bearer)}{int(allow_originless)}-001"
                )},
            )
            assert status == 201
            out["raw"].append(raw)
            run_id = out["run_id"] = started["run_id"]
            out["harness"] = service._harnesses[run_id]
            out["snapshot"] = service.wait_run(run_id, timeout_s=10.0)
            status, _, raw = _request(f"{server.url}/runs/{run_id}/state")
            assert status == 200
            out["raw"].append(raw)
            status, out["events"], out["events_raw"] = _request(
                f"{server.url}/runs/{run_id}/events"
            )
            assert status == 200
    finally:
        service.close()
    out["db"] = tmp_path / "runs" / run_id / "run.sqlite3"
    return out


def _planner_decision_rows(db: Path) -> list[str]:
    with closing(sqlite3.connect(db)) as conn:
        return [
            body for (body,) in conn.execute(
                "SELECT body FROM public_events WHERE event = 'planner_decision'"
            )
        ]


def _scripted_complete(leaked: str) -> ScriptedClient:
    """A scripted planner that completes at once and echoes an offered password.

    The echo goes through the run's real redaction (the Harness registers every offered
    login password as a literal secret), so the report check below exercises redaction
    rather than the absence of output.
    """
    complete = json.dumps({
        "action": "complete", "proposed_outcome": "achieved",
        "summary": f"operator password was {leaked}", "intents": [],
        "stop_reason": f"reason echoed {leaked}",
    })
    return ScriptedClient([
        ModelResponse(Message("assistant", text), FinishReason.STOP)
        for text in (complete, f"synthesis: operator password was {leaked}")
    ])


@pytest.mark.parametrize(
    ("with_bearer", "allow_originless", "expected"),
    [
        (True, False, ["customer", "test2"]),
        (False, False, ["test2"]),
        (False, True, ["customer", "test1", "test2"]),
    ],
)
def test_ui_job_keeps_operator_env_login_credentials_in_scope_and_private(
    tmp_path: Path, monkeypatch, caplog,
    with_bearer: bool, allow_originless: bool, expected: list[str],
) -> None:
    """A UI-started run offers the operator's in-scope env login references to browser_login.

    Before the fix the job's bearer map (empty unless entered in the UI) replaced them, so
    browser_login had no credential_id and authenticated login could not run. A reference
    without `_ORIGIN` is offered only when the operator opted in, since a UI caller picks
    the job's hosts.
    """
    out = _run_env_login_job(
        tmp_path, monkeypatch, with_bearer=with_bearer, allow_originless=allow_originless,
    )
    harness, snapshot, run_id = out["harness"], out["snapshot"], out["run_id"]
    # The run reached a clean terminal state through the scripted model.
    assert snapshot is not None
    assert snapshot.status is RunLifecycleStatus.COMPLETED, snapshot
    assert snapshot.stop_reason == "planner_completed"
    assert snapshot.error == ""
    assert len(out["models"]) == 1 and len(out["models"][0].calls) == 1
    secrets = (*_ENV_SECRETS.values(), _JOB_SECRET)
    for body in out["raw"]:
        assert not any(secret.encode() in body for secret in secrets)
    # The planner echoed an offered password; the published report carries it only redacted.
    report = RunDB(out["db"]).report(run_id, "json").decode()
    assert "operator password was" in report
    assert _ENV_SECRETS["TEST2"] not in report
    # The /runs/<id>/events API serves the planner_decision event without the echoed password.
    events = out["events"]
    assert events["has_more"] is False
    decisions = [event for event in events["events"] if event["event"] == "planner_decision"]
    assert len(decisions) == 1
    assert not any(secret.encode() in out["events_raw"] for secret in secrets)

    login = harness._config.login_credentials
    # In-scope references survive; out-of-scope ones never do; unbound ones only on opt-in.
    assert sorted(login) == expected
    assert login["test2"].password == _ENV_SECRETS["TEST2"]
    assert login["test2"].origin == _ORIGIN
    if "customer" in login:
        assert (login["customer"].user_id, login["customer"].password) == (
            ("job-customer", _JOB_SECRET) if with_bearer
            else ("customer", _ENV_SECRETS["CUSTOMER"])
        )
    if allow_originless:
        assert (login["test1"].origin, login["test1"].password) == (None, _ENV_SECRETS["TEST1"])
    assert dict(harness._config.xss_login_credentials) == {}
    tool = browser_login_tool(
        AuthContextStore(), harness._config.policy, login_credentials=login
    )
    assert tool.parameters["properties"]["credential_id"]["enum"] == expected
    # Every offered password is registered for redaction by the Harness.
    assert {ref.password for ref in login.values()} <= set(harness._literal_secret_raw)
    assert not any(secret in repr(harness._config) for secret in _ENV_SECRETS.values())
    assert not any(secret in caplog.text for secret in secrets)
    for path in tmp_path.rglob("*"):
        if not path.is_file():
            continue
        content = path.read_bytes()
        hits = [secret for secret in secrets if secret.encode() in content]
        assert hits == [], (path, hits)


def test_planner_decision_event_redacts_offered_login_password(
    tmp_path: Path, monkeypatch,
) -> None:
    out = _run_env_login_job(tmp_path, monkeypatch, with_bearer=False, allow_originless=False)
    assert out["snapshot"].status is RunLifecycleStatus.COMPLETED
    (row,) = _planner_decision_rows(out["db"])
    payload = json.loads(row)["data"]
    assert payload["summary"] == "operator password was [masked]"
    assert payload["stop_reason"] == "reason echoed [masked]"


def test_public_event_masks_short_ui_password_and_preserves_planner_action(tmp_path, monkeypatch):
    # The password overlaps a protocol enum. The free-form echo must still be masked.
    out = _run_env_login_job(tmp_path, monkeypatch, with_bearer=True, allow_originless=False,
                             echoed_password="comp", bearer_password="comp")
    assert out["snapshot"].status is RunLifecycleStatus.COMPLETED
    (row,) = _planner_decision_rows(out["db"])
    payload = json.loads(row)["data"]
    assert payload["action"] == "complete"
    assert payload["summary"] == "operator password was [masked]"
    assert payload["stop_reason"] == "reason echoed [masked]"


def test_public_event_masks_secret_in_nested_planner_rejection_reason() -> None:
    # Free text is masked at every depth, including a rejection's reason and message nested
    # inside an otherwise structured payload; the identifiers beside it stay intact.
    payload = {
        "kept_ids": ["i-1"],
        "clamps": [{"intent_id": "i-2", "reason": "rejected: PIN 4821 echoed"}],
        "permission_fenced": {"rejections": [
            {"intent_id": "i-3", "code": "gate_denied",
             "detail": {"message": "login with 4821 refused", "status": "denied"}},
        ]},
    }
    out = mask_public_event_secrets(
        "planner_decision_adjusted", payload, ["4821"], [],
    )
    assert out["clamps"] == [{"intent_id": "i-2", "reason": f"rejected: PIN {MASK} echoed"}]
    rejection = out["permission_fenced"]["rejections"][0]
    assert rejection["detail"]["message"] == f"login with {MASK} refused"
    assert rejection["intent_id"] == "i-3" and rejection["code"] == "gate_denied"
    assert "4821" not in json.dumps(out)


@pytest.mark.parametrize("short_secret", ["ok", "pass", "fail", "comp", "budg"])
def test_public_event_short_password_never_rewrites_structured_enums(short_secret) -> None:
    long_secret = "long-capture-secret-20261211"
    adjusted = mask_public_event_secrets(
        "planner_decision_adjusted",
        {
            "status": "passed", "action": "complete", "verdict": "failed",
            "phase": "completed", "kind": "ok_pass_fail", "stop_reason": "planner_completed",
            "clamps": [{"intent_id": "comp-ok-pass-fail", "status": "ok",
                        "reason": f"echo {short_secret}"}],
        },
        [long_secret, short_secret], [long_secret],
    )
    assert adjusted["status"] == "passed" and adjusted["action"] == "complete"
    assert adjusted["verdict"] == "failed" and adjusted["phase"] == "completed"
    assert adjusted["kind"] == "ok_pass_fail" and adjusted["stop_reason"] == "planner_completed"
    assert adjusted["clamps"][0]["intent_id"] == "comp-ok-pass-fail"
    assert adjusted["clamps"][0]["status"] == "ok"
    assert adjusted["clamps"][0]["reason"] == f"echo {MASK}"
    # A skip's reason is a host code, and the worker event envelope and status are enums;
    # the worker's free text is still masked.
    skipped = mask_public_event_secrets(
        "intent_skipped", {"reason": "budget"}, [short_secret], [],
    )
    assert skipped == {"reason": "budget"}
    worker = mask_public_event_secrets(
        "worker_event",
        {"worker_event": {
            "run_id": "w-comp-ok", "event": "tool_result",
            "data": {"status": "ok", "verdict": "PASS", "name": "http_request",
                     "content": f"server said {short_secret}"},
        }},
        [short_secret], [],
    )
    assert worker["worker_event"]["run_id"] == "w-comp-ok"
    assert worker["worker_event"]["event"] == "tool_result"
    data = worker["worker_event"]["data"]
    assert data["status"] == "ok" and data["verdict"] == "PASS"
    assert data["content"] == f"server said {MASK}"
    # stop_reason is model text on a planner decision and an enum on the finish event.
    decision = mask_public_event_secrets(
        "planner_decision", {"stop_reason": f"done {short_secret}", "action": "complete"},
        [short_secret], [],
    )
    assert decision == {"stop_reason": f"done {MASK}", "action": "complete"}
    # A long secret is still removed from a structured field.
    leaked = mask_public_event_secrets(
        "engine_run_finished", {"status": f"x{long_secret}"}, [long_secret], [long_secret],
    )
    assert leaked == {"status": f"x{MASK}"}


def test_settlement_reason_enum_survives_short_password_comp() -> None:
    # The finish event publishes the settlement decision; its reasons are host codes.
    payload = {
        "status": "completed",
        "settlement": {
            "assessment": "incomplete", "reason": "planner_reported_incomplete",
            "objective_outcome": "incomplete",
            "nested": {"reasons": ["coverage_unfinished", "planner_reported_incomplete"]},
            "summary": "planner echoed comp",
        },
        "error": "operator typed comp",
    }
    out = mask_public_event_secrets("engine_run_finished", payload, ["comp"], [])
    settlement = out["settlement"]
    assert settlement["reason"] == "planner_reported_incomplete"
    assert settlement["nested"]["reasons"] == [
        "coverage_unfinished", "planner_reported_incomplete",
    ]
    assert settlement["objective_outcome"] == "incomplete"
    assert out["status"] == "completed"
    # Free text beside the enums, inside the settlement and outside it, is still masked.
    assert settlement["summary"] == f"planner echoed {MASK}"
    assert out["error"] == f"operator typed {MASK}"
    # Outside a settlement a nested reason stays free text.
    other = mask_public_event_secrets(
        "planner_decision_adjusted", {"clamps": [{"reason": "planner_reported_incomplete"}]},
        ["comp"], [],
    )
    assert other["clamps"][0]["reason"] == f"planner_reported_in{MASK}lete"


def test_settlement_reason_exemption_is_only_the_finish_events_settlement() -> None:
    # A worker's data may carry a "settlement" of its own: not host-built, so its reason is
    # free text and a short credential in it is masked.
    worker = mask_public_event_secrets(
        "worker_event",
        {"worker_event": {"run_id": "w-1", "event": "tool_result", "data": {
            "status": "ok",
            "settlement": {"reason": "login with comp failed", "reasons": ["used comp"]},
        }}},
        ["comp"], [],
    )
    settlement = worker["worker_event"]["data"]["settlement"]
    assert settlement == {"reason": f"login with {MASK} failed", "reasons": [f"used {MASK}"]}
    # Nor is a settlement nested elsewhere in the finish event, or on another event.
    nested = mask_public_event_secrets(
        "engine_run_finished", {"detail_map": {"settlement": {"reason": "comp"}}}, ["comp"], [],
    )
    assert nested["detail_map"]["settlement"]["reason"] == MASK
    other = mask_public_event_secrets(
        "report_updated", {"settlement": {"reason": "planner_reported_incomplete"}},
        ["comp"], [],
    )
    assert other["settlement"]["reason"] == f"planner_reported_in{MASK}lete"
    # The finish event's own settlement keeps its enum.
    finished = mask_public_event_secrets(
        "engine_run_finished", {"settlement": {"reason": "planner_reported_incomplete"}},
        ["comp"], [],
    )
    assert finished["settlement"]["reason"] == "planner_reported_incomplete"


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
    hosts = ("bank.example:8443",)
    # Fail closed by default: only an operator reference bound to an in-scope origin.
    merged = ui_jobs._job_login_credentials(operator, job, hosts)
    assert sorted(merged) == ["customer", "in_scope"]
    assert merged["customer"] is job["customer"]
    assert merged["in_scope"] is operator["in_scope"]
    # The operator opt-in adds unbound references, never out-of-scope ones.
    opted = ui_jobs._job_login_credentials(operator, job, hosts, allow_originless=True)
    assert sorted(opted) == ["customer", "in_scope", "unbound"]
    assert opted["customer"] is job["customer"]
    assert opted["unbound"] is operator["unbound"]
    # The job map alone passes through unchanged; an unbound reference alone needs the opt-in.
    assert ui_jobs._job_login_credentials({}, job, hosts) == job
    unbound = {"unbound": operator["unbound"]}
    assert ui_jobs._job_login_credentials(unbound, {}, hosts) == {}
    assert ui_jobs._job_login_credentials(unbound, {}, hosts, allow_originless=True) == unbound


def test_ui_jobs_cli_keeps_originless_env_credentials_opt_in(monkeypatch) -> None:
    seen: list[bool] = []

    class _Stop(Exception):
        pass

    def fake_service(**kwargs):  # noqa: ANN003
        seen.append(kwargs["allow_originless_env_credentials"])
        raise _Stop

    monkeypatch.setattr(ui_jobs, "UiJobService", fake_service)
    monkeypatch.delenv("HARNESS_UI_ALLOW_ENV_LOGIN_CREDENTIALS", raising=False)
    for argv, env_value in (
        ([], None), ([], "0"), (["--allow-env-login-credentials"], None), ([], "1"),
    ):
        if env_value is None:
            monkeypatch.delenv("HARNESS_UI_ALLOW_ENV_LOGIN_CREDENTIALS", raising=False)
        else:
            monkeypatch.setenv("HARNESS_UI_ALLOW_ENV_LOGIN_CREDENTIALS", env_value)
        with pytest.raises(_Stop):
            ui_jobs.main(argv)
    assert seen == [False, False, True, True]
