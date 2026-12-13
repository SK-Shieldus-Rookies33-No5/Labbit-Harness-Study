"""Cross-service provider edits, response preparation and missing-route repair."""

import json
import threading
from concurrent.futures import ThreadPoolExecutor
from hashlib import sha256

import pytest

from base_harness import ui_config_files, ui_jobs
from tests.test_ui_existing_jobs import _http_json
from tests.test_ui_job_edit_guards import PROVIDER, TARGET, _get, _put, _server

JOB = {"name": "fixture", "objective": "Audit {base_url}/", "target": TARGET}


def _revision(path):
    """Hash the actual published bytes independently of the service."""
    return sha256(path.read_bytes()).hexdigest()


def test_two_services_serialize_create_update_and_conditional_delete(tmp_path):
    with (
        _server(tmp_path) as (_, first), _server(tmp_path) as (_, second),
        ThreadPoolExecutor() as pool,
    ):
        barrier = threading.Barrier(2)

        def request(server, method, path, body=None):
            barrier.wait(timeout=5)
            return _http_json(server.url + "/providers" + path, method=method, body=body)

        for pid in ("first", "second", "third"):
            path = tmp_path / "providers" / f"{pid}.json"
            responses = [
                pool.submit(request, server, "POST", "", {
                    **PROVIDER, "provider_id": pid, "model": f"model-{idx}",
                }) for idx, server in enumerate((first, second))
            ]
            (status, created), (conflict, _) = sorted(f.result() for f in responses)
            assert (status, conflict) == (201, 409)
            assert json.loads(path.read_bytes())["model"] == created["model"]
            rev = _revision(path)
            assert created["revision"] == rev
            assert _http_json(second.url + "/providers/" + pid) == (200, created)
            body = {**PROVIDER, "model": "edited", "expected_revision": rev}
            update = pool.submit(request, first, "PUT", "/" + pid, body)
            delete = pool.submit(request, second, "DELETE", f"/{pid}?expected_revision={rev}")
            updated, deleted = update.result(), delete.result()
            assert (updated[0], deleted[0]) in ((200, 409), (404, 200))
            if path.exists():
                assert updated[1]["revision"] == _revision(path) != rev
                assert json.loads(path.read_bytes())["model"] == "edited"
            else:
                assert deleted[1] == {"deleted": pid}
            status, _ = _http_json(first.url + "/providers/" + pid, method="PUT", body=body)
            assert status == (409 if updated[0] == 200 else 404)
            assert path.exists() == (updated[0] == 200)


@pytest.mark.parametrize("kind,where", [
    ("providers", "environment"), ("jobs", "catalog"),
    ("providers", "temporary"), ("jobs", "temporary"),
    ("providers", "replace"), ("jobs", "replace"),
])
def test_failed_save_preserves_bytes_revision_and_cache(tmp_path, monkeypatch, kind, where):
    def fail(*args, **kwargs):
        raise OSError("internal/path/marker")

    with _server(tmp_path) as (svc, server):
        base = server.url + "/" + kind
        provider = kind == "providers"
        field, original = ("provider_id", PROVIDER) if provider else ("job_id", JOB)
        updated = {**original, **({"api_key_env": "OTHER_KEY"} if provider else {"name": "new"})}
        root = tmp_path / (kind if provider else "experiments")
        target = root / "existing.json"
        status, result = _http_json(base, method="POST", body={field: "existing", **original})
        assert status == 201
        if provider:
            svc.set_provider_key("existing", {"api_key": "fixture-secret"})
        before = target.read_bytes()
        with monkeypatch.context() as patch:
            if where == "environment":
                patch.setattr(ui_jobs, "read_experiment_env", fail)
            elif where == "catalog":
                patch.setattr(ui_jobs, "provider_catalog_ids", fail)
            elif where == "temporary":
                patch.setattr(ui_config_files.tempfile, "mkstemp", fail)
            else:
                patch.setattr(ui_config_files.os, "replace", fail)
            for path, method, body in (
                ("", "POST", {field: "fresh", **original}),
                ("/existing", "PUT", updated),
            ):
                status, payload = _http_json(base + path, method=method, body=body)
                assert status == 500 and payload["error"]["code"] == "config_storage_error"
                assert "marker" not in str(payload)
                assert not (root / "fresh.json").exists()
                assert not list(root.glob(".tmp-*"))
                assert target.read_bytes() == before
        assert _revision(target) == result["revision"]
        if provider:
            assert svc.get_provider("existing")["runtime_key_configured"]
        status, new = _http_json(base + "/existing", method="PUT", body=updated)
        assert status == 200 and new["revision"] == _revision(target)
        if provider:
            assert not new["runtime_key_configured"]


@pytest.mark.parametrize("field", [
    "provider_id", "planner_provider_id", "worker_provider_id", "judge_provider_id",
    "worker_profile_provider_ids",
])
def test_select_only_valid_catalog_ids_and_repair_missing_route(tmp_path, field):
    def route(value):
        return {field: {"bola_idor": value} if field.endswith("_ids") else value}

    with _server(tmp_path) as (svc, server):
        for pid in ("old", "replacement"):
            svc.create_provider({"provider_id": pid, **PROVIDER})
        (tmp_path / "providers" / "broken.json").write_text("{}")
        svc.create_job({"job_id": "j", **JOB, **route("old")})
        target = tmp_path / "experiments" / "j.json"
        original = target.read_bytes()
        for invalid in (42, "broken"):
            status, error = _put(server, "j", {**JOB, **route(invalid)})
            assert status == 400 and error["error"]["code"] == "invalid_job_config"
            assert target.read_bytes() == original
        svc.delete_provider("old")
        summary = _get(server, "j")
        assert summary["edit_guards"]["routes"][0]["reason"] == "missing"
        assert _put(server, "j", JOB)[0] == 409
        assert target.read_bytes() == original
        status, saved = _put(server, "j", {
            "expected_revision": summary["revision"], **route("replacement"),
        })
        assert status == 200 and not saved["edit_guards"]["routes"]
        assert json.loads(target.read_bytes()) == json.loads(
            original.replace(b"old.json", b"replacement.json")
        )
        assert saved["revision"] == _revision(target)
        assert _put(server, "j", {**JOB, **route(None)})[0] == 200
        assert b"replacement.json" not in target.read_bytes()


def test_repair_changes_only_requested_missing_routes(tmp_path):
    with _server(tmp_path) as (svc, server):
        svc.create_provider({"provider_id": "valid", **PROVIDER})
        target = tmp_path / "experiments" / "j.json"
        target.parent.mkdir(exist_ok=True)
        raw = {
            **JOB, "schema_version": "experiment-1",
            "planner_provider_file": "../providers/missing.json",
            "worker_provider_file": "../elsewhere/external.json",
        }
        target.write_text(json.dumps(raw))
        revision = _revision(target)
        for key, value, status in (
            ("worker_provider_id", "valid", 409),
            ("planner_provider_id", None, 400),
            ("planner_provider_id", 12, 400),
        ):
            body = {"expected_revision": revision, key: value}
            assert _put(server, "j", body)[0] == status
            assert _revision(target) == revision
        repair = {"expected_revision": revision, "planner_provider_id": "valid"}
        status, saved = _put(server, "j", repair)
        assert status == 200 and saved["revision"] == _revision(target)
        assert json.loads(target.read_bytes()) == {
            **raw, "planner_provider_file": "../providers/valid.json",
        }
        assert _put(server, "j", repair)[0] == 409
        assert _revision(target) == saved["revision"]
