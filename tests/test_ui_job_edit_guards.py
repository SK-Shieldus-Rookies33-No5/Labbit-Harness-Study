"""UI job editor: lossy projections cannot rewrite what the editor does not show.

Covers the P1/P2 fixes of reports/ui-config-compatibility-audit.md: redacted file-download
paths, nonrepresentable model routes, explicit worker_profiles scope, custom output and
private-tool declarations, and sanitized diagnostics for invalid definitions. Every case reads
the STORED bytes; a failed write must leave them unchanged.
"""

from __future__ import annotations

import copy
import hashlib
import json
import shutil
from collections.abc import Iterator
from contextlib import contextmanager
from pathlib import Path
from typing import Any

import pytest

from base_harness.ui_jobs import UiJobServer, UiJobService
from tests.test_ui_existing_jobs import _http_json, _ScriptedModel

REPO = Path(__file__).resolve().parents[1]
TARGET = {"base_url": "http://127.0.0.1:18080/", "allowed_hosts": ["127.0.0.1:18080"]}
PROVIDER = {
    "schema_version": "provider-1",
    "base_url": "http://127.0.0.1:18081/v1",
    "model": "fixture-model",
    "api_key_env": "FIXTURE_API_KEY",
}


@contextmanager
def _server(tmp_path: Path) -> Iterator[tuple[UiJobService, UiJobServer]]:
    svc = UiJobService(
        experiments_dir=tmp_path / "experiments",
        providers_dir=tmp_path / "providers",
        out_dir=tmp_path / "runs",
        model_factory=lambda _cfg: _ScriptedModel(),
    )
    try:
        with UiJobServer(svc, port=0) as srv:
            yield svc, srv
    finally:
        svc.close()


def _write(path: Path, doc: Any) -> Path:
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(json.dumps(doc, indent=2) + "\n", encoding="utf-8")
    return path


def _job_path(tmp_path: Path, job: str) -> Path:
    return tmp_path / "experiments" / f"{job}.json"


def _sha(path: Path) -> str:
    return hashlib.sha256(path.read_bytes()).hexdigest()


def _stored(tmp_path: Path, job: str) -> dict[str, Any]:
    return json.loads(_job_path(tmp_path, job).read_text(encoding="utf-8"))


def _get(srv: UiJobServer, job: str) -> dict[str, Any]:
    status, out = _http_json(f"{srv.url}/jobs/{job}")
    assert status == 200, out
    return out


def _put(srv: UiJobServer, job: str, body: dict[str, Any]) -> tuple[int, dict[str, Any]]:
    return _http_json(f"{srv.url}/jobs/{job}", method="PUT", body=body)


def _sheet_edit(tmp_path: Path, summary: dict[str, Any], **extra: Any) -> dict[str, Any]:
    """The update the sheet sends for an unrelated (objective) edit, built from the summary.

    Sections the editor cannot represent losslessly (file_download, explicit worker scope,
    custom output and private tools) are omitted, exactly as the sheet now does.
    """
    raw = _stored(tmp_path, summary["job_id"])
    body: dict[str, Any] = {
        "schema_version": "experiment-1",
        "name": summary["name"],
        "objective": raw["objective"] + "\n\nEdited.",
        "target": raw["target"],
        "budgets": raw.get("budgets", {}),
        "loop": raw.get("loop", {}),
        "timeouts": raw.get("timeouts", {}),
        "auto_criteria": summary["auto_criteria"],
        "coverage_checks": {"bola": None},
        "expected_revision": summary["revision"],
    }
    for key in ("provider_id", "planner_provider_id", "worker_provider_id"):
        if summary.get(key):
            body[key] = summary[key]
    if summary.get("worker_profile_provider_ids"):
        body["worker_profile_provider_ids"] = summary["worker_profile_provider_ids"]
    if summary.get("planner_guidance"):
        body["planner_guidance"] = summary["planner_guidance"]
    # Tolerates a summary without guards so the same cases can be replayed against the pre-fix code.
    guards = summary.get("edit_guards") or {"output_custom": False, "private_tools_custom": False}
    if not guards["output_custom"]:
        body["output_subdir"] = summary["output_subdir"]
    if raw.get("private_tools") and not guards["private_tools_custom"]:
        scan = dict(raw["private_tools"]["sqlmap_sqli_scan"])
        scan.pop("executable")
        body["private_tools"] = {"sqlmap_sqli_scan": scan}
    body.update(extra)
    return body


# ------------------------------------------------------------- P1 file_download round trip


def _copy_preset(tmp_path: Path, name: str) -> str:
    """A temporary copy of a shipped preset with the provider and tool files it references."""
    src = REPO / "experiments" / f"{name}.json"
    doc = json.loads(src.read_text(encoding="utf-8"))
    provider = REPO / "providers" / Path(doc["provider_file"]).name
    (tmp_path / "providers").mkdir(parents=True, exist_ok=True)
    shutil.copyfile(provider, tmp_path / "providers" / provider.name)
    if "private_tools" in doc:
        tool = tmp_path / ".local-tools" / "sqlmap" / "sqlmap.py"
        tool.parent.mkdir(parents=True, exist_ok=True)
        tool.write_text("# fixture\n", encoding="utf-8")
    (tmp_path / "experiments").mkdir(parents=True, exist_ok=True)
    shutil.copyfile(src, _job_path(tmp_path, name))
    return name


PRESETS = ("bank-file-download", "bank-skill-checks")


@pytest.mark.parametrize("preset", PRESETS)
def test_unrelated_edit_of_shipped_preset_keeps_the_raw_file_download(
    tmp_path: Path, preset: str
) -> None:
    job = _copy_preset(tmp_path, preset)
    original = copy.deepcopy(_stored(tmp_path, job))
    with _server(tmp_path) as (_svc, srv):
        summary = _get(srv, job)
        # The public projection is redacted and therefore not an edit value.
        assert summary["file_download"]["target_path"] == "[path]"
        status, out = _put(srv, job, _sheet_edit(tmp_path, summary))
        assert status == 200, out
        stored = _stored(tmp_path, job)
        assert stored["objective"].endswith("Edited.")
        assert stored["file_download"] == original["file_download"]
        assert stored["worker_profiles"] == original["worker_profiles"]
        assert stored["provider_file"] == original["provider_file"]
        assert stored["output"] == original["output"]
        if "private_tools" in original:
            assert stored["private_tools"] == original["private_tools"]
        # The response is the same redacted projection, never the raw path.
        assert out["file_download"]["target_path"] == "[path]"
        assert "/etc/passwd" not in json.dumps(out)
        assert summary["edit_guards"] == {
            "routes": [], "output_custom": False, "private_tools_custom": False,
        }


@pytest.mark.parametrize("preset", PRESETS)
def test_echoing_the_redacted_file_download_is_rejected_and_bytes_kept(
    tmp_path: Path, preset: str
) -> None:
    job = _copy_preset(tmp_path, preset)
    with _server(tmp_path) as (_svc, srv):
        summary = _get(srv, job)
        before = _sha(_job_path(tmp_path, job))
        body = _sheet_edit(tmp_path, summary, file_download=summary["file_download"])
        status, out = _put(srv, job, body)
        assert status == 400 and out["error"]["code"] == "invalid_job_config", out
        assert "masked" in out["error"]["message"]
        assert _sha(_job_path(tmp_path, job)) == before


@pytest.mark.parametrize("preset", PRESETS)
def test_stale_revision_is_409_and_explicit_replace_and_remove_work(
    tmp_path: Path, preset: str
) -> None:
    job = _copy_preset(tmp_path, preset)
    with _server(tmp_path) as (svc, srv):
        summary = _get(srv, job)
        before = _sha(_job_path(tmp_path, job))
        stale = _sheet_edit(tmp_path, summary, expected_revision="0" * 64)
        status, out = _put(srv, job, stale)
        assert status == 409 and out["error"]["code"] == "job_conflict"
        assert _sha(_job_path(tmp_path, job)) == before

        replacement = {
            "target_path": "/etc/hosts", "max_depth": 3, "expected_markers": ["localhost"],
        }
        status, out = _put(srv, job, _sheet_edit(tmp_path, summary, file_download=replacement))
        assert status == 200, out
        assert _stored(tmp_path, job)["file_download"] == replacement
        assert "/etc/hosts" not in json.dumps(out)

        summary = svc.get_job(job)
        status, out = _put(srv, job, _sheet_edit(tmp_path, summary, file_download=None))
        assert status == 200, out
        assert "file_download" not in _stored(tmp_path, job)


def test_create_keeps_payload_file_download_semantics(tmp_path: Path) -> None:
    with _server(tmp_path) as (_svc, srv):
        fd = {"target_path": "/etc/passwd", "max_depth": 4, "expected_markers": ["root:"]}
        status, out = _http_json(
            f"{srv.url}/jobs",
            method="POST",
            body={"job_id": "new", "name": "new", "objective": "Audit {base_url}/",
                  "target": TARGET, "worker_profiles": ["file_download_proof"],
                  "file_download": fd},
        )
        assert status == 201, out
        assert _stored(tmp_path, "new")["file_download"] == fd
        status, out = _http_json(
            f"{srv.url}/jobs",
            method="POST",
            body={"job_id": "plain", "name": "plain", "objective": "Audit {base_url}/",
                  "target": TARGET},
        )
        assert status == 201, out
        assert "file_download" not in _stored(tmp_path, "plain")


# ------------------------------------------------------------- P1 model route fail-closed


def _route_fixture(tmp_path: Path, job: str, **routes: Any) -> Path:
    _write(tmp_path / "providers" / "in-catalog.json", PROVIDER)
    _write(tmp_path / "elsewhere" / "outside.json", PROVIDER)
    _write(tmp_path / "providers" / "broken.json", {"schema_version": "provider-1"})
    doc = {"schema_version": "experiment-1", "name": job, "objective": "Audit {base_url}/",
           "target": TARGET, **routes}
    return _write(_job_path(tmp_path, job), doc)


ROUTE_CASES = (
    ({"provider_file": "../elsewhere/outside.json"},
     {"field": "provider_file", "reason": "external"}),
    ({"provider_file": "../providers/gone.json"},
     {"field": "provider_file", "reason": "missing"}),
    ({"planner_provider_file": "../elsewhere/outside.json"},
     {"field": "planner_provider_file", "reason": "external"}),
    ({"worker_provider_file": "../providers/gone.json"},
     {"field": "worker_provider_file", "reason": "missing"}),
    ({"worker_provider_file": "../providers/broken.json"},
     {"field": "worker_provider_file", "reason": "unavailable"}),
    ({"worker_profile_provider_files": {"bola_idor": "../elsewhere/outside.json"}},
     {"field": "worker_profile_provider_files", "profile_id": "bola_idor", "reason": "external"}),
    ({"worker_profile_provider_files": {"xss_proof": "../providers/gone.json"}},
     {"field": "worker_profile_provider_files", "profile_id": "xss_proof", "reason": "missing"}),
)


@pytest.mark.parametrize(("routes", "issue"), ROUTE_CASES)
def test_nonrepresentable_route_is_flagged_and_unrelated_edit_refused(
    tmp_path: Path, routes: dict[str, Any], issue: dict[str, str]
) -> None:
    path = _route_fixture(tmp_path, "j", **routes)
    with _server(tmp_path) as (svc, srv):
        summary = _get(srv, "j")
        assert summary["edit_guards"]["routes"] == [issue]
        listed = next(item for item in svc.list_jobs()["jobs"] if item["job_id"] == "j")
        assert listed["edit_guards"]["routes"] == [issue]
        shown = json.dumps(summary)
        assert str(tmp_path) not in shown and "elsewhere" not in shown
        before = _sha(path)
        status, out = _put(srv, "j", _sheet_edit(tmp_path, summary))
        assert status == 409 and out["error"]["code"] == "job_route_unrepresentable", out
        assert _sha(path) == before
        # Choosing a catalog provider is still a full replacement of a hidden route: refused.
        status, out = _put(srv, "j", _sheet_edit(tmp_path, summary, provider_id="in-catalog"))
        assert status == 409 and out["error"]["code"] == "job_route_unrepresentable"
        assert _sha(path) == before


def test_in_catalog_routes_are_editable_and_keep_their_destination(tmp_path: Path) -> None:
    _route_fixture(
        tmp_path, "j",
        provider_file="../providers/in-catalog.json",
        planner_provider_file="../providers/in-catalog.json",
        worker_profile_provider_files={"bola_idor": "../providers/in-catalog.json"},
    )
    with _server(tmp_path) as (_svc, srv):
        summary = _get(srv, "j")
        assert summary["edit_guards"]["routes"] == []
        assert summary["provider_id"] == "in-catalog"
        status, out = _put(srv, "j", _sheet_edit(tmp_path, summary))
        assert status == 200, out
        stored = _stored(tmp_path, "j")
        assert stored["provider_file"] == "../providers/in-catalog.json"
        assert stored["planner_provider_file"] == "../providers/in-catalog.json"
        assert stored["worker_profile_provider_files"] == {
            "bola_idor": "../providers/in-catalog.json"
        }


# ------------------------------------------------------------- P1 explicit worker scope

SCOPES = {
    "omitted": None,
    "general_only": ["general"],
    "general_specialist": ["general", "bola_idor"],
    "general_document": ["general", "document_summary"],
}


def _scope_fixture(tmp_path: Path, job: str, scope: list[str] | None, key: str = "worker_profiles"):
    doc: dict[str, Any] = {"schema_version": "experiment-1", "name": job,
                           "objective": "Audit {base_url}/", "target": TARGET}
    if scope is not None:
        doc[key] = scope
    return _write(_job_path(tmp_path, job), doc)


@pytest.mark.parametrize("case", sorted(SCOPES))
def test_unrelated_edit_never_changes_or_broadens_the_declared_scope(
    tmp_path: Path, case: str
) -> None:
    scope = SCOPES[case]
    _scope_fixture(tmp_path, "j", scope)
    with _server(tmp_path) as (_svc, srv):
        summary = _get(srv, "j")
        # The summary reports the actual IDs; omission is the only unrestricted state.
        assert summary.get("worker_profiles") == scope
        assert ("worker_profiles" in summary) is (scope is not None)
        status, out = _put(srv, "j", _sheet_edit(tmp_path, summary))
        assert status == 200, out
        stored = _stored(tmp_path, "j")
        assert stored.get("worker_profiles") == scope
        assert ("worker_profiles" in stored) is (scope is not None)
        assert out.get("worker_profiles") == scope


@pytest.mark.parametrize("case", ("general_only", "general_specialist", "general_document"))
@pytest.mark.parametrize(
    "replacement",
    (["xss_proof", "sqli_proof", "bola_idor", "file_download_proof"], ["general"], None),
)
def test_ambiguous_scope_replacement_is_refused_with_bytes_kept(
    tmp_path: Path, case: str, replacement: list[str] | None
) -> None:
    scope = SCOPES[case]
    if replacement == scope:
        pytest.skip("same list is not a replacement")
    path = _scope_fixture(tmp_path, "j", scope)
    with _server(tmp_path) as (_svc, srv):
        summary = _get(srv, "j")
        before = _sha(path)
        status, out = _put(srv, "j", _sheet_edit(tmp_path, summary, worker_profiles=replacement))
        assert status == 409 and out["error"]["code"] == "job_scope_unrepresentable", out
        assert _sha(path) == before
        # Sending the identical list back is not a replacement.
        status, out = _put(srv, "j", _sheet_edit(tmp_path, summary, worker_profiles=scope))
        assert status == 200, out
        assert _stored(tmp_path, "j")["worker_profiles"] == scope


def test_checkbox_representable_scope_and_omitted_scope_remain_editable(tmp_path: Path) -> None:
    _scope_fixture(tmp_path, "scan", ["xss_proof"])
    _scope_fixture(tmp_path, "open", None)
    with _server(tmp_path) as (_svc, srv):
        for job in ("scan", "open"):
            summary = _get(srv, job)
            narrowed = ["xss_proof", "sqli_proof"]
            status, out = _put(srv, job, _sheet_edit(tmp_path, summary, worker_profiles=narrowed))
            assert status == 200, out
            assert _stored(tmp_path, job)["worker_profiles"] == ["xss_proof", "sqli_proof"]


def test_legacy_scan_profiles_key_is_kept_on_unrelated_edit(tmp_path: Path) -> None:
    _scope_fixture(tmp_path, "j", ["general"], key="scan_profiles")
    with _server(tmp_path) as (_svc, srv):
        summary = _get(srv, "j")
        assert summary["worker_profiles"] == ["general"]
        status, out = _put(srv, "j", _sheet_edit(tmp_path, summary))
        assert status == 200, out
        stored = _stored(tmp_path, "j")
        assert stored["scan_profiles"] == ["general"] and "worker_profiles" not in stored


# ------------------------------------------------------------- P2 output and private tools


def _output_fixture(tmp_path: Path, job: str, out_dir: str | None, **extra: Any) -> Path:
    doc: dict[str, Any] = {"schema_version": "experiment-1", "name": job,
                           "objective": "Audit {base_url}/", "target": TARGET, **extra}
    if out_dir is not None:
        doc["output"] = {"dir": out_dir}
    return _write(_job_path(tmp_path, job), doc)


def test_named_output_folder_is_editable(tmp_path: Path) -> None:
    _output_fixture(tmp_path, "j", "../runs/experiments/named")
    with _server(tmp_path) as (_svc, srv):
        summary = _get(srv, "j")
        assert summary["output_subdir"] == "named"
        assert summary["edit_guards"]["output_custom"] is False
        status, out = _put(srv, "j", _sheet_edit(tmp_path, summary))
        assert status == 200, out
        assert _stored(tmp_path, "j")["output"] == {"dir": "../runs/experiments/named"}
        summary = _get(srv, "j")
        status, out = _put(srv, "j", _sheet_edit(tmp_path, summary, output_subdir="renamed"))
        assert status == 200, out
        assert _stored(tmp_path, "j")["output"] == {"dir": "../runs/experiments/renamed"}


def test_custom_cli_output_path_is_guarded(tmp_path: Path) -> None:
    path = _output_fixture(tmp_path, "j", "../custom-results/deep/j")
    with _server(tmp_path) as (_svc, srv):
        summary = _get(srv, "j")
        assert summary["edit_guards"]["output_custom"] is True
        assert "custom-results" not in json.dumps(summary)
        before = _sha(path)
        status, out = _put(srv, "j", _sheet_edit(tmp_path, summary, output_subdir="j"))
        assert status == 409 and out["error"]["code"] == "job_output_unrepresentable", out
        assert _sha(path) == before
        status, out = _put(srv, "j", _sheet_edit(tmp_path, summary))
        assert status == 200, out
        assert _stored(tmp_path, "j")["output"] == {"dir": "../custom-results/deep/j"}


SQLMAP = {"approval_url": "http://127.0.0.1:18080/*", "methods": ["GET"], "max_requests": 10}


def test_custom_private_tool_executable_is_guarded(tmp_path: Path) -> None:
    tool = tmp_path / "vendor" / "sqlmap" / "sqlmap.py"
    tool.parent.mkdir(parents=True)
    tool.write_text("# fixture\n", encoding="utf-8")
    private = {"sqlmap_sqli_scan": {"executable": "../vendor/sqlmap/sqlmap.py", **SQLMAP}}
    path = _output_fixture(tmp_path, "j", None, private_tools=private)
    with _server(tmp_path) as (_svc, srv):
        summary = _get(srv, "j")
        assert summary["edit_guards"]["private_tools_custom"] is True
        before = _sha(path)
        rewrite = {"sqlmap_sqli_scan": dict(SQLMAP)}
        status, out = _put(srv, "j", _sheet_edit(tmp_path, summary, private_tools=rewrite))
        assert status == 409 and out["error"]["code"] == "job_private_tools_unrepresentable", out
        status, out = _put(srv, "j", _sheet_edit(tmp_path, summary, private_tools=None))
        assert status == 409 and out["error"]["code"] == "job_private_tools_unrepresentable"
        assert _sha(path) == before
        status, out = _put(srv, "j", _sheet_edit(tmp_path, summary))
        assert status == 200, out
        assert _stored(tmp_path, "j")["private_tools"] == private


def test_default_private_tool_can_be_removed_explicitly(tmp_path: Path) -> None:
    tool = tmp_path / ".local-tools" / "sqlmap" / "sqlmap.py"
    tool.parent.mkdir(parents=True)
    tool.write_text("# fixture\n", encoding="utf-8")
    private = {"sqlmap_sqli_scan": {"executable": "../.local-tools/sqlmap/sqlmap.py", **SQLMAP}}
    _output_fixture(tmp_path, "j", None, private_tools=private)
    with _server(tmp_path) as (_svc, srv):
        summary = _get(srv, "j")
        assert summary["edit_guards"]["private_tools_custom"] is False
        status, out = _put(srv, "j", _sheet_edit(tmp_path, summary, private_tools=None))
        assert status == 200, out
        assert "private_tools" not in _stored(tmp_path, "j")


# ------------------------------------------------------------- P2 invalid-definition diagnostics


def test_invalid_historical_preset_is_reported_sanitized_and_not_runnable(tmp_path: Path) -> None:
    # Pre-migration shape: general alone no longer satisfies specialist guidance.
    _write(_job_path(tmp_path, "historic"), {
        "schema_version": "experiment-1", "name": "historic", "objective": "Audit {base_url}/",
        "target": TARGET, "worker_profiles": ["general"], "planner_guidance": ["file_download"],
    })
    _scope_fixture(tmp_path, "sibling", ["general"])
    with _server(tmp_path) as (_svc, srv):
        status, listing = _http_json(f"{srv.url}/jobs")
        assert status == 200
        assert [job["job_id"] for job in listing["jobs"]] == ["sibling"]
        assert listing["total"] == 1
        [diag] = listing["invalid_jobs"]
        assert diag["job_id"] == "historic"
        assert "file_download_proof" in diag["error"]
        assert diag["field"] == "$.worker_profiles" and diag["reason"] == "requires_profile"
        assert str(tmp_path) not in json.dumps(listing)
        status, out = _http_json(
            f"{srv.url}/jobs/historic/start", method="POST",
            body={"start_request_id": "req-historic-01"},
        )
        assert status == 422 and out["error"]["code"] == "invalid_job_config", out


# ------------------------------------------------------------- review findings (final review)


def test_file_download_path_outside_sanitizer_prefixes_is_never_public(tmp_path: Path) -> None:
    secret = "/data/review-note.txt"
    fd = {"target_path": secret, "max_depth": 2, "expected_markers": ["note"]}
    _write(_job_path(tmp_path, "j"), {
        "schema_version": "experiment-1", "name": "j", "objective": "Audit {base_url}/",
        "target": TARGET, "file_download": fd,
    })
    with _server(tmp_path) as (_svc, srv):
        status, listing = _http_json(f"{srv.url}/jobs")
        assert status == 200
        detail = _get(srv, "j")
        status, saved = _put(srv, "j", _sheet_edit(tmp_path, detail))
        assert status == 200, saved
        for response in (listing, detail, saved):
            assert secret not in json.dumps(response)
        assert listing["jobs"][0]["file_download"]["target_path"] == "[path]"
        assert detail["file_download"]["target_path"] == "[path]"
        assert saved["file_download"]["target_path"] == "[path]"
        assert _stored(tmp_path, "j")["file_download"] == fd


@pytest.mark.parametrize("alias", ("outside", "inside"))
def test_symlink_alias_resolving_into_the_catalog_is_not_editable(
    tmp_path: Path, alias: str
) -> None:
    _route_fixture(tmp_path, "j")
    if alias == "outside":
        link = tmp_path / "elsewhere" / "alias.json"
        declared = "../elsewhere/alias.json"
    else:
        link = tmp_path / "providers" / "alias.json"
        declared = "../providers/alias.json"
    link.symlink_to(tmp_path / "providers" / "in-catalog.json")
    path = _route_fixture(tmp_path, "j", provider_file=declared)
    with _server(tmp_path) as (_svc, srv):
        summary = _get(srv, "j")
        expected = [{"field": "provider_file", "reason": "external"}]
        assert summary["edit_guards"]["routes"] == expected
        assert summary["provider_id"] is None
        before = _sha(path)
        status, out = _put(srv, "j", _sheet_edit(tmp_path, summary))
        assert status == 409 and out["error"]["code"] == "job_route_unrepresentable", out
        status, out = _put(srv, "j", _sheet_edit(tmp_path, summary, provider_id="in-catalog"))
        assert status == 409 and out["error"]["code"] == "job_route_unrepresentable", out
        assert _sha(path) == before
        assert _stored(tmp_path, "j")["provider_file"] == declared


@pytest.mark.parametrize("sub", ("symlink-into-catalog", "symlink-elsewhere", "directory"))
def test_dotdot_after_an_intermediate_directory_is_not_editable(tmp_path: Path, sub: str) -> None:
    # `normpath` folds `active/..` away, but the OS follows `active` first. With
    # `active -> providers/nested` the route resolves into the catalog, so only a component walk
    # sees the alias; with `active -> other/sub` it really reads `other/in-catalog.json`.
    _route_fixture(tmp_path, "j")
    other = tmp_path / "other"
    (other / "sub").mkdir(parents=True)
    (other / "in-catalog.json").write_text('{"model": "not-the-catalog-file"}', encoding="utf-8")
    active = tmp_path / "providers" / "active"
    if sub == "symlink-into-catalog":
        (tmp_path / "providers" / "nested").mkdir()
        active.symlink_to(tmp_path / "providers" / "nested", target_is_directory=True)
    elif sub == "symlink-elsewhere":
        active.symlink_to(other / "sub", target_is_directory=True)
    else:
        active.mkdir()
    declared = "../providers/active/../in-catalog.json"
    path = _route_fixture(tmp_path, "j", provider_file=declared)
    with _server(tmp_path) as (_svc, srv):
        summary = _get(srv, "j")
        expected = [{"field": "provider_file", "reason": "external"}]
        assert summary["edit_guards"]["routes"] == expected
        assert summary["provider_id"] is None
        before = _sha(path)
        status, out = _put(srv, "j", _sheet_edit(tmp_path, summary))
        assert status == 409 and out["error"]["code"] == "job_route_unrepresentable", out
        assert _sha(path) == before
        assert _stored(tmp_path, "j")["provider_file"] == declared


def test_canonical_catalog_route_stays_editable(tmp_path: Path) -> None:
    _route_fixture(tmp_path, "j")
    _route_fixture(tmp_path, "j", provider_file="../providers/in-catalog.json")
    with _server(tmp_path) as (_svc, srv):
        summary = _get(srv, "j")
        assert summary["edit_guards"]["routes"] == []
        assert summary["provider_id"] == "in-catalog"
        status, out = _put(srv, "j", _sheet_edit(tmp_path, summary))
        assert status == 200, out
        assert _stored(tmp_path, "j")["provider_file"] == "../providers/in-catalog.json"


def test_invalid_job_diagnostics_never_echo_stored_values(tmp_path: Path) -> None:
    # Outside the narrative sanitizer's path prefixes, so only a fixed message keeps it private.
    sentinel = "/data/opaque-SENTINEL-7f3a9c"
    _write(_job_path(tmp_path, "bad-schema"), {
        "schema_version": sentinel, "name": "bad-schema", "objective": "Audit {base_url}/",
        "target": TARGET,
    })
    _write(_job_path(tmp_path, "bad-guidance"), {
        "schema_version": "experiment-1", "name": "bad-guidance", "objective": "Audit {base_url}/",
        "target": TARGET, "worker_profiles": ["general"], "planner_guidance": [sentinel],
    })
    (tmp_path / "experiments" / "broken.json").write_text('{"x": "' + sentinel, encoding="utf-8")
    with _server(tmp_path) as (_svc, srv):
        status, listing = _http_json(f"{srv.url}/jobs")
        assert status == 200
        assert sentinel not in json.dumps(listing)
        assert "SENTINEL" not in json.dumps(listing)
        diags = {item["job_id"]: item for item in listing["invalid_jobs"]}
        assert diags["bad-schema"]["field"] == "$.schema_version"
        assert diags["bad-schema"]["reason"] == "invalid_definition"
        assert diags["bad-guidance"]["field"] == "$.planner_guidance"
        assert diags["broken"] == {
            "job_id": "broken", "field": None, "reason": "unreadable",
            "error": "definition is not readable experiment JSON",
        }
