"""Owner-bound projections from closed synthetic archives, through the jobs HTTP route."""

import json
import sqlite3
from contextlib import closing
from types import SimpleNamespace

import pytest
from test_approval_traffic_read import RUN, closed_archive
from test_read_runs import request, snapshot
from test_ui_existing_jobs import _register_snapshot_run, _snapshot_service

from base_harness import ui_jobs
from base_harness.run_db import RunDB
from base_harness.traffic.store import prepare_traffic_schema
from base_harness.types import RunLifecycleStatus
from base_harness.ui_jobs import UiJobApiError, UiJobServer

PATH = "/runs/run-a/asset-observations"
AUTH = [("Authorization", "Bearer a")]
MARKER = "private-fixture-value"
A = "api.example.invalid"


def detached(root, rows):
    source = root / "original"
    source.mkdir()
    archive = RunDB(source / "run.sqlite3")
    archive.initialize("run-a")
    with closing(sqlite3.connect(archive.path)) as db, db:
        db.execute("BEGIN IMMEDIATE")
        prepare_traffic_schema(db)
        for seq, (source_kind, url, status) in enumerate(rows, 1):
            record = {
                "request": {"url": url, "headers": {"Cookie": MARKER}},
                "response": {"status": status, "body": MARKER},
            }
            db.execute(
                "INSERT INTO traffic_entries(run_id,worker_run_id,transaction_id,source,"
                "created_at,url,status_code,record_json) VALUES ('run-a',?,?,?,'',?,?,?)",
                (MARKER, str(seq), source_kind, url, status, json.dumps(record)),
            )
    directory = root / "registered" / "run-a"
    directory.mkdir(parents=True)
    archive.path.rename(directory / "run.sqlite3")
    source.rmdir()
    return directory


@pytest.fixture
def archive_service(tmp_path, request):
    rows = [
        ("proxy", f"https://API.example.invalid:443/{MARKER}?secret={MARKER}", 200),
        ("tool", f"https://{A}/other#{MARKER}", 404),
        ("tool", f"https://{A}:8443/", None),
        ("proxy", "http://[2001:db8::1]/health", 204),
        ("reference", "https://copy.invalid/", 200),
        ("assessment", "https://copy.invalid/", 200),
    ]
    directory = detached(tmp_path, getattr(request, "param", rows))
    service = _snapshot_service(directory.parent)
    _register_snapshot_run(service, "run-a", directory)
    try:
        yield service, directory
    finally:
        service.close()


def test_detached_projection_and_authorization(archive_service, monkeypatch):
    service, directory = archive_service
    before = snapshot(directory)
    expected_hosts = [
        {"host": A, "first_seq": 1, "count": 3, "status": 200},
        {"host": "[2001:db8::1]", "first_seq": 4, "count": 1, "status": 204},
    ]
    expected_services = [
        {"host": A, "scheme": "https", "port": 443, "first_seq": 1, "count": 2, "status": 200},
        {"host": A, "scheme": "https", "port": 8443, "first_seq": 3, "count": 1, "status": None},
        {
            "host": "[2001:db8::1]",
            "scheme": "http",
            "port": 80,
            "first_seq": 4,
            "count": 1,
            "status": 204,
        },
    ]
    with UiJobServer(service, port=0, token_principals={"a": "alice", "b": "bob"}) as server:
        status, body = request(server.url, "GET", PATH, headers=AUTH)
        assert status == 200 and MARKER.encode() not in body
        assert json.loads(body) == {
            "run_id": "run-a",
            "job_id": "pub-job",
            "inspected": 6,
            "matched_total": 6,
            "storage": "available",
            "eligible": 4,
            "as_of_seq": 6,
            "excluded_copies": 2,
            "omitted": 0,
            "coverage": "complete",
            "hosts": expected_hosts,
            "services": expected_services,
        }
        monkeypatch.setattr(ui_jobs, "_read_traffic", lambda *_a, **_k: pytest.fail("archive read"))
        assert request(server.url, "GET", PATH)[0] == 401
        assert request(server.url, "GET", PATH, headers=[("Authorization", "Bearer b")])[0] == 403
        assert any(
            row["owner"] == "bob" and row["outcome"] == "read_denied" and row["run_id"] == "run-a"
            for row in service.audit_rows()
        )
        assert request(server.url, "GET", PATH.replace("run-a", "absent"), headers=AUTH)[0] == 404
        for path in [PATH + "?", PATH + "?x=y", "/" + PATH]:
            assert request(server.url, "GET", path, headers=AUTH)[0] == 400
        assert request(server.url, "GET", PATH, headers=AUTH, body=b"x")[0] == 400
        assert request(server.url, "POST", PATH, headers=AUTH, body=b"{}")[0] == 405
        monkeypatch.setattr(
            service,
            "_manager_for",
            lambda _: SimpleNamespace(managed_status=lambda _: RunLifecycleStatus.RUNNING),
        )
        status, body = request(server.url, "GET", PATH, headers=AUTH)
        assert status == 503 and json.loads(body)["error"]["code"] == "run_active"
    assert snapshot(directory) == before


@pytest.mark.parametrize("size", [0, 100, 101])
def test_asset_page_boundary(tmp_path, monkeypatch, size):
    rows = [("proxy", "https://first.invalid", 404)] * min(size, 100)
    if size > 100:
        rows.append(("proxy", "https://last.invalid", 200))
    directory = detached(tmp_path, rows)
    before = snapshot(directory)
    service = _snapshot_service(directory.parent)
    try:
        _register_snapshot_run(service, "run-a", directory)
        calls = []
        reader = ui_jobs._read_traffic

        def read(*args, **kwargs):
            calls.append(kwargs)
            return reader(*args, **kwargs)

        monkeypatch.setattr(ui_jobs, "_read_traffic", read)
        result = service.asset_observations("alice", "run-a")
        assert calls == [{"limit": 100}]
        assert (result["matched_total"], result["inspected"], result["coverage"]) == (
            size,
            min(size, 100),
            "partial" if size > 100 else "complete",
        )
        assert result["hosts"] == (
            [{"host": "first.invalid", "count": 100, "first_seq": 1, "status": 404}] if size else []
        )
        assert snapshot(directory) == before
    finally:
        service.close()


@pytest.mark.parametrize(
    ("mode", "damage", "expected"),
    [
        ("csv-summary-v2", "report-only", "not_captured"),
        (None, "report-only", "not_captured"),
        ("approval-workflow-v1", "", "complete"),
        ("reviewed-evidence-v1", "", "complete"),
        ("approval-workflow-v1", "report-only", 422),
    ],
)
def test_legacy_and_required_components(tmp_path, mode, damage, expected):
    archive, _ = closed_archive(tmp_path, mode=mode, damage=damage)
    directory = tmp_path / RUN
    directory.mkdir()
    archive.path.rename(directory / "run.sqlite3")
    before = snapshot(directory)
    service = _snapshot_service(tmp_path)
    try:
        _register_snapshot_run(service, RUN, directory)
        if expected == 422:
            with pytest.raises(UiJobApiError) as failure:
                service.asset_observations("alice", RUN)
            assert failure.value.status == expected
        else:
            result = service.asset_observations("alice", RUN)
            assert result["coverage"] == expected
            assert result["matched_total"] == (None if expected == "not_captured" else 0)
        assert snapshot(directory) == before
    finally:
        service.close()


@pytest.mark.parametrize(
    ("case", "status"),
    [
        ("other-directory", 422),
        ("symlink-db", 422),
        ("symlink-parent", 422),
        ("wrong-identity", 422),
        ("missing", 404),
        ("zero-byte", 422),
        ("-wal", 503),
        ("-journal", 503),
        ("-shm", 503),
    ],
)
def test_unavailable_preserves_files(archive_service, case, status):
    service, directory = archive_service
    path = directory / "run.sqlite3"
    if case == "other-directory":
        directory = directory.parent / "elsewhere"
        _register_snapshot_run(service, "wrong", directory)
    elif case == "symlink-db":
        path.rename(path.with_suffix(".original"))
        path.symlink_to(path.with_suffix(".original"))
    elif case == "symlink-parent":
        real = directory.with_name("different")
        directory.rename(real)
        directory.symlink_to(real)
    elif case == "wrong-identity":
        with closing(sqlite3.connect(path)) as db, db:
            db.execute("UPDATE archive SET run='other'")
    elif case == "missing":
        path.unlink()
    elif case == "zero-byte":
        path.write_bytes(b"")
    else:
        (directory / ("run.sqlite3" + case)).write_bytes(b"synthetic")
    before = snapshot(directory)
    with pytest.raises(UiJobApiError) as failure:
        service.asset_observations("alice", "wrong" if case == "other-directory" else "run-a")
    assert failure.value.status == status
    assert snapshot(directory) == before


def test_partial_omits_unsafe_or_unclassified_authorities(tmp_path):
    bad = [
        "//relative.invalid",
        "https://secret@host.invalid",
        "http://[::1]junk",
        "https://host.invalid:0",
        "http://host.invalid:99999",
        "http://host.invalid:/",
        "http://host.invalid/%0a",
        "http://bad_host.invalid",
        "http://host.invalid\\path",
        "http://[fe80::1%25eth0]/",
        "http://u%40host.invalid/",
        "http://127.1/",
    ]
    rows = [("tool", url, None) for url in bad]
    rows += [("unknown", "http://unknown.invalid", 200), ("tool", "http://usable.invalid", 404)]
    directory = detached(tmp_path, rows)
    service = _snapshot_service(directory.parent)
    try:
        _register_snapshot_run(service, "run-a", directory)
        result = service.asset_observations("alice", "run-a")
        assert (result["eligible"], result["omitted"], result["coverage"]) == (
            1,
            len(rows) - 1,
            "partial",
        )
        assert result["services"] == [
            {
                "host": "usable.invalid",
                "scheme": "http",
                "port": 80,
                "count": 1,
                "status": 404,
                "first_seq": len(rows),
            }
        ]
    finally:
        service.close()


@pytest.mark.parametrize(
    "fault", ["legacy", "count", "pin", "more", "duplicate", "cross-run", "empty-page"]
)
def test_unverifiable_page_never_publishes_groups(archive_service, monkeypatch, fault):
    from dataclasses import replace

    service, directory = archive_service
    before = snapshot(directory)
    reader = ui_jobs._read_traffic

    def damaged(*args, **kwargs):
        page = reader(*args, **kwargs)
        if fault == "legacy":
            return {"entries": page["entries"], "total": page["total"]}
        if fault == "count":
            page["matched_total"] = True
        if fault == "pin":
            page["search"]["as_of_seq"] += 1
        if fault == "more":
            page["has_more"] = True
        if fault == "empty-page":
            page["entries"] = ()
        if fault in ("duplicate", "cross-run"):
            entries = list(page["entries"])
            entries[1] = replace(
                entries[1], **({"seq": 1} if fault == "duplicate" else {"run_id": "other"})
            )
            page["entries"] = entries
        return page

    monkeypatch.setattr(ui_jobs, "_read_traffic", damaged)
    with pytest.raises(UiJobApiError) as failure:
        service.asset_observations("alice", "run-a")
    assert failure.value.status == 422
    assert snapshot(directory) == before


def test_replacement_discards_observations(archive_service, monkeypatch):
    from base_harness import read_runs

    service, directory = archive_service
    reader = read_runs.search_traffic_page

    def replaced(snapshots, run, path, **filters):
        page = reader(snapshots, run, path, **filters)
        new = directory / "replacement"
        new.write_bytes(path.read_bytes())
        new.replace(path)
        return page

    monkeypatch.setattr(read_runs, "search_traffic_page", replaced)
    with pytest.raises(UiJobApiError) as failure:
        service.asset_observations("alice", "run-a")
    assert failure.value.status == 503


def test_owner_picker_is_independent_of_decoy_archive(archive_service, tmp_path):
    service, directory = archive_service
    other = directory.parent / "run-b"
    other.mkdir()
    RunDB(other / "run.sqlite3").initialize("run-b")
    service._store.reserve_start("bob", "request-run-b", "other-job", "run-b")
    service._store.mark_started("bob", "request-run-b", "other-job", "run-b", other, "Other")
    decoy_root = tmp_path / "viewer"
    decoy_root.mkdir()
    decoy = detached(decoy_root, [("proxy", "https://decoy.invalid", 200)])
    before = [snapshot(item) for item in (directory, other, decoy)]
    with UiJobServer(service, port=0, token_principals={"a": "alice", "b": "bob"}) as server:
        for token, run in (("a", "run-a"), ("b", "run-b")):
            status, body = request(
                server.url, "GET", "/runs", headers=[("Authorization", f"Bearer {token}")]
            )
            assert status == 200 and [row["run_id"] for row in json.loads(body)["runs"]] == [run]
        status, body = request(server.url, "GET", PATH, headers=AUTH)
        assert status == 200 and json.loads(body)["hosts"][0]["host"] == A
        assert request(server.url, "GET", PATH.replace("run-a", "run-b"), headers=AUTH)[0] == 403
    assert before == [snapshot(item) for item in (directory, other, decoy)]
