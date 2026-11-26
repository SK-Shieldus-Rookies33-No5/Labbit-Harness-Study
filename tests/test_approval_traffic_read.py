"""Approval traffic schema checks on closed, detached SQLite archives."""

import json
import os
import sqlite3
import subprocess
import sys
import time
from contextlib import closing
from pathlib import Path
from types import SimpleNamespace

import pytest

from base_harness.app import Harness, ReportReviewCoordinator, ReviewInvocation
from base_harness.config import HarnessConfig
from base_harness.errors import (
    RevisionReadError,
    TrafficReadWait,
    TrafficSchemaError,
    TrafficStoreBusy,
)
from base_harness.model import ScriptedClient
from base_harness.report.retrospective_accounting import load_retrospective_accounting
from base_harness.report.revision_view import load_revision_view
from base_harness.run_db import ReviewArchive, ReviewFailure, ReviewSelection, RunDB
from base_harness.run_db_cli import main as run_db_main
from base_harness.server.api import _HttpApiError, _RunHttpHandler
from base_harness.tools.builtin.run_archive import run_archive_tools
from base_harness.traffic import TrafficStore
from base_harness.traffic.store import (
    TrafficNotConfigured,
    prepare_traffic_schema,
)

RUN, WORKER, TX = "synthetic", "worker", "receipt"
RECORD = {"transaction_id": TX, "response": {"status": 200}}
MARKDOWN = b"# Synthetic report\n"


def closed_archive(tmp_path, *, mode="approval-workflow-v1", populated=False, damage=""):
    original = tmp_path / "original"
    original.mkdir()
    archive = RunDB(original / "run.sqlite3")
    archive.initialize(RUN)
    with closing(sqlite3.connect(archive.path)) as db, db:
        db.execute("PRAGMA journal_mode=WAL")
        db.execute("BEGIN IMMEDIATE")
        if mode is None:
            db.execute("CREATE TABLE runs(run TEXT PRIMARY KEY, current TEXT, criteria TEXT)")
            db.execute("INSERT INTO runs(run) VALUES (?)", (RUN,))
        else:
            db.execute(
                "CREATE TABLE runs(run TEXT PRIMARY KEY, current TEXT, criteria TEXT, version TEXT)"
            )
            db.execute("INSERT INTO runs(run,version) VALUES (?,?)", (RUN, mode))
        db.execute("CREATE TABLE decisions(id TEXT PRIMARY KEY, run TEXT, body TEXT)")
        if damage != "report-only":
            prepare_traffic_schema(db)
        if populated:
            db.execute(
                "INSERT INTO traffic_entries(run_id,worker_run_id,transaction_id,source,"
                "created_at,status_code,record_json) VALUES (?,?,?,'proxy','',200,?)",
                (RUN, WORKER, TX, json.dumps(RECORD)),
            )
        if damage and damage != "report-only":
            db.executescript(damage)

    # Use the existing report format to exercise its reader with only the stored
    # ruleset and traffic schema changed.
    report = json.dumps({
        "schema_version": "base-harness-export-1",
        "run_id": RUN,
        "state": {"run_id": RUN},
        "vulnerabilities": [],
        "evidence_snapshots": [],
        "reviewed_evidence_supply": {"traffic": [{"id": TX, "worker_run_id": WORKER}]
                                     if populated else []},
    }).encode() + b"\n"
    archive.publish(RUN, 0, {"revision": 0, "run_id": RUN}, report, MARKDOWN, previous=None)
    detached = tmp_path / "detached"
    detached.mkdir()
    path = archive.path.rename(detached / archive.path.name)
    assert not list(original.iterdir())
    assert set(detached.iterdir()) == {path}
    return RunDB(path), report


def file_bytes(path):
    return {item.name: item.read_bytes() for item in path.parent.iterdir()}


def traffic_entries(archive):
    with TrafficStore(archive.path, read_only=True) as store:
        return store.search(run_id=RUN)


@pytest.mark.parametrize(("mode", "populated", "damage"), [
    ("approval-workflow-v1", False, ""),
    ("approval-workflow-v1", True, ""),
    ("csv-summary-v2", False, "report-only"),
    ("csv-summary-v2", True, "DROP TABLE capture_script_elements"),
])
def test_backup_restores_revisions_and_refs_from_pinned_snapshot(
    tmp_path, monkeypatch, capsysbinary, mode, populated, damage,
):
    archive, first = closed_archive(tmp_path, mode=mode, populated=populated, damage=damage)
    refs = [{"id": TX, "worker_run_id": WORKER}] if populated else []
    second = (
        json.dumps({"run_id": RUN, "reviewed_evidence_supply": {"traffic": refs}}).encode(),
        b"# Revision 1\r\n",
    )
    archive.publish(RUN, 1, {"revision": 1, "run_id": RUN}, *second, previous=0)
    destination = tmp_path / "restored" / "run.sqlite3"
    destination.parent.mkdir()

    # Commit after identity pins the source snapshot but before schema validation or copying.
    check_tables = archive._check_tables
    with closing(sqlite3.connect(archive.path)) as writer:
        def commit_after_pin(db):
            check_tables(db)
            with writer:
                writer.execute("PRAGMA user_version=42")
                writer.execute("UPDATE public_reports SET json=? WHERE revision=1", (b"late",))

        monkeypatch.setattr(archive, "_check_tables", commit_after_pin)
        archive.backup(destination)
        assert writer.execute("PRAGMA user_version").fetchone() == (42,)
    archive.path.unlink()
    archive.path.parent.rmdir()

    restored = RunDB(destination)
    before = file_bytes(destination)
    assert set(before) == {destination.name}
    expected_version = 0 if damage == "report-only" else 1
    with restored.connect() as db:
        assert db.execute("PRAGMA journal_mode").fetchone() == ("delete",)
        assert db.execute("PRAGMA user_version").fetchone() == (expected_version,)
    for revision, (report, markdown) in enumerate(((first, MARKDOWN), second)):
        data = restored.report(RUN, "json", revision, validate_traffic=True)
        assert data == report
        assert restored.report(RUN, "markdown", revision) == markdown
        assert json.loads(data)["reviewed_evidence_supply"]["traffic"] == refs
        for fmt, expected in (("json", report), ("md", markdown)):
            assert run_db_main([
                "export", str(destination), "--revision", str(revision), "--format", fmt,
            ]) == 0
            assert capsysbinary.readouterr().out == expected
    if damage == "report-only":
        with pytest.raises(TrafficNotConfigured):
            traffic_entries(restored)
    else:
        rows = traffic_entries(restored)
        assert [(row.seq, row.run_id, row.worker_run_id, row.transaction_id) for row in rows] == (
            [(1, RUN, WORKER, TX)] if populated else []
        )
        if populated:
            assert restored.traffic(RUN, WORKER, TX) == RECORD
    with pytest.raises(FileExistsError):
        archive.backup(destination)
    assert file_bytes(destination) == before


@pytest.mark.parametrize(("damage", "error"), [
    ("report-only", TrafficSchemaError),
    ("PRAGMA user_version=42", TrafficSchemaError),
    ("DROP TABLE capture_script_elements", TrafficSchemaError),
    ("CREATE TABLE private_data(body TEXT)", ValueError),
])
def test_backup_rejects_invalid_approval_archive_without_installing(tmp_path, damage, error):
    archive, _ = closed_archive(tmp_path, damage=damage)
    with closing(sqlite3.connect(archive.path)) as db:
        assert db.execute("PRAGMA journal_mode=DELETE").fetchone() == ("delete",)
    before = file_bytes(archive.path)
    destination = tmp_path / "restored" / "run.sqlite3"
    destination.parent.mkdir()
    with pytest.raises(error):
        archive.backup(destination)
    assert not list(destination.parent.iterdir())
    assert file_bytes(archive.path) == before


def test_backup_removes_installed_file_when_directory_sync_fails(tmp_path, monkeypatch):
    archive, _ = closed_archive(tmp_path)
    destination = tmp_path / "restored" / "run.sqlite3"
    destination.parent.mkdir()

    def reject_sync(_fd):
        raise OSError("directory sync failed")

    monkeypatch.setattr(os, "fsync", reject_sync)
    with pytest.raises(OSError, match="directory sync failed"):
        archive.backup(destination)
    assert not list(destination.parent.iterdir())


def test_reporting_cli_does_not_install_backup_with_invalid_approval_schema(tmp_path):
    archive, first = closed_archive(tmp_path, damage="DROP TABLE capture_script_elements")
    report = json.loads(first)
    report.update(
        objective={"objective": "synthetic", "scope": {"allowed_hosts": [], "target_urls": []}},
        status="completed", stop_reason="planner_completed",
    )
    archive.publish(
        RUN, 1, {"revision": 1, "run_id": RUN}, json.dumps(report).encode(), MARKDOWN, previous=0,
    )
    with closing(sqlite3.connect(archive.path)) as db:
        assert db.execute("PRAGMA journal_mode=DELETE").fetchone() == ("delete",)
    before = file_bytes(archive.path)
    output = tmp_path / "reporting"
    script = Path(__file__).resolve().parents[1] / "examples/04_reporting/reporter_workflow.py"
    result = subprocess.run(
        [
            sys.executable, str(script),
            "--run-dir", str(archive.path.parent), "--out-dir", str(output),
        ],
        capture_output=True, check=False,
    )
    assert result.returncode == 1
    error = b"TrafficSchemaError: approval archive is missing required traffic tables"
    assert error in result.stderr
    assert output.is_dir() and not list(output.iterdir())
    assert file_bytes(archive.path) == before


@pytest.mark.parametrize("populated", [False, True])
def test_approval_traffic_reads_detached_bytes_and_refs(tmp_path, populated):
    archive, report = closed_archive(tmp_path, populated=populated)
    before = file_bytes(archive.path)

    with TrafficStore(archive.path, read_only=True) as store:
        rows = store.search(run_id=RUN)
        match = store.get(run_id=RUN, worker_run_id=WORKER, transaction_id=TX)
    assert [(row.seq, row.run_id, row.worker_run_id, row.transaction_id) for row in rows] == (
        [(1, RUN, WORKER, TX)] if populated else []
    )
    if populated:
        assert match == rows[0]
        assert match.record == RECORD
        assert archive.traffic(RUN, WORKER, TX) == RECORD
    else:
        assert match is None
        with pytest.raises(KeyError, match="unknown public traffic record"):
            archive.traffic(RUN, WORKER, TX)
    graph = archive.capture_graph(RUN)
    assert [edge["provenance"]["transaction_id"] for edge in graph["edges"]] == (
        [TX] if populated else []
    )
    capture, query, graph_tool = run_archive_tools(archive.path, RUN, live=False)
    output = capture.handler({}, None)
    assert not output.is_error
    assert json.loads(output.content) == {
        "status": "ok",
        "observations": [{"seq": 1, "status_code": 200}] if populated else [],
        "next_cursor": None,
    }
    output = graph_tool.handler({}, None)
    assert not output.is_error
    assert json.loads(output.content)["edges"] == graph["edges"]
    output = query.handler({"query": "revisions"}, None)
    assert not output.is_error
    assert json.loads(output.content) == {
        "status": "ok", "revisions": [{"revision": 0}], "next_cursor": None,
    }
    assert archive.report(RUN, "json", 0) == report
    assert archive.report(RUN, "markdown", 0) == MARKDOWN
    assert archive.summary(RUN)["latest_revision"] == 0
    detail = load_revision_view(archive.path.parent, RUN, 0, None, False)
    assert detail["report"]["reviewed_evidence_supply"]["traffic"] == (
        [{"id": TX, "worker_run_id": WORKER}] if populated else []
    )
    assert file_bytes(archive.path) == before


@pytest.mark.parametrize("damage", ["", "DROP TABLE capture_script_elements"])
def test_closed_archive_tools_preserve_checkpointed_sidecars(tmp_path, damage):
    archive, _ = closed_archive(tmp_path, damage=damage)
    archive.path.with_name(archive.path.name + "-wal").touch()
    archive.path.with_name(archive.path.name + "-shm").write_bytes(b"synthetic retained sidecar")
    before = file_bytes(archive.path)

    capture, _, graph = run_archive_tools(archive.path, RUN, live=False)
    for tool, field in ((capture, "observations"), (graph, "edges")):
        output = tool.handler({}, None)
        page = json.loads(output.content)
        assert output.is_error == bool(damage)
        if damage:
            assert page["status"] == "unavailable"
        else:
            assert page["status"] == "ok"
            assert page[field] == []
        assert file_bytes(archive.path) == before


# Keep the same columns while mutating the sequence and composite keys separately.
_REPLACE_ENTRIES = """
DROP TABLE traffic_entries;
CREATE TABLE traffic_entries(
 seq {seq}, run_id TEXT NOT NULL, intent_id TEXT NOT NULL,
 worker_run_id TEXT NOT NULL, transaction_id TEXT {nullability}, source TEXT NOT NULL,
 created_at TEXT NOT NULL, method TEXT NOT NULL, url TEXT NOT NULL,
 status_code INTEGER, record_json TEXT NOT NULL
);
{index}
"""
_SEQ_KEY = "INTEGER PRIMARY KEY AUTOINCREMENT"
_UNIQUE_KEY = (
    "CREATE UNIQUE INDEX traffic_key ON traffic_entries(run_id,worker_run_id,transaction_id)"
)


@pytest.mark.parametrize("damage", [
    pytest.param("report-only", id="all-tables-missing"),
    pytest.param("PRAGMA user_version = 0", id="file-version"),
    pytest.param("DELETE FROM traffic_meta", id="missing-schema-version"),
    pytest.param("UPDATE traffic_meta SET value='unsupported'", id="schema-version"),
    pytest.param(
        "DROP TABLE traffic_meta; CREATE TABLE traffic_meta(key TEXT, value TEXT);"
        "INSERT INTO traffic_meta VALUES('schema_version','base-harness-traffic-sqlite-1');",
        id="meta-key",
    ),
    pytest.param("DROP TABLE traffic_entries", id="missing-entries"),
    pytest.param("ALTER TABLE traffic_entries DROP COLUMN method", id="missing-column"),
    pytest.param(_REPLACE_ENTRIES.format(
        seq="INTEGER PRIMARY KEY DESC", nullability="NOT NULL", index=_UNIQUE_KEY,
    ), id="non-rowid-sequence-primary-key"),
    pytest.param(_REPLACE_ENTRIES.format(
        seq=_SEQ_KEY, nullability="NOT NULL", index="",
    ), id="missing-unique"),
    pytest.param(_REPLACE_ENTRIES.format(
        seq=_SEQ_KEY,
        nullability="NOT NULL",
        index="CREATE UNIQUE INDEX wrong_order ON "
              "traffic_entries(worker_run_id,run_id,transaction_id)",
    ), id="key-order"),
    pytest.param(_REPLACE_ENTRIES.format(
        seq=_SEQ_KEY,
        nullability="NOT NULL",
        index="CREATE UNIQUE INDEX partial_key ON "
              "traffic_entries(run_id,worker_run_id,transaction_id)"
              " WHERE source='proxy'",
    ), id="partial-key"),
    pytest.param(_REPLACE_ENTRIES.format(
        seq=_SEQ_KEY, nullability="", index=_UNIQUE_KEY,
    ), id="nullable-key"),
    pytest.param("DROP TABLE capture_script_elements", id="missing-script-table"),
    pytest.param(
        "ALTER TABLE capture_script_elements RENAME COLUMN nodes TO body", id="script-column",
    ),
    pytest.param(
        "DROP TABLE capture_script_elements;"
        "CREATE TABLE capture_script_elements(seq INT PRIMARY KEY, nodes TEXT NOT NULL)",
        id="script-key",
    ),
])
def test_approval_traffic_rejects_invalid_schema_in_empty_archive(tmp_path, damage):
    archive, report = closed_archive(tmp_path, damage=damage)
    before = file_bytes(archive.path)

    for read in (
        lambda: traffic_entries(archive),
        lambda: archive.traffic(RUN, WORKER, TX),
        lambda: archive.capture_graph(RUN),
    ):
        with pytest.raises(TrafficSchemaError):
            read()
        assert file_bytes(archive.path) == before

    capture, _, graph = run_archive_tools(archive.path, RUN, live=False)
    for tool in (capture, graph):
        output = tool.handler({}, None)
        assert output.is_error
        assert json.loads(output.content)["status"] == "unavailable"
        assert file_bytes(archive.path) == before

    for read in (
        lambda: load_revision_view(archive.path.parent, RUN, 0, None, False),
        lambda: load_retrospective_accounting(archive.path, RUN, 0),
        lambda: archive.result(RUN),
        lambda: archive.summary(RUN),
    ):
        with pytest.raises(RevisionReadError) as exc:
            read()
        assert (exc.value.status, exc.value.code) == (422, "revision_unreadable")
        assert isinstance(exc.value.__cause__, TrafficSchemaError)
        assert file_bytes(archive.path) == before
    assert archive.report(RUN, "json", 0) == report
    assert archive.report(RUN, "markdown", 0) == MARKDOWN
    assert file_bytes(archive.path) == before


@pytest.mark.parametrize("mode", ["csv-summary-v2", None])
def test_non_approval_traffic_keeps_legacy_schema_checks(tmp_path, mode):
    archive, report = closed_archive(
        tmp_path, mode=mode, populated=True,
        damage=(
            "DROP TABLE capture_script_elements;"
            "INSERT INTO runs(run,version) VALUES('another-run','approval-workflow-v1');"
            if mode else "DROP TABLE capture_script_elements"
        ),
    )
    before = file_bytes(archive.path)
    assert [row.transaction_id for row in traffic_entries(archive)] == [TX]
    assert archive.traffic(RUN, WORKER, TX) == RECORD
    assert len(archive.capture_graph(RUN)["edges"]) == 1
    assert run_archive_tools(archive.path, RUN, live=False)[0].handler({}, None).is_error is False
    assert archive.report(RUN, "json", 0) == report
    assert file_bytes(archive.path) == before


@pytest.mark.parametrize("mode", ["csv-summary-v2", None])
def test_legacy_report_only_traffic_keeps_empty_or_missing_results(tmp_path, mode):
    archive, _ = closed_archive(tmp_path, mode=mode, damage="report-only")
    before = file_bytes(archive.path)
    with pytest.raises(TrafficNotConfigured):
        traffic_entries(archive)
    with pytest.raises(sqlite3.OperationalError, match="no such table: traffic_entries"):
        archive.traffic(RUN, WORKER, TX)
    assert archive.capture_graph(RUN) == {"edges": [], "next_after": 0}
    capture, _, _ = run_archive_tools(archive.path, RUN, live=False)
    assert json.loads(capture.handler({}, None).content) == {
        "status": "ok", "observations": [], "next_cursor": None,
    }
    assert file_bytes(archive.path) == before


@pytest.mark.parametrize("damage", ["", "DROP TABLE capture_script_elements"])
def test_scoped_capture_checks_empty_approval_schema(tmp_path, damage):
    archive, _ = closed_archive(tmp_path, damage=damage)
    before = file_bytes(archive.path)
    invocation = ReviewInvocation(RUN, "reviewer")
    coordinator = ReportReviewCoordinator(lambda *args: True)
    pin = ReviewArchive(archive.path, RUN, mode="backup")
    selection = ReviewSelection(frozenset({"capture"}))
    try:
        if damage:
            with pytest.raises(ReviewFailure, match="unavailable"):
                coordinator.issue(pin, invocation, selection)
        else:
            key = coordinator.issue(pin, invocation, selection)
            reader = coordinator.verify(key, invocation)
            assert json.loads(reader.read("capture", deadline=time.monotonic() + 2, cap=200)) == {
                "status": "ok", "observations": [], "next_cursor": None,
            }
            coordinator.retire(key)
    finally:
        pin.close()
    assert file_bytes(archive.path) == before


def test_approval_traffic_preserves_existing_rollback_journal(tmp_path):
    archive, _ = closed_archive(tmp_path)
    journal = archive.path.with_name(archive.path.name + "-journal")
    journal.write_bytes(b"synthetic nonempty rollback journal")
    before = file_bytes(archive.path)
    for read in (lambda: traffic_entries(archive), lambda: archive.capture_graph(RUN)):
        with pytest.raises(TrafficStoreBusy) as exc:
            read()
        assert exc.value.reason is TrafficReadWait.ROLLBACK_JOURNAL_PRESENT
        assert file_bytes(archive.path) == before


def test_approval_traffic_schema_failure_reaches_cli_summary(tmp_path, capsys):
    archive, _ = closed_archive(tmp_path, damage="DROP TABLE capture_script_elements")
    before = file_bytes(archive.path)
    with pytest.raises(SystemExit) as exc:
        run_db_main(["summary", str(archive.path)])
    assert exc.value.code == 1
    assert capsys.readouterr() == ("", "run-db: revision_unreadable\n")
    assert file_bytes(archive.path) == before


@pytest.mark.parametrize("damage", ["", "DROP TABLE traffic_meta"])
def test_approval_traffic_schema_maps_to_http_without_network(tmp_path, damage):
    archive, _ = closed_archive(tmp_path, damage=damage)
    before = file_bytes(archive.path)
    harness = Harness(HarnessConfig(log_dir=tmp_path), model=ScriptedClient([]))
    handler = object.__new__(_RunHttpHandler)
    handler.server = SimpleNamespace(manager=SimpleNamespace(
        search_traffic_page=lambda run, **filters: harness.search_traffic_page(
            run, archive.path, **filters,
        ),
    ))
    responses = []
    handler._send_json = lambda status, payload: responses.append((status, payload))
    if damage:
        with pytest.raises(_HttpApiError) as exc:
            handler._handle_search_traffic(RUN, {})
        assert (exc.value.status, exc.value.code) == (500, "traffic_store_unreadable")
        assert not responses
    else:
        handler._handle_search_traffic(RUN, {})
        [(status, payload)] = responses
        assert status == 200
        assert payload["entries"] == []
        assert payload["search"]["storage"] == "available"
    assert file_bytes(archive.path) == before


@pytest.mark.parametrize("damage", ["", "DROP TABLE capture_script_elements"])
def test_approval_schema_checks_main_instead_of_temp_or_attached_tables(tmp_path, damage):
    from base_harness.traffic.store import validate_approval_traffic_schema

    archive, _ = closed_archive(tmp_path, damage=damage)
    before = file_bytes(archive.path)
    uri = archive.path.as_uri() + "?mode=ro&immutable=1"
    with closing(sqlite3.connect(uri, uri=True)) as db:
        db.execute("ATTACH ':memory:' AS other")
        db.executescript(
            "CREATE TEMP TABLE runs(run TEXT PRIMARY KEY, version TEXT);"
            "INSERT INTO temp.runs VALUES('synthetic','csv-summary-v2');"
            "CREATE TEMP TABLE traffic_meta(key TEXT, value TEXT);"
            "INSERT INTO temp.traffic_meta VALUES('schema_version','invalid');"
            "CREATE TABLE other.capture_script_elements"
            "(seq INTEGER PRIMARY KEY, nodes TEXT NOT NULL);"
            "BEGIN;"
        )
        if damage:
            with pytest.raises(TrafficSchemaError):
                validate_approval_traffic_schema(db)
        else:
            assert validate_approval_traffic_schema(db)
        assert db.in_transaction
    assert file_bytes(archive.path) == before
