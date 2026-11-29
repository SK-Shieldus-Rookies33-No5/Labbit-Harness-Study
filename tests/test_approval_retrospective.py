import hashlib
import json
import shutil
import sqlite3
from contextlib import closing

import pytest
from test_approval_candidate import _fixture, _private_layout
from test_approval_publication_roundtrip import _build_public_copies
from test_approval_revision_view import _fixed_item_candidate
from test_run_db_cli import cli, snapshot

from base_harness.errors import RevisionReadError
from base_harness.report.retrospective_accounting import load_retrospective_accounting


@pytest.fixture(scope="module")
def archives(tmp_path_factory):
    initial, items, correction_id = _fixed_item_candidate()
    paths, first, correction, request = _build_public_copies(
        tmp_path_factory.mktemp("approval-retrospective"), initial,
    )
    assert json.loads(initial.frozen_supply)["snapshot"]["status"] == "partial"
    return paths, first, correction, request, json.loads(items), correction_id


def _retrospective(path, run, revision):
    return cli("retrospective", path, "--run-id", run, "--revision", str(revision))


def _assert_error(path, run, revision, expected_status, expected_code):
    before = snapshot(path.parent)
    with pytest.raises(RevisionReadError) as error:
        load_retrospective_accounting(path, run, revision)
    assert (error.value.status, error.value.code) == (expected_status, expected_code)
    process = _retrospective(path, run, revision)
    assert (process.returncode, process.stdout, process.stderr) == (
        1, b"", f"run-db: {expected_code}\n".encode(),
    )
    assert snapshot(path.parent) == before


def test_retrospective_uses_fixed_approval_revisions_on_both_detached_copies(archives):
    copies, first, correction, request, items, correction_id = archives
    assert len(items) == 2
    assert all(item["citations"] and item["evidence"] for item in items)
    private_markers = (
        request.note.strip().encode(), json.dumps(request.note.strip())[1:-1].encode(),
        request.subject.encode(), request.nonce, request.nonce.hex().encode(),
    )
    for path in copies:
        before = snapshot(path.parent)
        assert set(before) == {path.name}
        for revision, candidate, expected_id, parent, outcome in (
            (0, first, first.decision_id, "", "achieved"),
            (1, correction, correction_id, first.decision_id, "incomplete"),
        ):
            expected = {
                "retrospective_accounting_view": {
                    "schema_version": "retrospective_accounting_view.v5",
                    "run_id": first.run, "revision": revision, "decision_revision": revision,
                    "settlement": json.loads(candidate.decision_body),
                    "decision_provenance": {
                        "decision_id": expected_id, "embedded_decision_id": expected_id,
                        "matches_embedded_settlement": True,
                        "json_sha256": hashlib.sha256(candidate.json_blob).hexdigest(),
                        "markdown_sha256": hashlib.sha256(candidate.markdown_blob).hexdigest(),
                    },
                    "baseline": {
                        "revision": 0, "decision_id": first.decision_id,
                        "objective_outcome": "achieved",
                    },
                },
            }
            process = _retrospective(path, first.run, revision)
            assert (process.returncode, process.stderr) == (0, b"")
            assert process.stdout.count(b"\n") == 1 and process.stdout.endswith(b"\n")
            view = json.loads(process.stdout)
            assert view == expected == load_retrospective_accounting(path, first.run, revision)
            settlement = view["retrospective_accounting_view"]["settlement"]
            assert settlement["work_items"] == items
            assert (settlement["parent"], settlement["objective_outcome"]) == (parent, outcome)
            assert all(value not in process.stdout for value in private_markers)
        assert snapshot(path.parent) == before


@pytest.mark.parametrize(("query", "revision", "status", "code"), [
    ("DELETE FROM public_reports WHERE revision=0", 0, 422, "revision_unreadable"),
    ("DELETE FROM public_reports WHERE revision=0", 1, 422, "revision_unreadable"),
    ("DELETE FROM public_reports WHERE revision=1", 1, 422, "revision_unreadable"),
    ("DELETE FROM decisions WHERE parent<>''", 1, 422, "revision_unreadable"),
    ("UPDATE decisions SET body='{}' WHERE parent=''", 1, 422, "revision_unreadable"),
    ("UPDATE runs SET current='junk'", 1, 422, "revision_unreadable"),
    ("DELETE FROM traffic_entries", 0, 422, "revision_unreadable"),
    ("UPDATE public_reports SET markdown=x'23' WHERE revision=1", 1, 422, "revision_unreadable"),
    ("UPDATE public_reports SET meta=json_set(meta,'$.run_id','other') WHERE revision=1",
     1, 409, "revision_identity_mismatch"),
    ("UPDATE archive SET version=17", 0, 422, "revision_schema_unsupported"),
    ("UPDATE runs SET version='other-mode'", 1, 422, "revision_schema_unsupported"),
    ("SELECT 1", 2, 404, "revision_not_found"),
])
def test_approval_retrospective_structural_errors_have_no_output(
    archives, tmp_path, query, revision, status, code,
):
    copies, first, _, _, _, _ = archives
    path = tmp_path / "approval.db"
    shutil.copyfile(copies[1], path)
    with closing(sqlite3.connect(path)) as db, db:
        db.execute(query)
    _assert_error(path, first.run, revision, status, code)


def test_approval_retrospective_preserves_historical_selection_after_head_damage(
    archives, tmp_path,
):
    copies, first, _, _, _, _ = archives
    path = tmp_path / "approval.db"
    shutil.copyfile(copies[1], path)
    expected = _retrospective(path, first.run, 0).stdout
    assert expected
    with closing(sqlite3.connect(path)) as db, db:
        db.execute("UPDATE runs SET current='wrong'")
        db.execute("DELETE FROM decisions WHERE parent<>''")
    before = snapshot(tmp_path)
    process = _retrospective(path, first.run, 0)
    assert (process.returncode, process.stderr, process.stdout) == (0, b"", expected)
    _assert_error(path, first.run, 1, 422, "revision_unreadable")
    assert snapshot(tmp_path) == before


@pytest.mark.parametrize(("column", "revision"), [("json", 1), ("markdown", 0)])
def test_approval_retrospective_reports_oversized_selected_or_baseline_blob(
    archives, tmp_path, column, revision,
):
    copies, first, _, _, _, _ = archives
    path = tmp_path / "approval.db"
    shutil.copyfile(copies[1], path)
    with closing(sqlite3.connect(path)) as db, db:
        db.execute(
            f"UPDATE public_reports SET {column}=zeroblob(?) WHERE revision=?",
            ((32 << 20) + 1, revision),
        )
    _assert_error(path, first.run, 1, 413, "export_too_large")


def test_approval_retrospective_keeps_offline_and_missing_revision_contract(archives, tmp_path):
    copies, first, _, _, _, _ = archives
    path = tmp_path / "approval.db"
    shutil.copyfile(copies[1], path)
    _assert_error(path, "another-run", 0, 409, "revision_identity_mismatch")
    alias = tmp_path / "aliased.db"
    alias.symlink_to(path)
    _assert_error(alias, first.run, 0, 403, "unsafe_revision_path")
    path.with_name(path.name + "-shm").write_bytes(b"keep original sidecar")
    _assert_error(path, first.run, 0, 409, "archive_not_offline")


def test_initialized_approval_retrospective_has_no_published_revision(tmp_path):
    initial = _fixture()
    _, _, _, public = _private_layout(tmp_path, initial)
    _assert_error(public / "run.sqlite3", initial.run, 0, 404, "revision_not_found")


def test_approval_retrospective_reads_selected_and_baseline_on_one_connection(
    archives, monkeypatch,
):
    from base_harness.report import approval_validation

    copies, first, _, _, _, _ = archives
    path = copies[1]
    original_connect = sqlite3.connect
    uri = path.as_uri() + "?mode=ro&immutable=1"
    opened = []

    def connect(database, **kwargs):
        if database != ":memory:":
            assert database == uri
            opened.append(database)
        return original_connect(database, **kwargs)

    # Build the schema reference outside the connection count for the source archive.
    approval_validation._baseline_tables()
    monkeypatch.setattr(sqlite3, "connect", connect)
    view = load_retrospective_accounting(path, first.run, 1)["retrospective_accounting_view"]
    assert opened == [uri]
    assert view["decision_revision"] == 1
    assert view["baseline"]["decision_id"] == first.decision_id
