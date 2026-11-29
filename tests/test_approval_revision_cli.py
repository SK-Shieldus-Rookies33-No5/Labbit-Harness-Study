import hashlib
import json
import shutil
import sqlite3
from contextlib import closing

import pytest
from test_approval_candidate import _fixture, _private_layout
from test_approval_publication_roundtrip import _build_public_copies
from test_run_db_cli import cli, snapshot

from base_harness.run_db import RunDB


@pytest.fixture(scope="module")
def published_copies(tmp_path_factory):
    return _build_public_copies(tmp_path_factory.mktemp("approval-cli"))


def _read_list(path):
    result = cli("revisions", path)
    assert (result.returncode, result.stderr) == (0, b"")
    assert result.stdout.endswith(b"\n") and result.stdout.count(b"\n") == 1
    return json.loads(result.stdout)


def test_approval_cli_lists_fixed_metadata_and_exports_original_bytes(published_copies):
    copies, first, correction, _ = published_copies
    expected = []
    for revision, candidate in enumerate((first, correction)):
        expected.append({
            **json.loads(candidate.metadata),
            "run_id": first.run,
            "revision": revision,
            "decision_id": candidate.decision_id,
            "json_sha256": hashlib.sha256(candidate.json_blob).hexdigest(),
            "markdown_sha256": hashlib.sha256(candidate.markdown_blob).hexdigest(),
        })
    for path in copies:
        before = snapshot(path.parent)
        assert set(before) == {path.name}
        archive = RunDB(path)
        published = json.loads(correction.json_blob)["settlement"]
        assert archive.outcome(first.run) == published
        assert json.loads(cli("summary", path).stdout)["objective_outcome"] == published[
            "objective_outcome"
        ]
        assert _read_list(path) == {
            "schema_version": 2, "current_revision": 1, "revisions": expected,
        }
        for candidate in (first, correction):
            for fmt, fixed in (("json", candidate.json_blob), ("md", candidate.markdown_blob)):
                result = cli("export", path, "--revision", str(candidate.revision), "--format", fmt)
                assert (result.returncode, result.stderr, result.stdout) == (0, b"", fixed)
        assert snapshot(path.parent) == before


def test_approval_cli_lists_an_initialized_archive_without_publications(tmp_path):
    _, _, private, public = _private_layout(tmp_path, _fixture())
    original = public / "run.sqlite3"
    detached = tmp_path / "detached"
    detached.mkdir()
    backup = detached / "portable.db"
    closed = detached / "closed.db"
    RunDB(original).backup(backup)
    with closing(sqlite3.connect(original)) as db:
        assert db.execute("PRAGMA wal_checkpoint(TRUNCATE)").fetchone() == (0, 0, 0)
    shutil.copyfile(original, closed)
    public.rename(tmp_path / "parked-public")
    private.parent.rename(tmp_path / "parked-private")
    before = snapshot(detached)
    for path in (backup, closed):
        assert _read_list(path) == {
            "schema_version": 2, "current_revision": None, "revisions": [],
        }
    assert snapshot(detached) == before


@pytest.mark.parametrize(("sql", "code"), [
    ("UPDATE archive SET head=NULL", "revision_unreadable"),
    ("UPDATE archive SET head=0", "revision_unreadable"),
    ("UPDATE archive SET head=2", "revision_unreadable"),
    ("DELETE FROM public_reports WHERE revision=0", "revision_unreadable"),
    ("UPDATE public_reports SET meta=json_remove(meta,'$.decision_id')", "revision_unreadable"),
    ("UPDATE public_reports SET meta=json_set(meta,'$.markdown_sha256',123)",
     "revision_unreadable"),
    ("UPDATE public_reports SET meta=json_set(meta,'$.revision',0) WHERE revision=1",
     "revision_identity_mismatch"),
    ("UPDATE public_reports SET meta=json_set(meta,'$.run_id','wrong')",
     "revision_identity_mismatch"),
    ("UPDATE public_reports SET meta='{' WHERE revision=1", "revision_unreadable"),
    ("UPDATE public_reports SET meta=(SELECT json_set(meta,'$.revision',1) FROM public_reports "
     "WHERE revision=0) WHERE revision=1", "revision_unreadable"),
    ("UPDATE archive SET version=17", "revision_schema_unsupported"),
    ("UPDATE runs SET version='other-ruleset'", "revision_schema_unsupported"),
])
@pytest.mark.parametrize("copy_index", [0, 1], ids=["closed", "backup"])
def test_approval_cli_rejects_damaged_registration(
    published_copies, tmp_path, sql, code, copy_index,
):
    copies, _, _, _ = published_copies
    path = tmp_path / "damaged.db"
    shutil.copyfile(copies[copy_index], path)
    with closing(sqlite3.connect(path)) as db, db:
        db.execute(sql)
    before = snapshot(tmp_path)
    result = cli("revisions", path)
    assert (result.returncode, result.stdout, result.stderr) == (
        1, b"", f"run-db: {code}\n".encode(),
    )
    assert snapshot(tmp_path) == before


def test_approval_cli_listing_does_not_read_reports_or_decisions(published_copies, tmp_path):
    copies, _, _, _ = published_copies
    path = tmp_path / "list-only.db"
    shutil.copyfile(copies[1], path)
    expected = _read_list(path)
    with closing(sqlite3.connect(path)) as db, db:
        db.execute("UPDATE public_reports SET json=x'7b',markdown=x'00'")
        db.execute("DELETE FROM decisions")
    before = snapshot(tmp_path)
    assert _read_list(path) == expected
    assert snapshot(tmp_path) == before


def test_approval_cli_keeps_standalone_sidecar_guard(published_copies, tmp_path):
    copies, _, _, _ = published_copies
    path = tmp_path / "with-journal.db"
    shutil.copyfile(copies[1], path)
    path.with_name(path.name + "-journal").write_bytes(b"keep journal")
    before = snapshot(tmp_path)
    result = cli("revisions", path)
    assert (result.returncode, result.stdout, result.stderr) == (
        1, b"", b"run-db: use a standalone snapshot without SQLite sidecars\n",
    )
    assert snapshot(tmp_path) == before
