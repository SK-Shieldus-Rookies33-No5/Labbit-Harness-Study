"""Exercise the caller-owned schema boundary with synthetic SQLite fixtures."""

import hashlib
import sqlite3
from contextlib import closing

import pytest

from base_harness.run_db import RunDB
from base_harness.traffic import TrafficStore
from base_harness.traffic.store import prepare_traffic_schema

RUN = "synthetic"
CRITERIA = b'{"goal":"synthetic fixture"}'
CRITERIA_HASH = hashlib.sha256(CRITERIA).hexdigest()
APPROVAL_VERSION = "approval-workflow-v1"


def write_fixture_rows(db):
    # Only test fixtures manufacture an approval marker. Production registration
    # must verify private ownership and protect the published write boundaries.
    db.execute("INSERT INTO main.archive(singleton,run,version) VALUES (1,?,1)", (RUN,))
    db.execute(
        "INSERT INTO main.runs(run,criteria,criteria_hash,version) VALUES (?,?,?,?)",
        (RUN, CRITERIA.decode(), CRITERIA_HASH, APPROVAL_VERSION),
    )


def test_public_schema_commits_with_run_and_traffic_in_one_transaction(tmp_path):
    source = tmp_path / "source"
    source.mkdir()
    archive = RunDB(source / "run.sqlite3")
    destination = tmp_path / "backup.sqlite3"
    with closing(sqlite3.connect(archive.path)) as db, closing(
        sqlite3.connect(archive.path)
    ) as reader:
        assert db.execute("PRAGMA main.journal_mode=WAL").fetchone() == ("wal",)
        with db:
            db.execute("BEGIN IMMEDIATE")
            db.execute("CREATE TEMP TABLE runs(temp_value TEXT)")
            RunDB.prepare_public_schema(db)
            write_fixture_rows(db)
            prepare_traffic_schema(db)
            assert db.in_transaction
            assert reader.execute("SELECT name FROM main.sqlite_schema").fetchall() == []
            assert reader.execute("PRAGMA main.user_version").fetchone() == (0,)
        assert reader.execute("SELECT run FROM main.archive").fetchall() == [(RUN,)]
        assert reader.execute("PRAGMA main.user_version").fetchone() == (1,)
        assert db.execute("PRAGMA temp.table_info(runs)").fetchone()[1] == "temp_value"
        archive.backup(destination)

    archive.path.rename(tmp_path / "detached.sqlite3")
    assert list(source.iterdir()) == []
    for path in (destination, tmp_path / "detached.sqlite3"):
        before = path.read_bytes()
        restored = RunDB(path)
        assert restored.run_id() == RUN
        with restored.connect() as db:
            assert db.execute("SELECT run,version,head FROM archive").fetchall() == [(RUN, 1, None)]
            assert db.execute(
                "SELECT run,version,CAST(criteria AS BLOB),criteria_hash,current,cutoff FROM runs"
            ).fetchall() == [(RUN, APPROVAL_VERSION, CRITERIA, CRITERIA_HASH, None, None)]
            for table in (
                "decisions", "public_reports", "traffic_entries", "capture_script_elements",
            ):
                assert db.execute(f"SELECT count(*) FROM {table}").fetchone() == (0,)
        with pytest.raises(KeyError, match="not published"):
            restored.report(RUN, "json")
        with TrafficStore(path, read_only=True) as traffic:
            assert traffic.search(run_id=RUN) == ()
        assert path.read_bytes() == before
    assert {path.name for path in tmp_path.iterdir()} == {
        "source", "backup.sqlite3", "detached.sqlite3",
    }


def test_public_schema_rolls_back_when_final_traffic_version_write_fails(tmp_path):
    path = tmp_path / "run.sqlite3"

    def deny_version(action, arg1, arg2, schema, _trigger):
        if (action, arg1, arg2, schema) == (sqlite3.SQLITE_PRAGMA, "user_version", "1", "main"):
            return sqlite3.SQLITE_DENY
        return sqlite3.SQLITE_OK

    with closing(sqlite3.connect(path)) as db:
        assert db.execute("PRAGMA main.journal_mode=WAL").fetchone() == ("wal",)
        with pytest.raises(sqlite3.DatabaseError, match="not authorized"), db:
            db.execute("BEGIN IMMEDIATE")
            RunDB.prepare_public_schema(db)
            write_fixture_rows(db)
            db.set_authorizer(deny_version)
            try:
                prepare_traffic_schema(db)
            except sqlite3.DatabaseError:
                assert db.in_transaction
                assert db.execute("SELECT run FROM main.runs").fetchall() == [(RUN,)]
                assert db.execute("SELECT value FROM main.traffic_meta").fetchone() is not None
                raise

    moved = path.rename(tmp_path / "detached.sqlite3")
    with RunDB(moved).connect() as db:
        assert db.execute("SELECT name FROM main.sqlite_schema").fetchall() == []
        assert db.execute("PRAGMA main.user_version").fetchone() == (0,)
    assert moved.read_bytes()[18:20] == b"\x02\x02"
    assert list(tmp_path.iterdir()) == [moved]


@pytest.mark.parametrize("existing", ["v2", "version_only", "view_only"])
def test_public_schema_rejects_nonempty_main_without_file_changes(tmp_path, existing):
    archive = RunDB(tmp_path / "run.sqlite3")
    if existing == "v2":
        archive.initialize(RUN)
    with closing(sqlite3.connect(archive.path)) as db:
        assert db.execute("PRAGMA main.journal_mode=WAL").fetchone() == ("wal",)
        with db:
            if existing == "version_only":
                db.execute("PRAGMA main.user_version=1")
            elif existing == "view_only":
                db.execute("CREATE VIEW main.legacy AS SELECT 1")

        def files():
            return {path.name: path.read_bytes() for path in tmp_path.iterdir()}

        db.execute("BEGIN IMMEDIATE")
        original = files()
        with pytest.raises(ValueError, match="empty main"):
            RunDB.prepare_public_schema(db)
        assert db.in_transaction
        assert files() == original
        db.rollback()


def test_public_schema_requires_callers_transaction(tmp_path):
    path = tmp_path / "run.sqlite3"
    with closing(sqlite3.connect(path)) as db:
        with pytest.raises(RuntimeError, match="active write transaction"):
            RunDB.prepare_public_schema(db)
        assert not db.in_transaction
    assert path.read_bytes() == b""


@pytest.mark.parametrize("factory", [sqlite3.Row, lambda cursor, row: {"value": row[0]}])
def test_prepare_public_schema_preserves_caller_row_factory(factory):
    with closing(sqlite3.connect(":memory:")) as db:
        db.row_factory = factory
        db.execute("BEGIN IMMEDIATE")
        RunDB.prepare_public_schema(db)
        assert db.row_factory is factory
        assert db.in_transaction
        db.rollback()
        assert db.execute("SELECT name FROM main.sqlite_schema").fetchall() == []
