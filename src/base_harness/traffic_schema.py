"""Read-only traffic schema checks for a caller-owned SQLite snapshot."""

from __future__ import annotations

import sqlite3
from contextlib import closing

from base_harness.errors import TrafficSchemaError

TRAFFIC_DB_SCHEMA_VERSION = "base-harness-traffic-sqlite-1"
TRAFFIC_DB_USER_VERSION = 1
APPROVAL_WORKFLOW_VERSION = "approval-workflow-v1"
_TRAFFIC_KEY = ("run_id", "worker_run_id", "transaction_id")
_EXPECTED_COLUMNS = frozenset(
    {
        "seq",
        "run_id",
        "intent_id",
        "worker_run_id",
        "transaction_id",
        "source",
        "created_at",
        "method",
        "url",
        "status_code",
        "record_json",
    }
)


def _verify_traffic_schema(db: sqlite3.Connection, version: int) -> dict:
    meta = db.execute(
        "SELECT value FROM main.traffic_meta WHERE key='schema_version'"
    ).fetchone()
    columns = {row[1]: row for row in db.execute("PRAGMA main.table_info(traffic_entries)")}
    if (
        version != TRAFFIC_DB_USER_VERSION
        or meta != (TRAFFIC_DB_SCHEMA_VERSION,)
        or not _EXPECTED_COLUMNS.issubset(columns)
    ):
        raise TrafficSchemaError("incompatible traffic store schema")
    return columns


def _has_seq_primary_key(columns: dict, indexes: list) -> bool:
    primary_key = [(row[1], row[2].upper()) for row in columns.values() if row[5]]
    # INTEGER PRIMARY KEY DESC creates a separate PK index and is not a rowid alias.
    return primary_key == [("seq", "INTEGER")] and not any(row[3] == "pk" for row in indexes)


def archive_uses_ruleset(db: sqlite3.Connection, *versions: str) -> bool:
    """Match the stored archive identity and ruleset in the caller's snapshot."""
    with closing(db.cursor()) as cursor:
        cursor.row_factory = None
        if cursor.execute(
            "SELECT count(*) FROM main.sqlite_schema WHERE type='table' "
            "AND name IN ('archive', 'runs')"
        ).fetchone() != (2,):
            return False
        for table, required in (("archive", ("singleton", "run")), ("runs", ("run", "version"))):
            columns = {row[1] for row in cursor.execute(f"PRAGMA main.table_info({table})")}
            if any(name not in columns and name.encode() not in columns for name in required):
                return False
        parameters = ",".join("?" for _ in versions)
        return cursor.execute(
            "SELECT 1 FROM main.archive AS a JOIN main.runs AS r ON r.run=a.run COLLATE BINARY "
            f"WHERE a.singleton=1 AND r.version COLLATE BINARY IN ({parameters}) LIMIT 1",
            versions,
        ).fetchone() is not None


def _is_approval_archive(db: sqlite3.Connection) -> bool:
    return archive_uses_ruleset(db, APPROVAL_WORKFLOW_VERSION)


def validate_approval_traffic_schema(db: sqlite3.Connection) -> bool:
    """Validate the approval traffic component in the caller's existing read snapshot."""
    if not _is_approval_archive(db):
        return False

    try:
        tables = {
            row[1] for row in db.execute("PRAGMA main.table_list")
            if row[2] == "table"
        }
        if not {"traffic_entries", "traffic_meta", "capture_script_elements"} <= tables:
            raise TrafficSchemaError("approval archive is missing required traffic tables")

        meta = {row[1]: row for row in db.execute("PRAGMA main.table_info(traffic_meta)")}
        if (
            not {"key", "value"} <= meta.keys()
            or [(row[1], row[2].upper()) for row in meta.values() if row[5]] != [("key", "TEXT")]
            or meta["value"][2].upper() != "TEXT"
            or not meta["value"][3]
        ):
            raise TrafficSchemaError("incompatible approval traffic metadata schema")
        (version,) = db.execute("PRAGMA main.user_version").fetchone()
        columns = _verify_traffic_schema(db, version)
        indexes = db.execute("PRAGMA main.index_list(traffic_entries)").fetchall()
        if not _has_seq_primary_key(columns, indexes):
            raise TrafficSchemaError("incompatible approval traffic sequence key")
        if not all(columns[column][3] for column in _TRAFFIC_KEY) or not any(
            tuple(row[2] for row in db.execute(
                "SELECT * FROM pragma_index_info(?, 'main') ORDER BY seqno", (index[1],)
            )) == _TRAFFIC_KEY
            for index in indexes if index[2] and not index[4]
        ):
            raise TrafficSchemaError("incompatible approval traffic composite key")

        scripts = {
            row[1]: row
            for row in db.execute("PRAGMA main.table_info(capture_script_elements)")
        }
        if (
            not _has_seq_primary_key(
                scripts, db.execute("PRAGMA main.index_list(capture_script_elements)").fetchall()
            )
            or "nodes" not in scripts
            or scripts["nodes"][2].upper() != "TEXT"
            or not scripts["nodes"][3]
        ):
            raise TrafficSchemaError("incompatible approval capture_script_elements schema")
    except sqlite3.DatabaseError as exc:
        if getattr(exc, "sqlite_errorcode", 0) & 0xFF in (
            sqlite3.SQLITE_BUSY, sqlite3.SQLITE_LOCKED, sqlite3.SQLITE_INTERRUPT,
        ):
            raise
        raise TrafficSchemaError("invalid approval traffic schema") from exc
    return True
