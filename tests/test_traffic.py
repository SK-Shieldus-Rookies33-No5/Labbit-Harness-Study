"""Tests for SQLite durable TrafficStore, redaction, immutability, concurrency, and binding."""

from __future__ import annotations

import ast
import json
import shutil
import sqlite3
from concurrent.futures import ThreadPoolExecutor
from contextlib import closing
from dataclasses import FrozenInstanceError
from pathlib import Path
from typing import Any

import pytest

from base_harness.errors import TrafficStoreBusy
from base_harness.redaction import mask_transaction_record, projected_arguments
from base_harness.tools.transactions import MASK, TransactionStore, mask_record
from base_harness.traffic import (
    TRAFFIC_DB_SCHEMA_VERSION,
    TrafficEntry,
    TrafficSchemaError,
    TrafficStore,
    TrafficStoreClosedError,
    redact_traffic_record,
)


@pytest.mark.parametrize(("worker", "scope", "expected"), [
    ("w1", None, "w1"), ("", None, "r"), ("   ", None, "r"), (" w1 ", None, " w1 "),
    ("w1", "s", "s"), ("w1", " s ", " s "),
])
def test_effective_context_scope(worker, scope, expected):
    req = {"auth_context_id": "opaque"}
    with TrafficStore(":memory:") as db:
        row = db.append(run_id="r", worker_run_id=worker, context_scope=scope,
                        record={"transaction_id": "tx", "request": req})
        assert row.record["request"] == projected_arguments(req, expected)
        assert row.worker_run_id == worker


def test_invalid_scope_preserves_pending_connection_and_rows(tmp_path):
    path = tmp_path / "traffic.db"
    with TrafficStore(path) as writer:
        writer.append(run_id="r", record={"transaction_id": "existing"})
    with TrafficStore(path, open_on_append=True) as db:
        conn = db._conn
        query = "SELECT count(*), max(seq), record_json FROM traffic_entries"
        before = tuple(conn.execute(query).fetchone())
        for scope in ("", "  ", 0, 123, True, [], ["s"]):
            for source in ("tool", "reference", "proxy"):
                for req in ({}, {"auth_context_id": "private"}):
                    message = "^context_scope must be a nonempty string or None$"
                    with pytest.raises(ValueError, match=message):
                        db.append(run_id="r", source=source, context_scope=scope,
                                  record={"transaction_id": "new", "request": req})
        for run, worker in ((" ", " "), ("r", 123)):
            with pytest.raises(ValueError):
                db.append(run_id=run, worker_run_id=worker, record={"transaction_id": "new"})
        assert db._pending_write and conn is db._conn
        assert tuple(conn.execute(query).fetchone()) == before


def _sample_record(
    tx_id: str = "tx-1",
    *,
    run_id: str = "worker-1",
    method: str = "POST",
    url: str = "http://127.0.0.1:18080/login?next=/home&token=url-secret-tok",
    status: int = 200,
    req_body: str = '{"user":"alice","password":"body-secret-pw"}',
    resp_body: str = '{"ok":true,"access_token":"resp-secret-jwt"}',
) -> dict[str, Any]:
    return {
        "schema_version": "base-harness-tx-1",
        "transaction_id": tx_id,
        "run_id": run_id,
        "request": {
            "method": method,
            "url": url,
            "headers": [
                {"name": "Authorization", "value": "Bearer header-secret-jwt"},
                {"name": "Cookie", "value": "sid=cookie-secret-val; pref=dark"},
                {"name": "X-API-Key", "value": "apikey-secret-val"},
                {"name": "Content-Type", "value": "application/json"},
                {"name": "Accept", "value": "application/json"},
            ],
            "query": [
                {"name": "next", "value": "/home", "occurrence": 0},
                {"name": "token", "value": "url-secret-tok", "occurrence": 0},
            ],
            "body": {
                "state": "captured",
                "text": req_body,
                "bytes": len(req_body),
                "truncated": False,
            },
        },
        "response": {
            "status": status,
            "reason": "OK",
            "http_version": "HTTP/1.1",
            "headers": [
                {"name": "Content-Type", "value": "application/json"},
                {"name": "Set-Cookie", "value": "sid=setcookie-secret-val; HttpOnly; Path=/"},
            ],
            "body": {
                "state": "captured",
                "text": resp_body,
                "bytes": len(resp_body),
                "truncated": False,
            },
        },
        "timing": {"duration_ms": 12, "definition": "client timing"},
        "execution": {
            "sent_at": "2026-11-17T03:00:00+00:00",
            "redirects": [],
            "error": None,
            "timeout": False,
        },
    }


def test_schema_creation_restart_retrieval_and_version_checks(tmp_path: Path) -> None:
    db_path = tmp_path / "nested" / "traffic.sqlite3"
    with TrafficStore(db_path) as store:
        entry = store.append(
            run_id="run-1",
            intent_id="intent-a",
            worker_run_id="worker-1",
            record=_sample_record("tx-1"),
            source="tool",
        )
        assert entry.seq == 1
        assert entry.run_id == "run-1"
        assert entry.intent_id == "intent-a"
        assert entry.worker_run_id == "worker-1"
        assert entry.transaction_id == "tx-1"
        assert entry.call_id == "tx-1"
        assert entry.method == "POST"
        assert entry.status_code == 200

    # Reopen after close (restart retrieval)
    with TrafficStore(db_path) as reopened:
        found = reopened.search(run_id="run-1")
        assert len(found) == 1
        assert found[0].seq == 1
        assert found[0].transaction_id == "tx-1"
        got = reopened.get(run_id="run-1", worker_run_id="worker-1", transaction_id="tx-1")
        assert got == found[0]
        second = reopened.append(
            run_id="run-1",
            intent_id="intent-b",
            worker_run_id="worker-2",
            record=_sample_record("tx-2", run_id="worker-2"),
            source="proxy",
        )
        assert second.seq == 2
        assert reopened.count(run_id="run-1") == 2

    # Verify schema metadata and query plan uses index
    raw_conn = sqlite3.connect(db_path)
    try:
        version = raw_conn.execute(
            "SELECT value FROM traffic_meta WHERE key = 'schema_version'"
        ).fetchone()
        assert version == (TRAFFIC_DB_SCHEMA_VERSION,)
        plan = raw_conn.execute(
            "EXPLAIN QUERY PLAN SELECT * FROM traffic_entries "
            "WHERE run_id = ? AND intent_id = ? ORDER BY seq",
            ("run-1", "intent-a"),
        ).fetchall()
        plan_text = " ".join(str(row) for row in plan)
        assert "INDEX" in plan_text.upper()
    finally:
        raw_conn.close()


@pytest.mark.parametrize("outcome", ["rollback", "denied", "commit"])
@pytest.mark.parametrize("shadowing", ["none", "temp_meta", "all"])
def test_schema_preparation_joins_callers_transaction(
    tmp_path: Path, outcome: str, shadowing: str
) -> None:
    from base_harness.traffic.store import prepare_traffic_schema

    path = tmp_path / "run.sqlite3"
    attached = tmp_path / "attached.sqlite3"
    with closing(sqlite3.connect(path, isolation_level=None)) as writer:
        assert writer.execute("PRAGMA journal_mode=WAL").fetchone() == ("wal",)
        writer.execute("CREATE TABLE run_identity (run_id TEXT PRIMARY KEY)")
        if shadowing == "all":
            writer.execute("ATTACH DATABASE ? AS auxiliary", (str(attached),))
        shadows = {"none": (), "temp_meta": ("temp",), "all": ("temp", "auxiliary")}[shadowing]
        extra_tables = ("traffic_entries", "capture_script_elements") if shadowing == "all" else ()
        for schema in shadows:
            writer.execute(f"PRAGMA {schema}.user_version = 42")
            writer.execute(f"CREATE TABLE {schema}.traffic_meta (key TEXT PRIMARY KEY, value TEXT)")
            writer.execute(f"INSERT INTO {schema}.traffic_meta VALUES ('owner', ?)", (schema,))
            for table in extra_tables:
                writer.execute(f"CREATE TABLE {schema}.{table} (marker TEXT)")
                writer.execute(f"INSERT INTO {schema}.{table} VALUES (?)", (schema,))
            if extra_tables:
                writer.execute(
                    f"CREATE INDEX {schema}.idx_traffic_run_seq ON traffic_entries (marker)"
                )

        def shadow_state(schema: str) -> tuple:
            return (
                writer.execute(f"PRAGMA {schema}.user_version").fetchone(),
                writer.execute(f"SELECT * FROM {schema}.sqlite_schema ORDER BY name").fetchall(),
                [
                    writer.execute(f"SELECT * FROM {schema}.{table}").fetchall()
                    for table in ("traffic_meta", *extra_tables)
                ],
            )

        before = {schema: shadow_state(schema) for schema in shadows}
        attached_before = attached.read_bytes() if shadowing == "all" else None
        writer.execute("BEGIN IMMEDIATE")
        writer.execute("INSERT INTO run_identity VALUES ('synthetic')")

        if outcome == "denied":
            # Fail after the DDL and metadata insert have run.
            def deny_version_write(action, name, value, _database, _source):
                if action == sqlite3.SQLITE_PRAGMA and name == "user_version" and value:
                    return sqlite3.SQLITE_DENY
                return sqlite3.SQLITE_OK

            writer.set_authorizer(deny_version_write)
            with pytest.raises(sqlite3.DatabaseError, match="not authorized"):
                prepare_traffic_schema(writer)
            writer.set_authorizer(None)
        else:
            prepare_traffic_schema(writer)
            assert writer.execute("PRAGMA main.user_version").fetchone() == (1,)

        assert writer.in_transaction
        assert writer.execute("PRAGMA journal_mode").fetchone() == ("wal",)
        assert writer.execute(
            "SELECT value FROM main.traffic_meta WHERE key='schema_version'"
        ).fetchone() == ("base-harness-traffic-sqlite-1",)
        assert writer.execute(
            "SELECT name FROM main.sqlite_schema WHERE type='index' AND sql IS NOT NULL "
            "AND tbl_name='traffic_entries' ORDER BY name"
        ).fetchall() == [
            ("idx_traffic_run_intent_seq",),
            ("idx_traffic_run_seq",),
            ("idx_traffic_run_source_seq",),
            ("idx_traffic_run_tx",),
            ("idx_traffic_run_worker_seq",),
        ]
        assert {schema: shadow_state(schema) for schema in shadows} == before
        with closing(sqlite3.connect(path)) as observer:
            assert observer.execute("SELECT run_id FROM run_identity").fetchall() == []
            assert observer.execute("PRAGMA user_version").fetchone() == (0,)
            assert observer.execute(
                "SELECT name FROM sqlite_schema WHERE tbl_name != 'run_identity'"
            ).fetchall() == []

        writer.execute("COMMIT" if outcome == "commit" else "ROLLBACK")
        assert {schema: shadow_state(schema) for schema in shadows} == before

    if attached_before is not None:
        assert attached.read_bytes() == attached_before

    restored = tmp_path / "restored"
    restored.mkdir()
    path = path.rename(restored / path.name)
    with closing(sqlite3.connect(path)) as reopened:
        assert reopened.execute("PRAGMA journal_mode").fetchone() == ("wal",)
        assert reopened.execute("PRAGMA user_version").fetchone() == (int(outcome == "commit"),)
        if outcome == "commit":
            assert reopened.execute("SELECT run_id FROM run_identity").fetchall() == [
                ("synthetic",)
            ]
            assert reopened.execute("SELECT count(*) FROM traffic_entries").fetchone() == (0,)
            assert reopened.execute(
                "SELECT count(*) FROM capture_script_elements"
            ).fetchone() == (0,)
        else:
            assert reopened.execute("SELECT run_id FROM run_identity").fetchall() == []
            assert reopened.execute(
                "SELECT name FROM sqlite_schema WHERE tbl_name != 'run_identity'"
            ).fetchall() == []

    if outcome == "commit":
        with TrafficStore(path, read_only=True) as reader:
            assert reader.search(run_id="synthetic") == ()


def test_schema_preparation_rejects_connection_without_transaction(tmp_path: Path) -> None:
    from base_harness.traffic.store import prepare_traffic_schema

    with closing(sqlite3.connect(tmp_path / "run.sqlite3")) as db:
        with pytest.raises(RuntimeError, match="active write transaction"):
            prepare_traffic_schema(db)
        assert db.execute("SELECT name FROM sqlite_schema").fetchall() == []
        assert db.execute("PRAGMA user_version").fetchone() == (0,)


def test_schema_preparation_rejects_bad_main_meta_with_valid_temp_meta(tmp_path: Path) -> None:
    from base_harness.traffic.store import prepare_traffic_schema

    path = tmp_path / "traffic.sqlite3"
    with TrafficStore(path):
        pass
    with closing(sqlite3.connect(path, isolation_level=None)) as db:
        db.execute("CREATE TEMP TABLE traffic_meta AS SELECT * FROM main.traffic_meta")
        db.execute("UPDATE main.traffic_meta SET value = 'unsupported-main'")
        db.execute("PRAGMA main.wal_checkpoint(TRUNCATE)")
        before = path.read_bytes()
        db.execute("BEGIN IMMEDIATE")
        with pytest.raises(TrafficSchemaError, match="unsupported-main"):
            prepare_traffic_schema(db)
        assert db.in_transaction
        assert db.execute("SELECT value FROM main.traffic_meta").fetchone() == ("unsupported-main",)
        assert db.execute("SELECT value FROM temp.traffic_meta").fetchone() == (
            "base-harness-traffic-sqlite-1",
        )
        db.execute("ROLLBACK")
    assert path.read_bytes() == before


def test_writable_open_requires_lock_before_schema_validation(tmp_path: Path) -> None:
    path = tmp_path / "traffic.sqlite3"
    with TrafficStore(path):
        pass
    with closing(sqlite3.connect(path, isolation_level=None)) as owner:
        owner.execute("PRAGMA main.user_version = 42")
        owner.execute("PRAGMA main.wal_checkpoint(TRUNCATE)")
        before = path.read_bytes()
        owner.execute("BEGIN IMMEDIATE")
        with pytest.raises(TrafficStoreBusy) as error:
            TrafficStore(path)
        cause = error.value.__cause__
        assert isinstance(cause, sqlite3.OperationalError)
        assert cause.sqlite_errorcode == sqlite3.SQLITE_BUSY
        assert owner.in_transaction
        assert path.read_bytes() == before
        owner.execute("ROLLBACK")

        with pytest.raises(TrafficSchemaError, match="unsupported SQLite user_version 42"):
            TrafficStore(path)
        assert path.read_bytes() == before
        owner.execute("PRAGMA main.user_version = 1")

    with TrafficStore(path) as store:
        assert store.search(run_id="synthetic") == ()


@pytest.mark.parametrize(
    "setup_fn",
    [
        lambda conn: conn.execute(
            "UPDATE traffic_meta SET value = 'base-harness-traffic-sqlite-999' "
            "WHERE key = 'schema_version'"
        ),
        lambda conn: conn.execute("PRAGMA user_version = 42"),
        lambda conn: conn.execute("DROP TABLE traffic_meta"),
        lambda conn: (
            conn.execute(
                "CREATE TABLE traffic_entries_bak AS SELECT seq, run_id FROM traffic_entries"
            ),
            conn.execute("DROP TABLE traffic_entries"),
            conn.execute("ALTER TABLE traffic_entries_bak RENAME TO traffic_entries"),
        ),
    ],
)
def test_schema_mismatch_or_corrupt_table_raises_traffic_schema_error(
    tmp_path: Path, setup_fn: Any
) -> None:
    db_path = tmp_path / "bad.sqlite3"
    with TrafficStore(db_path):
        pass

    conn = sqlite3.connect(db_path)
    try:
        setup_fn(conn)
        conn.commit()
    finally:
        conn.close()

    before = db_path.read_bytes()
    with pytest.raises(TrafficSchemaError):
        TrafficStore(db_path)
    assert db_path.read_bytes() == before


@pytest.mark.parametrize(
    "damage", ["seq", "desc", "unique", "partial", "script_order", "script_pk"],
)
def test_write_schema_rejects_incompatible_keys_atomically(tmp_path, damage):
    path = tmp_path / "bad.db"
    with TrafficStore(path):
        pass
    with closing(sqlite3.connect(path)) as db:
        sql, = db.execute("SELECT sql FROM sqlite_schema WHERE name='traffic_entries'").fetchone()
        db.execute("DROP TABLE traffic_entries")
        if damage in ("seq", "desc"):
            sql = sql.replace(
                "INTEGER PRIMARY KEY AUTOINCREMENT",
                "INTEGER" if damage == "seq" else "INTEGER PRIMARY KEY DESC",
            )
        elif damage in ("unique", "partial"):
            sql = sql.split("UNIQUE")[0].rstrip().rstrip(",") + ")"
        db.execute(sql)
        if damage == "partial":
            db.execute("CREATE UNIQUE INDEX partial_tx ON traffic_entries "
                       "(run_id,worker_run_id,transaction_id) WHERE seq>1")
        if damage.startswith("script"):
            db.execute("DROP TABLE capture_script_elements")
            columns = ("nodes TEXT NOT NULL, seq INTEGER PRIMARY KEY"
                       if damage == "script_order" else "seq INTEGER, nodes TEXT NOT NULL")
            db.execute(f"CREATE TABLE capture_script_elements ({columns})")
        db.execute("INSERT INTO traffic_entries(run_id,transaction_id,created_at,record_json) "
                   "VALUES('r','original','now','{}')")
        db.commit()
    before = path.read_bytes()
    with pytest.raises(TrafficSchemaError):
        TrafficStore(path)
    assert path.read_bytes() == before


def test_reservation_releases_before_send_but_survives_uncertain_dispatch(tmp_path):
    path = tmp_path / "traffic.db"
    with TrafficStore(path) as first, TrafficStore(path) as peer:
        with first._reserve_proxy("r", "w", "tx"), pytest.raises(ValueError, match="duplicate"):
            peer.append(run_id="r", worker_run_id="w", record={"transaction_id": "tx"})
        with peer._reserve_proxy("r", "w", "tx") as pending:
            pending.wire_started = True
    with TrafficStore(path) as reopened:
        with pytest.raises(ValueError, match="duplicate"), reopened._reserve_proxy("r", "w", "tx"):
            pytest.fail("a pending key must not be reused")
        assert reopened.count(run_id="r") == 0
        assert reopened.append(run_id="r", worker_run_id="other", record={"transaction_id": "tx"})


def test_append_busy_and_auxiliary_constraint_are_not_duplicates(tmp_path):
    path = tmp_path / "traffic.db"
    record = {"transaction_id": "tx", "response": {
        "status": 200, "headers": [{"name": "Content-Type", "value": "text/html"}],
        "body": {"state": "captured", "text": "<script></script>"},
    }}
    with TrafficStore(path) as store, closing(sqlite3.connect(path)) as peer:
        store._conn.execute("PRAGMA busy_timeout=25")
        peer.execute("BEGIN IMMEDIATE")
        with pytest.raises(TrafficStoreBusy):
            store.append(run_id="r", record=record, source="proxy")
        peer.execute("INSERT INTO capture_script_elements VALUES (1,'original')")
        peer.commit()
        with pytest.raises(sqlite3.IntegrityError):
            store.append(run_id="r", record=record, source="proxy")
        assert peer.execute("SELECT * FROM traffic_entries").fetchall() == []
        assert peer.execute("SELECT * FROM capture_script_elements").fetchall() == [(1, "original")]
        peer.execute("DELETE FROM capture_script_elements")
        peer.commit()
        assert store.append(run_id="r", record=record, source="proxy").seq == 1
    target = tmp_path / "detached" / "traffic.db"
    target.parent.mkdir()
    shutil.copyfile(path, target)
    with TrafficStore(target, read_only=True) as restored:
        assert [(e.seq, e.transaction_id) for e in restored.search(run_id="r")] == [(1, "tx")]
        seq, nodes = restored._conn.execute(
            "SELECT seq,nodes FROM capture_script_elements"
        ).fetchone()
        assert seq == 1
        assert json.loads(nodes) == [{"kind": "inline", "line": 1, "column": 0}]


def test_corrupt_non_sqlite_file_raises_traffic_schema_error(tmp_path: Path) -> None:
    bad_file = tmp_path / "corrupt.sqlite3"
    bad_file.write_bytes(b"not a valid sqlite database file at all")
    with pytest.raises(TrafficSchemaError):
        TrafficStore(bad_file)


def test_redaction_before_persistence_removes_all_url_header_and_body_secrets(
    tmp_path: Path,
) -> None:
    db_path = tmp_path / "redacted.sqlite3"
    raw = _sample_record(
        "tx-sec",
        url="http://bob:userinfo-secret-777@127.0.0.1:18080/auth;jsessionid=path-sess-555?ok=1&api_key=query-api-888&token=url-secret-tok",
        req_body='{"username":"bob","password":"body-secret-pw","nested":{"clientSecret":"nested-sec-111"}}',
        resp_body=(
            "echo header-secret-jwt cookie-secret-val url-secret-tok "
            "Authorization: Bearer inline-bearer-222\n"
            "Set-Cookie: auth=inline-sc-333; Secure\n"
            "https://alice:inline-pass-444@127.0.0.1:18080/cb?secret=inline-q-666"
        ),
    )
    raw["execution"]["error"] = "failed with Bearer err-tok-999 at http://u:err-pw-123@127.0.0.1/x?token=err-q-456"

    with TrafficStore(db_path) as store:
        entry = store.append(
            run_id="run-sec",
            intent_id="intent-sec",
            worker_run_id="w-sec",
            record=raw,
        )

    # Caller input must remain unmutated
    assert "userinfo-secret-777" in raw["request"]["url"]
    assert raw["request"]["headers"][0]["value"] == "Bearer header-secret-jwt"

    rec = entry.record
    assert rec["request"]["url"] == (
        f"http://{MASK}@127.0.0.1:18080/auth;jsessionid={MASK}"
        f"?ok=1&api_key={MASK}&token={MASK}"
    )
    assert rec["request"]["query"] == (
        {"name": "next", "value": "/home", "occurrence": 0},
        {"name": "token", "value": MASK, "occurrence": 0},
    )
    req_headers = {h["name"]: h["value"] for h in rec["request"]["headers"]}
    assert req_headers["Authorization"] == MASK
    assert req_headers["Cookie"] == MASK
    assert req_headers["X-API-Key"] == MASK
    assert req_headers["Accept"] == "application/json"

    resp_headers = {h["name"]: h["value"] for h in rec["response"]["headers"]}
    assert resp_headers["Set-Cookie"] == f"sid={MASK}; HttpOnly; Path=/"

    # Form-urlencoded body masking check too
    form_rec = redact_traffic_record(
        {
            "transaction_id": "tx-form",
            "request": {
                "method": "POST",
                "url": "http://127.0.0.1/login",
                "headers": [{"name": "Content-Type", "value": "application/x-www-form-urlencoded"}],
                "body": {"state": "captured", "text": "user=bob&password=form-pw-123&next=/"},
            },
            "response": None,
        }
    )
    assert form_rec["request"]["body"]["text"] == f"user=bob&password={MASK}&next=/"

    # Verify raw sqlite file on disk contains none of the plaintext secrets
    raw_conn = sqlite3.connect(db_path)
    try:
        stored_row = raw_conn.execute(
            "SELECT url, record_json FROM traffic_entries WHERE transaction_id = 'tx-sec'"
        ).fetchone()
        assert stored_row is not None
        disk_text = f"{stored_row[0]}\n{stored_row[1]}"
    finally:
        raw_conn.close()

    for secret in (
        "userinfo-secret-777",
        "path-sess-555",
        "query-api-888",
        "url-secret-tok",
        "header-secret-jwt",
        "cookie-secret-val",
        "apikey-secret-val",
        "setcookie-secret-val",
        "body-secret-pw",
        "nested-sec-111",
        "inline-bearer-222",
        "inline-sc-333",
        "inline-pass-444",
        "inline-q-666",
        "err-tok-999",
        "err-pw-123",
        "err-q-456",
    ):
        assert secret not in disk_text
    assert "bob" in disk_text


def test_body_bounding_truncates_utf8_safely_before_persistence(tmp_path: Path) -> None:
    db_path = tmp_path / "bounded.sqlite3"
    big_text = "가" * 50  # 150 UTF-8 bytes
    rec = _sample_record("tx-big", req_body="x" * 40, resp_body=big_text)
    with TrafficStore(db_path, max_body_bytes=32) as store:
        entry = store.append(run_id="r1", intent_id="i1", worker_run_id="w1", record=rec)
    req_body = entry.record["request"]["body"]
    resp_body = entry.record["response"]["body"]
    assert req_body["truncated"] is True
    assert req_body["bytes"] == 32
    assert len(req_body["text"]) == 32
    assert resp_body["truncated"] is True
    assert resp_body["bytes"] <= 32
    assert len(resp_body["text"].encode("utf-8")) == resp_body["bytes"]


def test_scoped_bounded_search_isolation_and_immutability(tmp_path: Path) -> None:
    db_path = tmp_path / "search.sqlite3"
    with TrafficStore(db_path, max_search_limit=5) as store:
        for i in range(4):
            store.append(
                run_id="run-a",
                intent_id="int-1" if i < 2 else "int-2",
                worker_run_id="w-1" if i % 2 == 0 else "w-2",
                record=_sample_record(
                    f"tx-{i}",
                    method="GET" if i < 2 else "POST",
                    url=f"http://127.0.0.1/items/{i}",
                    status=200 if i != 3 else 404,
                ),
                source="tool" if i < 3 else "proxy",
            )
        store.append(
            run_id="run-b",
            intent_id="int-1",
            worker_run_id="w-1",
            record=_sample_record("tx-0", url="http://127.0.0.1/other"),
        )

        # run_id is mandatory
        with pytest.raises(ValueError):
            store.search(run_id="")
        with pytest.raises(ValueError):
            store.search(run_id="run-a", limit=0)
        with pytest.raises(ValueError):
            store.search(run_id="run-a", limit=6)
        with pytest.raises(ValueError):
            store.search(run_id="run-a", offset=-1)

        # Isolation across runs
        run_b_entries = store.search(run_id="run-b")
        assert len(run_b_entries) == 1
        assert run_b_entries[0].url == "http://127.0.0.1/other"

        # Scoped filters + pagination
        assert [e.transaction_id for e in store.search(run_id="run-a", intent_id="int-1")] == [
            "tx-0",
            "tx-1",
        ]
        assert [e.transaction_id for e in store.search(run_id="run-a", worker_run_id="w-2")] == [
            "tx-1",
            "tx-3",
        ]
        assert [e.transaction_id for e in store.search(run_id="run-a", source="proxy")] == ["tx-3"]
        assert [e.transaction_id for e in store.search(run_id="run-a", status_code=404)] == ["tx-3"]
        assert [e.transaction_id for e in store.search(run_id="run-a", limit=2, offset=1)] == [
            "tx-1",
            "tx-2",
        ]

        # Immutability of returned TrafficEntry and nested record
        entry = run_b_entries[0]
        assert isinstance(entry, TrafficEntry)
        with pytest.raises(FrozenInstanceError):
            entry.run_id = "tampered"  # type: ignore[misc]
        with pytest.raises(TypeError):
            entry.record["request"]["url"] = "http://evil"  # type: ignore[index]
        assert isinstance(entry.record["request"]["headers"], tuple)


def test_atomic_uniqueness_and_get_semantics(tmp_path: Path) -> None:
    db_path = tmp_path / "unique.sqlite3"
    with TrafficStore(db_path) as store:
        store.append(
            run_id="run-1",
            intent_id="i1",
            worker_run_id="w1",
            record=_sample_record("c1", url="http://127.0.0.1/first"),
        )
        # Same transaction_id in a different worker of the same run is allowed
        store.append(
            run_id="run-1",
            intent_id="i2",
            worker_run_id="w2",
            record=_sample_record("c1", url="http://127.0.0.1/second"),
        )
        # Duplicate within same (run_id, worker_run_id, transaction_id) fails atomically
        with pytest.raises(ValueError, match="duplicate"):
            store.append(
                run_id="run-1",
                intent_id="i1",
                worker_run_id="w1",
                record=_sample_record("c1", url="http://127.0.0.1/overwrite"),
            )

        first_entry = store.get(run_id="run-1", worker_run_id="w1", transaction_id="c1")
        second_entry = store.get(run_id="run-1", worker_run_id="w2", transaction_id="c1")
        assert first_entry is not None and first_entry.url.endswith("/first")
        assert second_entry is not None and second_entry.url.endswith("/second")
        with pytest.raises(ValueError, match="multiple workers"):
            store.get(run_id="run-1", transaction_id="c1")

    with pytest.raises(TrafficStoreClosedError):
        store.search(run_id="run-1")
    with pytest.raises(TrafficStoreClosedError):
        store.append(run_id="run-1", record=_sample_record("c2"))
    # close() is idempotent
    store.close()


def test_concurrent_append_and_search_thread_safety(tmp_path: Path) -> None:
    db_path = tmp_path / "concurrent.sqlite3"
    with TrafficStore(db_path, max_search_limit=500) as store:
        def writer(worker_idx: int) -> None:
            for item_idx in range(15):
                store.append(
                    run_id=f"run-{worker_idx % 2}",
                    intent_id=f"intent-{worker_idx}",
                    worker_run_id=f"worker-{worker_idx}",
                    record=_sample_record(f"tx-{item_idx}"),
                )
                store.search(run_id=f"run-{worker_idx % 2}", limit=20)

        with ThreadPoolExecutor(max_workers=6) as pool:
            list(pool.map(writer, range(6)))

        assert store.count(run_id="run-0") == 45
        assert store.count(run_id="run-1") == 45

        # Concurrent duplicate race allows exactly one winner
        def race_dup(idx: int) -> bool:
            try:
                store.append(
                    run_id="race-run",
                    intent_id="race",
                    worker_run_id="race-w",
                    record=_sample_record("same-tx", url=f"http://127.0.0.1/{idx}"),
                )
                return True
            except ValueError:
                return False

        with ThreadPoolExecutor(max_workers=6) as pool:
            outcomes = list(pool.map(race_dup, range(6)))
        assert outcomes.count(True) == 1
        assert outcomes.count(False) == 5


def test_transaction_store_backwards_compat_and_durable_bind_worker(tmp_path: Path) -> None:
    # Backwards-compatible default without durable sink
    plain_store = TransactionStore()
    plain_rec = _sample_record("t1")
    plain_store.add("w1", plain_rec)
    assert plain_store.get("w1", "t1") is plain_rec
    assert mask_record({"transaction_id": "x", "response": None}) == {
        "transaction_id": "x",
        "response": None,
    }

    # Durable sink integration with bind_worker -> discard -> restart persistence
    db_path = tmp_path / "tx_durable.sqlite3"
    with TrafficStore(db_path) as traffic:
        tx_store = TransactionStore(durable_sink=traffic)
        tx_store.bind_worker("worker-run-1", "parent-run-1", "intent-headers")
        # Conflicting rebind rejected
        with pytest.raises(ValueError, match="already bound"):
            tx_store.bind_worker("worker-run-1", "parent-run-2", "other")

        raw = _sample_record("call-1", run_id="worker-run-1")
        tx_store.add("worker-run-1", raw)

        # Worker retains raw unmasked evidence locally before discard
        local = tx_store.get("worker-run-1", "call-1")
        assert local is not None
        assert local["request"]["headers"][0]["value"] == "Bearer header-secret-jwt"

        # Unbind and discard local worker state
        tx_store.unbind("worker-run-1")
        tx_store.discard("worker-run-1")
        assert tx_store.get("worker-run-1", "call-1") is None
        assert tx_store.get_worker_binding("worker-run-1") is None

        # Duplicate against durable store leaves TransactionStore clean
        with tx_store.worker_binding("worker-run-1", "parent-run-1", "intent-headers"):
            with pytest.raises(ValueError, match="duplicate"):
                tx_store.add("worker-run-1", _sample_record("call-1", run_id="worker-run-1"))
            assert tx_store.get("worker-run-1", "call-1") is None

        # Pre-captured proxy entry under same correlation key is NOT duplicated by add()
        traffic.append(
            run_id="parent-run-1",
            intent_id="intent-proxy",
            worker_run_id="worker-run-2",
            record=_sample_record("call-proxy", run_id="worker-run-2"),
            source="proxy",
        )
        with tx_store.worker_binding("worker-run-2", "parent-run-1", "intent-proxy"):
            raw_proxy_rec = _sample_record("call-proxy", run_id="worker-run-2")
            tx_store.add("worker-run-2", raw_proxy_rec)
            assert tx_store.get("worker-run-2", "call-proxy") is raw_proxy_rec
            assert traffic.count(run_id="parent-run-1", worker_run_id="worker-run-2") == 1
        tx_store.discard("worker-run-2")

    # After restart, masked durable entry persists under parent_run_id + intent_id + worker_run_id
    with TrafficStore(db_path) as reopened:
        entries = reopened.search(run_id="parent-run-1")
        assert len(entries) == 2
        entry = entries[0]
        assert entry.intent_id == "intent-headers"
        assert entry.worker_run_id == "worker-run-1"
        assert entry.transaction_id == "call-1"
        assert entry.source == "tool"
        assert entry.record["request"]["headers"][0]["value"] == MASK
        assert "header-secret-jwt" not in str(entry.record)
        assert entries[1].source == "proxy"
        assert mask_transaction_record({"transaction_id": "x", "response": None}) == {
            "transaction_id": "x",
            "response": None,
        }


def test_traffic_and_redaction_respect_architecture_boundaries() -> None:
    src_root = Path(__file__).resolve().parent.parent / "src" / "base_harness"
    traffic_dir = src_root / "traffic"
    shared = {
        "types", "protocols", "errors", "config", "redaction", "sqlite_snapshot",
        "capture_generation",
    }

    # Shared redaction module must itself depend only on SHARED
    redaction_text = (src_root / "redaction.py").read_text(encoding="utf-8")
    assert "os.environ" not in redaction_text
    for node in ast.walk(ast.parse(redaction_text)):
        if isinstance(node, ast.ImportFrom) and node.level == 0 and node.module:
            parts = node.module.split(".")
            if parts[0] == "base_harness" and len(parts) > 1:
                assert parts[1] in shared

    for path in traffic_dir.rglob("*.py"):
        text = path.read_text(encoding="utf-8")
        assert "os.environ" not in text
        found: set[str] = set()
        for node in ast.walk(ast.parse(text)):
            if isinstance(node, ast.ImportFrom) and node.level == 0 and node.module:
                parts = node.module.split(".")
                if parts[0] == "base_harness" and len(parts) > 1:
                    found.add(parts[1])
            elif isinstance(node, ast.Import):
                for alias in node.names:
                    parts = alias.name.split(".")
                    if parts[0] == "base_harness" and len(parts) > 1:
                        found.add(parts[1])
        illegal = found - shared - {"traffic"}
        if path == traffic_dir / "store.py":
            illegal.discard("sqlite_snapshot")
            illegal.discard("traffic_schema")
        assert not illegal, f"{path.name} imports {sorted(illegal)}"
