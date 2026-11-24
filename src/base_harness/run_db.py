"""Portable public run archive. Report bytes are published, never reconstructed from paths."""

from __future__ import annotations

import json
import os
import sqlite3
import tempfile
import time
from contextlib import closing, contextmanager
from contextvars import ContextVar
from datetime import UTC, datetime
from pathlib import Path

NAME = "run.sqlite3"
VERSION = 1
MAX_REPORT = 32 << 20
MAX_EVENT = 1 << 20
MAX_BACKUP = 4 << 30
_PUBLICATION = ContextVar("archive_publication", default=None)


def active_connection(path):
    active = _PUBLICATION.get()
    return active[1] if active and active[0] == Path(path).resolve() else None


@contextmanager
def publication(path):
    """Bind the terminal decision, report and finished event to one short transaction."""
    if active_connection(path) is not None:
        yield
        return
    with RunDB(path).connect(write=True) as db:
        db.execute("BEGIN IMMEDIATE")
        token = _PUBLICATION.set((Path(path).resolve(), db))
        try:
            yield
        finally:
            _PUBLICATION.reset(token)


SCHEMA = """
CREATE TABLE IF NOT EXISTS archive(
 singleton INTEGER PRIMARY KEY CHECK(singleton=1), run TEXT NOT NULL, version INTEGER NOT NULL,
 head INTEGER, started_at TEXT NOT NULL DEFAULT '', ended_at TEXT NOT NULL DEFAULT '');
CREATE TABLE IF NOT EXISTS public_reports(
 revision INTEGER PRIMARY KEY, meta TEXT NOT NULL, json BLOB NOT NULL, markdown BLOB NOT NULL);
CREATE TABLE IF NOT EXISTS public_events(seq INTEGER PRIMARY KEY, intent TEXT NOT NULL,
 event TEXT NOT NULL, body TEXT NOT NULL);
CREATE TABLE IF NOT EXISTS public_revalidation(id TEXT PRIMARY KEY, body TEXT NOT NULL);
"""
_PUBLIC_TABLES = frozenset(
    {
        "archive",
        "public_reports",
        "public_events",
        "traffic_entries",
        "traffic_meta",
        "sqlite_sequence",
        "runs",
        "decisions",
        "receipts",
        "alerts",
        "public_revalidation",
    }
)


def publish_correction(db, run, decision):
    """Advance the published report and settlement pointers in the writer's same transaction."""
    if not db.execute("SELECT 1 FROM sqlite_schema WHERE name='archive'").fetchone():
        return
    row = db.execute(
        "SELECT revision,meta,json,markdown FROM public_reports JOIN archive "
        "ON revision=head WHERE run=?",
        (run,),
    ).fetchone()
    if row is None:
        return
    n, meta_text, old_json, old_md = row
    from base_harness.redaction import sanitize_output, sanitize_output_text
    from base_harness.types import ObjectiveOutcome, objective_exit_code

    public = sanitize_output(decision)
    doc, meta = json.loads(old_json), json.loads(meta_text)
    revision = n + 1
    now = datetime.now(UTC).isoformat()
    doc.update(
        revision=revision,
        generated_at=now,
        settlement=public,
        objective_outcome=public["objective_outcome"],
        status=public["status"],
        stop_reason=public["stop_reason"],
        completed=public["objective_outcome"] == "achieved",
        exit_code=objective_exit_code(ObjectiveOutcome(public["objective_outcome"])),
    )
    doc.get("summary", {})["objective_outcome"] = public["objective_outcome"]
    meta.update(
        revision=revision,
        created_at=now,
        note="Settlement correction",
        added_snapshot_ids=[],
        binding_outcomes=[],
        vulnerability_outcomes=[],
    )
    lines = old_md.decode().splitlines()
    for i, line in enumerate(lines):
        if line.startswith("- **목표 결과:**"):
            lines[i] = f"- **목표 결과:** `{public['objective_outcome']}`"
        elif line.startswith("| 목표 결과 |"):
            lines[i] = f"| 목표 결과 | `{public['objective_outcome']}` |"
        elif line.startswith(("- **판정:**", "| 판정 |")):
            text = (
                f"`{public['id']}` · `{public['assessment']}` · "
                f"{sanitize_output_text(public['reason'])}"
            )
            lines[i] = f"- **판정:** {text}" if line.startswith("-") else f"| 판정 | {text} |"
        elif line.startswith("| 개정 번호 |"):
            lines[i] = f"| 개정 번호 | {revision} |"
    db.execute(
        "INSERT INTO public_reports VALUES(?,?,?,?)",
        (
            revision,
            json.dumps(meta),
            _bounded(json.dumps(doc, ensure_ascii=False, indent=2).encode() + b"\n", MAX_REPORT),
            _bounded(("\n".join(lines) + "\n").encode(), MAX_REPORT),
        ),
    )
    db.execute("UPDATE archive SET head=?", (revision,))


def _bounded(data, limit):
    if len(data) > limit:
        raise ValueError("public archive record exceeds size limit")
    return data


class RunDB:
    def __init__(self, path):
        self.path = Path(path)

    @contextmanager
    def connect(self, *, write=False, live=False):
        active = active_connection(self.path)
        if active is not None:
            yield active
            return
        if self.path.parent.is_symlink() or any(
            Path(str(self.path) + suffix).is_symlink()
            for suffix in ("", "-wal", "-shm", "-journal")
        ):
            raise ValueError("unsafe run database path")
        journal = Path(f"{self.path}-journal")
        if journal.exists() and journal.stat().st_size:
            from base_harness.errors import TrafficReadWait, TrafficStoreBusy
            raise TrafficStoreBusy("nonempty rollback journal present",
                                   reason=TrafficReadWait.ROLLBACK_JOURNAL_PRESENT)
        uri = self.path.resolve().as_uri() + ("?mode=rwc" if write else "?mode=ro")
        if not write and not live and not any(
            Path(str(self.path) + suffix).exists() for suffix in ("-wal","-journal")
        ):
            uri += "&immutable=1"
        with closing(sqlite3.connect(uri, timeout=5, uri=True)) as db, db:
            db.execute("PRAGMA trusted_schema=OFF")
            db.setlimit(sqlite3.SQLITE_LIMIT_LENGTH, 2 * MAX_REPORT + (2 << 20))
            yield db

    def initialize(self, run):
        active = active_connection(self.path)
        if active is not None:
            self.identity(active, run)
            return
        # Traffic owns SQLite user_version=1; archive/settlement version independently.
        with self.connect(write=True) as db:
            self._check_tables(db)
            if db.execute("PRAGMA user_version").fetchone()[0] not in (0,1):
                raise ValueError("incompatible public run database format")
            tables = {r[0] for r in db.execute("SELECT name FROM sqlite_schema WHERE type='table'")}
            if "archive" not in tables and "traffic_entries" in tables and db.execute(
                "SELECT 1 FROM traffic_entries WHERE run_id<>? LIMIT 1", (run,)
            ).fetchone():
                raise ValueError("mixed-run traffic database cannot become a public archive")
            db.execute("PRAGMA journal_mode=WAL")
            db.executescript(SCHEMA)
            db.execute(
                "INSERT OR IGNORE INTO archive(singleton,run,version) VALUES(1,?,?)", (run, VERSION)
            )
            self.identity(db, run)

    @staticmethod
    def _check_tables(db):
        if any(
            name not in _PUBLIC_TABLES
            for (name,) in db.execute("SELECT name FROM sqlite_schema WHERE type='table'")
        ):
            raise ValueError("unexpected table in public run database")

    @staticmethod
    def identity(db, run=None):
        row = db.execute("SELECT run,version FROM archive WHERE singleton=1").fetchone()
        if not row or row[1] != VERSION or (run is not None and row[0] != run):
            raise ValueError("run identity or archive version mismatch")
        return row[0]

    def run_id(self):
        with self.connect() as db:
            return self.identity(db)

    def has_traffic(self):
        with self.connect() as db:
            return bool(db.execute("SELECT 1 FROM sqlite_schema WHERE name='traffic_meta'").fetchone())

    def append_events(self, events):
        with self.connect(write=True) as db:
            if not db.in_transaction:
                db.execute("BEGIN IMMEDIATE")
            run = self.identity(db)
            for event in events:
                if event["run_id"] != run:
                    raise ValueError("wrong event run")
                if event["event"] == "worker_event":
                    worker = event.get("data", {}).get("worker_event", {})
                    event = {
                        **event,
                        "data": {
                            "worker_event": {
                                k: worker[k]
                                for k in ("seq", "event", "ts", "run_id")
                                if k in worker
                            }
                        },
                    }
                data = _bounded(json.dumps(event, ensure_ascii=False).encode(), MAX_EVENT)
                db.execute(
                    "INSERT INTO public_events VALUES(?,?,?,?)",
                    (
                        event["seq"],
                        event.get("intent_id", ""),
                        event["event"],
                        data.decode(),
                    ),
                )
                if event["event"] in ("engine_run_started", "engine_run_finished"):
                    column = "ended_at" if event["event"] == "engine_run_finished" else "started_at"
                    db.execute(f"UPDATE archive SET {column}=?", (event["ts"],))

    def events(self, run, after=0, limit=None, intent=None, round_index=None):
        with self.connect() as db:
            self.identity(db, run)
            return [
                json.loads(row[0])
                for row in db.execute(
                    "SELECT body FROM public_events WHERE seq>? AND (? IS NULL OR intent=?) "
                    "AND (? IS NULL OR json_extract(body,'$.round_index')=?) "
                    "ORDER BY seq LIMIT ?",
                    (after, intent, intent, round_index, round_index, limit if limit is not None else -1),
                )
            ]

    def publish(self, run, revision, meta, json_bytes, markdown_bytes, *, previous):
        _bounded(json_bytes, MAX_REPORT)
        _bounded(markdown_bytes, MAX_REPORT)
        if not 0 <= revision <= 9999 or meta["revision"] != revision or meta["run_id"] != run:
            raise ValueError("invalid revision metadata")
        record = _bounded(json.dumps(meta, ensure_ascii=False).encode(), MAX_EVENT)
        with self.connect(write=True) as db:
            if not db.in_transaction:
                db.execute("BEGIN IMMEDIATE")
            self.identity(db, run)
            (head,) = db.execute("SELECT head FROM archive").fetchone()
            if head != previous or (head is not None and revision != head + 1):
                raise ValueError("report head changed; revision not published")
            if db.execute("SELECT 1 FROM sqlite_schema WHERE name='runs'").fetchone():
                current = db.execute("SELECT current FROM runs WHERE run=?", (run,)).fetchone()
                if current and current[0] and (json.loads(json_bytes).get("settlement") or {}).get(
                    "id"
                ) != current[0]:
                    raise ValueError("settlement changed; report not published")
            db.execute(
                "INSERT INTO public_reports VALUES(?,?,?,?)",
                (revision, record.decode(), json_bytes, markdown_bytes),
            )
            db.execute("UPDATE archive SET head=?", (revision,))

    def publish_summary(self, result):
        """Guaranteed public receipt when a custom report hook fails or execution never starts."""
        from base_harness.redaction import sanitize_output
        from base_harness.types import to_jsonable

        run = result.run_id
        if self.history(run):
            return
        doc = sanitize_output(
            {
                "schema_version": "base-harness-export-1",
                "run_id": run,
                "status": result.status.value,
                "stop_reason": result.stop_reason.value,
                "objective_outcome": result.objective_outcome.value,
                "objective": to_jsonable(result.objective),
                "settlement": to_jsonable(result.settlement),
                "state": {"run_id": run},
                "completed": result.completed,
                "exit_code": result.exit_code,
                "vulnerabilities": [],
                "evidence_snapshots": [],
                "started_at": result.started_at,
                "ended_at": result.ended_at,
                "error": result.error,
            }
        )
        md = f"# Run {run}\n\n{doc['status']} / {doc['objective_outcome']}\n"
        self.publish(
            run,
            0,
            {
                "run_id": run,
                "revision": 0,
                "created_at": result.ended_at,
                "note": "Terminal accounting summary",
                "vulnerabilities_count": 0,
                "evidence_snapshots_count": 0,
            },
            json.dumps(doc, ensure_ascii=False).encode() + b"\n",
            md.encode(),
            previous=None,
        )

    def history(self, run):
        with self.connect() as db:
            self.identity(db, run)
            return [
                json.loads(row[0])
                for row in db.execute("SELECT meta FROM public_reports ORDER BY revision")
            ]

    def outcome(self, run):
        with self.connect() as db:
            self.identity(db,run)
            if not db.execute("SELECT 1 FROM sqlite_schema WHERE name='runs'").fetchone():
                return None
            row = db.execute("SELECT body FROM decisions JOIN runs ON current=id "
                             "WHERE runs.run=?", (run,)).fetchone()
            return json.loads(row[0]) if row else None

    def summary(self, run):
        with self.connect() as db:
            db.execute("BEGIN")
            self.identity(db,run)
            head, start, end = db.execute("SELECT head,started_at,ended_at FROM archive").fetchone()
            last, = db.execute("SELECT coalesce(max(seq),0) FROM public_events").fetchone()
            status = outcome = stop = missing = reason = None
            if db.execute("SELECT 1 FROM sqlite_schema WHERE name='runs'").fetchone():
                row = db.execute("SELECT body,criteria FROM decisions JOIN runs ON current=id "
                                 "WHERE runs.run=?", (run,)).fetchone()
                if row:
                    d = json.loads(row[0])
                    status,outcome,stop = d["status"],d["objective_outcome"],d["stop_reason"]
                    reason = d["reason"]
                    missing = sorted(key for key, state in d["validations"].items()
                                     if state == "missing")
            return dict(run_id=run,revision=head,latest_revision=head,started_at=start,
                        ended_at=end,last_event_seq=last,status=status or "running",
                        objective_outcome=outcome,stop_reason=stop,missing_criteria=missing,reason=reason)

    def traffic(self, run, worker, transaction):
        with self.connect() as db:
            self.identity(db, run)
            row = db.execute(
                "SELECT record_json FROM traffic_entries WHERE run_id=? AND "
                "worker_run_id=? AND transaction_id=?",
                (run, worker, transaction),
            ).fetchone()
            if not row:
                raise KeyError("unknown public traffic record")
            return json.loads(row[0])

    def append_revalidation(self, run, record):
        with self.connect(write=True) as db:
            self.identity(db, run)
            if run != record.get("run_id"):
                raise ValueError("wrong revalidation run")
            body = _bounded(json.dumps(record).encode(), MAX_EVENT)
            db.execute(
                "INSERT INTO public_revalidation VALUES(?,?)", (record["entry_id"], body.decode())
            )

    def revalidation(self, run):
        with self.connect() as db:
            self.identity(db, run)
            return [
                json.loads(row[0])
                for row in db.execute("SELECT body FROM public_revalidation ORDER BY rowid")
            ]

    def report(self, run, fmt, revision=None, *, limit=MAX_REPORT):
        if fmt not in ("json", "markdown"):
            raise ValueError("unknown public report format")
        with self.connect() as db:
            self.identity(db, run)
            row = db.execute(
                f"SELECT length({fmt}), CASE WHEN length({fmt})<=? THEN {fmt} END "
                "FROM public_reports WHERE revision=coalesce(?,(SELECT head FROM archive))",
                (limit, revision),
            ).fetchone()
            if row is None:
                raise KeyError("report revision not published")
            if row[1] is None:
                raise ValueError("report exceeds read limit")
            return row[1]

    def result(self, run):
        """Rehydrate only public value objects; never restore executable workers or file handles."""
        from dataclasses import fields, is_dataclass
        from enum import Enum
        from functools import cache
        from types import UnionType
        from typing import Any, get_args, get_origin, get_type_hints

        from base_harness.types import EngineRunResult

        @cache
        def hints(cls):
            return get_type_hints(cls)

        def decode(cls, raw):
            if cls is Any or raw is None:
                return raw
            if get_origin(cls) is UnionType:
                return decode(get_args(cls)[0], raw)
            if get_origin(cls) is tuple:
                return tuple(decode(get_args(cls)[0], item) for item in raw)
            if is_dataclass(cls):
                return cls(
                    **{
                        f.name: decode(hints(cls)[f.name], raw[f.name])
                        for f in fields(cls)
                        if f.name in raw
                    }
                )
            return cls(raw) if isinstance(cls, type) and issubclass(cls, Enum) else raw

        doc = json.loads(self.report(run, "json"))
        if doc["run_id"] != run:
            raise ValueError("wrong report run")
        for row in doc["state"].get("summaries", []):
            row.setdefault("final_text", "")
        doc.update(
            reports={"run_db": str(self.path)},
            exports=[],
            worker_artifacts={},
            events_path=str(self.path),
        )
        return decode(EngineRunResult, doc)

    def backup(self, destination):
        """Atomically install a consistent SQLite backup; never replace existing files."""
        destination = Path(destination)
        if destination.exists() or destination.is_symlink():
            raise FileExistsError(destination)
        with tempfile.NamedTemporaryFile(dir=destination.parent, delete=False) as tmp:
            name = tmp.name
        try:
            deadline = time.monotonic() + 60
            with self.connect(live=True) as source, closing(sqlite3.connect(name)) as target:
                source.execute("BEGIN")
                self.identity(source)
                self._check_tables(source)
                (page_size,) = source.execute("PRAGMA page_size").fetchone()

                def progress(status, left, total):
                    if time.monotonic() > deadline or page_size * total > MAX_BACKUP:
                        raise ValueError("snapshot exceeds time or size budget")

                source.backup(target, pages=128, progress=progress, sleep=0.02)
                target.execute("PRAGMA journal_mode=DELETE")
            os.link(name, destination)
            dirfd = os.open(destination.parent, os.O_DIRECTORY)
            try:
                os.fsync(dirfd)
            finally:
                os.close(dirfd)
        finally:
            Path(name).unlink(missing_ok=True)
