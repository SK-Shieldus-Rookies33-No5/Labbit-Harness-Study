"""Portable public run archive. Report bytes are published, never reconstructed from paths."""

from __future__ import annotations

import base64
import errno
import hmac
import json
import os
import re
import sqlite3
import stat
import struct
import tempfile
import time
from contextlib import closing, contextmanager, nullcontext, suppress
from contextvars import ContextVar
from dataclasses import dataclass
from datetime import UTC, datetime
from pathlib import Path

from base_harness.errors import (
    RevisionReadError,
    RunStoreUnreadable,
    TrafficReadWait,
    TrafficSchemaError,
    TrafficStoreBusy,
)
from base_harness.public_result_codec import _decode_public_run_result, _validate_json_assurance
from base_harness.settlement import (
    CONTRACT_CATALOG_SQL,
    CONTRACT_SNAPSHOT_SQL,
    REVIEWED_EVIDENCE_VERSION,
    REVIEWED_RUNS_SCHEMA,
    SETTLEMENT_SCHEMA_STATEMENTS,
    IntegrityError,
    settled_objective_outcome,
    unverified_guarded_rules,
)
from base_harness.settlement import (
    VERSION as V2_RULESET,
)
from base_harness.sqlite_snapshot import copy_wal_snapshot
from base_harness.traffic_schema import (
    APPROVAL_WORKFLOW_VERSION,
    _verify_traffic_schema,
    archive_uses_ruleset,
    validate_approval_traffic_schema,
)

NAME = "run.sqlite3"
VERSION = 1
MAX_REPORT = 128 << 20
MAX_EVENT = 1 << 20
_SQLITE_WAIT_SECONDS = 5.0
MAX_BACKUP = 4 << 30
_PUBLICATION = ContextVar("archive_publication", default=None)


# Capture the reader's primitives before instrumentation can wrap os.open.
REVISION_DIRECTORY_READ_SUPPORTED = (
    all(hasattr(os, flag) for flag in ("O_DIRECTORY", "O_NOFOLLOW", "O_NONBLOCK"))
    and os.open in os.supports_dir_fd
)


def sqlite_revision_ruleset(db, *, expected_run=None):
    """Resolve an explicit ruleset, preserving archives without the legacy column."""
    columns = {row[1] for row in db.execute("PRAGMA main.table_info(runs)")}
    if not {"run", "version"} <= columns:
        return None
    if expected_run is not None and db.execute(
        "SELECT 1 FROM main.runs WHERE run IS NOT ? COLLATE BINARY LIMIT 1", (expected_run,),
    ).fetchone():
        raise RevisionReadError(409, "revision_identity_mismatch")
    row = db.execute(
        "SELECT r.version FROM main.archive AS a JOIN main.runs AS r "
        "ON r.run=a.run COLLATE BINARY WHERE a.singleton=1",
    ).fetchone()
    if row is not None:
        if expected_run is not None and not isinstance(row[0], str):
            raise RevisionReadError(422, "revision_schema_unsupported")
        return row[0]
    if db.execute(
        "SELECT 1 FROM main.runs WHERE version=? LIMIT 1", (APPROVAL_WORKFLOW_VERSION,),
    ).fetchone():
        raise RevisionReadError(422, "revision_unreadable")
    return None


def archive_revision_head(db, run):
    row = db.execute("SELECT run,version,head FROM main.archive WHERE singleton=1").fetchone()
    if row is None:
        raise RevisionReadError(422, "revision_unreadable")
    owner, version, head = row
    if run is not None and owner != run:
        raise RevisionReadError(409, "revision_identity_mismatch")
    if type(version) is not int or version != VERSION:
        raise RevisionReadError(422, "revision_schema_unsupported")
    if not isinstance(owner, str) or not owner or (
        head is not None and (type(head) is not int or not 0 <= head <= 9999)
    ):
        raise RevisionReadError(422, "revision_unreadable")
    return owner, head


def check_unpublished_approval(db, run):
    pointers = db.execute("SELECT current,cutoff FROM main.runs WHERE run=?", (run,))
    if pointers.fetchone() != (None, None) or any(
        db.execute(f"SELECT 1 FROM main.{table} LIMIT 1").fetchone()
        for table in ("public_reports", "decisions")
    ):
        raise RevisionReadError(422, "revision_unreadable")


_VERDICT_KEYS = ("id", "assessment", "objective_outcome")


def validate_published_verdict(fmt, content, decision):
    """Reject a v2 publication whose stated verdict differs from its settlement.

    Fields an earlier writer omitted stay optional; every verdict the bytes state must
    equal the public decision that ``RunDB.result`` selected for that revision.
    """
    from base_harness.types import ObjectiveOutcome

    if not isinstance(decision, dict):
        raise ValueError("publication settlement unavailable")
    outcome = ObjectiveOutcome(decision["objective_outcome"])
    if fmt == "json":
        _validate_json_verdict(json.loads(content), decision, outcome)
    elif fmt == "markdown":
        _validate_markdown_verdict(content, decision, outcome)
    else:
        raise ValueError("unsupported publication format")


def _validate_json_verdict(doc, decision, outcome):
    from base_harness.types import ObjectiveOutcome, objective_exit_code

    if not isinstance(doc, dict):
        raise ValueError("invalid publication JSON")
    expected = {
        "objective_outcome": outcome.value,
        "exit_code": objective_exit_code(outcome),
        "completed": outcome is ObjectiveOutcome.ACHIEVED,
    }
    for key, value in expected.items():
        if key in doc and (type(doc[key]) is not type(value) or doc[key] != value):
            raise ValueError(f"publication {key} does not match the settlement")
    summary = doc.get("summary")
    if isinstance(summary, dict) and "objective_outcome" in summary and (
        summary["objective_outcome"] != outcome.value
    ):
        raise ValueError("publication summary outcome does not match the settlement")
    if "settlement" in doc:
        embedded = doc["settlement"]
        if not isinstance(embedded, dict) or any(
            embedded.get(key) != decision.get(key) for key in _VERDICT_KEYS
        ):
            raise ValueError("embedded settlement does not match the selected decision")
    # Wherever the selected verdict is verified, so is the assurance data stated beside it.
    _validate_json_assurance(doc)


def _validate_run_policy(db, doc, revision):
    """One frozen policy per run: a revision cannot state another policy than the earliest
    revision the archive holds (0 for an engine run, 1 for a reporter-only archive).

    Covers a changed policy (other reserved families), a policy added to a run published
    without one, and a policy dropped from a tier-aware run."""
    row = db.execute(
        "SELECT json FROM public_reports WHERE revision<? ORDER BY revision ASC LIMIT 1",
        (revision,),
    ).fetchone()
    if row is None:
        return
    try:
        first = json.loads(row[0])
    except ValueError:
        first = None
    initial = first.get("assurance_policy") if isinstance(first, dict) else None
    current = doc.get("assurance_policy") if isinstance(doc, dict) else None
    if initial != current:
        raise ValueError("assurance policy differs from the policy the run was published with")


def _validate_markdown_verdict(content, decision, outcome):
    from base_harness.publication_fields import (
        _V2_CORRECTION_FOOTER,
        decision_anchor,
        decision_header_lines,
        decision_row_matches,
    )
    from base_harness.types import objective_exit_code

    raw = content.decode("utf-8").splitlines()
    seen = set()
    for _, line in decision_header_lines(raw):
        anchor = decision_anchor(line)
        if anchor is None:
            continue
        field, prefix, suffix = anchor
        if field in seen:
            raise ValueError("duplicate Markdown decision row")
        seen.add(field)
        if field == "outcome":
            valid = decision_row_matches(line, anchor, decision, None)
        else:
            # Writers escape the reason differently; the decision ID and assessment are fixed.
            head = f"{prefix} `{decision['id']}` · `{decision['assessment']}` · "
            row = line.lstrip(" \t")
            valid = row.startswith(head) and row.endswith(suffix)
        if not valid:
            raise ValueError("Markdown decision header does not match the settlement")
    # Same trailing block that validate_v2_publication_markdown recognizes.
    if _V2_CORRECTION_FOOTER.fullmatch("\n".join(raw[-7:]) + "\n") is not None:
        footer = raw[-4:-1]
        expected = [
            f"- 이전 판정: `{decision.get('parent')}`",
            f"- 정정 판정: `{decision['id']}` · `{outcome.value}`",
            f"- 종료 코드: `{objective_exit_code(outcome)}`",
        ]
        if footer != expected:
            raise ValueError("Markdown correction footer does not match the settlement")


def validate_revision_traffic_schema(db):
    try:
        validate_approval_traffic_schema(db)
    except TrafficSchemaError as exc:
        raise RevisionReadError(422, "revision_unreadable") from exc


def verified_revision_decision(
    db: sqlite3.Connection,
    run: str,
    revision: int,
    head: int,
    ruleset: str | None,
    report_doc: dict,
    *,
    embedded_required: bool = False,
    allow_id_only: bool = False,
) -> dict | None:
    """Read the unprojected v2 decision from the caller's publication snapshot.

    A publication without a ledger has no decision. With a ledger, only the head
    may omit its embedded decision when the caller permits that legacy format.
    """
    from base_harness.redaction import sanitize_output
    from base_harness.revision_json import _decode_json, _json_equal
    from base_harness.types import EngineStopReason, ObjectiveOutcome, RunLifecycleStatus

    tables = {
        name
        for (name,) in db.execute(
            "SELECT name FROM main.sqlite_schema WHERE type='table' "
            "AND name IN ('runs','decisions','receipts','alerts')"
        )
    }
    embedded = report_doc.get("settlement")
    if not tables and ruleset is None and embedded is None:
        return None
    if not {"runs", "decisions"} <= tables:
        raise RevisionReadError(422, "revision_unreadable")

    embedded_id = None
    if "settlement" in report_doc:
        if not isinstance(embedded, dict):
            raise RevisionReadError(422, "revision_unreadable")
        embedded_id = embedded.get("id")
        if not isinstance(embedded_id, str) or not embedded_id:
            raise RevisionReadError(422, "revision_unreadable")
    elif embedded_required or revision != head:
        raise RevisionReadError(422, "revision_unreadable")

    pointer = "current" if revision == head else "NULL"
    owners = db.execute(f"SELECT run, {pointer} FROM main.runs LIMIT 2").fetchall()
    if not owners:
        raise RevisionReadError(422, "revision_unreadable")
    if len(owners) != 1 or owners[0][0] != run:
        raise RevisionReadError(409, "revision_identity_mismatch")
    key = owners[0][1] if revision == head else embedded_id
    if not isinstance(key, str) or not key or (embedded_id is not None and key != embedded_id):
        raise RevisionReadError(422, "revision_unreadable")

    validate_revision_traffic_schema(db)
    rows = db.execute(
        "SELECT id, run, CAST(body AS BLOB) FROM main.decisions WHERE id=? COLLATE BINARY LIMIT 2",
        (key,),
    ).fetchall()
    if len(rows) != 1 or rows[0][0] != key or not isinstance(rows[0][2], bytes):
        raise RevisionReadError(422, "revision_unreadable")
    _, row_run, raw_body = rows[0]
    if row_run != run:
        raise RevisionReadError(409, "revision_identity_mismatch")
    decision = _decode_json(raw_body)
    if (
        decision.get("id") != key
        or decision.get("run") != run
        or decision.get("version") != (V2_RULESET if ruleset is None else ruleset)
    ):
        raise RevisionReadError(422, "revision_unreadable")
    try:
        status = RunLifecycleStatus(decision["status"])
        EngineStopReason(decision["stop_reason"])
        ObjectiveOutcome(decision["objective_outcome"])
        matches = (
            embedded is None
            or (allow_id_only and embedded == {"id": key})
            or _json_equal(embedded, sanitize_output(decision))
        )
    except (KeyError, TypeError, ValueError, RecursionError) as exc:
        raise RevisionReadError(422, "revision_unreadable") from exc
    if not status.is_terminal or not matches:
        raise RevisionReadError(422, "revision_unreadable")
    return decision


def _empty_ledger(db, run):
    return (
        db.execute("SELECT current,cutoff FROM runs WHERE run=?", (run,)).fetchone()
        == (None, None)
        and not db.execute("SELECT 1 FROM decisions LIMIT 1").fetchone()
    )


def _check_publication(db, run, revision, head, doc, markdown, *, publishing=False):
    """Validate both public formats before projecting any fields from the v2 ledger."""
    if not db.execute(
        "SELECT 1 FROM main.sqlite_schema WHERE type='table' AND name IN ('runs','decisions')"
    ).fetchone():
        return None  # Reporter-only archives have no settlement authority.
    try:
        ruleset = sqlite_revision_ruleset(db)
        if ruleset not in (None, V2_RULESET):
            return None
        if not isinstance(doc, dict) or not isinstance(markdown, bytes):
            raise ValueError("invalid public report")
        if ruleset == V2_RULESET and doc.get("settlement") is None and _empty_ledger(db, run):
            return None  # A ruleset may be registered after a report-only publication.
        decision = verified_revision_decision(
            db, run, revision, head, ruleset, doc, embedded_required=publishing, allow_id_only=True,
        )
        for field in ("status", "stop_reason"):
            if field in doc and doc[field] != decision[field]:
                raise ValueError(f"publication {field} does not match the settlement")
        from base_harness.types import ObjectiveOutcome

        if doc.get("settlement") == {"id": decision["id"]}:
            # An older writer supplied only the reference. Its ID was checked above.
            doc = {**doc, "settlement": decision}
        _validate_json_verdict(doc, decision, ObjectiveOutcome(decision["objective_outcome"]))
        validate_published_verdict("markdown", markdown, decision)
        return decision
    except (RevisionReadError, KeyError, TypeError) as exc:
        raise ValueError("published decision missing or inconsistent") from exc


def _publication_row(db, revision, *, fmt="json", limit=MAX_REPORT):
    row = db.execute(
        "SELECT CASE WHEN length(json)<=? THEN json END, "
        "CASE WHEN length(markdown)<=? THEN markdown END, revision, head "
        "FROM public_reports, archive WHERE revision=coalesce(?,head)",
        (limit if fmt == "json" else MAX_REPORT, limit if fmt == "markdown" else MAX_REPORT,
         revision),
    ).fetchone()
    if row is None:
        if revision is None and db.execute("SELECT head FROM archive").fetchone() == (None,):
            raise RunReportNotPublished("report revision not published")
        raise KeyError("report revision not published")
    if row[0] is None or row[1] is None:
        raise ValueError("report exceeds read limit")
    return row


# Retrospective review is deliberately independent of RunDB.connect and the
# operator/detail APIs. These values are constructed only in trusted host code.
REVIEW_OPERATIONS = ("capture", "summary", "events", "revisions")
_REVIEW_LISTS = {"capture": "observations", "events": "events", "revisions": "revisions"}
_REVIEW_TOKEN = re.compile(r"[A-Za-z0-9_-]+", re.ASCII)


class ReviewFailure(Exception):
    def __init__(self, status):
        self.status = status
        super().__init__(status)


def review_json(value):
    return json.dumps(value, ensure_ascii=True, allow_nan=False, separators=(",", ":"))


def review_error(status):
    return review_json({"status": status})


def review_identifier(value):
    return type(value) is str and 0 < len(value) <= 128 and bool(_REVIEW_TOKEN.fullmatch(value))


def review_object(raw, *, max_bytes=2048, max_depth=1):
    """Bound bytes and structural nesting before JSON decoding."""
    def invalid(*_):
        raise ReviewFailure("invalid_request")

    def pairs(items):
        result = dict(items)
        if len(result) != len(items):
            invalid()
        return result

    if type(raw) is not str or len(raw) > max_bytes:
        invalid()
    try:
        if len(raw.encode("utf-8")) > max_bytes:
            invalid()
        depth = quoted = escaped = 0
        for char in raw:
            if quoted:
                if escaped:
                    escaped = 0
                elif char == "\\":
                    escaped = 1
                elif char == '"':
                    quoted = 0
            elif char == '"':
                quoted = 1
            elif char in "{[":
                depth += 1
                if depth > max_depth:
                    invalid()
            elif char in "}]":
                depth -= 1
        value = json.loads(raw, object_pairs_hook=pairs, parse_constant=invalid)
    except (ValueError, RecursionError):
        invalid()
    if type(value) is not dict:
        invalid()
    return value


def _review_b64(raw):
    return base64.urlsafe_b64encode(raw).rstrip(b"=").decode("ascii")


def review_unb64(value, size):
    if type(value) is not str or not _REVIEW_TOKEN.fullmatch(value):
        raise ValueError()
    raw = base64.urlsafe_b64decode(value + "=" * (-len(value) % 4))
    if len(raw) != size or _review_b64(raw) != value:
        raise ValueError()
    return raw


@dataclass(frozen=True, slots=True)
class ReviewSelection:
    """Already selected by report policy, never parsed from model messages."""

    operations: frozenset[str]
    captures: tuple[tuple[int, str, str], ...] = ()  # seq, producer, transaction
    events: tuple[tuple[int, str | None], ...] = ()  # seq, independently approved producer
    revisions: tuple[int, ...] = ()
    head: bool = False

    def __post_init__(self):
        def key(value, low=1, high=2**63 - 1):
            return type(value) is int and low <= value <= high

        if (type(self.operations) is not frozenset
                or any(type(name) is not str for name in self.operations)
                or not self.operations <= set(REVIEW_OPERATIONS)
                or type(self.head) is not bool
                or (self.head and "revisions" not in self.operations)):
            raise ValueError()
        for name, rows in (
            ("capture", self.captures), ("events", self.events), ("revisions", self.revisions)
        ):
            if type(rows) is not tuple or len(rows) > 256 or (rows and name not in self.operations):
                raise ValueError()
        if not all(type(r) is tuple and len(r) == 3 and key(r[0])
                   and review_identifier(r[1]) and review_identifier(r[2]) for r in self.captures):
            raise ValueError()
        if not all(type(r) is tuple and len(r) == 2 and key(r[0])
                   and (r[1] is None or review_identifier(r[1])) for r in self.events):
            raise ValueError()
        if not all(key(r, 0, 9999) for r in self.revisions):
            raise ValueError()
        for name in ("captures", "events", "revisions"):
            rows = getattr(self, name)
            keys = rows if name == "revisions" else tuple(row[0] for row in rows)
            if len(set(keys)) != len(keys):
                raise ValueError()
            object.__setattr__(self, name, tuple(sorted(rows)))
        if len({row[1:] for row in self.captures}) != len(self.captures):
            raise ValueError()

    def refs(self, operation):
        return self.captures if operation == "capture" else getattr(self, operation)


def _review_owned_file(info):
    return (
        stat.S_ISREG(info.st_mode) and info.st_uid == os.geteuid()
        and not info.st_mode & 0o022
    )


@dataclass(frozen=True, slots=True, init=False)
class ReviewArchive:
    """Pinned local file under a host-held no-replacement directory lease.

    The trusted host must exclude other writers/path manipulators (including
    same-uid actors), and retain a live WAL writer/sidecar lease for live mode.
    SQLite's leased writer keeps the live inode in use. Never acquire a raw
    descriptor on the live file: closing it would drop this process's SQLite
    POSIX locks. Ownership and pin checks supplement the lease.
    """

    path: Path
    run: str
    mode: str
    fd: int | None
    closed: bool
    pin: tuple[int, ...]

    def __init__(self, path, run, *, mode):
        if mode not in ("live", "backup") or not review_identifier(run):
            raise ValueError()
        object.__setattr__(self, "mode", mode)
        object.__setattr__(self, "run", run)
        path = Path(path)
        object.__setattr__(self, "path", path.parent.resolve(strict=True) / path.name)
        object.__setattr__(self, "closed", False)
        object.__setattr__(self, "fd", None)
        object.__setattr__(self, "pin", self._fingerprint(self.path.lstat()))
        try:
            self.check()
            if mode == "backup":
                fd = os.open(self.path, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK)
                object.__setattr__(self, "fd", fd)
                self.check()
        except BaseException:
            self.close()
            raise

    def _fingerprint(self, info):
        if not _review_owned_file(info):
            raise ReviewFailure("unavailable")
        identity = (info.st_dev, info.st_ino)
        return identity if self.mode == "live" else (
            *identity, info.st_size, info.st_ctime_ns, info.st_mtime_ns
        )

    def check(self):
        if self.closed:
            raise ReviewFailure("unavailable")
        parent = self.path.parent.lstat()
        if (not stat.S_ISDIR(parent.st_mode) or parent.st_uid != os.geteuid()
                or parent.st_mode & 0o022):
            raise ReviewFailure("unavailable")
        if self._fingerprint(self.path.lstat()) != self.pin:
            raise ReviewFailure("unavailable")
        if self.fd is not None and self._fingerprint(os.fstat(self.fd)) != self.pin:
            raise ReviewFailure("unavailable")
        for suffix in ("-wal", "-shm", "-journal"):
            required = self.mode == "live" and suffix != "-journal"
            try:
                info = Path(f"{self.path}{suffix}").lstat()
            except FileNotFoundError:
                if not required:
                    continue
                raise ReviewFailure("unavailable") from None
            if not required or not _review_owned_file(info):
                raise ReviewFailure("unavailable")
            if suffix == "-wal" and 0 < info.st_size < 32:  # SQLite WAL header
                raise ReviewFailure("unavailable")

    def close(self):
        object.__setattr__(self, "closed", True)
        if self.fd is not None:
            fd = self.fd
            object.__setattr__(self, "fd", None)
            os.close(fd)


@dataclass(frozen=True, slots=True)
class ReviewBinding:
    archive: ReviewArchive
    selection: ReviewSelection
    grant_id: bytes
    generation: int
    cursor_key: bytes
    alias_key: bytes
    summary: tuple[str, str, str] | None = None
    head: int | None = None

    def alias(self, kind, *parts):
        payload = review_json((kind, self.archive.run, *parts)).encode("ascii")
        return _review_b64(hmac.digest(self.alias_key, payload, "sha256")[:16])

    def cursor(self, operation, index):
        message = struct.pack(">B16sIBH", 1, self.grant_id, self.generation,
                              REVIEW_OPERATIONS.index(operation), index)
        return _review_b64(message + hmac.digest(self.cursor_key, message, "sha256"))

    def position(self, operation, cursor, size):
        if cursor is None:
            return 0
        try:
            raw = review_unb64(cursor, 56)
            index = int.from_bytes(raw[22:24], "big")
            if 0 < index < size and hmac.compare_digest(self.cursor(operation, index), cursor):
                return index
        except (ValueError, TypeError):
            pass
        raise ReviewFailure("invalid_request")


def _review_row(db, sql, params=()):
    rows = db.execute(sql, params).fetchmany(2)
    if len(rows) != 1:
        raise ReviewFailure("unavailable")
    return rows[0]


def _review_integer_key(db, table, key):
    # Only use rowid seeks on a real ordinary table with an INTEGER PK alias.
    # PK indexes, composite keys, views, and WITHOUT ROWID tables are rejected.
    rows = db.execute(
        "SELECT type,wr FROM pragma_table_list WHERE schema='main' AND name=?", (table,)
    ).fetchmany(2)
    pk = db.execute(
        "SELECT name,type FROM pragma_table_xinfo(?) WHERE pk != 0 LIMIT 2", (table,)
    ).fetchall()
    if (rows != [("table", 0)] or pk != [(key, "INTEGER")] or db.execute(
        "SELECT 1 FROM pragma_index_list(?) WHERE origin='pk' LIMIT 1", (table,)
    ).fetchone()):
        raise ReviewFailure("unavailable")


def _review_traffic_schema(db):
    _review_integer_key(db, "traffic_entries", "seq")
    if _review_row(
        db, "SELECT type FROM pragma_table_list WHERE schema='main' AND name='traffic_meta'"
    ) != ("table",):
        raise ReviewFailure("unavailable")
    if _review_row(db, "SELECT value FROM traffic_meta WHERE key='schema_version'") != (
        "base-harness-traffic-sqlite-1",
    ):
        raise ReviewFailure("unavailable")
    unique = db.execute(
        'SELECT indexes.name, info.seqno, info.name FROM pragma_index_list(\'traffic_entries\') '
        'AS indexes JOIN pragma_index_info(indexes.name) AS info WHERE indexes."unique"=1 '
        "AND indexes.partial=0 ORDER BY indexes.name, info.seqno LIMIT 65"
    ).fetchall()
    if len(unique) > 64:
        raise ReviewFailure("unavailable")
    columns = {}
    for name, _, column in unique:
        columns.setdefault(name, []).append(column)
    if ["run_id", "worker_run_id", "transaction_id"] not in columns.values():
        raise ReviewFailure("unavailable")


def close_review_connection(db):
    """Owner-thread cleanup; caller synchronizes against interrupt."""
    try:
        db.set_progress_handler(None, 0)
        db.rollback()
    finally:
        db.close()


def review_summary(values):
    from base_harness.types import EngineStopReason, ObjectiveOutcome, RunLifecycleStatus

    if len(values) != 3 or any(type(value) is not str for value in values):
        raise ReviewFailure("unavailable")
    try:
        return tuple(enum(value).value for enum, value in zip(
            (RunLifecycleStatus, EngineStopReason, ObjectiveOutcome), values, strict=True
        ))
    except ValueError:
        raise ReviewFailure("unavailable") from None


class RunDBReviewReader:
    """Review projections only. Guards control authority and connection lifetime."""

    def __init__(self, binding, guard, *, clock=time.monotonic):
        self.binding = binding
        self.guard = guard
        self.clock = clock

    def _check(self, operation, deadline):
        self.guard.check(operation)
        if self.clock() >= deadline:
            raise ReviewFailure("timeout")

    @contextmanager
    def _snapshot(self, operation, deadline):
        self._check(operation, deadline)
        archive = self.binding.archive
        uri = archive.path.as_uri() + "?mode=ro"
        if archive.mode == "backup":
            uri += "&immutable=1"

        def open_db():
            archive.check()
            self._check(operation, deadline)
            return sqlite3.connect(uri, uri=True, timeout=0)

        with self.guard.connection(operation, open_db) as db:
            try:
                def progress():
                    try:
                        self._check(operation, deadline)
                    except ReviewFailure:
                        return 1
                    return 0

                db.set_progress_handler(progress, 500)
                db.setlimit(sqlite3.SQLITE_LIMIT_LENGTH, MAX_EVENT + 4096)
                db.setlimit(sqlite3.SQLITE_LIMIT_ATTACHED, 0)
                db.execute("PRAGMA trusted_schema=OFF")
                db.execute("PRAGMA query_only=ON")
                db.execute("BEGIN")
                if archive.mode == "live" and _review_row(db, "PRAGMA main.journal_mode") != (
                    "wal",
                ):
                    raise ReviewFailure("unavailable")
                _review_integer_key(db, "archive", "singleton")
                run, version = _review_row(
                    db, "SELECT run,version FROM archive WHERE singleton=1"
                )
                if run != archive.run or type(version) is not int or version != VERSION:
                    raise ReviewFailure("unavailable")
                yield db
            except sqlite3.Error:
                self._check(operation, deadline)
                raise ReviewFailure("unavailable") from None
            except TrafficSchemaError:
                raise ReviewFailure("unavailable") from None

    def _validate(self, db, operation):
        if operation == "capture":
            if not validate_approval_traffic_schema(db):
                _review_traffic_schema(db)
        elif operation == "events":
            _review_integer_key(db, "public_events", "seq")
        elif operation == "revisions":
            _review_integer_key(db, "public_reports", "revision")

    def _item(self, db, operation, ref):
        from base_harness.types import EngineEventType

        alias = self.binding.alias
        run = self.binding.archive.run
        if operation == "capture":
            seq, worker, tx = ref
            (status,) = _review_row(
                db, "SELECT status_code FROM traffic_entries NOT INDEXED "
                "WHERE seq=? AND run_id=? COLLATE "
                "BINARY AND worker_run_id=? COLLATE BINARY AND transaction_id=? COLLATE BINARY "
                "AND source='proxy' COLLATE BINARY", (seq, run, worker, tx),
            )
            if type(status) is not int or not 100 <= status <= 599:
                raise ReviewFailure("unavailable")
            return dict(run=alias("run"), producer_worker=alias("worker", worker),
                        transaction=alias("transaction", worker, tx),
                        relation="observed_response", status_code=status)
        if operation == "events":
            seq, worker = ref
            if worker is None:
                (kind,) = _review_row(db, "SELECT event FROM public_events WHERE seq=?", (seq,))
            else:
                kind, matches = _review_row(
                    db, "SELECT event, json_type(body,'$.worker_run_id')='text' AND "
                    "json_extract(body,'$.worker_run_id')=? COLLATE BINARY "
                    "FROM public_events WHERE seq=?", (worker, seq),
                )
                if matches != 1:
                    raise ReviewFailure("unavailable")
            if type(kind) is not str or kind not in {value.value for value in EngineEventType}:
                raise ReviewFailure("unavailable")
            item = dict(event=alias("event", seq), kind=kind)
            if worker is not None:
                item["producer_worker"] = alias("worker", worker)
            return item
        _review_row(db, "SELECT revision FROM public_reports WHERE revision=?", (ref,))
        item = dict(revision=alias("revision", ref))
        if self.binding.selection.head:
            item["current"] = self.binding.head == ref
        return item

    def freeze(self, deadline):
        """Validate the entire selection at issuance; freeze summary and head."""
        summary = head = None
        selection = self.binding.selection
        with self._snapshot(None, deadline) as db:
            for operation in _REVIEW_LISTS:
                refs = selection.refs(operation)
                if refs:
                    self._validate(db, operation)
                elif operation == "capture" and operation in selection.operations:
                    validate_approval_traffic_schema(db)
                for ref in refs:
                    self._check(None, deadline)
                    self._item(db, operation, ref)
            if selection.head:
                (head,) = _review_row(db, "SELECT head FROM archive WHERE singleton=1")
                if head is not None and (type(head) is not int or not 0 <= head <= 9999):
                    raise ReviewFailure("unavailable")
            if "summary" in selection.operations and db.execute(
                "SELECT 1 FROM sqlite_schema WHERE name='runs' AND type='table'"
            ).fetchone():
                rows = db.execute(
                    "SELECT json_extract(body,'$.status'), json_extract(body,'$.stop_reason'),"
                    "json_extract(body,'$.objective_outcome') FROM runs LEFT JOIN decisions "
                    "ON runs.current=decisions.id AND runs.run=decisions.run "
                    "WHERE runs.run=? AND runs.current IS NOT NULL LIMIT 2",
                    (self.binding.archive.run,),
                ).fetchall()
                if rows:
                    if len(rows) != 1:
                        raise ReviewFailure("unavailable")
                    summary = review_summary(rows[0])
        with self.guard.delivery(None):
            self._check(None, deadline)
            self.binding.archive.check()
        return summary, head

    def read(self, operation, *, deadline, cap, limit=25, cursor=None):
        self._check(operation, deadline)
        if operation not in self.binding.selection.operations:
            raise ReviewFailure("denied")
        if type(limit) is not int or not 1 <= limit <= 50 or (
            cursor is not None and (type(cursor) is not str or len(cursor) > 128)
        ):
            raise ReviewFailure("invalid_request")
        refs = () if operation == "summary" else self.binding.selection.refs(operation)
        start = self.binding.position(operation, cursor, len(refs))
        with self._snapshot(operation, deadline) as db:
            if operation == "summary":
                summary = self.binding.summary
                content = review_error("missing") if summary is None else review_json(dict(
                    zip(("status", "lifecycle", "stop_reason", "objective_outcome"),
                        ("ok", *summary), strict=True)
                ))
            else:
                if refs:
                    self._validate(db, operation)
                elif operation == "capture":
                    validate_approval_traffic_schema(db)
                content = self._page(db, operation, refs, start, limit, cap, deadline)
        with self.guard.delivery(operation):
            self._check(operation, deadline)
            self.binding.archive.check()
            if len(content) > cap:
                raise ReviewFailure("unavailable")
            return content

    def _page(self, db, operation, refs, start, limit, cap, deadline):
        key = _REVIEW_LISTS[operation]
        prefix = f'{{"status":"ok","{key}":['

        def suffix(index):
            cursor = self.binding.cursor(operation, index) if index < len(refs) else None
            return '],"next_cursor":' + review_json(cursor) + "}"

        items = []
        sizes = [len(prefix)]
        for index in range(start, min(len(refs), start + limit)):
            self._check(operation, deadline)
            item = review_json(self._item(db, operation, refs[index]))
            if len(item) > 240:
                raise ReviewFailure("unavailable")
            sizes.append(sizes[-1] + len(item) + bool(items))
            items.append(item)
            if sizes[-1] + len('],"next_cursor":null}') > cap:
                break
        # A terminal page has a shorter suffix, so the final prefix can fit
        # even when one of the smaller, nonterminal prefixes does not.
        for count in range(len(items), -1, -1):
            if count == 0 and start < len(refs):
                break
            tail = suffix(start + count)
            if sizes[count] + len(tail) <= cap:
                return prefix + ",".join(items[:count]) + tail
        raise ReviewFailure("unavailable")


def active_connection(path):
    active = _PUBLICATION.get()
    return active[1] if active and active[0] == Path(path).resolve() else None


def _require_v2_write(db):
    if archive_uses_ruleset(db, APPROVAL_WORKFLOW_VERSION, REVIEWED_EVIDENCE_VERSION):
        raise IntegrityError("revision_schema_unsupported")


def _sqlite_timeout(deadline):
    return _SQLITE_WAIT_SECONDS if deadline is None else max(0.0, deadline - time.monotonic())


@contextmanager
def publication(path):
    """Bind the terminal decision, report and finished event to one short transaction."""
    if active_connection(path) is not None:
        yield
        return
    with RunDB(path)._v2_write() as db:
        previews = set()
        token = _PUBLICATION.set((Path(path).resolve(), db, previews))
        try:
            yield
            # prepare_finalization renders inside a savepoint and rolls it back.
            # Any preview that survives must have a real decision before COMMIT.
            for run, revision in previews:
                if db.execute(
                    "SELECT 1 FROM public_reports WHERE revision=?", (revision,),
                ).fetchone():
                    raw, md, _, head = _publication_row(db, revision)
                    _check_publication(
                        db, run, revision, head, json.loads(raw), md, publishing=True,
                    )
        finally:
            _PUBLICATION.reset(token)


_SCHEMA_STATEMENTS = (
    """CREATE TABLE IF NOT EXISTS main.archive(
 singleton INTEGER PRIMARY KEY CHECK(singleton=1), run TEXT NOT NULL, version INTEGER NOT NULL,
 head INTEGER, started_at TEXT NOT NULL DEFAULT '', ended_at TEXT NOT NULL DEFAULT '')""",
    """CREATE TABLE IF NOT EXISTS main.public_reports(
 revision INTEGER PRIMARY KEY, meta TEXT NOT NULL, json BLOB NOT NULL, markdown BLOB NOT NULL)""",
    """CREATE TABLE IF NOT EXISTS main.public_events(seq INTEGER PRIMARY KEY, intent TEXT NOT NULL,
 event TEXT NOT NULL, body TEXT NOT NULL)""",
    "CREATE TABLE IF NOT EXISTS main.public_revalidation(id TEXT PRIMARY KEY, body TEXT NOT NULL)",
)
SCHEMA = "\n" + ";\n".join(_SCHEMA_STATEMENTS) + ";\n"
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
        "capture_script_elements",
    }
)


# Settlement reasons for mandatory work left unfinished; a correction may not mark them complete.
# required_work_unfinished also covers file-download runs settled before
# file_download_unfinished existed. The reason only guards records without an `unfinished` list:
# an earlier correction replaces the reason, so the list is the defence that survives revisions.
_UNFINISHED_SETTLEMENT_REASONS = frozenset(
    {
        "required_work_unfinished", "file_download_unfinished", "coverage_unfinished",
        "contract_unfinished",
    }
)


def _first_settlement(db, run, decision_id):
    """The ledger row `settle` wrote for this run, reached through the correction parents.

    None when the chain is broken (a row is missing) or does not end at a settlement row."""
    seen = set()
    current = decision_id
    while current not in seen and len(seen) <= 10000:
        seen.add(current)
        row = db.execute(
            "SELECT parent,body FROM decisions WHERE run=? AND id=?", (run, current)
        ).fetchone()
        if row is None:
            return None
        parent, body = row
        if parent == "":
            return json.loads(body)
        current = parent
    return None


def publish_correction(db, run, decision):
    """Advance the published report and settlement pointers in the writer's same transaction."""
    if not db.in_transaction:
        db.execute("BEGIN IMMEDIATE")
    _require_v2_write(db)
    if not db.execute("SELECT 1 FROM sqlite_schema WHERE name='archive'").fetchone():
        raise ValueError("cannot correct before the first public report is published")
    row = db.execute(
        "SELECT revision,meta,json,markdown FROM public_reports JOIN archive "
        "ON revision=head WHERE run=?",
        (run,),
    ).fetchone()
    if row is None:
        raise ValueError("cannot correct before the first public report is published")
    n, meta_text, old_json, old_md = row
    from base_harness.redaction import sanitize_output, sanitize_output_text
    from base_harness.types import EngineStopReason, ObjectiveOutcome, objective_exit_code

    public = sanitize_output(decision)
    doc, meta = json.loads(old_json), json.loads(meta_text)
    if doc.get("run_id") != run or (doc.get("settlement") or {}).get("id") != public["parent"]:
        raise ValueError("report head does not match correction parent")
    if doc.get("stop_reason") == EngineStopReason.PLANNER_ROUND_BUDGET and (
        public["assessment"] == "complete" or public["objective_outcome"] != "incomplete"
    ):
        raise ValueError("cannot mark an unfinished planner round complete")
    # Same rule as SettlementStore.correct: unfinished work is never corrected to complete, and a
    # correction carries its parent's unfinished list forward (correct copies the parent body), so
    # a later revision cannot lose the list that blocks promotion.
    parent_unfinished = (doc.get("settlement") or {}).get("unfinished") or ()
    if not set(parent_unfinished) <= set(public.get("unfinished") or ()):
        raise ValueError("cannot drop unfinished mandatory work in a correction")
    if public["assessment"] == "complete" and (
        parent_unfinished
        or public.get("unfinished")
        or (doc.get("settlement") or {}).get("reason") in _UNFINISHED_SETTLEMENT_REASONS
        or any(
            item.get("reason") == "required_work_unfinished"
            for work in (
                doc.get("incomplete_work", ()),
                doc.get("state", {}).get("incomplete_work", ()),
            )
            for item in work
        )
    ):
        raise ValueError("cannot mark unfinished mandatory work complete")
    # The parent is the ledger row when this file holds one, else the head report's settlement
    # or report fields; a minimal report that states neither leaves only the outcome rule below.
    # The first settlement is the root of the ledger chain (the row settle wrote, parent "").
    parent_body = doc.get("settlement") or {}
    first_body = None
    stored = None
    if db.execute("SELECT 1 FROM sqlite_schema WHERE type='table' AND name='decisions'").fetchone():
        stored = db.execute(
            "SELECT body FROM decisions WHERE run=? AND id=?", (run, public["parent"])
        ).fetchone()
        if stored is not None:
            parent_body = json.loads(stored[0])
            first_body = _first_settlement(db, run, public["parent"])
    # Same rule as SettlementStore.correct, read from this transaction's pinned criteria, not from
    # the report's objective: a minimal report carries none. A file without settlement rows has no
    # pinned criteria and keeps the checks above only. The guarded rules are judged on the head
    # report, the parent ledger row and the first settlement together: a correction never
    # verifies a rule, so a rule the first settlement left unverified stays unverified in every
    # revision, whatever validations an earlier direct correction wrote.
    if public["assessment"] == "complete" and db.execute(
        "SELECT 1 FROM sqlite_schema WHERE type='table' AND name='runs'"
    ).fetchone():
        pinned = db.execute("SELECT criteria FROM runs WHERE run=?", (run,)).fetchone()
        if pinned is not None and any(
            unverified_guarded_rules(pinned[0], body)
            for body in (doc.get("settlement") or {}, parent_body, first_body)
            if body is not None
        ):
            raise ValueError("cannot mark unverified coverage complete")
    # Same rule as SettlementStore.correct, which copies the parent body: a correction keeps the
    # parent's status, stop reason and receipt verdicts (validations, selected) and changes only
    # the assessment, and its outcome is the one settle derives from them. Without this a
    # decision assessed incomplete but stating achieved, a status the run did not end with, or
    # verdicts the settlement never reached skips the complete-only guards above and publishes
    # achieved with exit code 0, at once or in a later revision.
    # Compare like with like: the ledger row holds the unmasked decision the writer stored, so it
    # is compared with the unmasked decision; the head report's settlement was masked on
    # publication, so the fallback compares it with the masked one. Comparing the masked decision
    # with the ledger row refused every lawful correction of a run whose artifact name is a
    # sensitive word (`auth_check`, `token_table`: their verdicts publish as "[masked]").
    candidate = decision if stored is not None else public
    for field in ("validations", "selected"):
        if field in parent_body and candidate.get(field) != parent_body[field]:
            raise ValueError(f"correction {field} differs from its parent")
    for field in ("status", "stop_reason"):
        expected = parent_body.get(field, doc.get(field))
        if expected is not None and candidate.get(field) != expected:
            raise ValueError(f"correction {field} differs from its parent")
    if public.get("objective_outcome") != settled_objective_outcome(
        public.get("status"), public.get("assessment"), public.get("stop_reason")
    ):
        raise ValueError("correction objective_outcome does not match its assessment")
    replaces_correction = "operator_correction" in doc
    # The head's assurance data must be intact, and under the run's one policy, before it is
    # carried into a new revision: a correction never advances a head a reader would refuse.
    _validate_json_assurance(doc, revision=n)
    _validate_run_policy(db, doc, n)
    revision = n + 1
    if stored is not None:
        # The writer has already advanced runs.current. Verify the old bytes
        # against their embedded parent before replacing any verdict fields.
        _check_publication(db, run, n, revision, doc, old_md)
    if revision > 9999:
        raise ValueError("report revision limit reached")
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
    doc["operator_correction"] = {"parent": decision["parent"], "reason": public["reason"]}
    meta.update(
        revision=revision,
        created_at=now,
        note="Settlement correction",
        added_snapshot_ids=[],
        binding_outcomes=[],
        vulnerability_outcomes=[],
    )
    if isinstance(doc.get("revision_history"), list):
        doc["revision_history"].append(meta.copy())
    doc["note"] = meta["note"]
    if doc.get("assurance_policy") is not None:
        # Same rows, policy and counts under the new revision number: bind them to it.
        from base_harness.verdict_tiers import bind_public_assurance

        bind_public_assurance(doc)
    lines = old_md.decode().splitlines()
    if replaces_correction:
        marker = f"## 운영자 정정 · {n}"
        if marker not in lines:
            raise ValueError("missing prior operator correction section")
        lines = lines[: len(lines) - 1 - lines[::-1].index(marker)]
    # Only the report header carries authoritative decisions; identically named rows
    # in later evidence tables are historical observations, never decision fields.
    from base_harness.publication_fields import (
        decision_anchor,
        decision_header_lines,
        decision_row,
    )

    outcome_rows = 0
    reason_text = " ".join(sanitize_output_text(public["reason"]).splitlines())
    for i, line in decision_header_lines(lines):
        anchor = decision_anchor(line)
        if anchor is not None:
            lines[i] = decision_row(anchor, public, reason_text)
            outcome_rows += anchor[0] == "outcome"
        elif line.startswith("| 개정 번호 |"):
            lines[i] = f"| 개정 번호 | {revision} |"
        elif line.startswith("| 생성 시각 |"):
            lines[i] = f"| 생성 시각 | {now} |"
    if outcome_rows != 1:
        raise ValueError("cannot identify public report decision header")
    lines.extend(
        [
            "",
            f"## 운영자 정정 · {revision}",
            "",
            f"- 이전 판정: `{public['parent']}`",
            f"- 정정 판정: `{public['id']}` · `{public['objective_outcome']}`",
            f"- 종료 코드: `{doc['exit_code']}`",
            "- 정정 사유: " + reason_text,
        ]
    )
    markdown = _bounded(("\n".join(lines) + "\n").encode(), MAX_REPORT)
    if stored is not None:
        _check_publication(db, run, revision, revision, doc, markdown, publishing=True)
    db.execute(
        "INSERT INTO public_reports VALUES(?,?,?,?)",
        (
            revision,
            json.dumps(meta),
            _bounded(json.dumps(doc, ensure_ascii=False, indent=2).encode() + b"\n", MAX_REPORT),
            markdown,
        ),
    )
    db.execute("UPDATE archive SET head=?", (revision,))


def _bounded(data, limit):
    if len(data) > limit:
        raise ValueError("public archive record exceeds size limit")
    return data


class RunReportNotPublished(KeyError):
    """The archive exists and its current publication head is empty."""


class _UnsafeRunDatabasePath(ValueError):
    pass


def _revision_path_stat(path, accepts):
    info = path.lstat()
    if not accepts(info.st_mode) or getattr(info, "st_file_attributes", 0) & (
        stat.FILE_ATTRIBUTE_REPARSE_POINT
    ):
        raise _UnsafeRunDatabasePath("unsafe run database path")
    return info.st_dev, info.st_ino


class RunDB:
    def __init__(self, path, *, live=False, standalone=False):
        self.path = Path(path)
        self.live = live
        self._standalone = standalone

    def _has_sidecars(self):
        return any(
            os.path.lexists(f"{self.path}{suffix}") for suffix in ("-wal", "-shm", "-journal")
        )

    def _check_revision_path(self, *, legacy_available=False):
        identity = [
            _revision_path_stat(parent, stat.S_ISDIR)
            for parent in reversed(self.path.absolute().parents)
        ]
        for suffix in ("-wal", "-shm", "-journal"):
            with suppress(FileNotFoundError):
                _revision_path_stat(Path(f"{self.path}{suffix}"), stat.S_ISREG)
        try:
            identity.append(_revision_path_stat(self.path, stat.S_ISREG))
        except FileNotFoundError:
            if legacy_available:
                revisions = self.path.parent / "revisions"
                _revision_path_stat(revisions, stat.S_ISDIR)
                _revision_path_stat(revisions / "report.history.json", stat.S_ISREG)
                raise RevisionReadError(501, "revision_unavailable") from None
            raise
        return identity

    @contextmanager
    def revision_snapshot(
        self, run, *, consider_legacy=False, _defer_unpublished_approval=False
    ):
        """Read the SQLite publication registration without opening revision directories."""
        try:
            path_identity = self._check_revision_path(legacy_available=consider_legacy)
            try:
                with self.connect(private_read=True) as db:
                    if not db.in_transaction:
                        db.execute("BEGIN")
                    _, head = archive_revision_head(db, run)
                    ruleset = sqlite_revision_ruleset(db, expected_run=run)
                    if ruleset not in (None, V2_RULESET, APPROVAL_WORKFLOW_VERSION):
                        raise RevisionReadError(422, "revision_schema_unsupported")
                    # An in-memory run may have settled just before publication.
                    if (
                        head is None
                        and ruleset == APPROVAL_WORKFLOW_VERSION
                        and not _defer_unpublished_approval
                    ):
                        check_unpublished_approval(db, run)
                    registered = db.execute(
                        "SELECT revision FROM main.public_reports ORDER BY revision DESC LIMIT 1"
                    ).fetchone()
                    expected = None if head is None else (head,)
                    if registered != expected or (
                        registered is not None and type(registered[0]) is not int
                    ):
                        raise RevisionReadError(422, "revision_unreadable")
                    yield db, ruleset, head
            finally:
                # A verification failure is meaningful only for the same archive.
                try:
                    current_identity = self._check_revision_path()
                except FileNotFoundError as exc:
                    raise TrafficStoreBusy("archive replaced during report read") from exc
                if current_identity != path_identity:
                    raise TrafficStoreBusy("archive replaced during report read")
        except _UnsafeRunDatabasePath as exc:
            raise RevisionReadError(403, "unsafe_revision_path") from exc
        except FileNotFoundError as exc:
            raise RevisionReadError(404, "run_not_found") from exc
        except OSError as exc:
            if exc.errno in (errno.ELOOP, errno.ENOTDIR, errno.EACCES, errno.EPERM):
                raise RevisionReadError(403, "unsafe_revision_path") from exc
            raise RevisionReadError(500, "internal_error") from exc
        except (sqlite3.Error, ValueError, TypeError) as exc:
            raise RevisionReadError(500, "internal_error") from exc

    @contextmanager
    def connect(self, *, write=False, live=False, private_read=False, deadline=None):
        if self._standalone and (write or live or self.live):
            raise ValueError("standalone archives require read-only connections")
        active = None if self._standalone else active_connection(self.path)
        if active is not None:
            yield active
            return
        if self.path.parent.is_symlink() or self.path.is_symlink():
            raise _UnsafeRunDatabasePath("unsafe run database path")
        if self._standalone and self._has_sidecars():
            raise TrafficStoreBusy("standalone archive snapshot required")
        if not self._standalone and any(
            Path(f"{self.path}{suffix}").is_symlink() for suffix in ("-wal", "-shm", "-journal")
        ):
            raise _UnsafeRunDatabasePath("unsafe run database path")
        journal = Path(f"{self.path}-journal")
        try:
            journal_size = journal.stat().st_size
        except FileNotFoundError:
            journal_size = 0
        if journal_size:
            raise TrafficStoreBusy(
                "nonempty rollback journal present", reason=TrafficReadWait.ROLLBACK_JOURNAL_PRESENT
            )
        uri = self.path.resolve().as_uri() + ("?mode=rwc" if write else "?mode=ro")
        before = None
        if not (write or live or self.live):
            baseline = self.path.stat()
            if private_read and not self._standalone:
                wal = Path(f"{self.path}-wal")
                try:
                    wal_size = wal.stat().st_size
                except FileNotFoundError:
                    wal_size = 0
                if wal_size:
                    with tempfile.TemporaryDirectory(prefix="run-archive-") as directory:
                        copy = Path(directory) / NAME
                        copy_wal_snapshot(self.path, wal, copy, deadline=deadline)
                        with RunDB(copy).connect(deadline=deadline) as db:
                            yield db
                    return
            if self._standalone or private_read or not any(
                Path(str(self.path) + s).exists() for s in ("-wal", "-journal")
            ):
                before = baseline
                uri += "&immutable=1"
        try:
            with (
                closing(sqlite3.connect(uri, timeout=_sqlite_timeout(deadline), uri=True)) as db,
                db,
            ):
                db.execute("PRAGMA trusted_schema=OFF")
                db.setlimit(sqlite3.SQLITE_LIMIT_LENGTH, 2 * MAX_REPORT + (2 << 20))
                yield db
        except sqlite3.OperationalError as exc:
            if getattr(exc, "sqlite_errorcode", 0) & 0xFF in (
                sqlite3.SQLITE_BUSY,
                sqlite3.SQLITE_LOCKED,
            ):
                raise TrafficStoreBusy("public archive temporarily locked") from exc
            raise
        finally:
            if before is not None:
                try:
                    after = self.path.stat()
                except FileNotFoundError as exc:
                    raise TrafficStoreBusy("archive replaced during snapshot read") from exc
                if (self._standalone and self._has_sidecars()) or (
                    before.st_dev, before.st_ino, before.st_size, before.st_ctime_ns
                ) != (
                    after.st_dev,
                    after.st_ino,
                    after.st_size,
                    after.st_ctime_ns,
                ):
                    raise TrafficStoreBusy("archive changed during snapshot read")

    def check_report_store(self):
        """Check the existing archive before report generation opens it for writing."""
        try:
            with self.connect(private_read=True) as db:
                # SQLite accepts a zero-byte file as a new, empty database.
                archive = db.execute(
                    "SELECT 1 FROM sqlite_schema WHERE type='table' AND name='archive'"
                ).fetchone()
                if not archive or db.execute("PRAGMA quick_check(1)").fetchone() != ("ok",):
                    raise RunStoreUnreadable()
        except sqlite3.DatabaseError as exc:
            if getattr(exc, "sqlite_errorcode", 0) & 0xFF not in (
                sqlite3.SQLITE_NOTADB,
                sqlite3.SQLITE_CORRUPT,
                sqlite3.SQLITE_CANTOPEN,
                sqlite3.SQLITE_IOERR,
                sqlite3.SQLITE_PERM,
            ):
                raise
            raise RunStoreUnreadable() from exc
        except PermissionError as exc:
            if exc.filename not in {
                str(self.path) + suffix for suffix in ("", "-journal", "-wal", "-shm")
            }:
                raise
            raise RunStoreUnreadable() from exc

    def _check_v2_write_destination(self):
        """Reject before a writable open can checkpoint or change SQLite sidecars."""
        deadline = time.monotonic() + _SQLITE_WAIT_SECONDS
        try:
            original = self.path.lstat()
        except FileNotFoundError:
            return deadline
        # A live reader may update the shared-memory sidecar even on a read-only
        # connection. Retry only private snapshot contention within the write budget.
        while True:
            try:
                with RunDB(self.path).connect(private_read=True, deadline=deadline) as db:
                    db.execute("BEGIN")
                    _require_v2_write(db)
            except TrafficStoreBusy as exc:
                if exc.reason is not TrafficReadWait.SNAPSHOT_UNAVAILABLE:
                    raise
                self._check_preflight_identity(original)
                remaining = _sqlite_timeout(deadline)
                if not remaining:
                    raise
                time.sleep(min(0.01, remaining))
                if not _sqlite_timeout(deadline):
                    raise
            except FileNotFoundError as exc:
                raise TrafficStoreBusy("archive replaced during write preflight") from exc
            else:
                self._check_preflight_identity(original)
                return deadline

    def _check_preflight_identity(self, original):
        try:
            current = self.path.lstat()
        except FileNotFoundError as exc:
            raise TrafficStoreBusy("archive replaced during write preflight") from exc
        if (current.st_dev, current.st_ino) != (original.st_dev, original.st_ino):
            raise TrafficStoreBusy("archive replaced during write preflight")

    @contextmanager
    def _v2_write(self):
        deadline = None
        if active_connection(self.path) is None:
            deadline = self._check_v2_write_destination()
        with self.connect(write=True, deadline=deadline) as db:
            owns_transaction = not db.in_transaction
            if owns_transaction:
                # A mode change may have committed to WAL since preflight.
                # A rejected writer must not checkpoint that commit on close.
                db.setconfig(sqlite3.SQLITE_DBCONFIG_NO_CKPT_ON_CLOSE, True)
                db.execute("BEGIN IMMEDIATE")
            _require_v2_write(db)
            if owns_transaction:
                db.setconfig(sqlite3.SQLITE_DBCONFIG_NO_CKPT_ON_CLOSE, False)
            yield db

    def initialize(self, run):
        active = active_connection(self.path)
        if active is not None:
            _require_v2_write(active)
            self.identity(active, run)
            return
        # Traffic owns SQLite user_version=1; archive/settlement version independently.
        deadline = self._check_v2_write_destination()
        with self.connect(write=True, deadline=deadline) as db:
            db.setconfig(sqlite3.SQLITE_DBCONFIG_NO_CKPT_ON_CLOSE, True)
            needs_wal = db.execute("PRAGMA main.journal_mode").fetchone() != ("wal",)
            if needs_wal:
                # A journal mode change needs autocommit. Keep the exclusive
                # lock across the guard, COMMIT and WAL transition.
                db.execute("PRAGMA main.locking_mode=EXCLUSIVE")
                db.execute("BEGIN EXCLUSIVE")
            else:
                db.execute("BEGIN IMMEDIATE")
            _require_v2_write(db)
            db.setconfig(sqlite3.SQLITE_DBCONFIG_NO_CKPT_ON_CLOSE, False)
            self._check_tables(db)
            if db.execute("PRAGMA user_version").fetchone()[0] not in (0, 1):
                raise ValueError("incompatible public run database format")
            tables = {r[0] for r in db.execute("SELECT name FROM sqlite_schema WHERE type='table'")}
            if (
                "archive" not in tables
                and "runs" in tables
                and db.execute("SELECT 1 FROM runs WHERE run<>? LIMIT 1", (run,)).fetchone()
            ):
                raise ValueError("mixed-run settlement database cannot become an archive")
            if (
                "archive" not in tables
                and "traffic_entries" in tables
                and db.execute(
                    "SELECT 1 FROM traffic_entries WHERE run_id<>? LIMIT 1", (run,)
                ).fetchone()
            ):
                raise ValueError("mixed-run traffic database cannot become a public archive")
            if needs_wal:
                db.commit()
                db.execute("PRAGMA main.journal_mode=WAL").fetchone()
                db.execute("BEGIN IMMEDIATE")
            for statement in _SCHEMA_STATEMENTS:
                db.execute(statement)
            db.execute(
                "INSERT OR IGNORE INTO archive(singleton,run,version) VALUES(1,?,?)", (run, VERSION)
            )
            self.identity(db, run)

    @staticmethod
    def prepare_public_schema(db: sqlite3.Connection, *, reviewed_evidence=False) -> None:
        """Prepare empty main archive and settlement tables on a caller-owned connection.

        The caller verifies file ownership before opening SQLite, checks WAL,
        acquires BEGIN IMMEDIATE, and owns commit and rollback. This method
        only prepares DDL and leaves the transaction active.
        """
        if not db.in_transaction:
            raise RuntimeError("public schema preparation requires an active write transaction")
        with closing(db.cursor()) as cursor:
            cursor.row_factory = None
            if cursor.execute("PRAGMA main.user_version").fetchone()[0] != 0 or cursor.execute(
                "SELECT 1 FROM main.sqlite_schema LIMIT 1"
            ).fetchone() is not None:
                raise ValueError("public schema preparation requires an empty main database")
        runs_schema, *settlement_schema = SETTLEMENT_SCHEMA_STATEMENTS
        if reviewed_evidence:
            runs_schema = REVIEWED_RUNS_SCHEMA
        for statement in (*_SCHEMA_STATEMENTS, runs_schema, *settlement_schema):
            db.execute(statement)

    @staticmethod
    def _check_tables(db):
        allowed = _PUBLIC_TABLES
        if archive_uses_ruleset(db, REVIEWED_EVIDENCE_VERSION):
            allowed = allowed | {"reviewed_evidence_copies"}
        # A contract run pins its catalog text at start; only that exact table is accepted.
        if db.execute(
            "SELECT sql FROM sqlite_schema WHERE type='table' AND name='contract_catalogs'"
        ).fetchone() == (CONTRACT_CATALOG_SQL,) and db.execute(
            "SELECT sql FROM sqlite_schema WHERE type='table' AND name='contract_snapshots'"
        ).fetchone() == (CONTRACT_SNAPSHOT_SQL,):
            allowed = allowed | {"contract_catalogs", "contract_snapshots"}
        if any(
            name not in allowed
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
            return bool(
                db.execute("SELECT 1 FROM sqlite_schema WHERE name='traffic_meta'").fetchone()
            )

    def append_events(self, events):
        # H94 (e5c2bfc): snapshot and serialize caller-owned event dicts before acquiring the
        # SQLite write lock so concurrent caller mutation during busy waits cannot alter rows.
        staged = []
        for raw_event in events:
            seq = raw_event.get("seq")
            if type(seq) is not int or not 0 < seq <= 2**63 - 1:
                raise ValueError("event seq must be a strictly increasing positive integer")
            event = raw_event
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
            staged.append((
                seq,
                event["run_id"],
                event.get("intent_id", ""),
                event["event"],
                event.get("ts"),
                data.decode(),
            ))
        with self._v2_write() as db:
            run = self.identity(db)
            db.execute("SAVEPOINT append_events")
            try:
                (last,) = db.execute("SELECT coalesce(max(seq),0) FROM public_events").fetchone()
                for seq, event_run, intent_id, event_name, ts, payload_text in staged:
                    if seq <= last:
                        raise ValueError("event seq must be a strictly increasing positive integer")
                    last = seq
                    if event_run != run:
                        raise ValueError("wrong event run")
                    db.execute(
                        "INSERT INTO public_events VALUES(?,?,?,?)",
                        (seq, intent_id, event_name, payload_text),
                    )
                    if event_name in ("engine_run_started", "engine_run_finished"):
                        finished = event_name == "engine_run_finished"
                        column = "ended_at" if finished else "started_at"
                        db.execute(f"UPDATE archive SET {column}=?", (ts,))
            except BaseException:
                db.execute("ROLLBACK TO append_events")
                raise
            finally:
                db.execute("RELEASE append_events")

    def events(self, run, after=0, limit=None, intent=None, round_index=None):
        with self.connect() as db:
            self.identity(db, run)
            return [
                json.loads(row[0])
                for row in db.execute(
                    "SELECT body FROM public_events WHERE seq>? AND (? IS NULL OR intent=?) "
                    "AND (? IS NULL OR json_extract(body,'$.round_index')=?) "
                    "ORDER BY seq LIMIT ?",
                    (
                        after,
                        intent,
                        intent,
                        round_index,
                        round_index,
                        limit if limit is not None else -1,
                    ),
                )
            ]

    def publish(self, run, revision, meta, json_bytes, markdown_bytes, *, previous):
        _bounded(json_bytes, MAX_REPORT)
        _bounded(markdown_bytes, MAX_REPORT)
        if not 0 <= revision <= 9999 or meta["revision"] != revision or meta["run_id"] != run:
            raise ValueError("invalid revision metadata")
        record = _bounded(json.dumps(meta, ensure_ascii=False).encode(), MAX_EVENT)
        doc = json.loads(json_bytes)
        _validate_json_assurance(doc, revision=revision)
        with self._v2_write() as db:
            self.identity(db, run)
            _validate_run_policy(db, doc, revision)
            (head,) = db.execute("SELECT head FROM archive").fetchone()
            if head != previous or (head is not None and revision != head + 1):
                raise ValueError("report head changed; revision not published")
            if (
                active_connection(self.path) is db
                and sqlite_revision_ruleset(db) == V2_RULESET
                and _empty_ledger(db, run)
                and doc.get("settlement") is not None
            ):
                _PUBLICATION.get()[2].add((run, revision))
            else:
                _check_publication(
                    db, run, revision, revision, doc, markdown_bytes, publishing=True,
                )
            db.execute(
                "INSERT INTO public_reports VALUES(?,?,?,?)",
                (revision, record.decode(), json_bytes, markdown_bytes),
            )
            db.execute("UPDATE archive SET head=?", (revision,))

    @staticmethod
    def _stage_public_report(db, run, revision, metadata, json_blob, markdown_blob, *, previous):
        """Stage already verified report bytes on the caller's write connection."""
        db.execute(
            "INSERT INTO main.public_reports(revision,meta,json,markdown) VALUES (?,?,?,?)",
            (revision, metadata.decode("utf-8"), json_blob, markdown_blob),
        )
        updated = db.execute(
            "UPDATE main.archive SET head=? WHERE singleton=1 AND run=? AND head IS ?",
            (revision, run, previous),
        )
        if updated.rowcount != 1:
            raise ValueError("report head changed; revision not staged")

    def publish_summary(self, result, *, run_credentials=(), objective_secrets=()):
        """Guaranteed public receipt when a custom report hook fails or execution never starts."""
        if active_connection(self.path) is None:
            self.path.stat()
        with publication(self.path):
            self._publish_summary(
                result, run_credentials=run_credentials, objective_secrets=objective_secrets,
            )

    def _publish_summary(self, result, *, run_credentials=(), objective_secrets=()):
        from base_harness.redaction import sanitize_output
        from base_harness.report.credentials import ReportRedactor
        from base_harness.report.summary import public_token_usage, token_usage_rows
        from base_harness.types import to_jsonable

        run = result.run_id
        if self.history(run):
            return
        policy = getattr(result, "assurance_policy", None)
        # What the run recorded. A result that was itself restored from an abbreviated
        # publication holds empty lists and carries those counts on its marker.
        recorded = [len(result.vulnerabilities), len(result.evidence_snapshots)]
        earlier = getattr(result, "finding_detail", None)
        if earlier is not None and earlier.get("available") is False:
            for index, key in enumerate(
                ("recorded_vulnerabilities", "recorded_evidence_snapshots")
            ):
                if type(earlier.get(key)) is int:
                    recorded[index] = earlier[key]
        tiered = {}
        if policy is not None:
            # A tier-aware run keeps its frozen policy on the abbreviated publication and says
            # that the finding detail is not in this document, with the counts it leaves out.
            from base_harness.verdict_tiers import FINDING_DETAIL_KEY, public_policy

            tiered = {
                "assurance_policy": public_policy(policy),
                FINDING_DETAIL_KEY: {
                    "available": False,
                    "reason": "terminal_accounting_summary",
                    "recorded_vulnerabilities": recorded[0],
                    "recorded_evidence_snapshots": recorded[1],
                },
            }
        redactor = ReportRedactor(run_credentials, objective_secrets=objective_secrets)
        doc = sanitize_output(
            {
                "schema_version": "base-harness-export-1",
                "run_id": run,
                "status": result.status.value,
                "stop_reason": result.stop_reason.value,
                **result.planner_diagnostics(),
                "objective_outcome": result.objective_outcome.value,
                "objective": to_jsonable(redactor.mask(result.objective)),
                "settlement": to_jsonable(result.settlement),
                "state": {"run_id": run},
                "completed": result.completed,
                "exit_code": result.exit_code,
                "vulnerabilities": [],
                "evidence_snapshots": [],
                "started_at": result.started_at,
                "ended_at": result.ended_at,
                "error": redactor.mask(result.error),
                **tiered,
            }
        )
        if result.supersession_unavailable:
            doc["supersession_unavailable"] = True
        if (usage := public_token_usage(result)) is not None:
            doc["token_usage"] = usage
        if tiered:
            from base_harness.verdict_tiers import bind_public_assurance

            bind_public_assurance(doc)
        diagnostics = []
        for key in ("rounds_started", "rounds_decided"):
            if key in doc:
                diagnostics.append(f"- **{key}:** {doc[key]}\n")
        if failure := doc.get("planner_failure"):
            diagnostics.append(f"- **planner_failure:** `{failure['code']}`\n")
            diagnostics.extend(
                f"  - **{key}:** `{failure[key]}`\n"
                for key in (
                    "round_index",
                    "configured_limit",
                    "effective_limit",
                    "attempt_limit",
                    "limited_by",
                )
            )
        diagnostics.extend(f"- **{label}:** {value}\n" for label, value in token_usage_rows(result))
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
                # A tier-aware run registers what it recorded, with the note that the detail
                # itself is not in this document; a zero would read as a known-empty result.
                **(
                    {
                        "vulnerabilities_count": recorded[0],
                        "evidence_snapshots_count": recorded[1],
                        "finding_detail": "unavailable",
                    }
                    if tiered else {}
                ),
            },
            json.dumps(doc, ensure_ascii=False).encode() + b"\n",
            (
                f"# 반복 탐색 보고서\n\n- **실행 ID:** `{run}`\n"
                f"- **실행 상태:** `{doc['status']}`\n"
                f"- **목표 결과:** `{doc['objective_outcome']}`\n"
                + "".join(diagnostics)
            ).encode(),
            previous=None,
        )

    def history(self, run):
        with self.connect() as db:
            self.identity(db, run)
            return [
                json.loads(row[0])
                for row in db.execute("SELECT meta FROM public_reports ORDER BY revision")
            ]

    @staticmethod
    def _current_decision(db, run, head):
        row = None
        if db.execute("SELECT 1 FROM sqlite_schema WHERE name='runs'").fetchone():
            row = db.execute(
                "SELECT r.version,r.current,r.cutoff,d.body FROM main.runs r "
                "LEFT JOIN main.decisions d ON d.run=r.run AND d.id=r.current WHERE r.run=?",
                (run,),
            ).fetchone()
        if head is not None:
            report = db.execute(
                "SELECT CASE WHEN length(json)<=? THEN json END, "
                "CASE WHEN length(markdown)<=? THEN markdown END FROM main.public_reports "
                "WHERE revision=?", (MAX_REPORT, MAX_REPORT, head),
            ).fetchone()
            if report is None or report[0] is None:
                raise ValueError("published report missing or exceeds read limit")
        if row is None:
            if head is not None:
                document = json.loads(report[0])
                if not isinstance(document, dict):
                    raise ValueError("invalid published report")
                if document.get("settlement") is not None:
                    raise ValueError("published decision missing")
            return None
        version, current, cutoff, raw = row
        if version == REVIEWED_EVIDENCE_VERSION:
            if head is None:
                raise ValueError("published decision missing")
            # Keep the same supported published rulesets as revision_snapshot().
            # The reviewed initializer creates a manifest, not a publication.
            raise RevisionReadError(422, "revision_schema_unsupported")
        if version == APPROVAL_WORKFLOW_VERSION and head is not None:
            from base_harness.report.approval_revision_read import read_verified_approval_revision

            _, document, _ = read_verified_approval_revision(db, run, head)
            return document["settlement"]
        if current is None and cutoff is None and head is None:
            return None
        if raw is None:
            raise ValueError("published decision missing")
        decision = json.loads(raw)
        if (
            type(decision) is not dict
            or decision.get("id") != current
            or decision.get("run") != run
            or type(decision.get("validations")) is not dict
            or not all(isinstance(decision.get(key), str) for key in (
                "status", "objective_outcome", "stop_reason", "reason",
            ))
        ):
            raise ValueError("invalid archived settlement decision")
        if head is not None and version == V2_RULESET:
            _check_publication(db, run, head, head, json.loads(report[0]), report[1])
        return decision

    def outcome(self, run):
        with self.connect() as db:
            if not db.in_transaction:
                db.execute("BEGIN")
            self.identity(db, run)
            head = db.execute("SELECT head FROM archive").fetchone()[0]
            return self._current_decision(db, run, head)

    def summary(self, run):
        with self.connect() as db:
            db.execute("BEGIN")
            self.identity(db, run)
            head, start, end = db.execute("SELECT head,started_at,ended_at FROM archive").fetchone()
            if head is not None:
                validate_revision_traffic_schema(db)
            (last,) = db.execute("SELECT coalesce(max(seq),0) FROM public_events").fetchone()
            status = outcome = stop = missing = reason = None
            d = self._current_decision(db, run, head)
            if d is not None:
                status, outcome, stop = d["status"], d["objective_outcome"], d["stop_reason"]
                reason = d["reason"]
                missing = sorted(
                    key for key, state in d.get("validations", {}).items() if state == "missing"
                )
            return dict(
                run_id=run,
                revision=head,
                latest_revision=head,
                started_at=start,
                ended_at=end,
                last_event_seq=last,
                status=status or "running",
                objective_outcome=outcome,
                stop_reason=stop,
                missing_criteria=missing,
                reason=reason,
            )

    def traffic(self, run, worker, transaction):
        with self.connect() as db:
            if not db.in_transaction:
                db.execute("BEGIN")
            self.identity(db, run)
            validate_approval_traffic_schema(db)
            row = db.execute(
                "SELECT record_json FROM traffic_entries WHERE run_id=? AND "
                "worker_run_id=? AND transaction_id=?",
                (run, worker, transaction),
            ).fetchone()
            if not row:
                raise KeyError("unknown public traffic record")
            return json.loads(row[0])

    def capture_graph(self, run, *, after=0, limit=50, private_read=False):
        """Page observed public response provenance without copying response bodies."""
        if (
            type(after) is not int
            or not 0 <= after < 2**63
            or type(limit) is not int
            or not 1 <= limit <= 100
        ):
            raise ValueError("invalid capture graph cursor or limit")
        with self.connect(private_read=private_read) as db:
            if not db.in_transaction:
                db.execute("BEGIN")
            self.identity(db, run)
            validate_approval_traffic_schema(db)
            rows = []
            if db.execute(
                "SELECT 1 FROM sqlite_schema WHERE type='table' AND name='traffic_entries'"
            ).fetchone():
                rows = db.execute(
                    """SELECT seq, worker_run_id, transaction_id,
                       (SELECT CASE WHEN count(*)=1 THEN max(json_extract(h.value,'$.value')) END
                        FROM json_each(t.record_json,'$.response.headers') h
                        WHERE lower(json_extract(h.value,'$.name'))='content-type'),
                       json_extract(record_json,'$.response.body.truncated')
                       FROM traffic_entries t WHERE run_id=? AND source='proxy' AND seq>?
                       AND json_type(record_json,'$.response.status')='integer'
                       ORDER BY seq LIMIT ?""", (run, after, limit)
                ).fetchall()
            indexed = {}
            parents = {}
            if rows and "url" in {r[1] for r in db.execute("PRAGMA table_info(traffic_entries)")}:
                # Match only already observed same-worker responses. A Referer
                # identifies a referring URL, not a JS import or navigation proof.
                for seq, worker, _tx, _, _ in rows:
                    referers = db.execute(
                        """SELECT json_extract(h.value,'$.value') FROM traffic_entries t,
                           json_each(t.record_json,'$.request.headers') h
                           WHERE t.seq=? AND lower(json_extract(h.value,'$.name'))='referer'""",
                        (seq,),
                    ).fetchall()
                    if len(referers) != 1:
                        continue
                    url = referers[0][0]
                    if not isinstance(url, str) or not url.startswith(("https://", "http://")):
                        continue
                    if any(marker in url for marker in ("?", "#", "[", "]", "@", "%")):
                        continue
                    matches = db.execute(
                        """SELECT transaction_id FROM traffic_entries WHERE run_id=?
                           AND worker_run_id=? AND seq<? AND source='proxy' AND url=?
                           AND status_code BETWEEN 200 AND 299 LIMIT 2""",
                        (run, worker, seq, url),
                    ).fetchall()
                    if len(matches) == 1:
                        parents[seq] = matches[0][0]
            if rows and db.execute(
                "SELECT 1 FROM sqlite_schema WHERE type='table' AND name='capture_script_elements'"
            ).fetchone():
                ids = [row[0] for row in rows]
                params = ",".join("?" for _ in ids)
                indexed = dict(db.execute(
                    f"SELECT seq,nodes FROM capture_script_elements WHERE seq IN ({params})", ids
                ))
        edges = []
        for seq, worker, tx, media, truncated in rows:
            provenance = {"run_id": run, "worker_run_id": worker, "transaction_id": tx}
            mime = str(media or "").partition(";")[0].strip().lower()
            kind = {"text/html": "document", "text/javascript": "script",
                    "application/javascript": "script", "application/ecmascript": "script",
                    "text/ecmascript": "script"}.get(mime, "other")
            edges.append({"from": {"run_id": run, "worker_run_id": worker},
                          "relation": "observed_response", "provenance": provenance,
                          "to": {"transaction_id": tx, "kind": kind},
                          "seq": seq,
                          "body_truncated": None if truncated is None else bool(truncated)})
            if seq in parents and kind in {"document", "script"}:
                edges.append({"from": {"transaction_id": parents[seq], "worker_run_id": worker},
                              "relation": "referrer_of", "provenance": provenance,
                              "to": {"transaction_id": tx, "kind": kind}, "seq": seq})
            for node in json.loads(indexed.get(seq, "[]")):
                edges.append({"from": {"transaction_id": tx, "worker_run_id": worker},
                              "relation": "contains_script_element", "to": node, "seq": seq,
                              "provenance": provenance})
        return {"edges": edges, "next_after": rows[-1][0] if rows else after}

    def append_revalidation(self, run, record):
        with self._v2_write() as db:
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

    def report(self, run, fmt, revision=None, *, limit=MAX_REPORT, validate_traffic=False):
        if fmt not in ("json", "markdown"):
            raise ValueError("unknown public report format")
        with self.connect() as db:
            if not db.in_transaction:
                db.execute("BEGIN")
            self.identity(db, run)
            raw, markdown, number, head = _publication_row(db, revision, fmt=fmt, limit=limit)
            if validate_traffic:
                validate_revision_traffic_schema(db)
            _check_publication(db, run, number, head, json.loads(raw), markdown)
            return raw if fmt == "json" else markdown

    def result(self, run, *, revision=None, _db=None):
        """Rehydrate only public value objects; never restore executable workers or file handles."""
        # Select report and verdict from the same read snapshot. A past revision
        # must never borrow a later operator correction from the current head.
        with (self.connect() if _db is None else nullcontext(_db)) as db:
            if not db.in_transaction:
                db.execute("BEGIN")
            self.identity(db, run)
            raw, markdown, number, head = _publication_row(db, revision)
            validate_revision_traffic_schema(db)
            doc = json.loads(raw)
            _validate_json_assurance(doc, revision=number)
            _validate_run_policy(db, doc, number)
            decision = _check_publication(db, run, number, head, doc, markdown)
            if decision is None:
                ref = (doc.get("settlement") or {}).get("id")
                row = db.execute(
                    "SELECT body FROM decisions WHERE run=? AND id=CASE WHEN ? THEN "
                    "(SELECT current FROM runs WHERE run=?) ELSE ? END",
                    (run, number == head, run, ref),
                ).fetchone()
                if row is None:
                    raise ValueError("published decision missing")
                decision = json.loads(row[0])
            doc["settlement"] = decision
            doc["status"] = doc["settlement"]["status"]
            doc["stop_reason"] = doc["settlement"]["stop_reason"]
        return _decode_public_run_result(doc, run, self.path)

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
                validate_approval_traffic_schema(source)
                if archive_uses_ruleset(source, REVIEWED_EVIDENCE_VERSION):
                    (traffic_version,) = source.execute("PRAGMA main.user_version").fetchone()
                    _verify_traffic_schema(source, traffic_version)
                (page_size,) = source.execute("PRAGMA page_size").fetchone()

                def progress(status, left, total):
                    if time.monotonic() > deadline or page_size * total > MAX_BACKUP:
                        raise ValueError("snapshot exceeds time or size budget")

                source.backup(target, pages=128, progress=progress, sleep=0.02)
                target.execute("PRAGMA journal_mode=DELETE")
            dirfd = os.open(destination.parent, os.O_DIRECTORY)
            try:
                os.link(name, destination)
                try:
                    os.fsync(dirfd)
                except OSError:
                    destination.unlink()
                    raise
            finally:
                os.close(dirfd)
        finally:
            Path(name).unlink(missing_ok=True)
