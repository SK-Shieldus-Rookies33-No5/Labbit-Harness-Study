"""SQLite state and audit transactions for UI starts."""

from __future__ import annotations

import os
import sqlite3
import threading
from contextlib import contextmanager, suppress
from datetime import UTC, datetime
from http import HTTPStatus
from pathlib import Path
from typing import Any

from base_harness.run_db import NAME as RUN_DB_NAME
from base_harness.ui_attachments import NO_ATTACHMENTS, Attachments
from base_harness.ui_config_files import UiJobApiError


def _now_iso() -> str:
    return datetime.now(UTC).isoformat().replace("+00:00", "Z")


def _insert_audit(
    conn: sqlite3.Connection,
    row: tuple[str, str, str, str, str | None, str | None],
) -> None:
    conn.execute(
        """
        INSERT INTO start_audit(
            ts, owner, job_id, start_request_id, outcome, run_id, reason_code
        ) VALUES (?, ?, ?, ?, ?, ?, ?)
        """,
        row,
    )


class _StartStore:
    """Durable SQLite store for idempotent UI starts, run ownership, and start audits."""

    def __init__(self, db_path: Path) -> None:
        self.path = db_path.resolve()
        self.path.parent.mkdir(parents=True, exist_ok=True)
        self._lock = threading.RLock()
        self._initialize()

    @contextmanager
    def _connect(self, *, write: bool = False):
        conn = sqlite3.connect(str(self.path), timeout=5.0, isolation_level=None)
        conn.row_factory = sqlite3.Row
        try:
            if write:
                conn.execute("BEGIN IMMEDIATE")
            yield conn
            if write and conn.in_transaction:
                conn.execute("COMMIT")
        except BaseException:
            if write and conn.in_transaction:
                with suppress(sqlite3.Error):
                    conn.execute("ROLLBACK")
            raise
        finally:
            conn.close()

    def _initialize(self) -> None:
        with self._lock:
            if not self.path.exists():
                self.path.touch(mode=0o600, exist_ok=True)
            with self._connect(write=True) as conn:
                conn.execute(
                    """
                    CREATE TABLE IF NOT EXISTS start_requests (
                        owner TEXT NOT NULL,
                        start_request_id TEXT NOT NULL,
                        job_id TEXT NOT NULL,
                        status TEXT NOT NULL,
                        run_id TEXT,
                        reason_code TEXT,
                        public_objective TEXT NOT NULL DEFAULT '',
                        created_at TEXT NOT NULL,
                        PRIMARY KEY (owner, start_request_id)
                    )
                    """
                )
                conn.execute(
                    """
                    CREATE TABLE IF NOT EXISTS run_owners (
                        run_id TEXT PRIMARY KEY,
                        owner TEXT NOT NULL,
                        job_id TEXT NOT NULL,
                        start_request_id TEXT NOT NULL,
                        run_dir TEXT NOT NULL,
                        public_objective TEXT NOT NULL DEFAULT '',
                        created_at TEXT NOT NULL
                    )
                    """
                )
                conn.execute(
                    """
                    CREATE TABLE IF NOT EXISTS start_audit (
                        seq INTEGER PRIMARY KEY AUTOINCREMENT,
                        ts TEXT NOT NULL,
                        owner TEXT NOT NULL,
                        job_id TEXT NOT NULL,
                        start_request_id TEXT NOT NULL,
                        outcome TEXT NOT NULL,
                        run_id TEXT,
                        reason_code TEXT
                    )
                    """
                )
                for table in ("start_requests", "run_owners"):
                    cols = {
                        row["name"]
                        for row in conn.execute(f"PRAGMA table_info({table})").fetchall()
                    }
                    if "public_objective" not in cols:
                        conn.execute(
                            f"ALTER TABLE {table} "
                            "ADD COLUMN public_objective TEXT NOT NULL DEFAULT ''"
                        )
                cols = {row["name"] for row in conn.execute("PRAGMA table_info(start_requests)")}
                for name, declaration in (
                    ("attachment_fingerprint", f"TEXT NOT NULL DEFAULT '{NO_ATTACHMENTS}'"),
                    ("attachment_run_id", "TEXT"),
                    ("attachment_nonce", "TEXT"),
                    ("attachment_cleanup", "TEXT"),
                ):
                    if name not in cols:
                        conn.execute(f"ALTER TABLE start_requests ADD COLUMN {name} {declaration}")
            with suppress(OSError):
                os.chmod(self.path, 0o600)

    def reserve_start(
        self,
        owner: str,
        start_request_id: str,
        job_id: str,
        run_id: str,
        attachments: Attachments | None = None,
    ) -> tuple[str, dict[str, Any]]:
        """Atomically reserve `(owner, start_request_id)` as `pending` before side effects."""
        now = _now_iso()
        with self._lock, self._connect(write=True) as conn:
            row = conn.execute(
                "SELECT * FROM start_requests WHERE owner=? AND start_request_id=?",
                (owner, start_request_id),
            ).fetchone()
            if row is not None:
                return "existing", dict(row)
            nonce = os.urandom(16).hex() if attachments is not None else None
            fingerprint = attachments.fingerprint(nonce) if nonce is not None else NO_ATTACHMENTS
            conn.execute(
                """
                INSERT INTO start_requests(
                    owner, start_request_id, job_id, status, run_id,
                    reason_code, public_objective, created_at,
                    attachment_fingerprint, attachment_run_id, attachment_nonce
                ) VALUES (?, ?, ?, 'pending', ?, NULL, '', ?, ?, ?, ?)
                """,
                (
                    owner,
                    start_request_id,
                    job_id,
                    run_id,
                    now,
                    fingerprint,
                    run_id if nonce is not None else None,
                    nonce,
                ),
            )
            created = conn.execute(
                "SELECT * FROM start_requests WHERE owner=? AND start_request_id=?",
                (owner, start_request_id),
            ).fetchone()
            return "reserved", dict(created)

    def mark_started(
        self,
        owner: str,
        start_request_id: str,
        job_id: str,
        run_id: str,
        run_dir: Path,
        public_objective: str,
        *,
        reconciled: bool = False,
    ) -> None:
        now = _now_iso()
        with self._lock, self._connect(write=True) as conn:
            cur = conn.execute(
                """
                UPDATE start_requests
                   SET status='started', run_id=?, reason_code=NULL, public_objective=?
                 WHERE owner=? AND start_request_id=? AND status='pending' AND run_id=?
                """,
                (run_id, public_objective, owner, start_request_id, run_id),
            )
            if cur.rowcount != 1:
                raise UiJobApiError(
                    HTTPStatus.CONFLICT,
                    "start_state_changed",
                    "start reservation state changed",
                )
            conn.execute(
                """
                INSERT INTO run_owners(
                    run_id, owner, job_id, start_request_id, run_dir,
                    public_objective, created_at
                ) VALUES (?, ?, ?, ?, ?, ?, ?)
                """,
                (run_id, owner, job_id, start_request_id, str(run_dir), public_objective, now),
            )
            outcome = "reconciled_started" if reconciled else "started"
            _insert_audit(conn, (now, owner, job_id, start_request_id, outcome, run_id, None))

    def mark_denied(self, owner: str, start_request_id: str, job_id: str, reason_code: str) -> None:
        now = _now_iso()
        with self._lock, self._connect(write=True) as conn:
            conn.execute(
                """
                INSERT INTO start_requests(
                    owner, start_request_id, job_id, status, run_id,
                    reason_code, public_objective, created_at
                ) VALUES (?, ?, ?, 'denied', NULL, ?, '', ?)
                ON CONFLICT(owner, start_request_id) DO UPDATE
                    SET status='denied', run_id=NULL, reason_code=excluded.reason_code
                """,
                (owner, start_request_id, job_id, reason_code, now),
            )
            _insert_audit(conn, (now, owner, job_id, start_request_id, "denied", None, reason_code))

    def mark_failed_before_start(
        self,
        owner: str,
        start_request_id: str,
        job_id: str,
        reason_code: str,
        *,
        cleanup: bool = False,
        reconciled: bool = False,
    ) -> None:
        now = _now_iso()
        with self._lock, self._connect(write=True) as conn:
            conn.execute(
                """
                INSERT INTO start_requests(
                    owner, start_request_id, job_id, status, run_id,
                    reason_code, public_objective, created_at, attachment_cleanup
                ) VALUES (?, ?, ?, 'failed_before_start', NULL, ?, '', ?, ?)
                ON CONFLICT(owner, start_request_id) DO UPDATE
                    SET status='failed_before_start', run_id=NULL, reason_code=excluded.reason_code,
                        attachment_cleanup=excluded.attachment_cleanup
                """,
                (owner, start_request_id, job_id, reason_code, now, "pending" if cleanup else None),
            )
            outcome = "reconciled_failed" if reconciled else "failed"
            _insert_audit(conn, (now, owner, job_id, start_request_id, outcome, None, reason_code))

    def set_pending_objective(self, row: dict[str, Any], objective: str) -> None:
        with self._lock, self._connect(write=True) as conn:
            conn.execute(
                "UPDATE start_requests SET public_objective=? "
                "WHERE owner=? AND start_request_id=? AND status='pending'",
                (objective, row["owner"], row["start_request_id"]),
            )

    def clear_attachment_cleanup(self, row: dict[str, Any]) -> None:
        with self._lock, self._connect(write=True) as conn:
            conn.execute(
                "UPDATE start_requests SET attachment_cleanup=NULL "
                "WHERE owner=? AND start_request_id=? AND attachment_nonce=?",
                (row["owner"], row["start_request_id"], row["attachment_nonce"]),
            )

    def get_start(self, owner: str, start_request_id: str) -> dict[str, Any] | None:
        with self._lock, self._connect() as conn:
            row = conn.execute(
                "SELECT * FROM start_requests WHERE owner=? AND start_request_id=?",
                (owner, start_request_id),
            ).fetchone()
            return dict(row) if row is not None else None

    def interrupted_attachments(self) -> list[dict[str, Any]]:
        with self._lock, self._connect() as conn:
            return [
                dict(row)
                for row in conn.execute(
                    "SELECT * FROM start_requests WHERE attachment_cleanup='pending' "
                    "OR (status='pending' AND attachment_fingerprint<>?)",
                    (NO_ATTACHMENTS,),
                )
            ]

    def lookup_or_fence_absent(self, owner: str, start_request_id: str) -> dict[str, Any] | None:
        """Return existing start row, or insert an `abandoned` tombstone before returning None."""
        now = _now_iso()
        with self._lock, self._connect(write=True) as conn:
            row = conn.execute(
                "SELECT * FROM start_requests WHERE owner=? AND start_request_id=?",
                (owner, start_request_id),
            ).fetchone()
            if row is not None:
                return dict(row)
            conn.execute(
                """
                INSERT INTO start_requests(
                    owner, start_request_id, job_id, status, run_id,
                    reason_code, public_objective, created_at
                ) VALUES (?, ?, '', 'abandoned', NULL, 'lookup_confirmed_absent', '', ?)
                """,
                (owner, start_request_id, now),
            )
            _insert_audit(
                conn,
                (now, owner, "", start_request_id, "abandoned", None, "lookup_confirmed_absent"),
            )
            return None

    def reconcile_pending(self, out_dir: Path) -> None:
        """Promote or fail any `pending` rows left by an interrupted process."""
        now = _now_iso()
        with self._lock, self._connect(write=True) as conn:
            pending_rows = conn.execute(
                "SELECT * FROM start_requests WHERE status='pending' AND attachment_fingerprint=?",
                (NO_ATTACHMENTS,),
            ).fetchall()
            for row in pending_rows:
                run_id = row["run_id"]
                run_dir = (out_dir / run_id) if run_id else None
                if run_id and run_dir is not None and (run_dir / RUN_DB_NAME).is_file():
                    conn.execute(
                        "UPDATE start_requests SET status='started' "
                        "WHERE owner=? AND start_request_id=?",
                        (row["owner"], row["start_request_id"]),
                    )
                    conn.execute(
                        """
                        INSERT OR IGNORE INTO run_owners(
                            run_id, owner, job_id, start_request_id, run_dir,
                            public_objective, created_at
                        ) VALUES (?, ?, ?, ?, ?, ?, ?)
                        """,
                        (
                            run_id,
                            row["owner"],
                            row["job_id"],
                            row["start_request_id"],
                            str(run_dir),
                            row["public_objective"],
                            now,
                        ),
                    )
                    _insert_audit(
                        conn,
                        (
                            now,
                            row["owner"],
                            row["job_id"],
                            row["start_request_id"],
                            "reconciled_started",
                            run_id,
                            None,
                        ),
                    )
                else:
                    conn.execute(
                        """
                        UPDATE start_requests
                           SET status='failed_before_start', run_id=NULL,
                               reason_code='interrupted_before_start'
                         WHERE owner=? AND start_request_id=?
                        """,
                        (row["owner"], row["start_request_id"]),
                    )
                    _insert_audit(
                        conn,
                        (
                            now,
                            row["owner"],
                            row["job_id"],
                            row["start_request_id"],
                            "reconciled_failed",
                            None,
                            "interrupted_before_start",
                        ),
                    )

    def record_audit(
        self,
        owner: str,
        job_id: str,
        start_request_id: str,
        outcome: str,
        run_id: str | None = None,
        reason_code: str | None = None,
    ) -> None:
        now = _now_iso()
        with self._lock, self._connect(write=True) as conn:
            _insert_audit(
                conn, (now, owner, job_id, start_request_id, outcome, run_id, reason_code)
            )

    def list_runs_for_owner(self, owner: str) -> list[dict[str, Any]]:
        with self._lock, self._connect() as conn:
            rows = conn.execute(
                "SELECT * FROM run_owners WHERE owner=? ORDER BY created_at DESC, rowid DESC",
                (owner,),
            ).fetchall()
            return [dict(r) for r in rows]

    def get_run_owner(self, run_id: str) -> dict[str, Any] | None:
        with self._lock, self._connect() as conn:
            row = conn.execute("SELECT * FROM run_owners WHERE run_id=?", (run_id,)).fetchone()
            return dict(row) if row else None

    def registered_run_ids(self) -> frozenset[str]:
        """Every run id any owner registered; such ids are never shadowed by CLI discovery."""
        with self._lock, self._connect() as conn:
            return frozenset(row[0] for row in conn.execute("SELECT run_id FROM run_owners"))

    def audit_rows(self) -> list[dict[str, Any]]:
        with self._lock, self._connect() as conn:
            rows = conn.execute("SELECT * FROM start_audit ORDER BY seq ASC").fetchall()
            return [dict(r) for r in rows]
