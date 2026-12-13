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
                    ("expected_run_dir", "TEXT"),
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
        *,
        run_dir: Path | None = None,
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
                    attachment_fingerprint, attachment_run_id, attachment_nonce, expected_run_dir
                ) VALUES (?, ?, ?, 'pending', ?, NULL, '', ?, ?, ?, ?, ?)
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
                    str(run_dir) if run_dir is not None else None,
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
                 WHERE owner=? AND start_request_id=? AND status='pending' AND run_id=? AND job_id=?
                   AND (expected_run_dir IS NULL OR expected_run_dir=?)
                """,
                (run_id, public_objective, owner, start_request_id, run_id, job_id, str(run_dir)),
            )
            if cur.rowcount != 1:
                raise UiJobApiError(
                    HTTPStatus.CONFLICT,
                    "start_state_changed",
                    "start reservation state changed",
                )
            existing = conn.execute(
                "SELECT owner, job_id, start_request_id, run_dir, public_objective "
                "FROM run_owners WHERE run_id=?", (run_id,),
            ).fetchone()
            expected = (owner, job_id, start_request_id, str(run_dir), public_objective)
            if existing is not None and (not reconciled or tuple(existing) != expected):
                raise UiJobApiError(409, "start_state_changed", "run ownership conflict")
            if existing is None:
                conn.execute(
                    """
                    INSERT INTO run_owners(
                        run_id, owner, job_id, start_request_id, run_dir,
                        public_objective, created_at
                    ) VALUES (?, ?, ?, ?, ?, ?, ?)
                    """,
                    (run_id, *expected, now),
                )
            outcome = "reconciled_started" if reconciled else "started"
            _insert_audit(conn, (now, owner, job_id, start_request_id, outcome, run_id, None))

    def mark_denied(
        self, owner: str, start_request_id: str, job_id: str, reason_code: str, run_id: str,
    ) -> bool:
        return self._finish_pending(
            owner, start_request_id, job_id, reason_code, run_id, "denied", "denied",
        )

    def mark_failed_before_start(
        self, owner: str, start_request_id: str, job_id: str, reason_code: str, run_id: str,
        *, cleanup: bool = False, reconciled: bool = False,
    ) -> bool:
        return self._finish_pending(
            owner, start_request_id, job_id, reason_code, run_id, "failed_before_start",
            "reconciled_failed" if reconciled else "failed", cleanup=cleanup,
        )

    def _finish_pending(
        self, owner: str, start_request_id: str, job_id: str, reason_code: str, run_id: str,
        status: str, outcome: str, *, cleanup: bool = False,
    ) -> bool:
        with self._lock, self._connect(write=True) as conn:
            changed = conn.execute(
                """
                UPDATE start_requests
                   SET status=?, run_id=NULL, reason_code=?, attachment_cleanup=?
                 WHERE owner=? AND start_request_id=? AND job_id=? AND status='pending'
                   AND run_id=? AND NOT EXISTS (SELECT 1 FROM run_owners WHERE run_id=?)
                """,
                (status, reason_code, "pending" if cleanup else None, owner, start_request_id,
                 job_id, run_id, run_id),
            )
            if changed.rowcount != 1:
                return False
            _insert_audit(
                conn, (_now_iso(), owner, job_id, start_request_id, outcome, None, reason_code)
            )
            return True

    def set_pending_objective(self, row: dict[str, Any], objective: str) -> None:
        with self._lock, self._connect(write=True) as conn:
            conn.execute(
                "UPDATE start_requests SET public_objective=? "
                "WHERE owner=? AND start_request_id=? AND status='pending' AND run_id=?",
                (objective, row["owner"], row["start_request_id"], row["run_id"]),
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

    def interrupted_starts(self) -> list[dict[str, Any]]:
        with self._lock, self._connect() as conn:
            return [
                dict(row)
                for row in conn.execute(
                    "SELECT * FROM start_requests WHERE attachment_cleanup='pending' "
                    "OR status='pending'",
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
