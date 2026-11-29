"""Run-private durable audit of out-of-model BOLA POST operator reviews."""

from __future__ import annotations

import hashlib
import json
import os
import sqlite3
import stat
from datetime import UTC, datetime, timedelta
from pathlib import Path
from typing import Any

from base_harness.bola_post_gate import BolaPostGate, ExactPostGrant


def _sha(value: str) -> str:
    return hashlib.sha256(value.encode("utf-8")).hexdigest()


def _json(value: Any) -> str:
    return json.dumps(value, sort_keys=True, separators=(",", ":"), ensure_ascii=False)


def _grant_descriptor(grant: ExactPostGrant) -> dict[str, Any]:
    """Persist exact comparisons without URLs, credentials, or raw request bodies."""
    return {
        "run_id": grant.run_id,
        "call_id": grant.call_id,
        "purpose": grant.purpose,
        "method": grant.method,
        "url_sha256": _sha(grant.url),
        "body_sha256": grant.body_sha256,
        "request_sha256": grant.request_sha256,
        "principal_sha256": _sha(grant.principal_id),
        "auth_context_sha256": _sha(grant.auth_context_id),
        "auth_snapshot_sha256": _sha(grant.auth_snapshot_id),
        "source_transaction_id": grant.source_transaction_id,
        "source_sha256": grant.source_sha256,
        "candidate_id": grant.candidate_id,
        "selector": grant.selector,
        "max_calls": grant.max_calls,
        "required_restore_call_id": grant.required_restore_call_id,
        "source_side_effect_free": grant.source_side_effect_free,
        "expires_at": grant.expires_at,
    }


def _review_id(
    run_id: str, stage: str, candidate_id: str, case_id: str,
    source_transaction_id: str, approval_ref: str, reviewer_digest: str,
    reviewed_at: str, expires_at: str, payload_sha256: str,
) -> str:
    return _sha(_json([
        run_id, stage, candidate_id, case_id, source_transaction_id,
        approval_ref, reviewer_digest, reviewed_at, expires_at, payload_sha256,
    ]))


def _valid_review_row(audit_id: str, row: tuple[Any, ...]) -> bool:
    if len(row) != 10:
        return False
    (run_id, stage, candidate_id, case_id, source_transaction_id,
     approval_ref, reviewer_digest, reviewed_at, expires_at,
     payload_sha256) = row
    return audit_id == _review_id(
        run_id, stage, candidate_id, case_id, source_transaction_id,
        approval_ref, reviewer_digest, reviewed_at, expires_at, payload_sha256,
    )


class PostReviewLedger:
    """Append-only review/dispatch records in a 0600 SQLite file.

    The caller must authenticate the operator before supplying reviewer_digest.
    A ledger entry records what that operator approved; it does not itself prove
    that an HTTP request was sent. Dispatch rows require matching gate receipts.
    """

    def __init__(self, db_path: Path, run_id: str) -> None:
        if not run_id or not db_path.parent.is_dir():
            raise ValueError("POST review ledger needs a run directory and run ID")
        self.db_path = db_path
        self.run_id = run_id
        if db_path.exists() or db_path.is_symlink():
            info = db_path.lstat()
            if (
                not stat.S_ISREG(info.st_mode)
                or info.st_uid != os.getuid()
                or stat.S_IMODE(info.st_mode) != 0o600
            ):
                raise ValueError("POST review ledger must be a private regular file")
        else:
            flags = os.O_RDWR | os.O_CREAT | os.O_EXCL
            if hasattr(os, "O_NOFOLLOW"):
                flags |= os.O_NOFOLLOW
            fd = os.open(db_path, flags, 0o600)
            os.close(fd)
            db_path.chmod(0o600)
        with sqlite3.connect(db_path) as db:
            db.execute("PRAGMA journal_mode=DELETE")
            db.execute("""
                CREATE TABLE IF NOT EXISTS post_review_meta (
                    run_id TEXT PRIMARY KEY
                )
            """)
            row = db.execute("SELECT run_id FROM post_review_meta").fetchone()
            if row is None:
                db.execute("INSERT INTO post_review_meta VALUES (?)", (run_id,))
            elif row[0] != run_id:
                raise ValueError("POST review ledger belongs to another run")
            db.execute("""
                CREATE TABLE IF NOT EXISTS post_operator_reviews (
                    audit_id TEXT PRIMARY KEY,
                    run_id TEXT NOT NULL,
                    stage TEXT NOT NULL,
                    candidate_id TEXT NOT NULL,
                    case_id TEXT NOT NULL,
                    source_transaction_id TEXT NOT NULL,
                    approval_ref TEXT NOT NULL UNIQUE,
                    reviewer_digest TEXT NOT NULL,
                    reviewed_at TEXT NOT NULL,
                    expires_at TEXT NOT NULL,
                    payload_sha256 TEXT NOT NULL,
                    payload_json TEXT NOT NULL
                )
            """)
            db.execute("""
                CREATE TABLE IF NOT EXISTS post_gate_dispatches (
                    audit_id TEXT NOT NULL,
                    worker_run_id TEXT NOT NULL,
                    call_id TEXT NOT NULL,
                    request_sha256 TEXT NOT NULL,
                    sender_sent_at TEXT NOT NULL,
                    proxy_sent_at TEXT NOT NULL,
                    PRIMARY KEY (audit_id, worker_run_id, call_id),
                    FOREIGN KEY (audit_id) REFERENCES post_operator_reviews(audit_id)
                )
            """)
            db.execute("""
                CREATE UNIQUE INDEX IF NOT EXISTS post_dispatch_once
                ON post_gate_dispatches(worker_run_id, call_id)
            """)

    def append_review(
        self, *, stage: str, candidate_id: str, case_id: str,
        source_transaction_id: str, approval_ref: str, reviewer_digest: str,
        expires_at: datetime, grants: tuple[ExactPostGrant, ...],
        extra: dict[str, str] | None = None,
    ) -> str:
        now = datetime.now(UTC)
        if (
            stage not in {"source", "case", "cross"}
            or not candidate_id or not case_id or not source_transaction_id
            or not approval_ref or not reviewer_digest
            or len(reviewer_digest) != 64
            or any(char not in "0123456789abcdef" for char in reviewer_digest)
            or expires_at.tzinfo is None
            or not now < expires_at.astimezone(UTC) <= now + timedelta(hours=24)
            or any(not grant.run_id for grant in grants)
        ):
            raise ValueError("operator review scope, identity, or expiry is invalid")
        payload = {
            "grants": [_grant_descriptor(grant) for grant in grants],
            "extra": extra or {},
        }
        payload_json = _json(payload)
        payload_sha256 = _sha(payload_json)
        reviewed_at = now.isoformat()
        expiry = expires_at.astimezone(UTC).isoformat()
        audit_id = _review_id(
            self.run_id, stage, candidate_id, case_id, source_transaction_id,
            approval_ref, reviewer_digest, reviewed_at, expiry, payload_sha256,
        )
        with sqlite3.connect(self.db_path) as db:
            db.execute(
                """INSERT INTO post_operator_reviews VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)""",
                (
                    audit_id, self.run_id, stage, candidate_id, case_id,
                    source_transaction_id, approval_ref, reviewer_digest,
                    reviewed_at, expiry,
                    payload_sha256, payload_json,
                ),
            )
        return audit_id

    def active(
        self, audit_id: str, *, stage: str, candidate_id: str,
        grants: tuple[ExactPostGrant, ...],
    ) -> bool:
        with sqlite3.connect(self.db_path) as db:
            row = db.execute(
                """SELECT run_id, stage, candidate_id, case_id,
                          source_transaction_id, approval_ref, reviewer_digest,
                          reviewed_at, expires_at, payload_sha256, payload_json
                   FROM post_operator_reviews WHERE audit_id = ?""",
                (audit_id,),
            ).fetchone()
        if row is None:
            return False
        (run_id, stored_stage, stored_candidate, _, _, _, _, _, expiry,
         digest, payload_json) = row
        try:
            payload = json.loads(payload_json)
            return bool(
                _valid_review_row(audit_id, row[:10])
                and run_id == self.run_id
                and stored_stage == stage
                and stored_candidate == candidate_id
                and datetime.now(UTC) < datetime.fromisoformat(expiry)
                and digest == _sha(payload_json)
                and payload["grants"] == [_grant_descriptor(grant) for grant in grants]
            )
        except (KeyError, TypeError, ValueError):
            return False

    def record_gate_dispatch(
        self, audit_id: str, grant: ExactPostGrant, gate: BolaPostGate,
    ) -> bool:
        """Persist only an actual one-use sender plus proxy upstream dispatch."""
        with sqlite3.connect(self.db_path) as db:
            row = db.execute(
                """SELECT run_id, stage, candidate_id, case_id,
                          source_transaction_id, approval_ref, reviewer_digest,
                          reviewed_at, expires_at, payload_sha256, payload_json
                   FROM post_operator_reviews WHERE audit_id = ?""",
                (audit_id,),
            ).fetchone()
        if row is None:
            return False
        run_id, stage, candidate_id = row[:3]
        payload_json = row[10]
        try:
            descriptors = json.loads(payload_json)["grants"]
        except (KeyError, TypeError, ValueError):
            return False
        if (
            not _valid_review_row(audit_id, row[:10])
            or row[9] != _sha(payload_json)
            or run_id != self.run_id
            or stage not in {"source", "cross"}
            or candidate_id != grant.candidate_id
            or _grant_descriptor(grant) not in descriptors
            or gate.grant_for(grant.run_id, grant.call_id) != grant
        ):
            return False
        sender, proxy = gate.receipts(grant.run_id, grant.call_id)
        if (
            sender is None or proxy is None
            or sender[0] != grant.request_sha256
            or proxy[0] != grant.request_sha256
        ):
            return False
        issued_at = gate.grant_issued_at(grant.run_id, grant.call_id)
        try:
            reviewed = datetime.fromisoformat(row[7])
            issued = datetime.fromisoformat(issued_at)
            sender_at = datetime.fromisoformat(sender[2])
            proxy_at = datetime.fromisoformat(proxy[1])
            expiry = datetime.fromisoformat(row[8])
            if not all(
                value.tzinfo is not None
                for value in (reviewed, issued, sender_at, proxy_at, expiry)
            ) or not reviewed <= issued <= sender_at <= proxy_at <= expiry:
                return False
        except (TypeError, ValueError):
            return False
        with sqlite3.connect(self.db_path) as db:
            db.execute(
                "INSERT OR IGNORE INTO post_gate_dispatches VALUES (?, ?, ?, ?, ?, ?)",
                (
                    audit_id, grant.run_id, grant.call_id, grant.request_sha256,
                    sender[2], proxy[1],
                ),
            )
            existing = db.execute(
                """SELECT audit_id, request_sha256, sender_sent_at, proxy_sent_at
                   FROM post_gate_dispatches
                   WHERE worker_run_id = ? AND call_id = ?""",
                (grant.run_id, grant.call_id),
            ).fetchone()
        return existing == (
            audit_id, grant.request_sha256, sender[2], proxy[1],
        )

    def public_dispatch_ref(
        self, audit_id: str, grant: ExactPostGrant,
    ) -> dict[str, str] | None:
        """Return a redacted reference only for a current, exact durable dispatch."""
        with sqlite3.connect(self.db_path) as db:
            review = db.execute(
                """SELECT run_id, stage, candidate_id, case_id,
                          source_transaction_id, approval_ref, reviewer_digest,
                          reviewed_at, expires_at, payload_sha256, payload_json
                   FROM post_operator_reviews WHERE audit_id = ?""",
                (audit_id,),
            ).fetchone()
            dispatch = db.execute(
                """SELECT request_sha256, sender_sent_at, proxy_sent_at
                   FROM post_gate_dispatches
                   WHERE audit_id = ? AND worker_run_id = ? AND call_id = ?""",
                (audit_id, grant.run_id, grant.call_id),
            ).fetchone()
        if review is None or dispatch is None:
            return None
        try:
            payload = json.loads(review[10])
            reviewed = datetime.fromisoformat(review[7])
            expiry = datetime.fromisoformat(review[8])
            sender_at = datetime.fromisoformat(dispatch[1])
            proxy_at = datetime.fromisoformat(dispatch[2])
            if (
                not _valid_review_row(audit_id, review[:10])
                or review[0] != self.run_id
                or review[2] != grant.candidate_id
                or review[9] != _sha(review[10])
                or _grant_descriptor(grant) not in payload["grants"]
                or dispatch[0] != grant.request_sha256
                or not all(value.tzinfo is not None for value in (
                    reviewed, sender_at, proxy_at, expiry,
                ))
                or not reviewed <= sender_at <= proxy_at <= expiry
                or datetime.now(UTC) >= expiry
            ):
                return None
        except (KeyError, TypeError, ValueError):
            return None
        return {
            "call_id": grant.call_id,
            "request_sha256": grant.request_sha256,
            "dispatch_sha256": _sha(_json([
                audit_id, grant.run_id, grant.call_id, *dispatch,
            ])),
        }
