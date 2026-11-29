"""Run-private audit for independently reviewed BOLA read policy evidence."""

from __future__ import annotations

import hashlib
import json
import os
import sqlite3
import stat
from datetime import UTC, datetime
from pathlib import Path

from .family_receipts import BolaFamilyClaim
from .list_receipts import BolaListClaim
from .operator_proof import ScopedOperatorProof


def _digest(value: object) -> str:
    payload = json.dumps(value, sort_keys=True, separators=(",", ":"), ensure_ascii=False)
    return hashlib.sha256(payload.encode()).hexdigest()


class PolicyReviewLedger:
    """Append-only, redacted proof references; never stores raw credentials or policy lists."""

    def __init__(self, path: Path, run_id: str) -> None:
        if not run_id or not path.parent.is_dir():
            raise ValueError("policy review ledger needs an existing run directory")
        self.path, self.run_id = path, run_id
        if path.exists() or path.is_symlink():
            info = path.lstat()
            if (not stat.S_ISREG(info.st_mode) or info.st_uid != os.getuid()
                    or stat.S_IMODE(info.st_mode) != 0o600):
                raise ValueError("policy review ledger must be a private regular file")
        else:
            flags = os.O_RDWR | os.O_CREAT | os.O_EXCL
            if hasattr(os, "O_NOFOLLOW"):
                flags |= os.O_NOFOLLOW
            fd = os.open(path, flags, 0o600)
            os.close(fd)
        with sqlite3.connect(path) as db:
            db.execute("PRAGMA journal_mode=DELETE")
            db.execute("CREATE TABLE IF NOT EXISTS policy_review_meta (run_id TEXT PRIMARY KEY)")
            row = db.execute("SELECT run_id FROM policy_review_meta").fetchone()
            if row is None:
                db.execute("INSERT INTO policy_review_meta VALUES (?)", (run_id,))
            elif row[0] != run_id:
                raise ValueError("policy review ledger belongs to another run")
            db.execute("""CREATE TABLE IF NOT EXISTS policy_reviews (
                audit_id TEXT PRIMARY KEY, run_id TEXT NOT NULL,
                candidate_id TEXT NOT NULL, intent_id TEXT NOT NULL,
                manifest_sha256 TEXT NOT NULL, reviewer_ref_sha256 TEXT NOT NULL,
                claim_sha256 TEXT NOT NULL, evidence_ids_sha256 TEXT NOT NULL,
                expires_at TEXT NOT NULL, recorded_at TEXT NOT NULL
            )""")

    def record(
        self, claim: BolaListClaim | BolaFamilyClaim, proof: ScopedOperatorProof,
        reviewer_ref: str, evidence_ids: tuple[str, ...],
    ) -> str:
        """Return a public-safe audit digest only for the exact current claim."""
        if (
            claim.run_id != self.run_id or proof.run_id != self.run_id
            or claim.candidate_id != proof.candidate_id
            or claim.intent_id != proof.intent_id
            or not reviewer_ref or len(reviewer_ref) > 128
            or any(ord(char) < 32 for char in reviewer_ref)
            or len(proof.manifest_sha256) != 64
            or proof.expires_at.tzinfo is None
            or proof.expires_at <= datetime.now(UTC)
            or not evidence_ids or any(not item for item in evidence_ids)
        ):
            raise ValueError("policy review is not bound to the current case")
        claim_digest = _digest([
            claim.run_id, claim.candidate_id, claim.intent_id,
            proof.family, proof.route_template,
            claim.owner_receipt_id, claim.requester_receipt_id,
            claim.owner_url, claim.requester_url,
            claim.owner_context_id, claim.requester_context_id,
            claim.owner_object_id, claim.requester_object_id,
            claim.approved_grants,
        ])
        reviewer_digest = hashlib.sha256(reviewer_ref.encode()).hexdigest()
        evidence_digest = _digest(evidence_ids)
        expiry = proof.expires_at.astimezone(UTC).isoformat()
        recorded = datetime.now(UTC).isoformat()
        audit_id = _digest([
            self.run_id, claim.candidate_id, claim.intent_id,
            proof.manifest_sha256, reviewer_digest, claim_digest,
            evidence_digest, expiry, recorded,
        ])
        with sqlite3.connect(self.path) as db:
            db.execute(
                "INSERT INTO policy_reviews VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)",
                (audit_id, self.run_id, claim.candidate_id, claim.intent_id,
                 proof.manifest_sha256, reviewer_digest, claim_digest,
                 evidence_digest, expiry, recorded),
            )
        return audit_id


__all__ = ("PolicyReviewLedger",)
