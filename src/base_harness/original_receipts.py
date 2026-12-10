"""Public verification of run-bound reviewer receipts. Contains no vault access."""

from __future__ import annotations

import base64
import re

from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey

PREFIX = "orig1_"


def receipt_message(run_id: str, token: bytes) -> bytes:
    if not re.fullmatch(r"[A-Za-z0-9][A-Za-z0-9._-]{0,127}", run_id) or ".." in run_id:
        raise ValueError("invalid original evidence run")
    return b"base-harness/original/v1\x00" + run_id.encode("ascii") + b"\x00" + token


def encode_receipt(token: bytes, signature: bytes) -> str:
    return PREFIX + base64.urlsafe_b64encode(token + signature).rstrip(b"=").decode("ascii")


def verify_receipt(public_key: bytes, run_id: str, evidence_id: str) -> bytes:
    if not isinstance(evidence_id, str) or not re.fullmatch(
        r"orig1_[A-Za-z0-9_-]{107}", evidence_id
    ):
        raise ValueError("invalid original evidence reference")
    raw = base64.urlsafe_b64decode(evidence_id[len(PREFIX) :] + "=")
    token, signature = raw[:16], raw[16:]
    if encode_receipt(token, signature) != evidence_id:
        raise ValueError("invalid original evidence reference")
    try:
        Ed25519PublicKey.from_public_bytes(public_key).verify(
            signature, receipt_message(run_id, token)
        )
    except InvalidSignature:
        raise ValueError("invalid original evidence reference") from None
    return token


def verified_ids(run_id: str, ids: object, public_key: bytes | None) -> tuple[str, ...]:
    if (
        not isinstance(ids, (list, tuple))
        or len(ids) > 64
        or not all(isinstance(value, str) for value in ids)
        or len(set(ids)) != len(ids)
    ):
        raise ValueError("invalid original evidence references")
    for value in ids:
        if public_key is None:
            raise ValueError("reviewer verification is not configured")
        verify_receipt(public_key, run_id, value)
    return tuple(ids)


def reference_record(
    run_id: str, ids: object, reason: str | None, public_key: bytes | None
) -> dict:
    checked = verified_ids(run_id, ids, public_key)
    if reason is not None:
        if checked or reason not in (
            "not_collected",
            "already_masked",
            "stored_copy",
            "empty_submission",
            "storage_failed",
            "submission_too_large",
        ):
            raise ValueError("invalid original evidence absence reason")
        return {"status": "unavailable", "ids": [], "reason": reason}
    return {"status": "receipt_verified" if checked else "not_submitted", "ids": list(checked)}
