"""Private per-planner-run secret membership index and its reason-coded coverage gaps.

The index keeps only keyed HMAC fingerprints; no raw secret value survives `add_values()`.
`CoverageGap` string values appear in logs and reports and are a compatibility contract.
"""

from __future__ import annotations

import hmac
import threading
from collections.abc import Iterable
from dataclasses import dataclass, field
from datetime import datetime
from enum import StrEnum
from secrets import token_bytes
from typing import Any

from base_harness.redaction import harvest_record_secrets

Record = dict[str, Any]

_MAX_INDEXED_SECRETS = 65536
_SECRET_ANCHOR_LENGTH = 32
"""W: a secret longer than W is indexed by its first W characters (its anchor).

Text that contains the secret also contains its anchor, so truncation adds no false negatives;
the only new matches are texts holding the first W characters of a credential (the safe
direction). Indexed lengths are therefore bounded by W, which bounds probe cost."""


class CoverageGap(StrEnum):
    """Why the run-secret index can no longer certify absence. Values are a log contract."""

    CAPACITY = "capacity"
    HARVEST_ERROR = "harvest_error"
    CAPTURE_SANITIZED = "capture_sanitized"
    CAPTURE_UNATTESTED = "capture_unattested"
    PROXY_IDENTITY_MISMATCH = "proxy_identity_mismatch"
    PROXY_CAPTURE_PARTIAL = "proxy_capture_partial"
    PRODUCER_UNATTESTED = "producer_unattested"
    INVALID_SECRET = "invalid_secret"
    # ENH-06: the run was recovered in a new process; fingerprints harvested before are gone.
    RESUMED = "resumed"


class GapProducer(StrEnum):
    """Which producer category opened a run's first coverage gap. Values are a log contract."""

    TOOL_CAPTURE = "tool_capture"
    PROXY_CAPTURE = "proxy_capture"
    SECRET_REGISTRATION = "secret_registration"
    BROWSER_LOGIN = "browser_login"
    SQLMAP = "sqlmap"
    RUN_RECOVERY = "run_recovery"
    UNSPECIFIED = "unspecified"


def secret_anchor(secret: str) -> str:
    """The indexed form of a secret: whole up to W characters, else its first W characters."""
    return secret if len(secret) <= _SECRET_ANCHOR_LENGTH else secret[:_SECRET_ANCHOR_LENGTH]


class _RunSecretIndex:
    """Private, per-planner-run secret membership filter; no raw value survives add()."""

    def __init__(self) -> None:
        self.key = token_bytes(32)
        self.fingerprints: set[tuple[int, bytes]] = set()
        self.lengths: set[int] = set()
        self.capture_count = 0
        # Insertion order records the first-transition reason; counts carry no values.
        self.gaps: dict[CoverageGap, int] = {}
        # Set once, when the first gap's transition (complete -> incomplete) was reported.
        self.first_gap_reported = False
        self.first_gap_thread: int | None = None

    @property
    def complete(self) -> bool:
        """True while no coverage gap has been recorded."""
        return not self.gaps

    def record_gap(self, reason: CoverageGap) -> bool:
        """Count one coverage gap; True when this is the first occurrence of `reason`."""
        reason = CoverageGap(reason)
        if not self.gaps and not self.first_gap_reported:
            # The complete -> incomplete transition: the recording thread reports it once.
            self.first_gap_thread = threading.get_ident()
        count = self.gaps.get(reason, 0)
        self.gaps[reason] = count + 1
        return count == 0

    def add(self, record: Record) -> tuple[str, ...]:
        self.capture_count += 1
        try:
            return self.add_values(harvest_record_secrets((record,), min_length=4))
        except (TypeError, ValueError, RecursionError, UnicodeError):
            self.record_gap(CoverageGap.HARVEST_ERROR)
            return ()

    def add_values(self, secrets: Iterable[str]) -> tuple[str, ...]:
        """Index every new fingerprint that fits; record one capacity gap if any did not.

        Each anchor is indexed as written and case-folded, so a caller that also probes the
        case-folded text (`bola.case._run_secret_probes`) catches a lower-cased, upper-cased
        or host-normalized form of a mixed-case secret. Folding only adds matches (the safe
        direction); it can double a secret's fingerprints toward the capacity bound.

        Encoding errors propagate before anything is inserted so the caller can code the gap.

        Returns the forms that were newly indexed (ENH-06: the caller hands them, in memory and
        after releasing its lock, to a late-secret observer; they are never stored).
        """
        new: dict[tuple[int, bytes], str] = {}
        for secret in secrets:
            anchor = secret_anchor(secret)
            for form in dict.fromkeys((anchor, anchor.casefold())):
                fingerprint = (
                    len(form), hmac.digest(self.key, form.encode("utf-8"), "sha256")
                )
                if fingerprint not in self.fingerprints:
                    new.setdefault(fingerprint, form)
        room = max(_MAX_INDEXED_SECRETS - len(self.fingerprints), 0)
        added: list[str] = []
        for fingerprint in list(new)[:room]:
            self.fingerprints.add(fingerprint)
            self.lengths.add(fingerprint[0])
            added.append(new[fingerprint])
        if len(new) > room:
            self.record_gap(CoverageGap.CAPACITY)
        return tuple(added)

    def contains(self, decoded_path: str) -> bool:
        for length in self.lengths:
            if length > len(decoded_path):
                continue
            for index in range(len(decoded_path) - length + 1):
                candidate = decoded_path[index : index + length].encode("utf-8")
                if (length, hmac.digest(self.key, candidate, "sha256")) in self.fingerprints:
                    return True
        return False


@dataclass(frozen=True, slots=True)
class _ProxySecretCapture:
    parent_run_id: str
    method: str
    url: str
    request_sha256: str
    status: int | None
    response_body_hmac: bytes | None = field(repr=False)
    durable_response_hmac: bytes = field(repr=False)
    proxy_sent_at: datetime | None
