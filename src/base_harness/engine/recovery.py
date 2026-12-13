"""Preflight of a crash recovery on snapshots (ENH-06, 5.3 steps 3 to 6).

Nothing here opens SQLite on a file of the run directory in place except the archive through an
immutable read-only URI, and only when no sidecar (`-wal`, `-shm`) exists next to it. The store
is always copied to a private scratch directory first; a sidecar-bearing archive is copied with
its WAL. The admission (step 7) belongs to the manager, which owns the archive writer.
"""

from __future__ import annotations

import sqlite3
import tempfile
from collections.abc import Mapping
from contextlib import ExitStack, closing
from dataclasses import asdict, dataclass
from pathlib import Path
from typing import Any

from base_harness.private_files import PathUntrusted, PinnedRunDir, copy_from, file_signature
from base_harness.run_checkpoint import JOURNAL_NAME, PROOF_NAME, PROOF_RECORD, STORE_NAME
from base_harness.run_db import NAME as ARCHIVE_NAME
from base_harness.types import ObjectiveSpec

from .checkpoint import (
    RUN_NOTES,
    Binding,
    RecoveryRefused,
    RestoredParticipant,
    ResumePlan,
    spec_shape_digest,
    validate_recovery,
)

ARCHIVE_SIDECARS = (f"{ARCHIVE_NAME}-wal", f"{ARCHIVE_NAME}-shm")
ARCHIVE_JOURNAL = f"{ARCHIVE_NAME}-journal"
RUN_FILES = (ARCHIVE_NAME, *ARCHIVE_SIDECARS, ARCHIVE_JOURNAL)
PRIVATE_FILES = (STORE_NAME, JOURNAL_NAME, PROOF_NAME)

# Test seam (AT-29): every sqlite3.connect this module makes, as (target, uri) pairs.
connections: list[tuple[str, bool]] = []


def criteria_digest(spec: ObjectiveSpec) -> str:
    """The digest the settlement ledger stores in `runs.criteria_hash`."""
    from base_harness.settlement import canonical, digest

    return digest(canonical(asdict(spec.criteria)).encode())


@dataclass(frozen=True)
class Signatures:
    run: Mapping[str, Any]
    private: Mapping[str, Any]

    @classmethod
    def read(cls, pinned: PinnedRunDir) -> Signatures:
        try:
            run = {name: file_signature(pinned.run_fd, name) for name in RUN_FILES}
            private = {}
            for name in PRIVATE_FILES:
                private[name] = (
                    file_signature(pinned.private_fd, name)
                    if pinned.private_fd >= 0 and pinned.check_file(name) is not None else None
                )
        except (PathUntrusted, OSError) as exc:
            raise RecoveryRefused("path_untrusted", getattr(exc, "reason", "")) from exc
        return cls(run, private)


def _connect(target: str, *, uri: bool = False) -> sqlite3.Connection:
    connections.append((target, uri))
    return sqlite3.connect(target, uri=uri, isolation_level=None, check_same_thread=False)


def binding_check(binding: Binding) -> Any:
    """Rows 15 to 17 against what the entry point rebuilt."""

    def check(meta: Mapping[str, Any], states: Mapping[str, RestoredParticipant]) -> None:
        if not binding.effective_sha256:
            # The entry point could not rebuild the run (rows 15 and 16 cannot be evaluated).
            raise RecoveryRefused("recovery_config_unavailable", binding.config_error)
        if (
            meta["effective_sha256"] != binding.effective_sha256
            or meta["spec_shape_sha256"] != spec_shape_digest(binding.spec)
        ):
            raise RecoveryRefused("checkpoint_spec_mismatch")
        if meta["criteria_sha256"] != criteria_digest(binding.spec):
            raise RecoveryRefused("checkpoint_criteria_mismatch")
        if (
            binding.compat_json is None
            or bytes(meta["compat_json"]) != binding.compat_json
            or meta["capability_digest"] != binding.capability_digest
        ):
            raise RecoveryRefused("checkpoint_compat_mismatch")
        if binding.spec.run_notes != (RUN_NOTES in states):
            raise RecoveryRefused("checkpoint_corrupt", "run notes")
        if binding.config_error:
            raise RecoveryRefused("recovery_config_unavailable", binding.config_error)

    return check


def preflight(pinned: PinnedRunDir, run_id: str, binding: Binding) -> tuple[ResumePlan, Signatures]:
    """Steps 3 to 6 of 5.3 on snapshots. The caller holds the run lock."""
    before = Signatures.read(pinned)
    if before.run[ARCHIVE_JOURNAL] is not None:
        raise RecoveryRefused("archive_journal_present")
    if before.run[ARCHIVE_NAME] is None:
        raise RecoveryRefused("run_ownership_unverifiable", "archive_missing")
    with ExitStack() as stack:
        scratch = Path(stack.enter_context(tempfile.TemporaryDirectory(prefix="bh-recovery-")))
        store_db: sqlite3.Connection | None = None
        proof = None
        if pinned.private_fd >= 0 and before.private[STORE_NAME] is not None:
            try:
                if before.private[PROOF_NAME] is not None:
                    if pinned.check_file(PROOF_NAME).st_size != PROOF_RECORD.size:
                        raise RecoveryRefused("checkpoint_closed", "late_secret")
                    proof = pinned.read_bytes(PROOF_NAME)
                for name in (STORE_NAME, JOURNAL_NAME):
                    if before.private[name] is not None:
                        copy_from(pinned.private_fd, name, scratch / name)
            except (PathUntrusted, OSError) as exc:
                raise RecoveryRefused("path_untrusted", getattr(exc, "reason", "")) from exc
            store_db = stack.enter_context(closing(_connect(str(scratch / STORE_NAME))))
        if any(before.run[name] is not None for name in ARCHIVE_SIDECARS):
            copy_from(pinned.run_fd, ARCHIVE_NAME, scratch / ARCHIVE_NAME)
            copy_from(pinned.run_fd, ARCHIVE_SIDECARS[0], scratch / ARCHIVE_SIDECARS[0])
            archive = stack.enter_context(closing(_connect(str(scratch / ARCHIVE_NAME))))
        else:
            target = f"file:/proc/self/fd/{pinned.run_fd}/{ARCHIVE_NAME}?mode=ro&immutable=1"
            archive = stack.enter_context(closing(_connect(target, uri=True)))
        try:
            plan = validate_recovery(
                run_id=run_id, archive=archive, store=store_db,
                binding_check=binding_check(binding), proof=proof,
            )
        except (sqlite3.Error, TypeError, ValueError, KeyError, IndexError, OverflowError,
                AttributeError, RecursionError) as exc:
            raise RecoveryRefused("checkpoint_corrupt", "snapshot") from exc
    return plan, before


def open_run(base_dir: Path, run_id: str) -> tuple[PinnedRunDir, Any]:
    """Rows 2 and 3: path trust, then the existing writer lock (taken, never created)."""
    from base_harness import run_lock
    from base_harness.private_files import PlatformUnsupported, check_trusted_root

    try:
        check_trusted_root(base_dir)
        pinned = PinnedRunDir(base_dir, run_id, require_private=False)
    except PlatformUnsupported as exc:
        raise RecoveryRefused("path_untrusted", "platform") from exc
    except (PathUntrusted, OSError) as exc:
        raise RecoveryRefused("path_untrusted", getattr(exc, "reason", "")) from exc
    try:
        lock = run_lock.acquire_existing(pinned.run_fd, pinned.run_dir)
    except run_lock.RunLockError as exc:
        pinned.close()
        raise RecoveryRefused(exc.code) from exc
    return pinned, lock


def unbound(reason: str) -> Binding:
    """A binding for an entry point that cannot rebuild the run's spec: rows 2 to 14 decide
    as usual, and a run that passes them is refused with `recovery_config_unavailable`."""
    spec = ObjectiveSpec("unbound")
    return Binding(spec, "", None, "", reason)


def inspect_run(base_dir: Path, run_id: str, binding: Binding) -> ResumePlan:
    """Rows 2 to 17 with no write: the lock is taken for the read and released."""
    pinned, lock = open_run(base_dir, run_id)
    try:
        plan, _ = preflight(pinned, run_id, binding)
        return plan
    finally:
        lock.release()
        pinned.close()


def describe(plan: ResumePlan) -> dict[str, Any]:
    """The closed-grammar answer of a passing preflight (counts and round numbers only)."""
    return {
        "recoverable": True,
        "code": "",
        "checkpoint_round": plan.checkpoint_round,
        "resume_round": plan.resume_round,
        "interrupted_intents": len(plan.interrupted),
        "result_lost_intents": len(plan.result_lost),
        "impact": "possible" if plan.impact_possible else "none_observed",
    }


__all__ = [
    "ARCHIVE_JOURNAL",
    "ARCHIVE_SIDECARS",
    "Signatures",
    "binding_check",
    "connections",
    "criteria_digest",
    "describe",
    "inspect_run",
    "open_run",
    "preflight",
    "unbound",
]
