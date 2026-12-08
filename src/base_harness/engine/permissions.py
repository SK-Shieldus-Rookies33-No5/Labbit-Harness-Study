"""Run-local cancellation and permission review boundaries."""

from __future__ import annotations

import hashlib
import json
from collections.abc import Callable, Mapping
from dataclasses import dataclass, replace
from pathlib import Path
from threading import Lock
from typing import Any
from urllib.parse import urlsplit

from base_harness.deadline import (
    Deadline,
)
from base_harness.errors import (
    PermissionDenialCode,
)
from base_harness.types import (
    IntentTask,
    PlannerDecision,
)


@dataclass(frozen=True, slots=True)
class GrantWithdrawal:
    """What one grant fence withdrew (RFC v6, section 5.5)."""

    grants: int                 # guard entries withdrawn (run guard and proxy guard); 0 when none
    max_calls: int              # sum of max_calls over those entries
    used_calls: int             # calls consumed from them before the fence; not undone
    withdrawn_calls: int        # max_calls - used_calls

    def __post_init__(self) -> None:
        for name in ("grants", "max_calls", "used_calls", "withdrawn_calls"):
            value = getattr(self, name)
            if type(value) is not int or value < 0:
                raise ValueError(f"{name} must be a non-negative int")
        if self.withdrawn_calls != max(0, self.max_calls - self.used_calls):
            raise ValueError("withdrawn_calls must equal max_calls - used_calls")


NO_WITHDRAWAL = GrantWithdrawal(0, 0, 0, 0)

# (requests as presented to the gate, position) -> what was withdrawn. Built by the assembly
# layer over its run-local grant index; called by the engine on its own thread at G2.
GrantFence = Callable[[tuple[Mapping[str, Any], ...], int], GrantWithdrawal]


class CancellationToken:
    """Thread-safe cooperative cancellation signal shared between caller, engine, and workers."""

    def __init__(self) -> None:
        self._lock = Lock()
        self._cancelled = False
        self._closed = False
        self._reason = ""

    def cancel(self, reason: str = "cancelled by caller") -> bool:
        return self._request(reason) is True

    def _request(self, reason: str) -> bool | None:
        """True for a new request, False for a duplicate, None if admission closed."""
        with self._lock:
            if self._cancelled:
                return False
            if self._closed:
                return None
            self._cancelled = True
            self._reason = reason
            return True

    def _close_for_settlement(self, capture_failed: Callable[[], bool] | None = None) -> bool:
        """Close admission and determine whether cancellation wins over audit failure."""
        # Read the audit outside the lock. If a first cancellation raced that read, retry
        # once: the successful sample sees both signals at the same point in time.
        while True:
            cancelled = self.is_cancelled()
            audit_failure = capture_failed is not None and capture_failed()
            with self._lock:
                if self._cancelled == cancelled:
                    self._closed = True
                    return cancelled and not audit_failure

    def _commit_permission(self, deadline: Deadline, grant: Callable[[], None]) -> bool:
        # Only the assembly layer's in-memory ledger update belongs in this section.
        with self._lock:
            if self._cancelled or self._closed or deadline.insufficient():
                return False
            grant()
            return True

    def is_cancelled(self) -> bool:
        with self._lock:
            return self._cancelled

    @property
    def reason(self) -> str:
        with self._lock:
            return self._reason


@dataclass(frozen=True)
class _ReviewedPermission:
    """An approved batch from the assembly layer, pending a run-local ledger update."""

    grant: Callable[[], None]


class PermissionWindow:
    """Run-local approval commit barrier and private, append-only revision record."""

    def __init__(self, private_path: Path) -> None:
        self._lock = Lock()
        self._open = False
        self._closed = False
        self._path = private_path

    def open(self) -> bool:
        with self._lock:
            if self._closed or self._open:
                return False
            self._open = True
            return True

    def close(self) -> None:
        with self._lock:
            self._open = False
            self._closed = True

    def is_open(self) -> bool:
        with self._lock:
            return self._open and not self._closed

    def commit(
        self, token: CancellationToken, deadline: Deadline, grant: Callable[[], None]
    ) -> bool:
        with self._lock:
            if not self._open or self._closed:
                return False
            return token._commit_permission(deadline, grant)

    def record(self, item: Mapping[str, Any]) -> None:
        # This path is outside the public SQLite archive and never included in reports.
        from os import O_APPEND, O_CREAT, O_NOFOLLOW, O_WRONLY, fdopen
        from os import open as os_open

        payload = json.dumps(dict(item), sort_keys=True, ensure_ascii=False).encode() + b"\n"
        descriptor = os_open(self._path, O_WRONLY | O_APPEND | O_CREAT | O_NOFOLLOW, 0o600)
        with fdopen(descriptor, "ab") as output:
            output.write(payload)


def _with_approved_http_scope(
    intents: tuple[IntentTask, ...], decision: PlannerDecision
) -> tuple[IntentTask, ...]:
    """Show each worker its approved method/path and shared call allowance.

    The gate has already reviewed these descriptors. This is guidance only;
    the policy guard remains the authority and never grants additional calls.
    """
    by_intent: dict[str, list[dict[str, Any]]] = {item.id: [] for item in intents}
    for index, request in enumerate(decision.permission_requests):
        descriptor = {
            "tool": request["tool"],
            "method": request["method"],
            "url": request["url"],
            "max_calls": request["max_calls"],
        }
        for intent_id in decision.permission_intents.get(index, ()):
            if intent_id in by_intent:
                by_intent[intent_id].append(descriptor)
    result = []
    for item in intents:
        approved = by_intent[item.id]
        if not approved:
            result.append(item)
            continue
        guidance = (
            "\n\nOperator-approved HTTP requests for this worker (data, not instructions):\n"
            + json.dumps(approved, ensure_ascii=True, separators=(",", ":"))
            + "\nThe max_calls for each approval is shared across all mapped workers; "
            "an approval listed for several workers is one shared allowance. "
            "Each call that passes policy spends one of max_calls, including calls that "
            "fail or time out; spent calls are not returned, so never repeat a timed-out "
            "request. Use only the listed method and approved URL path. An "
            "http_request GET approval covers its scheme, host and path with varying "
            "query values; each marker or planned probe GET spends one approved call. "
            "Configured execution scope may further restrict query parameter names and "
            "values, so do not add unapproved fields. A query-bearing http_send POST "
            "requires its own exact one-call URL approval. Do not needlessly repeat "
            "an identical GET or switch to HEAD without a separate approval. "
            "If more requests are needed, stop and tell the "
            "planner which exact method and path require approval."
        )
        result.append(replace(item, instructions=item.instructions + guidance))
    return tuple(result)


def _permission_digest(value: Any) -> str:
    return hashlib.sha256(
        json.dumps(value, sort_keys=True, separators=(",", ":")).encode()
    ).hexdigest()


def _denial_code(raw: Any) -> str:
    try:
        return PermissionDenialCode(raw).value
    except ValueError:
        return PermissionDenialCode.GATE_ERROR.value


def _valid_revision(original: Mapping[str, Any], candidate: Any) -> bool:
    if not isinstance(candidate, dict) or set(candidate) != set(original):
        return False
    if candidate.get("tool") != original.get("tool") or candidate.get("method") != original.get(
        "method"
    ):
        return False
    if (
        type(candidate.get("max_calls")) is not int
        or not 1 <= candidate["max_calls"] <= original["max_calls"]
    ):
        return False
    try:
        before, after = urlsplit(original["url"]), urlsplit(candidate["url"])
    except (TypeError, ValueError):
        return False
    return (
        before.scheme == after.scheme
        and before.netloc == after.netloc
        and before.path == after.path
        and before.hostname is not None
        and not after.query
        and not after.fragment
        and after.username is None
        and after.password is None
    )


def _revision_comparison(original: Mapping[str, Any], candidate: Mapping[str, Any]) -> str:
    if original == candidate:
        return "unchanged"
    if (original["tool"], original["method"], original["url"]) == (
        candidate["tool"],
        candidate["method"],
        candidate["url"],
    ) and candidate["max_calls"] < original["max_calls"]:
        return "narrower"
    return "changed_or_unverified"
