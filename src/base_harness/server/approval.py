"""One-at-a-time, fail-closed permission review for the local UI."""

from __future__ import annotations

import threading
import time
from dataclasses import dataclass, field
from math import ceil
from typing import Any
from uuid import uuid4

from base_harness.config import Approval


@dataclass(slots=True)
class _PendingApproval:
    id: str
    run_id: str
    requests: tuple[dict[str, Any], ...]
    deadline: float
    event: threading.Event = field(default_factory=threading.Event, repr=False)
    approved: bool = False
    decided: bool = False
    timed_out: bool = False


class LocalApprovalBroker:
    """Block an engine thread until the local operator decides or time runs out.

    Only the approval descriptors are exposed to the UI. This broker never
    receives the run's authentication headers or session cookies.
    """

    def __init__(self, *, timeout_s: float = 180.0) -> None:
        if not isinstance(timeout_s, (int, float)) or not 0 < timeout_s <= 600:
            raise ValueError("timeout_s must be in (0, 600]")
        self._timeout_s = float(timeout_s)
        self._lock = threading.Lock()
        self._pending: _PendingApproval | None = None
        self._thread_runs: dict[int, str] = {}
        self._cancelled_runs: dict[str, float] = {}
        self._closed = False

    def bind_current_run(self, run_id: str) -> None:
        """Associate the manager's engine thread with a run for safe cancellation."""
        with self._lock:
            if self._closed:
                return
            self._thread_runs[threading.get_ident()] = run_id
            self._prune_cancelled()

    def _prune_cancelled(self) -> None:
        """Keep cancellation races covered without retaining old run IDs forever."""
        cutoff = time.monotonic() - 600.0
        for run_id, recorded in tuple(self._cancelled_runs.items()):
            if recorded < cutoff:
                del self._cancelled_runs[run_id]
        while len(self._cancelled_runs) > 1024:
            del self._cancelled_runs[next(iter(self._cancelled_runs))]

    def review(
        self, proposals: tuple[Approval, ...], _details: Any = None
    ) -> bool | str:
        """Return True only for an explicit decision before the timeout."""
        with self._lock:
            run_id = self._thread_runs.get(threading.get_ident(), "")
            if not run_id:
                return False
            if run_id in self._cancelled_runs:
                del self._cancelled_runs[run_id]
                return False
            if self._closed or self._pending is not None or not proposals:
                return False
            pending = _PendingApproval(
                id=uuid4().hex,
                run_id=run_id,
                requests=tuple(
                    {
                        "tool": approval.tool,
                        "method": approval.method,
                        "url": approval.url,
                        "max_calls": approval.max_calls,
                    }
                    for approval in proposals
                ),
                deadline=time.monotonic() + self._timeout_s,
            )
            self._pending = pending

        signaled = pending.event.wait(self._timeout_s)
        with self._lock:
            if self._pending is pending:
                self._pending = None
            if not signaled and not pending.decided:
                pending.timed_out = True
            if pending.timed_out:
                return "reviewer_timeout"
            return pending.approved and not self._closed

    def snapshot(self) -> dict[str, Any] | None:
        """Return only nonsecret request scope for the current review."""
        with self._lock:
            pending = self._pending
            if pending is None:
                return None
            if time.monotonic() >= pending.deadline:
                self._pending = None
                pending.timed_out = True
                pending.event.set()
                return None
            return {
                "id": pending.id,
                "run_id": pending.run_id,
                "requests": [dict(item) for item in pending.requests],
                "seconds_remaining": max(1, ceil(pending.deadline - time.monotonic())),
            }

    def decide(self, approval_id: str, *, approved: bool) -> bool:
        """Apply one decision; stale or expired IDs cannot approve a run."""
        with self._lock:
            pending = self._pending
            if (
                pending is None
                or pending.id != approval_id
                or time.monotonic() >= pending.deadline
            ):
                if pending is not None and time.monotonic() >= pending.deadline:
                    self._pending = None
                    pending.timed_out = True
                    pending.event.set()
                return False
            pending.approved = approved
            pending.decided = True
            self._pending = None
            pending.event.set()
            return True

    def reject_pending(self, *, run_id: str) -> None:
        """Wake a cancelled run without touching another run's review."""
        with self._lock:
            self._cancelled_runs[run_id] = time.monotonic()
            self._prune_cancelled()
            pending = self._pending
            if pending is not None and pending.run_id == run_id:
                self._pending = None
                pending.event.set()

    def close(self) -> None:
        """Reject a pending decision and unblock the engine on server shutdown."""
        with self._lock:
            self._closed = True
            pending = self._pending
            self._pending = None
            self._thread_runs.clear()
            self._cancelled_runs.clear()
            if pending is not None:
                pending.event.set()


__all__ = ["LocalApprovalBroker"]
