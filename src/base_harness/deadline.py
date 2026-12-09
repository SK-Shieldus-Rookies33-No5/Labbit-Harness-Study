"""Monotonic deadlines and the ambient "current deadline" used to bound real I/O.

Time budgets in this library bound *waiting*, never execution: a Python thread or a remote HTTP
request cannot be force-killed. What a deadline does:

* the engine stops scheduling rounds/intents when too little time remains;
* every model call and tool call started inside a deadline scope gets a timeout clipped to the
  remaining time (`effective_timeout`), so in-flight I/O is bounded by SDK/handler timeouts;
* workers check the deadline between steps and stop on their own.

A call that nevertheless outlives its phase keeps running in its (daemon/pool) thread; its late
result is discarded by the engine and never mutates settled state. Its raw side effects (e.g.
durable traffic or transaction records) are not guarded and may still be appended until its
clipped I/O returns.

The scope is a `contextvars.ContextVar`, so it is per thread: code that starts a thread must set
its own scope (the engine does so for planner, worker and finalize threads).
"""

from __future__ import annotations

import time
import weakref
from collections.abc import Callable, Iterator
from contextlib import contextmanager
from contextvars import ContextVar
from threading import Lock

from base_harness.errors import ModelError

Clock = Callable[[], float]

# Do not start a new round / intent / model step with less time than this left (seconds).
MIN_PHASE_SECONDS = 1.0
# How long past a phase deadline the engine keeps waiting for a thread whose in-flight I/O is
# already clipped to that deadline, before it abandons the thread (seconds on the engine clock).
ABANDON_GRACE_SECONDS = 1.0


class DeadlineExceeded(ModelError):
    """A phase deadline was already exhausted when a call was about to start."""

    def __init__(self, message: str = "deadline exceeded") -> None:
        super().__init__(message, retryable=False)


class Deadline:
    """Absolute point on a monotonic clock (`expires_at=None` means unbounded)."""

    __slots__ = (
        "_expires_at",
        "_clock",
        "label",
        "request_timeout_s",
        "_linked",
        "_lock",
        "__weakref__",
    )

    def __init__(
        self,
        expires_at: float | None,
        *,
        clock: Clock = time.monotonic,
        label: str = "run",
        request_timeout_s: float | None = None,
    ) -> None:
        self._expires_at = expires_at
        self._clock = clock
        self.label = label
        self.request_timeout_s = request_timeout_s
        # Children created with `child(..., linked=True)` that follow this deadline's pause
        # credit; weak, so a child is dropped once its phase no longer references it.
        self._linked: weakref.WeakSet[Deadline] = weakref.WeakSet()
        self._lock = Lock()

    @classmethod
    def after(
        cls,
        seconds: float | None,
        *,
        clock: Clock = time.monotonic,
        label: str = "run",
        request_timeout_s: float | None = None,
    ) -> Deadline:
        expires = None if seconds is None else clock() + seconds
        return cls(expires, clock=clock, label=label, request_timeout_s=request_timeout_s)

    @property
    def expires_at(self) -> float | None:
        return self._expires_at

    def now(self) -> float:
        return self._clock()

    def remaining(self) -> float | None:
        """Seconds left (may be <= 0), or None when unbounded."""
        return None if self._expires_at is None else self._expires_at - self._clock()

    def expired(self) -> bool:
        remaining = self.remaining()
        return remaining is not None and remaining <= 0

    def insufficient(self, minimum: float = MIN_PHASE_SECONDS) -> bool:
        """True when less than `minimum` seconds remain (a new phase should not start)."""
        remaining = self.remaining()
        return remaining is not None and remaining < minimum

    def extend(self, seconds: float) -> None:
        """Move a bounded deadline later by `seconds` (time the run spent paused).

        Only the owner of the run deadline calls this, with paused time it claimed once
        (`PauseControl.claim_paused_credit`). The same credit is propagated to every live child
        created with `child(..., linked=True)` (e.g. a permission-review window that is open
        while workers park), so a pause consumes no time from a phase window either. A child
        created without `linked` is a detached snapshot: credit it only where it is not in use
        while the run can park. Thread-safe: concurrent parkers may credit from their threads.
        """
        if seconds <= 0:
            return
        with self._lock:
            if self._expires_at is not None:
                self._expires_at += seconds
            children = list(self._linked)
        for child in children:
            child.extend(seconds)

    def expire(self) -> None:
        """End the deadline now (the run exhausted its pause allowance); linked children too."""
        with self._lock:
            self._expires_at = self._clock()
            children = list(self._linked)
        for child in children:
            child.expire()

    def child(self, seconds: float | None, *, label: str, linked: bool = False) -> Deadline:
        """A deadline no later than this one; `seconds=None` just relabels it.

        `linked=True` makes the child follow this deadline's later `extend`/`expire` calls,
        so it stays "no later than its parent" and is credited the same paused time. Link a
        child only while no park is in progress (its credit is not yet claimed), so the child
        is never credited pause time from before it existed.
        """
        own = None if seconds is None else self._clock() + seconds
        with self._lock:
            if own is None or (self._expires_at is not None and self._expires_at <= own):
                own = self._expires_at
            child = Deadline(
                own, clock=self._clock, label=label, request_timeout_s=self.request_timeout_s
            )
            if linked:
                self._linked.add(child)
        return child


_CURRENT: ContextVar[Deadline | None] = ContextVar("base_harness_deadline", default=None)


def current_deadline() -> Deadline | None:
    return _CURRENT.get()


@contextmanager
def deadline_scope(deadline: Deadline | None) -> Iterator[Deadline | None]:
    """Make `deadline` the ambient deadline of the current thread/context."""
    token = _CURRENT.set(deadline)
    try:
        yield deadline
    finally:
        _CURRENT.reset(token)


def effective_timeout(configured: float | None, *, request: bool = True) -> float | None:
    """Clip a configured timeout to the ambient deadline.

    `request=True` also applies the deadline's per-request cap (model calls); tool timeouts pass
    `request=False` (they come from ToolLimits and are only clipped to remaining time).
    Returns None only if nothing bounds the call. Raises DeadlineExceeded when no time remains.
    """
    deadline = _CURRENT.get()
    candidates = [] if configured is None else [configured]
    if deadline is not None:
        remaining = deadline.remaining()
        if remaining is not None:
            if remaining <= 0:
                raise DeadlineExceeded(f"{deadline.label} deadline exhausted")
            candidates.append(remaining)
        if request and deadline.request_timeout_s is not None:
            candidates.append(deadline.request_timeout_s)
    return min(candidates) if candidates else None
