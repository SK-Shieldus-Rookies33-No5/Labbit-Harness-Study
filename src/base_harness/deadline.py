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
from collections.abc import Callable, Iterator
from contextlib import contextmanager
from contextvars import ContextVar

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

    __slots__ = ("_expires_at", "_clock", "label", "request_timeout_s")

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

        Only the owner of the run deadline calls this, at a pause checkpoint where no
        child deadline derived from it is in use.
        """
        if self._expires_at is not None and seconds > 0:
            self._expires_at += seconds

    def expire(self) -> None:
        """End the deadline now (the run exhausted its pause allowance)."""
        self._expires_at = self._clock()

    def child(self, seconds: float | None, *, label: str) -> Deadline:
        """A deadline no later than this one; `seconds=None` just relabels it."""
        own = None if seconds is None else self._clock() + seconds
        if own is None or (self._expires_at is not None and self._expires_at <= own):
            own = self._expires_at
        return Deadline(
            own, clock=self._clock, label=label, request_timeout_s=self.request_timeout_s
        )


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
