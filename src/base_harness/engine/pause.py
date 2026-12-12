"""Cooperative pause gate shared by RunManager, ExplorationEngine and the worker step loop."""

from __future__ import annotations

import math
import time
from collections.abc import Callable, Iterator
from contextlib import contextmanager
from threading import Condition, Lock, get_ident

# The worker checkpoint seam lives below the engine package (AgentLoop must not import it);
# re-exported here for callers that know it as part of the pause API.
from base_harness.pause_checkpoint import (
    RUN_CANCELLED_ERROR as RUN_CANCELLED_ERROR,
)
from base_harness.pause_checkpoint import (
    WorkerPauseCheckpoint as WorkerPauseCheckpoint,
)
from base_harness.pause_checkpoint import (
    current_worker_pause_checkpoint as current_worker_pause_checkpoint,
)
from base_harness.pause_checkpoint import (
    worker_pause_scope as worker_pause_scope,
)

# Upper bound on one wait while parked, so a cancellation signalled only through the
# CancellationToken (without wake()) is still observed promptly.
_PARKED_POLL_S = 0.1
# Default cap on the cumulative time one run may spend parked. Paused time is added back to the
# run deadline, so without a cap a run could be held open (and its deadline extended) forever.
DEFAULT_MAX_TOTAL_PAUSE_S = 86_400.0

Clock = Callable[[], float]


class PauseControl:
    """Thread-safe pause request shared between the caller and the engine thread.

    The engine is never interrupted mid-phase: it parks only at safe checkpoints (between
    planner rounds, before dispatching a round's intents, and inside a worker between two
    steps, before the next model call) via `wait_while_paused`, so in-flight model calls,
    tool calls and SQLite transactions always finish first.

    Several threads may park at once (the engine thread or any number of concurrent workers).
    They share one *park*: it opens when the first thread parks and closes when the last one
    leaves, so the paused time is counted once however many threads were parked in it. The
    deadline owner reads that time through `claim_paused_credit`, which hands every credited
    second out exactly once.

    Worker threads announce themselves with `active_worker()` for as long as they execute an
    intent. The run is *quiescent* while a pause is requested, at least one thread is parked and
    every active worker is parked (with no active worker, one parked engine thread suffices).
    Only quiescent time is paused time: the clock runs while the run is quiescent and stops
    whenever a worker is still finishing an in-flight model or tool call, so time a worker spent
    working is never credited back to the deadline.

    `state` is `"running"` (no request), `"pause_requested"` (requested, but some active
    worker is still running, or no thread has reached a checkpoint yet) or `"paused"` (the run is
    quiescent). Resuming clears the request at once, so `state` reads `"running"` before the
    parked threads wake.
    `wake()` (cancellation, settlement, shutdown) clears the request and closes the gate.
    Once the cumulative parked time reaches `max_total_pause_s` the gate wakes and closes
    itself and `limit_reached` turns true; the engine then stops the run on its deadline.
    """

    def __init__(
        self,
        *,
        max_total_pause_s: float = DEFAULT_MAX_TOTAL_PAUSE_S,
        clock: Clock = time.monotonic,
    ) -> None:
        if (
            isinstance(max_total_pause_s, bool)
            or not isinstance(max_total_pause_s, (int, float))
            or not math.isfinite(max_total_pause_s)
            or max_total_pause_s <= 0
        ):
            raise ValueError("max_total_pause_s must be a finite positive number")
        self._cond = Condition(Lock())
        self._clock = clock
        self._max_total = float(max_total_pause_s)
        self._requested = False
        self._parked_at: float | None = None
        # Credit of the current park is the sum of its quiescent segments: a segment opens when
        # the run becomes quiescent and closes when it stops being so - a resume/wake (even if
        # the parked thread notices later, e.g. while still emitting run_paused), a parked thread
        # leaving, or a new worker starting. A re-pause during the same park opens a new one.
        self._segment_start: float | None = None
        self._segment_credit = 0.0
        self._closed = False
        self._limit_reached = False
        self._total_paused = 0.0
        # Threads currently inside wait_while_paused's park (engine thread and/or workers).
        self._parkers = 0
        # Active worker threads (thread ident -> nesting depth) and how many of them are parked.
        self._active: dict[int, int] = {}
        self._parked_workers = 0
        # Paused seconds already handed to the deadline owner by claim_paused_credit.
        self._claimed = 0.0

    def request_pause(self) -> bool:
        """True for a new request; False if already requested or the gate is closed."""
        with self._cond:
            if self._closed or self._requested:
                return False
            self._requested = True
            # Re-paused before the parked threads left the park: a new segment starts now.
            self._sync_clock()
            return True

    def request_resume(self) -> bool:
        """True if a pending or active pause was cleared; the parked engine wakes at once."""
        with self._cond:
            if not self._requested:
                return False
            self._requested = False
            self._sync_clock()
            self._cond.notify_all()
            return True

    def _quiescent(self) -> bool:
        """A pause is requested, a thread is parked and no active worker is running (lock held)."""
        return (
            self._requested
            and self._parkers > 0
            and len(self._active) <= self._parked_workers
        )

    def _sync_clock(self) -> None:
        """Open or close the paused segment to match quiescence (caller holds the lock)."""
        if self._parked_at is None:
            return
        if self._quiescent():
            if self._segment_start is None:
                self._segment_start = self._clock()
        elif self._segment_start is not None:
            self._segment_credit += max(0.0, self._clock() - self._segment_start)
            self._segment_start = None

    @contextmanager
    def active_worker(self) -> Iterator[None]:
        """Mark the calling thread as a running worker for the duration of the block.

        While any active worker is neither parked nor finished, a requested pause stays
        `pause_requested` and the pause clock does not run. A worker that finishes while the
        others are parked makes the run quiescent at once.
        """
        ident = get_ident()
        with self._cond:
            self._active[ident] = self._active.get(ident, 0) + 1
            self._sync_clock()
        try:
            yield
        finally:
            with self._cond:
                depth = self._active.get(ident, 1) - 1
                if depth > 0:
                    self._active[ident] = depth
                else:
                    self._active.pop(ident, None)
                self._sync_clock()

    def _park_elapsed(self) -> float:
        """Paused time of the current park: closed segments plus the open one (lock held)."""
        if self._parked_at is None:
            return 0.0
        open_s = 0.0 if self._segment_start is None else self._clock() - self._segment_start
        return self._segment_credit + max(0.0, open_s)

    def wake(self) -> None:
        """Clear any pause and refuse later requests (cancellation, settlement, shutdown)."""
        with self._cond:
            self._requested = False
            self._closed = True
            self._sync_clock()
            self._cond.notify_all()

    @property
    def closed(self) -> bool:
        with self._cond:
            return self._closed

    @property
    def requested(self) -> bool:
        with self._cond:
            return self._requested

    @property
    def limit_reached(self) -> bool:
        with self._cond:
            return self._limit_reached

    @property
    def parked_threads(self) -> int:
        """Threads currently parked in `wait_while_paused` (engine thread and/or workers)."""
        with self._cond:
            return self._parkers

    @property
    def active_workers(self) -> int:
        """Worker threads currently inside `active_worker()` (parked or running)."""
        with self._cond:
            return len(self._active)

    @property
    def max_total_pause_s(self) -> float:
        return self._max_total

    @property
    def total_paused_seconds(self) -> float:
        """ENH-06: cumulative parked time of closed parks (what a checkpoint stores)."""
        with self._cond:
            return self._total_paused

    def restore_total_paused(self, seconds: float) -> None:
        """ENH-06: carry the cumulative pause time of a recovered run, so `max_total_pause_s`
        spans the recovery. Only before the gate was used; the restored time is never credited
        to the new run's deadline."""
        if (
            isinstance(seconds, bool) or not isinstance(seconds, (int, float))
            or not math.isfinite(seconds) or seconds < 0
        ):
            raise ValueError("restored pause time must be a finite non-negative number")
        with self._cond:
            if self._parked_at is not None or self._total_paused or self._claimed:
                raise RuntimeError("pause time can only be restored on an unused gate")
            self._total_paused = float(seconds)
            self._claimed = float(seconds)
            if self._total_paused >= self._max_total:
                self._limit_reached = True

    @property
    def paused_seconds(self) -> float:
        """Cumulative parked time, including a park in progress."""
        with self._cond:
            allowance = max(0.0, self._max_total - self._total_paused)
            return self._total_paused + min(self._park_elapsed(), allowance)

    @property
    def unclaimed_paused_seconds(self) -> float:
        """Parked time (including a park in progress) not yet claimed by the deadline owner.

        A watcher of the run deadline adds this to the remaining time, so a run whose workers
        are parked (or just woke and have not credited the deadline yet) is not abandoned as
        timed out while the clock is stopped.
        """
        with self._cond:
            allowance = max(0.0, self._max_total - self._total_paused)
            credited = self._total_paused + min(self._park_elapsed(), allowance)
            return max(0.0, credited - self._claimed)

    def claim_paused_credit(self) -> float:
        """Paused seconds of closed segments not handed out before; each second goes out once.

        Called by whichever parked thread wakes first (the engine thread or a worker); the
        others then claim nothing for the same park, so a deadline extended with this value is
        never extended twice for concurrent parkers. A still-open segment (a re-pause while
        another thread is parked) is claimed later, once it is closed.
        """
        with self._cond:
            allowance = max(0.0, self._max_total - self._total_paused)
            closed = self._segment_credit if self._parked_at is not None else 0.0
            credited = self._total_paused + min(closed, allowance)
            delta = credited - self._claimed
            if delta <= 0:
                return 0.0
            self._claimed = credited
            return delta

    @property
    def state(self) -> str:
        with self._cond:
            if not self._requested:
                return "running"
            return "paused" if self._segment_start is not None else "pause_requested"

    def wait_while_paused(
        self,
        is_cancelled: Callable[[], bool],
        on_parked: Callable[[], None] | None = None,
    ) -> float | None:
        """Park the calling (engine or worker) thread while a pause is requested.

        Returns None without calling `on_parked` when no pause is pending at the moment of
        the check (for example a resume won the race), otherwise the paused (quiescent) time of
        the park this thread was part of, measured under the gate's lock (a thread joining a
        park that is already open reports the whole park, so this is not a per-thread credit:
        the deadline owner uses `claim_paused_credit`). `on_parked` runs once this thread is
        counted as parked (`state` reads `"paused"` only when the run is also quiescent) and
        outside the lock, so it may take locks that `request_resume` callers hold. The park ends
        on resume, `wake()`, cancellation, or when the cumulative cap is reached. Concurrent
        parkers share one park, so `paused_seconds` and the cap count its time once.
        """
        with self._cond:
            if not self._requested or self._closed or is_cancelled():
                return None
            is_worker = get_ident() in self._active
            self._parkers += 1
            if is_worker:
                self._parked_workers += 1
            if self._parkers == 1:
                self._parked_at = self._clock()
                self._segment_start = None
                self._segment_credit = 0.0
            self._sync_clock()
        try:
            if on_parked is not None:
                on_parked()
            with self._cond:
                while self._requested and not is_cancelled():
                    budget = self._max_total - self._total_paused - self._park_elapsed()
                    if budget <= 0:
                        self._limit_reached = True
                        self._requested = False
                        self._closed = True
                        self._sync_clock()
                        self._cond.notify_all()  # other parkers of this park wake too
                        break
                    self._cond.wait(min(_PARKED_POLL_S, budget))
        finally:
            with self._cond:
                self._parkers -= 1
                if is_worker:
                    self._parked_workers -= 1
                # A leaving thread may end quiescence (e.g. a worker woken by cancellation).
                self._sync_clock()
                raw = self._park_elapsed()
                allowance = max(0.0, self._max_total - self._total_paused)
                if raw >= allowance:
                    # The allowance ran out before the release (or the release came too late
                    # to be noticed in time): expiry is not skipped by a resume.
                    self._limit_reached = True
                    self._requested = False
                    self._closed = True
                    self._sync_clock()
                    self._cond.notify_all()
                parked_s = min(raw, allowance)
                if self._parkers == 0:
                    # The last thread out closes the park and books its time once.
                    self._total_paused += parked_s
                    self._parked_at = None
                    self._segment_start = None
                    self._segment_credit = 0.0
        return parked_s
