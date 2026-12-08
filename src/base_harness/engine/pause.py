"""Cooperative pause gate shared by RunManager and ExplorationEngine."""

from __future__ import annotations

import math
import time
from collections.abc import Callable
from threading import Condition, Lock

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
    planner rounds and before dispatching a round's intents) via `wait_while_paused`, so
    in-flight model calls, worker runs and SQLite transactions always finish first.

    `state` is `"running"` (no request), `"pause_requested"` (requested, the engine has
    not reached a checkpoint yet) or `"paused"` (the engine is parked). Resuming clears the
    request at once, so `state` reads `"running"` before the engine thread wakes.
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
        # Credit of the current park is the sum of its paused segments: a resume/wake closes
        # the open segment at that moment (even if the engine thread notices later, e.g. while
        # it is still emitting run_paused) and a re-pause during the same park opens a new one.
        self._segment_start: float | None = None
        self._segment_credit = 0.0
        self._closed = False
        self._limit_reached = False
        self._total_paused = 0.0

    def request_pause(self) -> bool:
        """True for a new request; False if already requested or the gate is closed."""
        with self._cond:
            if self._closed or self._requested:
                return False
            self._requested = True
            if self._parked_at is not None and self._segment_start is None:
                # Re-paused before the engine left the park: a new segment starts now.
                self._segment_start = self._clock()
            return True

    def request_resume(self) -> bool:
        """True if a pending or active pause was cleared; the parked engine wakes at once."""
        with self._cond:
            if not self._requested:
                return False
            self._requested = False
            self._mark_released()
            self._cond.notify_all()
            return True

    def _mark_released(self) -> None:
        """Close the open paused segment of the current park (caller holds the lock)."""
        if self._parked_at is not None and self._segment_start is not None:
            self._segment_credit += max(0.0, self._clock() - self._segment_start)
            self._segment_start = None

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
            self._mark_released()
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
    def max_total_pause_s(self) -> float:
        return self._max_total

    @property
    def paused_seconds(self) -> float:
        """Cumulative parked time, including a park in progress."""
        with self._cond:
            allowance = max(0.0, self._max_total - self._total_paused)
            return self._total_paused + min(self._park_elapsed(), allowance)

    @property
    def state(self) -> str:
        with self._cond:
            if not self._requested:
                return "running"
            return "paused" if self._parked_at is not None else "pause_requested"

    def wait_while_paused(
        self,
        is_cancelled: Callable[[], bool],
        on_parked: Callable[[], None] | None = None,
    ) -> float | None:
        """Park the calling (engine) thread while a pause is requested.

        Returns None without calling `on_parked` when no pause is pending at the moment of
        the check (for example a resume won the race), otherwise the seconds actually spent
        parked, measured under the gate's lock from the moment the park began. `on_parked`
        runs once the park is visible (`state == "paused"`) and outside the lock, so it may
        take locks that `request_resume` callers hold. The park ends on resume, `wake()`,
        cancellation, or when the cumulative cap is reached.
        """
        with self._cond:
            if not self._requested or self._closed or is_cancelled():
                return None
            parked_at = self._clock()
            self._parked_at = parked_at
            self._segment_start = parked_at
            self._segment_credit = 0.0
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
                        break
                    self._cond.wait(min(_PARKED_POLL_S, budget))
        finally:
            with self._cond:
                raw = self._park_elapsed()
                allowance = max(0.0, self._max_total - self._total_paused)
                if raw >= allowance:
                    # The allowance ran out before the release (or the release came too late
                    # to be noticed in time): expiry is not skipped by a resume.
                    self._limit_reached = True
                    self._requested = False
                    self._closed = True
                parked_s = min(raw, allowance)
                self._total_paused += parked_s
                self._parked_at = None
                self._segment_start = None
                self._segment_credit = 0.0
        return parked_s
