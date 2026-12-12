"""Round-carried values and the run's pause-aware work clock."""

from __future__ import annotations

from collections.abc import Callable
from dataclasses import dataclass
from threading import Lock
from typing import Any

from base_harness.deadline import Deadline
from base_harness.intent_context import LineageHandoff, LineageRoundInput
from base_harness.types import (
    EngineEvent,
    EngineEventType,
    EngineStopReason,
    IntentTask,
    PlannerRoundFailure,
    RunLifecycleStatus,
)

from .pause import PauseControl, WorkerPauseCheckpoint
from .permissions import CancellationToken


@dataclass(slots=True)
class RoundLoopState:
    """Values carried between rounds. The checkpoint adapter classifies each field."""

    started_at: str
    rejected_only_decisions: int = 0
    rounds_started: int = 0
    permission_round_handled: bool = False
    consecutive_planner_errors: int = 0
    xss_replans: int = 0
    unavailable_xss_decisions: int = 0
    refused_retry_decisions: int = 0
    bola_replans: int = 0
    blocked_bola_decisions: int = 0
    # The first COMPLETE that finds a resolvable retry request latches the one-shot sweep.
    # The sweep stays open between its start and finish events, for the retry-only rounds owed.
    sweep_latched: bool = False
    sweep_rounds_total: int = 0
    sweep_rounds_left: int = 0
    sweep_open: bool = False
    # Keep the COMPLETE that started the sweep until a round outside it continues the run.
    sweep_held_outcome: str | None = None
    last_bola_pending: tuple[str, ...] = ()
    final_status: RunLifecycleStatus = RunLifecycleStatus.COMPLETED
    final_reason: EngineStopReason = EngineStopReason.MAX_ROUNDS
    final_error: str = ""
    planner_terminal_outcome: str | None = None  # proposed_outcome of an accepted COMPLETE
    planner_failure: PlannerRoundFailure | None = None
    cancel_emitted: bool = False
    lineage_round_input: LineageRoundInput | None = None
    lineage_handoff: LineageHandoff | None = None


class RoundPause:
    """Pause checkpoints share a lock for transferring gate time to the work deadline."""

    def __init__(
        self,
        pause_control: PauseControl | None,
        token: CancellationToken,
        work_deadline: Deadline,
        emit: Callable[..., EngineEvent],
    ) -> None:
        self._pause_control = pause_control
        self._token = token
        self._work_deadline = work_deadline
        self._emit = emit
        # The engine thread and parked workers all credit the run deadline.
        self._deadline_credit_lock = Lock()

    def credit_pause(self, gate: PauseControl) -> tuple[float, bool]:
        """Add unclaimed paused time to the run deadline once.

        Returns (credited seconds, pause cap reached). Concurrent parkers share one park:
        only the first to wake claims its time, the others claim 0. The extension reaches
        every linked child of the work deadline (the permission-review window) as well.
        """
        with self._deadline_credit_lock:
            credit = gate.claim_paused_credit()
            limit_reached = gate.limit_reached
            if limit_reached:
                # The pause allowance is spent: stop on the run deadline (deadline_exceeded,
                # remaining intents skipped as timeout) instead of extending it further.
                self._work_deadline.expire()
            else:
                self._work_deadline.extend(credit)
            return credit, limit_reached

    def pause_adjusted_remaining(self, deadline: Deadline) -> float | None:
        """Time left on `deadline`, counting paused time not yet credited to it.

        A deadline watcher (the round wait) must not see a parked run as timed out. The
        paused seconds live in the gate until the waking thread moves them into the deadline
        (`credit_pause`), so both sides are read under the lock that serializes that move:
        a watcher never sees them in neither place (after the claim, before the extension).
        """
        with self._deadline_credit_lock:
            remaining = deadline.remaining()
            if remaining is None or self._pause_control is None:
                return remaining
            return remaining + self._pause_control.unclaimed_paused_seconds

    def park(self, round_index: int, checkpoint: str, intent_id: str = "", **where: Any) -> bool:
        """Park this thread while a pause is requested; True when it actually parked."""
        if self._pause_control is None:
            return False
        # run_paused is emitted only once the gate has actually parked this thread; a
        # resume that wins the race leaves no events and credits no time.
        paused_s = self._pause_control.wait_while_paused(
            self._token.is_cancelled,
            lambda: self._emit(
                EngineEventType.RUN_PAUSED,
                round_index=round_index,
                intent_id=intent_id,
                checkpoint=checkpoint,
                **where,
            ),
        )
        if paused_s is None:
            return False
        credited_s, limit_reached = self.credit_pause(self._pause_control)
        self._emit(
            EngineEventType.RUN_RESUMED,
            round_index=round_index,
            intent_id=intent_id,
            checkpoint=checkpoint,
            **where,
            # The shared park's paused time as this thread saw it (every parker reports the
            # whole park) and this thread's claim: credited_seconds summed over all
            # run_resumed events equals the deadline extension and snapshot paused_seconds.
            paused_seconds=round(paused_s, 3),
            credited_seconds=round(credited_s, 3),
            cancelled=self._token.is_cancelled(),
            pause_limit_reached=limit_reached,
        )
        return True

    def pause_checkpoint(self, round_index: int, checkpoint: str) -> None:
        """Park the engine thread at a safe checkpoint while a pause is requested.

        Called only where no planner call, worker or publication is in flight. The time
        spent parked is added back to the run deadline, so a pause neither burns the time
        budget nor counts as a no-progress round; cancellation wakes the gate at once.
        """
        self.park(round_index, checkpoint)

    def worker_pause_checkpoint(
        self, round_index: int, item: IntentTask
    ) -> WorkerPauseCheckpoint | None:
        """The checkpoint a worker's step loop calls right before each model call.

        The worker parks between two steps (never inside a model or tool call) and stops
        when the run was cancelled while it was parked; a cancellation that finds it running
        keeps the existing path (the cancellable model client refuses the next call).
        """
        if self._pause_control is None:
            return None

        def checkpoint(step: int) -> bool:
            parked = self.park(round_index, "before_worker_step", item.id, step=step)
            return parked and self._token.is_cancelled()

        return checkpoint
