"""Ambient worker pause checkpoint: the seam between the engine's pause gate and a step loop.

This module sits beside `base_harness.deadline` (and below both `base_harness.engine` and
`base_harness.loop`): the engine installs a checkpoint per worker thread with
`worker_pause_scope`, and `AgentLoop` reads it with `current_worker_pause_checkpoint` without
importing the engine package.
"""

from __future__ import annotations

from collections.abc import Callable, Iterator
from contextlib import contextmanager
from contextvars import ContextVar

# Called by a worker step loop right before step `step` starts its model call. It parks while a
# pause is requested and returns True when the worker must stop (the run was cancelled while
# parked), False to continue.
WorkerPauseCheckpoint = Callable[[int], bool]

# Error text a worker reports when the run was cancelled before its next model call.
RUN_CANCELLED_ERROR = "run cancelled"

_WORKER_CHECKPOINT: ContextVar[WorkerPauseCheckpoint | None] = ContextVar(
    "base_harness_worker_pause_checkpoint", default=None
)


def current_worker_pause_checkpoint() -> WorkerPauseCheckpoint | None:
    """The worker pause checkpoint installed for the current thread/context, if any."""
    return _WORKER_CHECKPOINT.get()


@contextmanager
def worker_pause_scope(
    checkpoint: WorkerPauseCheckpoint | None,
) -> Iterator[WorkerPauseCheckpoint | None]:
    """Make `checkpoint` the ambient worker pause checkpoint of the current thread/context.

    Like `base_harness.deadline.deadline_scope` the scope is a ContextVar, so it is per thread:
    the engine installs it in each worker thread around `execute_intent`, and an AgentLoop built
    there parks between its steps without the worker composition knowing about pauses.
    """
    token = _WORKER_CHECKPOINT.set(checkpoint)
    try:
        yield checkpoint
    finally:
        _WORKER_CHECKPOINT.reset(token)
