"""Per-call facts a handler may need beyond `ToolContext` (Iter42 host-sent requests).

`ToolContext` carries no tool list, no handle on the executor's wait and no audit channel, so a
host tool that sends a request itself (`auth_context_handoff` ensure, `browser_login`'s own
publication, `verifier_baseline`) could not otherwise tell

- which tools the calling worker actually holds: its narrowed catalog, as `RestrictedExecutor`
  and `DefaultToolExecutor` dispatch it (a host GET rides on the worker's own `http_request`);
- whether the executor already stopped waiting for this call (time left before a next request);
- how to report every guard decision those requests received. A result carries one
  `approval_ref` and one BLOCKED status; the rest is handed to the loop through
  `collect_host_policy_events`, so each spent grant and each denial gets its audit event.

The executor opens one `CallScope` per handler run and enters it in the handler's own thread
(a context variable does not follow a new thread by itself). No scope means no executor is
serving the call: host tools then fail closed. Nothing here is serialized or sent to a model.
"""

from __future__ import annotations

import time
from collections.abc import Callable, Iterator, Sequence
from contextlib import contextmanager
from contextvars import ContextVar
from dataclasses import dataclass
from threading import Event, Lock
from typing import TYPE_CHECKING

if TYPE_CHECKING:
    from base_harness.protocols import ToolCatalog
    from base_harness.types import ToolSpec


@dataclass(frozen=True, slots=True)
class HostPolicyEvent:
    """One guard decision on a request a handler sent itself: a spent grant or a denial.

    `blocked_reason` non-empty: the request was refused with that text, nothing was sent.
    Otherwise `approval_ref` names the grant call the guard spent for it."""

    approval_ref: str = ""
    approval_remaining: int | None = None
    blocked_reason: str = ""


class CallScope:
    """What the executor knows about the one call a handler is serving."""

    __slots__ = ("_catalogs", "_clock", "_deadline", "_cancelled", "_events", "_lock")

    def __init__(
        self, catalogs: tuple[ToolCatalog, ...], timeout_s: float,
        *, clock: Callable[[], float] = time.monotonic,
    ) -> None:
        self._catalogs = catalogs
        self._clock = clock
        self._deadline = clock() + timeout_s
        self._cancelled = Event()
        self._events: list[HostPolicyEvent] = []
        self._lock = Lock()

    def tool_spec(self, name: str) -> ToolSpec | None:
        """The spec this worker's executor would dispatch for `name`, or None.

        Every catalog on the way (outermost restriction first, the dispatching executor's
        own catalog last) must hold the tool; the dispatching catalog's spec is returned."""
        spec: ToolSpec | None = None
        for catalog in self._catalogs:
            spec = catalog.get(name)
            if spec is None:
                return None
        return spec

    def time_left(self) -> float:
        """Seconds before the executor stops waiting for this call; 0 once it has."""
        if self._cancelled.is_set():
            return 0.0
        return max(0.0, self._deadline - self._clock())

    def cancel(self) -> None:
        """The executor stopped waiting (timeout): no further request may start."""
        self._cancelled.set()

    def record(self, event: HostPolicyEvent) -> None:
        with self._lock:
            self._events.append(event)

    def events(self) -> tuple[HostPolicyEvent, ...]:
        with self._lock:
            return tuple(self._events)


_CATALOGS: ContextVar[tuple[ToolCatalog, ...]] = ContextVar(
    "base_harness_call_catalogs", default=(),
)
_SCOPE: ContextVar[CallScope | None] = ContextVar("base_harness_call_scope", default=None)
_SINK: ContextVar[list[HostPolicyEvent] | None] = ContextVar(
    "base_harness_host_policy_sink", default=None,
)


@contextmanager
def narrowed_to(catalog: ToolCatalog) -> Iterator[None]:
    """Calls dispatched inside see only the tools `catalog` also holds (RestrictedExecutor)."""
    token = _CATALOGS.set((*_CATALOGS.get(), catalog))
    try:
        yield
    finally:
        _CATALOGS.reset(token)


def open_scope(catalog: ToolCatalog, timeout_s: float) -> CallScope:
    """A scope for one call the executor dispatches from `catalog` (under any narrowing)."""
    return CallScope((*_CATALOGS.get(), catalog), timeout_s)


@contextmanager
def serving(scope: CallScope) -> Iterator[CallScope]:
    """Make `scope` the current call scope of this thread (the handler's)."""
    token = _SCOPE.set(scope)
    try:
        yield scope
    finally:
        _SCOPE.reset(token)


def current_scope() -> CallScope | None:
    return _SCOPE.get()


def report_host_policy_event(event: HostPolicyEvent) -> None:
    """Record a guard decision on a host-sent request in the current call scope, if any."""
    scope = _SCOPE.get()
    if scope is not None:
        scope.record(event)


@contextmanager
def collect_host_policy_events(into: list[HostPolicyEvent]) -> Iterator[list[HostPolicyEvent]]:
    """Gather, for the loop, host-request decisions a tool result itself does not carry."""
    token = _SINK.set(into)
    try:
        yield into
    finally:
        _SINK.reset(token)


def deliver_host_policy_events(events: Sequence[HostPolicyEvent]) -> None:
    """Hand decisions to the collecting loop of this thread; dropped when nobody collects."""
    sink = _SINK.get()
    if sink is not None and events:
        sink.extend(events)


__all__ = [
    "CallScope",
    "HostPolicyEvent",
    "collect_host_policy_events",
    "current_scope",
    "deliver_host_policy_events",
    "narrowed_to",
    "open_scope",
    "report_host_policy_event",
    "serving",
]
