"""Ordered public events and live state snapshots for one engine run."""

from __future__ import annotations

from collections.abc import Callable, Mapping, Sequence
from contextlib import suppress
from queue import SimpleQueue
from threading import Event, Lock
from typing import Any

from base_harness.redaction import mask_known_secrets
from base_harness.types import (
    EngineEvent,
    EngineEventType,
    EventType,
    redact_event_data,
    to_jsonable,
)

from .run_state import SnapshotObserver, TokenUsageLedger, _RunAccumulator


class RunEvents:
    def __init__(
        self,
        *,
        run_id: str,
        archive_max_seq: int,
        acc: _RunAccumulator,
        observer: SnapshotObserver,
        timestamp: Callable[[], str],
        capture_keys: Callable[[], tuple[str, ...]],
        event_secrets: Callable[[], tuple[str, ...]] | None,
        on_event: Callable[[EngineEvent], None] | None,
        note_event: Callable[[int, str], None] | None,
    ) -> None:
        self._run_id = run_id
        self._acc = acc
        self._observer = observer
        self._timestamp = timestamp
        self._capture_keys = capture_keys
        self._event_secrets = event_secrets
        self._on_event = on_event
        self._note_event = note_event
        # Continue from the archive, which already holds run_recovered.
        self._seq_counter = archive_max_seq
        self.settled = Event()  # Set after ENGINE_RUN_FINISHED.
        self._pending_gap: SimpleQueue[tuple[int, dict[str, Any]]] = SimpleQueue()
        self.event_lock = Lock()
        self.state_lock = Lock()

    def _public_event_data(self, name: str, data: dict[str, Any]) -> dict[str, Any]:
        payload = to_jsonable(data)
        capture_secrets = self._capture_keys()
        if self._event_secrets is None:
            return redact_event_data(mask_known_secrets(payload, capture_secrets))

        text_secrets = sorted(
            set(self._event_secrets()).union(capture_secrets), key=len, reverse=True
        )
        return redact_event_data(
            mask_public_event_secrets(name, payload, text_secrets, capture_secrets)
        )

    def report_first_gap(self, data: dict[str, Any]) -> None:
        """A capture can hold the auth lock while a checkpoint holds event_lock and reads auth."""
        self._pending_gap.put((self._acc.round_index, data))
        if self.event_lock.acquire(blocking=False):
            try:
                if self._seq_counter:
                    self._flush_gap_locked()
            finally:
                self.event_lock.release()

    def _flush_gap_locked(self) -> None:
        # All consumers hold event_lock, so only a producer can change an empty queue here.
        if self._pending_gap.empty():
            return
        round_index, data = self._pending_gap.get_nowait()
        if not self.settled.is_set():
            with suppress(Exception):
                self._emit_locked(
                    EngineEventType.SECRET_COVERAGE_FIRST_GAP.value, round_index, "", "", data,
                )

    def emit(
        self,
        event: EngineEventType | str,
        *,
        round_index: int = 0,
        intent_id: str = "",
        worker_run_id: str = "",
        **data: Any,
    ) -> EngineEvent:
        """Assign sequence and deliver callbacks synchronously in that same order.

        The callback runs under event_lock by design. Moving it outside the lock
        would let concurrent planner and worker threads deliver events out of order.
        A slow callback therefore applies backpressure to event producers.
        """
        name = event.value if isinstance(event, EngineEventType) else str(event)
        with self.event_lock:
            if self.settled.is_set():
                self._acc.late_events_dropped += 1
                return EngineEvent(
                    seq=0, ts=self._timestamp(), run_id=self._run_id, event=name
                )
            if name != EngineEventType.ENGINE_RUN_STARTED.value:
                self._flush_gap_locked()
            record = self._emit_locked(name, round_index, intent_id, worker_run_id, data)
            if name == EngineEventType.ENGINE_RUN_FINISHED.value:
                self.settled.set()
            else:
                # A callback can itself have opened the gap while this lock was held.
                self._flush_gap_locked()
            return record

    def _emit_locked(
        self, name: str, round_index: int, intent_id: str, worker_run_id: str, data: dict[str, Any],
    ) -> EngineEvent:
        self._seq_counter += 1
        record = EngineEvent(
            seq=self._seq_counter,
            ts=self._timestamp(),
            run_id=self._run_id,
            event=name,
            round_index=round_index,
            intent_id=intent_id,
            worker_run_id=worker_run_id,
            data=self._public_event_data(name, data),
        )
        if self._on_event is not None:
            self._on_event(record)
        if self._note_event is not None:
            self._note_event(record.seq, name)
        return record

    def notify_state(self, final: bool = False) -> None:
        if self._observer.closed:
            # After the seal nothing is built or installed (an abandoned worker thread).
            self._acc.late_events_dropped += 1
            return
        if not self._observer.has_target:
            if final:
                self._observer.close()
            return
        with self.state_lock:
            # Numbered inside the hold that builds it, with the H2 refresh in the same
            # hold: a higher number never carries an older release state.
            number = self._observer.number()
            # Observers get the public view: finalized findings only.
            snapshot_state = self._acc.build_public_state()
            vulns = tuple(self._acc.vulnerabilities)
            snaps = tuple(self._acc.snapshots)
            active = tuple(sorted(self._acc.active_intent_ids))
        self._observer.install(number, (snapshot_state, vulns, snaps, active), final=final)


class _PlannerEventAdapter:
    """Adapts planner EventSink calls into ordered EngineEvent records."""

    def __init__(
        self,
        emit_fn: Callable[..., EngineEvent],
        round_index: int,
        token_usage: TokenUsageLedger | None = None,
    ) -> None:
        self._emit = emit_fn
        self._round_index = round_index
        self._closed = Event()
        self._usage_lock = Lock()
        self._steps = 0
        self._tool_calls = 0
        self._token_usage = token_usage

    def _record_planner_usage(self, usage: Any) -> None:
        """Count the token usage of one planner model response.

        Unlike the step cost this is not frozen by close(): tokens of a response that arrived
        after the engine stopped waiting for the round were still spent.
        """
        if self._token_usage is not None:
            self._token_usage.add("planner", usage, round_index=self._round_index)

    def _record_planner_cost(self, *, steps: int = 0, tool_calls: int = 0) -> None:
        with self._usage_lock:
            if not self._closed.is_set():
                self._steps += steps
                self._tool_calls += tool_calls

    def close(self) -> tuple[int, int]:
        """Freeze observable cost and drop subsequent events from the planner thread."""
        with self._usage_lock:
            self._closed.set()
            return self._steps, self._tool_calls

    def emit(self, event: EventType, **data: Any) -> None:
        if self._closed.is_set():
            return
        if event is EventType.TOOL_CALL:
            kind = EngineEventType.PLANNER_TOOL_CALL.value
        elif event in {EventType.TOOL_RESULT, EventType.POLICY_BLOCK}:
            kind = EngineEventType.PLANNER_TOOL_RESULT.value
        else:
            kind = event.value
        data.pop("round_index", None)
        self._emit(kind, round_index=self._round_index, **data)


# Public engine event redaction (`public_event_data`). Short run credentials (UI passwords,
# PINs) are masked in free text at every depth, but never inside structured identifiers and
# enums, where a 4-character PIN such as "comp" or "pass" would rewrite "complete" or
# "passed" and break the log/report enum contract.
_EVENT_FREE_TEXT_KEYS = frozenset({
    "summary", "text", "detail", "details", "error", "errors", "reason", "reasons",
    "objective", "scope", "intent", "target", "content", "arguments", "signals", "message",
    "messages", "rationale", "explanation", "description", "rejection_reason", "hint",
    "note", "notes", "title", "output",
})
# Values of these keys are identifiers or enums at any depth: masked only by the run's long
# (>= _MIN_STRUCTURED_SECRET_CHARS) secrets, never by a short one.
_EVENT_STRUCTURED_KEYS = frozenset({
    "status", "action", "stop_reason", "verdict", "event", "kind", "phase", "state",
    "intent_id", "intent_ids", "worker_run_id", "run_id", "call_id", "id", "ids", "kept_ids",
    "dropped_ids", "clamped_ids", "vulnerability_id", "code", "codes", "outcome",
    "proposed_outcome", "objective_outcome", "disposition", "name", "tool", "profile_id",
    "check", "severity", "auth_mode", "lost_reason", "finish_reason", "type", "decision",
})
# Events whose top-level `reason` is a host-assigned code (`budget`, `input_unavailable`,
# ...), not model text.
_EVENT_ENUM_REASON = frozenset({EngineEventType.INTENT_SKIPPED.value})
# The host finish event's published settlement decision: its `reason`/`reasons` are enum
# codes at every depth (`planner_reported_incomplete`, `required_work_unfinished`, ...).
# Only that top-level key of that event: a `settlement` elsewhere (a worker event's data,
# a nested payload) is not host-built and keeps free-text reasons.
_EVENT_ENUM_REASON_SUBTREE = (EngineEventType.ENGINE_RUN_FINISHED.value, "settlement")
_EVENT_REASON_KEYS = frozenset({"reason", "reasons"})
_MIN_STRUCTURED_SECRET_CHARS = 8


def mask_public_event_secrets(
    name: str,
    payload: Mapping[str, Any],
    text_secrets: Sequence[str],
    capture_secrets: Sequence[str],
) -> dict[str, Any]:
    """Mask run secrets in one public event payload without corrupting its structure.

    Every string under a free-text key (`_EVENT_FREE_TEXT_KEYS`), at any nesting depth and
    including a nested planner rejection's `reason`/`message`, is masked with
    `text_secrets`, which holds short credentials too. A free-text subtree is text all the
    way down. Outside free text, structured keys (`_EVENT_STRUCTURED_KEYS`) keep their
    values unless a long secret occurs there, and other strings take the mode of the nearest
    enclosing key: the payload's top level is structured, a worker event's `data` is text.
    `stop_reason` is model text on a planner decision and `reason` is a code on a skip and
    anywhere inside the finish event's settlement (`_EVENT_ENUM_REASON_SUBTREE`).
    """
    long_secrets = tuple(
        secret for secret in capture_secrets if len(secret) >= _MIN_STRUCTURED_SECRET_CHARS
    )
    top_text_keys = set(_EVENT_FREE_TEXT_KEYS)
    top_structured_keys = set(_EVENT_STRUCTURED_KEYS)
    if name == EngineEventType.PLANNER_DECISION:
        top_structured_keys.discard("stop_reason")
        top_text_keys.add("stop_reason")  # model text here, an enum on the finish event
    if name in _EVENT_ENUM_REASON:
        top_text_keys.discard("reason")

    def walk(value: Any, text: bool, forced: bool, enum_reason: bool = False) -> Any:
        if isinstance(value, Mapping):
            return {
                key: walk_key(str(key), item, text, forced, enum_reason=enum_reason)
                for key, item in value.items()
            }
        if isinstance(value, (list, tuple)):
            return [walk(item, text, forced, enum_reason) for item in value]
        if isinstance(value, str):
            return mask_known_secrets(value, text_secrets if text else long_secrets)
        return value

    def walk_key(
        key: str, item: Any, text: bool, forced: bool,
        text_keys: frozenset[str] | set[str] = _EVENT_FREE_TEXT_KEYS,
        structured_keys: frozenset[str] | set[str] = _EVENT_STRUCTURED_KEYS,
        enum_reason: bool = False,
    ) -> Any:
        if forced:
            return walk(item, True, True)  # free text all the way down
        if enum_reason and key in _EVENT_REASON_KEYS:
            return walk(item, False, False, True)
        if key in text_keys:
            return walk(item, True, True)
        if key in structured_keys:
            return walk(item, False, False, enum_reason)
        return walk(item, text, False, enum_reason)

    out: dict[str, Any] = {}
    for key, value in payload.items():
        if key == "worker_event" and isinstance(value, Mapping):
            # Envelope fields are structured; the worker's `data` defaults to text, with its
            # structured keys (status, verdict, ...) still preserved.
            out[key] = {
                str(inner): walk(item, inner == "data", False)
                if str(inner) not in _EVENT_STRUCTURED_KEYS else walk(item, False, False)
                for inner, item in value.items()
            }
        elif (name, key) == _EVENT_ENUM_REASON_SUBTREE:
            out[key] = walk(value, False, False, True)
        else:
            out[key] = walk_key(
                key, value, False, False,
                text_keys=top_text_keys, structured_keys=top_structured_keys,
            )
    return out
